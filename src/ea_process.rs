//! 署名した実行イメージから予約したアプリ用 VM。System のポインタは受け取らない。

use core::num::NonZeroU64;
use mboot::{image, memory::ShareWindow, VmExit};
use sha2::{Digest, Sha256};

use super::{domain_stack_pointer, ea_control_page, serial, DomainRole, DomainState, RuntimeDomain};

const DESCRIBE: u64 = 0x4541_0145;
const CREATE: u64 = 0x4541_0146;
const START: u64 = 0x4541_0147;
const SUSPEND: u64 = 0x4541_0148;
const TERMINATE: u64 = 0x4541_0149;
const CONFIRM_STOP: u64 = 0x4541_014a;
const RESERVE_SHARE: u64 = 0x4541_014b;
const CLOSE_SHARE: u64 = 0x4541_014c;
// 通常のポート集合と配達長の組み合わせでは表せない待機解除理由。
pub const APPLICATION_EXIT: u64 = 1 << 63;

pub fn guest_call(exit: VmExit, connected: bool) -> bool {
    let number = exit.hypercall_number;
    if connected && exit.arg0 == u64::from(super::ea_mailbox::APPLICATION.port)
        && matches!(number, super::ea_mailbox::SEND_WAIT | super::ea_mailbox::RECEIVE)
    {
        return true;
    }
    use super::HypercallNumber;
    number == HypercallNumber::Yield as u64 || number == HypercallNumber::ConsoleWrite as u64
        || number == HypercallNumber::Shutdown as u64
}

#[derive(PartialEq)]
enum Control {
    Disabled,
    Enabled,
    Suspended,
    Terminated,
    Exited,
}

pub fn terminating(call: u64) -> bool {
    call == TERMINATE
}

pub fn handles(call: u64) -> bool {
    matches!(call, DESCRIBE | CREATE | START | SUSPEND | TERMINATE | CONFIRM_STOP
        | RESERVE_SHARE | CLOSE_SHARE)
}

// 受け手の末尾を入れ替えた観測値で本体の検査を通し、拒否後も元の申請だけを扱う。
#[cfg(feature = "ea-process-share-test")]
fn check_moved_pages(window: &mut ShareWindow, domains: &[RuntimeDomain], index: usize,
                     serial: NonZeroU64, number: u64) -> Option<()> {
    let moved = super::inspect_recovery_move(domains, index);
    let result = match number {
        RESERVE_SHARE => window.reserve(serial, moved),
        CLOSE_SHARE => window.close(serial, moved),
        _ => return None,
    };
    if result.is_ok() {
        return None;
    }
    serial::print(format_args!("[mBoot] Application share moved pages rejected\n"));
    Some(())
}

pub struct Template {
    index: usize,
    epoch: NonZeroU64,
    entry: u64,
    stack: u64,
    digest: [u8; 32],
    described: bool,
    exit_pending: bool,
    control: Control,
    budget: Option<(u8, u8)>,
    share: Option<ShareWindow>,
}

impl Template {
    pub fn reserve(domains: &[RuntimeDomain], epoch: NonZeroU64, manifest: super::LaunchManifest<'_>) -> Option<Self> {
        let index = domains.iter().position(|vm| vm.domain.role() == DomainRole::Application)?;
        let app = &domains[index];
        let code = image::native_code(&app.images.image).ok()?;
        let entry = app.guest.entry;
        let stack = domain_stack_pointer(app.domain.nested_pages());
        let digest: [u8; 32] = Sha256::digest(&app.images.image).into();
        if app.domain.id().get() != 3 || app.domain.capabilities() != 0
            || app.domain.state() != DomainState::Created || app.started || app.restart_count != 0
            || entry.wrapping_sub(code.start()) >= code.length() || app.guest.stack != stack
            || stack < 4096 || app.boot_ram.start > super::domain_stack_bottom(app.domain.nested_pages())
            || digest != app.images.image_digest
        {
            return None;
        }
        // 共有前の両側は独立した私有ページで、機器領域にも実行イメージにも含まれない。
        let share = if manifest.application_share() {
            Some(ShareWindow::new(super::mapping_backing(domains, index)?))
        } else {
            None
        };
        let budget = manifest.application_budget();
        let control = if manifest.process_control() { Control::Enabled } else { Control::Disabled };
        Some(Self { index, epoch, entry, stack, digest, described: false, exit_pending: false, control, budget, share })
    }

    pub fn index(&self) -> usize {
        self.index
    }

    // 自発終了と障害隔離では、停止を申請する親がいなくても IPM に終了を通知する。
    pub fn observe_exit(
        &mut self,
        domains: &mut [RuntimeDomain],
        runnable: &mut [bool],
        ipm: usize,
        mailboxes: &mut super::DomainMailboxes,
    ) {
        let app = &domains[self.index];
        if runnable[self.index] || !matches!(self.control, Control::Disabled | Control::Enabled)
            || !app.started || app.restart_count != 0
            || !matches!(app.domain.state(), DomainState::Stopped | DomainState::Crashed)
        {
            return;
        }

        self.control = Control::Exited;
        if self.delivery_closed() {
            mailboxes.control.withdraw_pending();
        }

        // 既に受信した本文を上書きしない。処理中なら次の待機で通知する。
        let monitor = &mut domains[ipm];
        self.exit_pending = true;
        if monitor.domain.state() == DomainState::Running
            && matches!(monitor.waiting, super::WaitState::Mailbox { .. })
        {
            monitor.waiting = super::WaitState::Running;
            monitor.pending_result = APPLICATION_EXIT;
            runnable[ipm] = true;
            self.exit_pending = false;
        }
    }

    pub fn take_exit(&mut self) -> bool {
        core::mem::take(&mut self.exit_pending)
    }

    pub fn delivery_closed(&self) -> bool {
        self.budget.is_some() && matches!(self.control, Control::Terminated | Control::Exited)
    }

    fn share_ready(&self, domains: &[RuntimeDomain]) -> bool {
        let Some(window) = &self.share else { return true };
        let backing = window.backing();
        if domains[self.index].started || super::mapping_backing(domains, self.index) != Some(backing) {
            return false;
        }
        // 初回実行前の専有 RAM。アプリに機器の割り当てはなく、System 側とは重ならない。
        unsafe { backing.source_zeroed() }
    }

    fn update_share(&mut self, domains: &[RuntimeDomain], runnable: &[bool], exit: VmExit) -> Option<u64> {
        let serial = NonZeroU64::new(exit.arg2)?;
        let app = &domains[self.index];
        let window = self.share.as_mut()?;
        if !app.started || app.restart_count != 0 || app.domain.id() != super::ea_mailbox::APPLICATION.domain {
            return None;
        }

        // 申請元は専用ポートへの送信と同時に停止し、IPM の応答まで再入場できない。
        if exit.hypercall_number == RESERVE_SHARE {
            let wait = super::WaitState::Mailbox { ports: 1 << super::ea_mailbox::APPLICATION.port, deliver: true };
            if self.control != Control::Enabled || app.domain.state() != DomainState::Running
                || runnable[self.index] || app.waiting != wait || self.exit_pending
            {
                return None;
            }
        }

        #[cfg(feature = "ea-process-share-test")]
        check_moved_pages(window, domains, self.index, serial, exit.hypercall_number)?;

        let current = super::mapping_backing(domains, self.index);
        match exit.hypercall_number {
            RESERVE_SHARE => window.reserve(serial, current),
            CLOSE_SHARE => window.close(serial, current),
            _ => return None,
        }.ok()?;
        #[cfg(feature = "ea-process-share-test")]
        serial::print(format_args!("[mBoot] Application share {} serial={}\n",
            if exit.hypercall_number == RESERVE_SHARE { "reserved" } else { "closed" }, serial));
        Some(0)
    }

    fn describe(&mut self, monitor: &RuntimeDomain) -> Option<u64> {
        let size = match (self.share.is_some(), self.budget, &self.control) {
            (true, None, Control::Enabled) => 112,
            (false, Some(_), Control::Enabled) => 88,
            (false, None, Control::Enabled) => 72,
            (false, None, Control::Disabled) => 64,
            _ => return None,
        };
        let address = ea_control_page(monitor, size)?;
        // IPM の制御ページはメールボックスから独立し、呼出し中の vCPU は停止している。
        let page = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, size as usize) };
        page[..8].copy_from_slice(&self.epoch.get().to_le_bytes());
        page[8..16].copy_from_slice(&3u64.to_le_bytes());
        page[16..24].copy_from_slice(&self.entry.to_le_bytes());
        page[24..32].copy_from_slice(&self.stack.to_le_bytes());
        page[32..64].copy_from_slice(&self.digest);
        if size >= 72 {
            page[64..72].copy_from_slice(&(1u64 << 12).to_le_bytes());
        }
        if let Some((messages, bytes)) = self.budget {
            page[72..80].copy_from_slice(&u64::from(messages).to_le_bytes());
            page[80..88].copy_from_slice(&u64::from(bytes).to_le_bytes());
        }
        if self.share.is_some() {
            use super::ea_publication::{MAPPING_DOMAIN, MAPPING_PAGE, MAPPING_WINDOW};

            // 送信元はこのテンプレート。受信先、範囲、READ、回数を固定し、物理アドレスは渡さない。
            let grant = [u64::from(MAPPING_DOMAIN), MAPPING_PAGE, MAPPING_WINDOW, 1, 1];
            for (slot, value) in page[72..].chunks_exact_mut(8).zip(grant) {
                slot.copy_from_slice(&value.to_le_bytes());
            }
        }
        self.described = true;
        Some(size as u64)
    }

    // 退出済みの単一 vCPU だけを対象とする。停止では保存状態も所有領域も変更しない。
    fn stop(&mut self, app: &mut RuntimeDomain, runnable: &mut bool, call: u64) -> Option<u64> {
        if !app.started || app.restart_count != 0 || self.control == Control::Disabled {
            return None;
        }
        if self.control == Control::Exited {
            return (call == CONFIRM_STOP && !*runnable &&
                matches!(app.domain.state(), DomainState::Stopped | DomainState::Crashed)).then_some(0);
        }
        if self.control == Control::Enabled && matches!(call, SUSPEND | TERMINATE) {
            app.domain.stop().ok()?;
            *runnable = false;
            self.control = Control::Suspended;
            serial::print(format_args!("[mBoot] Application 3 execution stopped\n"));
            if call == SUSPEND {
                return Some(0);
            }
        }
        if *runnable || app.domain.state() != DomainState::Stopped {
            return None;
        }
        if call == TERMINATE && self.control == Control::Suspended {
            self.control = Control::Terminated;
            serial::print(format_args!("[mBoot] Application 3 terminated\n"));
            return Some(0);
        }
        (call == CONFIRM_STOP && self.control == Control::Terminated).then_some(0)
    }

    pub fn handle(&mut self, domains: &mut [RuntimeDomain], runnable: &mut [bool], caller: usize, exit: VmExit) -> Option<u64> {
        let monitor = &domains[caller];
        if monitor.domain.role() != DomainRole::Ipm || monitor.restart_count != 0
            || monitor.domain.id().get() != 4 || exit.arg0 != self.epoch.get()
            || exit.arg1 != 3
        {
            return None;
        }
        if matches!(exit.hypercall_number, RESERVE_SHARE | CLOSE_SHARE) {
            if !self.described || !monitor.ready {
                return None;
            }
            return self.update_share(domains, runnable, exit);
        }
        if exit.arg2 != 1 {
            return None;
        }
        if exit.hypercall_number == DESCRIBE && !monitor.ready && !self.described {
            return self.describe(monitor);
        }
        if !self.described || !monitor.ready {
            return None;
        }

        // 予約した私有領域と実行開始時の対応が一致しなければ、実行権を渡さない。
        if exit.hypercall_number == START && !self.share_ready(domains) {
            return None;
        }

        let app = &mut domains[self.index];
        if matches!(exit.hypercall_number, SUSPEND | TERMINATE | CONFIRM_STOP) {
            return self.stop(app, &mut runnable[self.index], exit.hypercall_number);
        }
        if app.started || app.restart_count != 0 || app.guest.entry != self.entry
            || app.guest.stack != self.stack || app.images.image_digest != self.digest
            || runnable[self.index]
        {
            return None;
        }
        match exit.hypercall_number {
            CREATE if app.domain.state() == DomainState::Created => {
                app.domain.mark_ready().ok()?;
                serial::print(format_args!("[mBoot] Application 3 created, execution held\n"));
            }
            START if app.domain.state() == DomainState::Ready => {
                app.domain.start().ok()?;
                if self.share.is_some() {
                    serial::print(format_args!("[mBoot] Application 3 private share window verified and zeroed\n"));
                }
                runnable[self.index] = true;
                serial::print(format_args!("[mBoot] Application 3 initial thread admitted\n"));
            }
            _ => return None,
        }
        Some(0)
    }
}
