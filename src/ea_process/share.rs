//! 固定した二つの VM が退出中のときだけ、専用ページの権限を変更する。

use super::*;
use crate::{ea_mailbox, ea_publication, halt_with_error, mapping_backing, mapping_tables, WaitState};
use mboot::{BackendKind, Error};

fn checked(result: Result<(), Error>) {
    result.unwrap_or_else(|error| halt_with_error("Application share", error));
}

fn flush(vm: &mut RuntimeDomain, scratch: u64) {
    // AMD は次回の入場で無効化される。待機中の本体を再開せず所有 CPU で完了させる。
    unsafe {
        checked(vm.virtualization.flush_nested(vm.domain.nested_pages().hardware_root()));
        if vm.domain.backend() == BackendKind::AmdSvm {
            checked(vm.virtualization.drain_nested(scratch, vm.guest));
        }
    }
}

fn verify(window: &ShareWindow, domains: &[RuntimeDomain], index: usize) {
    let (source, target) = mapping_tables(domains, index)
        .unwrap_or_else(|| halt_with_error("Application share endpoints", Error::InvalidState));
    unsafe { checked(window.verify(source, target)) };
}

fn measure(window: &ShareWindow, destination: u64) {
    // 書き込み停止と物理ページの照合後だけ、IPM の専用ページに照合値を渡す。
    unsafe {
        let digest: [u8; 32] = Sha256::digest(window.contents()).into();
        (destination as *mut [u8; 32]).write(digest);
    }
}

// 試験時の最初の再測定だけ、IPM に渡す写しの末尾を変える。共有元には触れない。
#[cfg(feature = "ea-process-share-test")]
fn reject_first_measurement(page: u64) {
    use core::sync::atomic::{AtomicBool, Ordering};
    static FIRST: AtomicBool = AtomicBool::new(true);
    if FIRST.swap(false, Ordering::Relaxed) {
        unsafe { *((page + 31) as *mut u8) ^= 1 };
        serial::print(format_args!("[mBoot] Application share measurement mismatch injected
"));
    }
}

fn waiting(vm: &RuntimeDomain, runnable: bool, port: u32) -> bool {
    let state = WaitState::Mailbox { ports: 1 << port, deliver: true };
    !runnable && vm.waiting == state && vm.domain.state() == DomainState::Running
}

fn recipient(domains: &[RuntimeDomain]) -> Option<usize> {
    domains.iter().position(|vm| vm.domain.id().get() == ea_publication::MAPPING_DOMAIN
        && vm.domain.role() == DomainRole::System && vm.restart_count == 0 && vm.started)
}

impl Template {
    pub(super) fn update_share(&mut self, domains: &mut [RuntimeDomain], runnable: &[bool],
                               caller: usize, scratch: u64, exit: VmExit) -> Option<u64> {
        let serial = NonZeroU64::new(exit.arg2)?;
        if exit.hypercall_number == CLOSE_SHARE {
            return self.close_share(domains, scratch, serial);
        }

        let index = self.index;
        let app = &domains[index];
        let target = recipient(domains)?;
        if !app.started || app.restart_count != 0 || app.domain.id() != ea_mailbox::APPLICATION.domain
            || self.control != Control::Enabled || self.exit_pending
            || app.domain.state() != DomainState::Running || domains[target].domain.state() != DomainState::Running
        {
            return None;
        }
        let window = self.share.as_mut()?;
        let page = ea_control_page(&domains[caller], 32)?;
        if exit.hypercall_number == RESERVE_SHARE {
            let port = if self.budget.is_some() { ea_mailbox::APPLICATION_SHARE_PORT } else { ea_mailbox::APPLICATION.port };
            if !waiting(app, runnable[index], port) {
                return None;
            }
            #[cfg(feature = "ea-process-share-test")]
            check_moved_pages(window, domains, index, serial, RESERVE_SHARE)?;

            window.reserve(serial, mapping_backing(domains, index)).ok()?;
            unsafe { checked(window.freeze(domains[index].domain.nested_pages())) };
            flush(&mut domains[index], scratch);
            verify(window, domains, index);
            measure(window, page);
            #[cfg(feature = "ea-process-share-test")]
            serial::print(format_args!("[mBoot] Application share reserved serial={}\n", serial));
            return Some(0);
        }

        let port = if self.budget.is_some() { ea_mailbox::SYSTEM_SHARE_PORT } else { ea_mailbox::MEMORY_PORT };
        if !waiting(&domains[target], runnable[target], port)
            || window.active() != Some(serial) || window.published()
        {
            return None;
        }
        verify(window, domains, index);
        match exit.hypercall_number {
            INSPECT_SHARE => {
                measure(window, page);
                #[cfg(feature = "ea-process-share-test")]
                reject_first_measurement(page);
            }
            PUBLISH_SHARE => {
                unsafe { checked(window.publish(domains[target].domain.nested_pages(), serial)) };
                flush(&mut domains[target], scratch);
                verify(window, domains, index);
                #[cfg(feature = "ea-process-share-test")]
                serial::print(format_args!("[mBoot] Application share published serial={}\n", serial));
            }
            _ => return None,
        }
        Some(0)
    }

    fn close_share(&mut self, domains: &mut [RuntimeDomain], scratch: u64, serial: NonZeroU64) -> Option<u64> {
        let index = self.index;
        let window = self.share.as_mut()?;
        if window.active().is_none() {
            window.close(serial, mapping_backing(domains, index)).ok()?;
            return Some(0);
        }
        if window.active() != Some(serial) {
            return None;
        }

        // 受信側の古い変換が残る間は、送信側に書き込みを戻さない。
        verify(window, domains, index);
        if window.published() {
            let target = recipient(domains)
                .unwrap_or_else(|| halt_with_error("Application share target", Error::InvalidState));
            unsafe { checked(window.withdraw(domains[target].domain.nested_pages())) };
            flush(&mut domains[target], scratch);
            verify(window, domains, index);
        }
        unsafe { checked(window.thaw(domains[index].domain.nested_pages())) };
        flush(&mut domains[index], scratch);
        #[cfg(feature = "ea-process-share-test")]
        check_moved_pages(window, domains, index, serial, CLOSE_SHARE)
            .unwrap_or_else(|| halt_with_error("Application share test", Error::InvalidState));
        checked(window.close(serial, mapping_backing(domains, index)));
        #[cfg(feature = "ea-process-share-test")]
        serial::print(format_args!("[mBoot] Application share closed serial={}\n", serial));
        Some(0)
    }

    pub fn stop_invalid_share(&mut self, domains: &mut [RuntimeDomain], scratch: u64, interrupted: bool) {
        let Some(id) = self.share.as_ref().and_then(ShareWindow::active) else { return };
        if !interrupted && domains[self.index].domain.state() == DomainState::Running
            && recipient(domains).is_some_and(|i| domains[i].domain.state() == DomainState::Running)
        {
            return;
        }
        self.close_share(domains, scratch, id)
            .unwrap_or_else(|| halt_with_error("Application share cutoff", Error::InvalidState));
    }
}
