//! 署名済み起動ページの一括申請。割当先は起動ごとに mnu が選び、IPM が内容を照合する。

use super::{
    ea_control_page, halt_with_error, serial, DomainRole, RuntimeDomain, BOOT_EXEC_PAGES,
    CODE_RULE_KEY, HYPERCALL_SUCCESS, HYPERCALL_UNSUPPORTED,
};
use mboot::effect::{read_exec_list, ExecCatalog, ExecReview, ExecState as State};
use mboot::{effect::verify_exec_catalog, memory::EffectGuestRange, Error, VmExit};
use sha2::{Digest, Sha256};

const LIVE_SUBMIT: u64 = 0x4541_0170;
const LIVE_DECIDE: u64 = 0x4541_0171;
const INFO: u64 = 0x4541_0118;
const SUBMIT: u64 = 0x4541_0119;
const READ: u64 = 0x4541_011a;
const DECIDE: u64 = 0x4541_011b;
const LOOKUP: u64 = 0x4541_011e;
const ROW: usize = 40;
const BATCH: usize = 50;
const _: () = assert!(ExecReview::HEADER + BATCH * 80 <= 4096);

pub fn handles(number: u64) -> bool {
    number == LIVE_DECIDE || number == LOOKUP || (INFO..=DECIDE).contains(&number)
}

pub struct Admission {
    system: usize,
    mediated_driver: Option<usize>,
    system_channel: bool,
    catalog: ExecCatalog<'static>,
    slot: usize,
    issued: u64,
    console: bool,
    review: ExecReview,
    entries: &'static [u8],
    pages: &'static mut [u64],
    state: State,
    samples_left: u8,
}

impl Admission {
    pub fn new(
        domains: &[RuntimeDomain],
        system_change: bool,
        system_channel: bool,
        process: bool,
        private_application: bool,
        drivers: &[usize],
        input_count: usize,
        data: bool,
        mediated: bool,
        pages: &'static mut [u64],
        epoch: core::num::NonZeroU64,
    ) -> Result<Self, Error> {
        let mut admission = Self {
            system: 0,
            mediated_driver: None,
            system_channel,
            catalog: ExecCatalog::default(),
            slot: 0,
            issued: 0,
            console: false,
            review: ExecReview::new(epoch),
            entries: &[],
            pages,
            state: State::Idle,
            samples_left: 0,
        };
        if !system_change && BOOT_EXEC_PAGES.is_empty() {
            return Ok(admission);
        }
        // The signed snapshot and the mDriver test device are separate.
        // Admit only the exact mediated layout validated by the manifest.
        if mediated {
            if data || process || system_change || system_channel || !drivers.is_empty()
                || !domains.iter().any(|item| {
                    item.domain.role() == DomainRole::Hardware && item.domain.id().get() == 2
                })
            {
                return Err(Error::InvalidState);
            }
            let index = domains.iter().position(|item| {
                item.domain.role() == DomainRole::Driver && item.domain.id().get() == 5
            }).ok_or(Error::InvalidState)?;
            admission.mediated_driver = Some(index);
        }
        // 起動マニフェストと IOMMU の所有者照合を済ませた専用 VM だけを追加する。
        if domains.len() != 2 + drivers.len() + 2 * usize::from(mediated) + usize::from(data) + usize::from(process || private_application)
            || drivers
                .iter()
                .any(|&i| domains[i].domain.role() != DomainRole::Driver)
            || (!drivers.is_empty() && (system_channel || system_change))
            || !domains
                .iter()
                .any(|item| item.domain.role() == DomainRole::Ipm)
        {
            return Err(Error::InvalidState);
        }

        let index = domains
            .iter()
            .position(|item| item.domain.role() == DomainRole::System)
            .ok_or(Error::InvalidState)?;
        // 署名を確認した入力端点と同数の専用 VM だけを受け入れる。
        let live_input = super::LIVE_DATA.is_some() && !super::BOOT_LINUX_EXEC.is_empty()
            && drivers.len() == input_count && matches!(input_count, 1 | 2);
        if super::LIVE_DATA.is_some() && (domains.len() != 2 + if live_input { input_count } else { 0 }
            || system_channel || system_change || data || mediated || process || private_application)
        {
            return Err(Error::InvalidState);
        }
        if (domains[index].domain.backend() == super::BackendKind::IntelVmx
            && super::LIVE_DATA.is_none())
            || domains[index].domain.id().get() != 1
        {
            return Err(Error::InvalidState);
        }
        let images = &domains[index].images;
        let module = images.initramfs.as_deref().ok_or(Error::InvalidImage)?;
        let init = mnu_abi::boot_module::decode(module).map_err(|_| Error::InvalidImage)?;
        let key = CODE_RULE_KEY.ok_or(Error::InvalidState)?;
        admission.catalog = verify_exec_catalog(
            BOOT_EXEC_PAGES,
            key,
            images.image_digest,
            init.initial_image,
        )
        .map_err(|_| Error::InvalidImage)?;
        admission.system = index;

        if admission.catalog.additional() && (mediated || (system_channel && !private_application) || (!drivers.is_empty() && !data && !live_input)) {
            return Err(Error::InvalidState);
        }
        admission.entries = admission.catalog.initial;
        Ok(admission)
    }

    // 観測は診断専用。許可判定や起動順序には影響させない。
    pub fn observe(&mut self, index: usize, runtime: &RuntimeDomain, reason: mboot::VmExitReason) {
        if self.samples_left == 0 || self.state != State::Published || self.system != index {
            return;
        }
        if !matches!(
            reason,
            mboot::VmExitReason::Preempted | mboot::VmExitReason::Cpuid
        ) {
            return;
        }

        self.samples_left -= 1;
        // VM 退出後、再入場前に所有 CPU 上で読み取る。
        let Ok(Some(ip)) = (unsafe { runtime.virtualization.user_instruction_pointer() }) else {
            return;
        };
        if ip.wrapping_sub(self.start()) < self.count() as u64 * 4096 {
            self.samples_left = 0;
            serial::print(format_args!(
                "[mBoot] System CPL3 in initial executable range\n"
            ));
        }
    }

    pub fn supports_applications(&self) -> bool {
        !self.entries.is_empty() && self.catalog.additional()
    }

    pub fn console_for(&self, index: usize) -> bool {
        self.console && self.published_for(index)
    }

    pub fn published_for(&self, index: usize) -> bool {
        self.state == State::Published && self.system == index
    }

    pub fn waiting_for_initial_review(&self) -> bool {
        self.mediated_driver.is_some() && !self.entries.is_empty()
    }

    pub fn hold_drivers(&self, runnable: &mut [bool], drivers: &[usize]) {
        if !self.entries.is_empty() {
            for &driver in drivers.iter().chain(self.mediated_driver.iter()) {
                runnable[driver] = false;
            }
        }
    }

    pub fn revoke(&mut self) -> bool {
        self.state.revoke()
    }

    // 照合途中で機器の期限が切れた場合は、凍結を維持して隔離通知へ移る。
    pub fn cancel_at_decision(&mut self, exit: VmExit) -> bool {
        if !matches!(self.state, State::Revoked(_))
            || exit.hypercall_number != DECIDE
            || !self.review.matches(exit.arg1, exit.arg2)
        {
            return false;
        }
        self.state = State::Cancelled;
        true
    }

    fn start(&self) -> u64 {
        u64::from_le_bytes(self.entries[..8].try_into().unwrap())
    }

    fn count(&self) -> usize {
        self.entries.len() / ROW
    }

    fn lookup(&self, system: &RuntimeDomain, exit: VmExit) -> Option<u64> {
        if exit.arg0 & 4095 != 0 || exit.arg1 != 0 || exit.arg2 != 0 {
            return None;
        }
        if !system.boot_ram.contains(&exit.arg0) {
            return None;
        }
        let memory = system.domain.nested_pages();
        let range = EffectGuestRange::new(exit.arg0, 4096).ok()?;
        let address = unsafe { memory.verified_private_range(range).ok()? };
        let digest = unsafe { core::slice::from_raw_parts(address as *const u8, 32) };
        let slot = self.catalog.lookup(digest)?;
        let rows = self.catalog.rows(slot)?;
        if self.issued & (1 << slot) != 0 {
            return None;
        }
        let start = u64::from_le_bytes(rows[..8].try_into().ok()?);
        Some((slot as u64) << 48 | start | (rows.len() / ROW) as u64)
    }

    fn submit(&mut self, system: &mut RuntimeDomain, scratch: u64, exit: VmExit) -> Option<()> {
        let slot = (exit.arg2 >> 32) as usize;
        let rows = self.catalog.rows(slot)?;
        if (slot == 0) != (self.state == State::Idle) || self.issued & (1 << slot) != 0 {
            return None;
        }
        let count = rows.len() / ROW;
        if exit.arg1.to_le_bytes() != rows[..8]
            || exit.arg2 as u32 as usize != count
            || exit.arg0 & 4095 != 0
        {
            return None;
        }

        if !system.boot_ram.contains(&exit.arg0) {
            return None;
        }
        let review = self.review.next_request()?;
        let memory = system.domain.nested_pages();
        let pages = self.pages.get_mut(..count)?;
        read_exec_list(exit.arg0, pages, |address, target| {
            if !system.boot_ram.contains(&address) {
                return None;
            }
            let range = EffectGuestRange::new(address, 4096).ok()?;
            let host = unsafe { memory.verified_private_range(range).ok()? };
            let input = unsafe { core::slice::from_raw_parts(host as *const u64, target.len()) };
            target.copy_from_slice(input);
            Some(())
        })?;
        if pages.iter().any(|page| !system.boot_ram.contains(page)) {
            return None;
        }

        // 一覧全体を複製してから対象ページをまとめて凍結する。
        unsafe {
            let frozen = memory
                .freeze_exec_pages(pages)
                .unwrap_or_else(|error| halt_with_error("exec freeze", error));
            if !frozen {
                return None;
            }
            // The single System vCPU is stopped. Invalidate on its owner before IPM reads.
            match system.domain.backend() {
                super::BackendKind::IntelVmx => system.virtualization.flush_nested(memory.hardware_root()),
                super::BackendKind::AmdSvm => system.virtualization.drain_nested(scratch, system.guest),
            }.unwrap_or_else(|error| halt_with_error("init drain", error));
        }
        self.review = review;
        self.slot = slot;
        self.entries = rows;
        self.state = State::Checking(0);
        Some(())
    }

    fn read(&mut self, system: &RuntimeDomain, ipm: &RuntimeDomain, cursor: usize) -> Option<u64> {
        if self.state.cursor()? != cursor || cursor >= self.count() {
            return None;
        }
        let address = ea_control_page(ipm, 4096)?;
        let out = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, 4096) };
        let end = self.count().min(cursor + BATCH);
        out[..ExecReview::HEADER].copy_from_slice(&self.review.header(self.count(), cursor));
        let memory = system.domain.nested_pages();
        for i in cursor..end {
            let row = &mut out[ExecReview::HEADER + (i - cursor) * 80..][..80];
            let host = unsafe { memory.frozen_exec_page(self.pages[i]).ok()? };
            let bytes = unsafe { core::slice::from_raw_parts(host as *const u8, 4096) };
            row[..40].copy_from_slice(&self.entries[i * ROW..][..ROW]);
            row[40..48].copy_from_slice(&self.pages[i].to_le_bytes());
            row[48..].copy_from_slice(&Sha256::digest(bytes));
        }
        self.state.advance(cursor, end)?;
        Some((end - cursor) as u64)
    }

    fn decide(&mut self, system: &mut RuntimeDomain, exit: VmExit) -> u64 {
        let reason = if !self.review.matches(exit.arg1, exit.arg2) {
            "decision identity mismatch for"
        } else if exit.arg0 == 0 {
            "IPM denied"
        } else if !self.state.approved(self.count(), exit.arg0) {
            "invalid approval for"
        } else {
            self.publish(system);
            self.issued |= 1 << self.slot;
            return HYPERCALL_SUCCESS;
        };

        if self.slot == 0 {
            self.reject_initial(system, reason);
        }

        // 初期プロセスは稼働中のまま、新規申請だけを取り消す。
        let memory = system.domain.nested_pages();
        unsafe {
            memory
                .cancel_exec_pages(&self.pages[..self.count()])
                .unwrap_or_else(|error| halt_with_error("exec cancel", error));
            system
                .virtualization
                .flush_nested(memory.hardware_root())
                .unwrap_or_else(|error| halt_with_error("exec cancel flush", error));
        }
        self.state = State::Published;
        serial::print(format_args!(
            "[mBoot] {} executable slot {}; NX restored\n",
            reason, self.slot
        ));
        super::HYPERCALL_INVALID_ARGUMENT
    }

    fn reject_initial(&self, system: &RuntimeDomain, reason: &str) -> ! {
        for &page in &self.pages[..self.count()] {
            unsafe { system.domain.nested_pages().frozen_exec_page(page) }
                .unwrap_or_else(|error| halt_with_error("init isolation", error));
        }
        serial::print(format_args!(
            "[mBoot] {} initial executable pages; all frozen\n", reason
        ));
        halt_with_error("init admission", Error::InvalidImage);
    }

    fn publish(&mut self, system: &mut RuntimeDomain) {
        let memory = system.domain.nested_pages();
        unsafe {
            memory
                .publish_exec_pages(&self.pages[..self.count()])
                .unwrap_or_else(|error| halt_with_error("init publish", error));
            system
                .virtualization
                .flush_nested(memory.hardware_root())
                .unwrap_or_else(|error| halt_with_error("init flush", error));
        }
        self.state = State::Published;
        if self.slot != 0 {
            serial::print(format_args!(
                "[mBoot] IPM approved executable slot {} count={}\n",
                self.slot,
                self.count()
            ));
            return;
        }
        // ゲストが停止した場合も所有 CPU への照会を繰り返し続けない。
        self.samples_left = 64;
        serial::print(format_args!(
            "[mBoot] IPM approved initial executable pages count={}\n",
            self.count()
        ));
    }

    // 現在の申請の全ページが一致したときだけ、同じ通番に対する前回の承認を再提示する。
    #[cfg(feature = "ea-exec-replay-test")]
    fn replay_decision(&self, mut exit: VmExit) -> VmExit {
        if exit.hypercall_number != DECIDE || !self.review.matches(exit.arg1, exit.arg2)
            || !self.state.approved(self.count(), exit.arg0)
        {
            return exit;
        }

        let digest: [u8; 32] = Sha256::digest(self.entries).into();
        serial::print(format_args!(
            "[mBoot] executable approval {}:{} slot={} pages={} digest={:02x?}\n",
            exit.arg1, exit.arg2, self.slot, self.count(), digest
        ));
        if let Some(prior) = option_env!("MBOOT_PRIOR_EXEC_DECISION") {
            let (epoch, serial) = prior.split_once(':').expect("missing executable decision");
            if serial.parse::<u64>().ok() == Some(exit.arg2) {
                exit.arg1 = epoch.parse().expect("invalid executable epoch");
                serial::print(format_args!("[mBoot] replaying executable approval {}\n", prior));
            }
        }
        exit
    }

    pub fn dispatch(
        &mut self,
        domains: &mut [RuntimeDomain],
        runnable: &mut [bool],
        caller: usize,
        monitor: Option<usize>,
        scratch: u64,
        drivers: &[usize],
        exit: VmExit,
    ) -> Option<u64> {
        if self.entries.is_empty() {
            return Some(HYPERCALL_UNSUPPORTED);
        }
        let ipm = monitor?;
        if !domains[ipm].ready || !domains[self.system].ready {
            return None;
        }
        if caller == ipm && !runnable[self.system] {
            #[cfg(feature = "ea-exec-replay-test")]
            let exit = self.replay_decision(exit);
            return match exit.hypercall_number {
                READ if self.review.matches(exit.arg1, exit.arg2) => {
                    self.read(&domains[self.system], &domains[ipm], exit.arg0 as usize)
                }
                DECIDE | LIVE_DECIDE if matches!(self.state, State::Checking(_)) => {
                    let first = self.slot == 0;
                    let live = first && super::LIVE_DATA.is_some();
                    if live != (exit.hypercall_number == LIVE_DECIDE) { return None; }
                    let result = self.decide(&mut domains[self.system], exit);
                    self.entries = self.catalog.initial;
                    self.slot = 0;
                    domains[self.system].pending_result = result;
                    runnable[self.system] = true;
                    if first && result == HYPERCALL_SUCCESS {
                        self.console = live;
                        for &driver in drivers.iter().chain(self.mediated_driver.iter()) {
                            runnable[driver] = true;
                        }
                    }
                    runnable[ipm] = self.system_channel || self.mediated_driver.is_some();
                    Some(0)
                }
                _ => None,
            };
        }
        if caller != self.system
            || runnable[ipm]
            || !matches!(self.state, State::Idle | State::Published)
        {
            return None;
        }
        match exit.hypercall_number {
            LOOKUP if self.state == State::Published => self.lookup(&domains[self.system], exit),
            INFO if self.state == State::Idle && exit.arg0 | exit.arg1 | exit.arg2 == 0 => {
                Some(self.start() | self.count() as u64)
            }
            SUBMIT => {
                if self.system_channel && !matches!(domains[ipm].waiting, super::WaitState::Mailbox { .. }) {
                    return None;
                }
                self.submit(&mut domains[self.system], scratch, exit)?;
                domains[ipm].waiting = super::WaitState::Running;
                runnable[self.system] = false;
                domains[ipm].pending_result = if self.slot == 0 && super::LIVE_DATA.is_some() {
                    LIVE_SUBMIT
                } else { SUBMIT };
                runnable[ipm] = true;
                Some(0)
            }
            _ => None,
        }
    }
}
