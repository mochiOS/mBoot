//! 専用 Data 媒体の仲介。System を止めている間だけ、私有ページを転送に使う。

use super::{ea_control_page, RuntimeDomain, HYPERCALL_INVALID_ARGUMENT};
use mboot::effect::data::{Channel, Decisions, Metadata, Request, FLUSH, FRAME_SIZE, READ, REQUESTER, WRITE};
use mboot::memory::EffectGuestRange;
use mboot::VmExit;

pub const SUBMIT: u64 = 0x4541_0120;
const DECIDE: u64 = 0x4541_0121;
const FETCH: u64 = 0x4541_0122;
pub const REPORT: u64 = 0x4541_0123;
const DEFER: u64 = 0x4541_013a;
const METADATA_READ: u64 = 0x4541_013b;
const RESUME: u64 = 0x4541_013c;
const MEASURE_WRITE: u64 = 0x4541_0139;
const FILE_REJECTED: u64 = 0x4541_0138;
const FILE_READ: u64 = 0x4541_0137;
const TEST_FILE: u64 = 0x4541_0136;

pub fn handles(number: u64) -> bool {
    (SUBMIT..=REPORT).contains(&number) || (DEFER..=RESUME).contains(&number)
        || matches!(number, FILE_WRITE | FILE_READ | FILE_REJECTED | MEASURE_WRITE)
        || (cfg!(feature = "ea-data-file-test") && number == TEST_FILE)
}

pub const FILE_WRITE: u64 = 0x4541_0135;

pub enum Outcome {
    Handled,
    Monitor(u64),
    CompletionDenied,
    ContentRejected,
    MetadataRejected,
    InvalidDecision,
    InvalidReport,
    TransferFailed,
}

pub struct Volume {
    pub system: usize,
    adapter: usize,
    monitor: usize,
    channel: Channel,
    decisions: Decisions,
    pending_metadata: Metadata<'static>,
    buffer: Option<EffectGuestRange>,
    checking_report: bool,
    pub accepted: bool,
    pub claimed: bool,
    pub offered: bool,
    observed: u32,
    #[cfg(feature = "ea-data-file-test")]
    metadata_reads: u64,
}

impl Volume {
    pub fn new(
        system: usize,
        adapter: usize,
        monitor: usize,
        epoch: core::num::NonZeroU64,
        pending_metadata: Metadata<'static>,
    ) -> Self {
        Self {
            system,
            adapter,
            monitor,
            channel: Channel::default(),
            decisions: Decisions::new(epoch),
            pending_metadata,
            buffer: None,
            checking_report: false,
            accepted: false,
            claimed: false,
            offered: false,
            observed: 0,
            #[cfg(feature = "ea-data-file-test")]
            metadata_reads: 0,
        }
    }

    pub fn offer(
        &mut self,
        monitor: &RuntimeDomain,
        inventory: &[mboot::pci::PciFunction],
        windows: &[mboot::effect::device_window::Window],
        measured: &[[u8; 48]],
        plans: &[[u8; 24]],
    ) -> Option<u64> {
        if self.offered {
            return None;
        }
        let frame = mboot::effect::BlockAccess::Pending.offer(inventory)?;
        if frame[8..10] != 0x1042u16.to_le_bytes() {
            return None;
        }

        let mut bytes = [0u8; 288];
        bytes[..24].copy_from_slice(&frame);
        bytes[..2].copy_from_slice(&[4, 3]);
        bytes[32..40].copy_from_slice(&mboot::effect::data::SECTORS.to_le_bytes());
        bytes[40] = 1;
        bytes[44] = 1;

        let size = 48 + mboot::effect::device_window::encode_windows(
            &mut bytes[48..], windows, measured, plans,
        )?;
        // 機器一覧の直後に署名済みの範囲を置く。未指定なら従来の応答を保つ。
        let rows = self.pending_metadata.rows();
        let total = size.checked_add(rows.len())?;
        if total > 4096 {
            return None;
        }

        let address = ea_control_page(monitor, total as u64)?;
        // 停止中の IPM 専用ページに、確認済みの長さだけ書き込む。
        let page = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, total) };
        page[..size].copy_from_slice(&bytes[..size]);
        page[size..].copy_from_slice(rows);
        self.offered = true;
        Some((self.pending_metadata.count() << 32) | size as u64)
    }

    pub fn claim(&mut self, index: usize, requester: u16) -> bool {
        if !self.accepted
            || self.claimed
            || !self.channel.running()
            || index != self.adapter
            || requester != REQUESTER
        {
            return false;
        }
        self.claimed = true;
        true
    }

    fn send(&mut self, guests: &mut [RuntimeDomain], run: &mut [bool], frame: [u8; 40]) -> Option<()> {
        let page = ea_control_page(&guests[self.monitor], FRAME_SIZE as u64)?;
        let frame = self.decisions.begin(frame)?;
        // IPM 停止中の制御ページに、送信元が確定したフレームだけを置く。
        unsafe { (page as *mut [u8; FRAME_SIZE]).write(frame) };
        guests[self.monitor].pending_result = SUBMIT;
        run[self.monitor] = true;
        run[self.system] = false;
        run[self.adapter] = false;
        Some(())
    }

    fn submit(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
        exit: VmExit,
    ) -> Option<()> {
        if !self.accepted || run[self.monitor] || run[self.adapter] || self.channel.running() {
            return None;
        }
        #[cfg(feature = "ea-data-file-test")]
        if (exit.arg2 >> 32) as u32 == WRITE {
            super::serial::print(format_args!("[mBoot] System write lba={} sectors={}\n", exit.arg0, exit.arg2 as u32));
        }
        if !self.decisions.can_submit() {
            return None;
        }
        let operation = (exit.arg2 >> 32) as u32;
        let sectors = exit.arg2 as u32;
        let system = &guests[self.system];
        self.buffer = if operation == FLUSH && exit.arg1 == 0 {
            None
        } else {
            if !matches!(operation, READ | WRITE) || !system.boot_ram.contains(&exit.arg1) {
                return None;
            }
            let range = EffectGuestRange::new(exit.arg1, 4096).ok()?;
            unsafe { system.domain.nested_pages().verified_private_range(range).ok()? };
            Some(range)
        };
        let frame = self.channel.submit(exit.arg0, sectors, operation)?;
        self.send(guests, run, frame)
    }

    // 申請時のホストアドレスは保持しない。転送直前にも私有・書込み可・実行不可を確認する。
    fn transfer_page(
        guests: &[RuntimeDomain],
        run: &[bool],
        system: usize,
        adapter: usize,
        buffer: Option<EffectGuestRange>,
    ) -> Option<u64> {
        if run[system] || run[adapter] {
            return None;
        }
        let memory = guests[system].domain.nested_pages();
        unsafe { memory.verified_private_range(buffer?).ok() }
    }

    fn adapter_page(guests: &[RuntimeDomain], adapter: usize, page: u64) -> Option<u64> {
        // 0x30000 と 0x31000 は専用 VM の私有ページ。機器の DMA 窓には含めない。
        guests[adapter]
            .domain
            .nested_pages()
            .guest_host_address(page, 4096)
    }

    fn write_source(&self, guests: &[RuntimeDomain], run: &[bool]) -> Option<u64> {
        if !self.channel.file_pending() {
            return Self::transfer_page(guests, run, self.system, self.adapter, self.buffer);
        }
        if run[self.monitor] || run[self.system] || run[self.adapter] {
            return None;
        }
        ea_control_page(&guests[self.monitor], 4096)
    }

    fn measure_write(&mut self, guests: &[RuntimeDomain], run: &[bool], exit: VmExit) -> Option<()> {
        let source = Self::transfer_page(guests, run, self.system, self.adapter, self.buffer)?;
        let destination = ea_control_page(&guests[self.monitor], 32)?;
        // System と機器は停止中。IPM には照合値だけを返す。
        let page = unsafe { core::slice::from_raw_parts(source as *const u8, 4096) };
        let digest = self.channel.measure_write(&self.decisions, exit.arg1, exit.arg2, exit.arg0, page)?;
        unsafe { (destination as *mut [u8; 32]).write(digest) };
        #[cfg(feature = "ea-data-file-test")]
        super::serial::print(format_args!("[mBoot] measured Data metadata bytes={}\n", exit.arg0 >> 32));
        Some(())
    }

    fn start(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
        request: Request,
    ) -> Option<()> {
        #[cfg(feature = "ea-data-replay-test")]
        if self.observed & request.operation == 0 {
            super::serial::print(format_args!("[mBoot] Data issue operation={}\n", request.operation));
        }
        let page = Self::adapter_page(guests, self.adapter, 0x31000)?;
        let data = Self::adapter_page(guests, self.adapter, 0x30000)?;
        #[cfg(feature = "ea-data-file-test")]
        if request.operation == WRITE {
            super::serial::print(format_args!("[mBoot] Data write lba={} sectors={}\n", request.lba, request.sectors));
        }
        let info = [
            request.serial,
            request.lba,
            (request.operation as u64) << 32 | request.sectors as u64,
            self.decisions.boot_epoch(),
        ];
        let source = if request.operation == WRITE {
            Some(self.write_source(guests, run)?)
        } else {
            None
        };
        unsafe {
            (page as *mut [u64; 4]).write(info);
            core::ptr::write_bytes(data as *mut u8, 0, 4096);
            if let Some(source) = source {
                core::ptr::copy_nonoverlapping(
                    source as *const u8,
                    data as *mut u8,
                    request.bytes(),
                );
                let bytes = core::slice::from_raw_parts(data as *const u8, request.bytes());
                if !self.channel.matches_write(bytes) {
                    core::ptr::write_bytes(data as *mut u8, 0, 4096);
                    return None;
                }
            }
        }
        guests[self.adapter].pending_result = 0;
        run[self.adapter] = true;
        Some(())
    }

    // 最初の読み取り承認後に同じ私有ページを読み取り専用とし、通常の再検査に渡す。
    #[cfg(feature = "ea-data-readonly-test")]
    fn restrict_destination(&self, guests: &mut [RuntimeDomain], run: &[bool]) -> Option<(u64, [u8; 32])> {
        use sha2::{Digest, Sha256};

        let request = self.channel.confirming()?;
        if request.serial != 1 || request.operation != READ {
            return None;
        }

        let range = self.buffer?;
        let host = Self::transfer_page(guests, run, self.system, self.adapter, self.buffer)?;
        let system = &mut guests[self.system];
        let memory = system.domain.nested_pages();
        // System と専用 VM は停止中。割り当て先は変えず書き込みだけを禁止する。
        unsafe {
            memory.map_shared_page(range.start(), host, false).ok()?;
            system.virtualization.flush_nested(memory.hardware_root()).ok()?;
            memory.verify_readonly_range(range, host).ok()?;
        }
        let before = unsafe { Sha256::digest(core::slice::from_raw_parts(host as *const u8, 4096)) };
        super::serial::print(format_args!("[mBoot] Data destination read-only serial=1\n"));
        Some((host, before.into()))
    }

    fn finish(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
    ) -> Option<()> {
        #[cfg(feature = "ea-data-readonly-test")]
        let before = self.restrict_destination(guests, run)?;

        let delivery = self.channel.deliver(|request| {
            if request.operation != READ {
                return Some(());
            }
            let data = Self::adapter_page(guests, self.adapter, 0x30000)?;
            let destination = Self::transfer_page(guests, run, self.system, self.adapter, self.buffer)?;
            // 両 VM とも停止中。承認済みの読み取り以外は System に返さない。
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data as *const u8,
                    destination as *mut u8,
                    request.bytes(),
                );
            }
            Some(())
        });

        #[cfg(feature = "ea-data-readonly-test")]
        if delivery.is_none() {
            use sha2::{Digest, Sha256};

            // 転送中は両 VM とも停止したまま。宛先全体の一致を確認する。
            let (host, expected) = before;
            let page = unsafe { core::slice::from_raw_parts(host as *const u8, 4096) };
            if Sha256::digest(page)[..] == expected {
                super::serial::print(format_args!("[mBoot] Data destination unchanged bytes=4096\n"));
            }
        }

        let request = delivery?;
        if self.observed & request.operation == 0 {
            self.observed |= request.operation;
            super::serial::print(format_args!(
                "[mBoot] IPM confirmed Data operation {}\n",
                request.operation
            ));
        }
        self.buffer = None;
        self.checking_report = false;
        guests[self.system].pending_result = 0;
        run[self.system] = true;
        Some(())
    }

    #[cfg(any(feature = "ea-window-event-test", feature = "ea-data-slot-test"))]
    pub fn approved_report(&self, caller: usize, exit: VmExit) -> Option<Request> {
        if caller != self.monitor || exit.hypercall_number != DECIDE || !self.checking_report
            || exit.arg0 != 1 || !self.decisions.matches(exit.arg1, exit.arg2) || self.observed & READ == 0
        {
            return None;
        }
        self.channel.confirming()
    }

    fn stop(&mut self) -> Option<Request> {
        self.buffer = None;
        self.channel.stop()
    }

    pub fn quarantine(&mut self) {
        if let Some(request) = self.stop() {
            super::serial::print(format_args!(
                "[mBoot] Data delivery withheld serial={} operation={}\n",
                request.serial, request.operation
            ));
        }
    }

    pub fn confirms_quarantine(&self, group: u64, generation: u64, sequence: u64) -> bool {
        self.accepted && self.channel.confirms_quarantine(group, generation, sequence)
    }

    // 同じ発行番号と成功値を持つ前回の完了報告を、IPM への転送前に再提示する。
    #[cfg(feature = "ea-data-replay-test")]
    fn replay_report(&self, mut exit: VmExit) -> VmExit {
        let Some(request) = self.channel.in_flight() else { return exit };
        if self.observed & request.operation != 0 || exit.arg0 != request.serial
            || exit.arg1 != 1 || exit.arg2 != self.decisions.boot_epoch()
        {
            return exit;
        }

        super::serial::print(format_args!(
            "[mBoot] Data report {}:{} operation={} lba={} sectors={} success=1\n",
            exit.arg2, request.serial, request.operation, request.lba, request.sectors
        ));
        let Some(saved) = option_env!("MBOOT_PRIOR_DATA_DECISION") else { return exit };
        let Some((identity, operation)) = saved.split_once(":report-") else { return exit };
        if operation.parse::<u32>().ok() != Some(request.operation) {
            return exit;
        }

        let (epoch, serial) = identity.split_once(':').expect("missing Data report");
        exit.arg0 = serial.parse().expect("invalid Data report serial");
        exit.arg2 = epoch.parse().expect("invalid Data report epoch");
        super::serial::print(format_args!("[mBoot] replaying Data report {}\n", saved));
        exit
    }

    // 読み取りは本文を返す直前、書き込みと同期は機器に渡す直前の承認を検査する。
    #[cfg(feature = "ea-data-replay-test")]
    fn replay_decision(&self, mut exit: VmExit) -> VmExit {
        if exit.arg0 != 1 || !self.decisions.matches(exit.arg1, exit.arg2) {
            return exit;
        }
        let candidate = if self.checking_report {
            self.channel.confirming().filter(|r| r.operation == READ && r.serial == 1)
        } else {
            self.channel.checking().filter(|r| matches!(r.operation, WRITE | FLUSH))
        };
        let Some(request) = candidate else { return exit };
        if self.observed & request.operation != 0 {
            return exit;
        }

        super::serial::print(format_args!(
            "[mBoot] Data approval {}:{} operation={} lba={} sectors={}\n",
            exit.arg1, exit.arg2, request.operation, request.lba, request.sectors
        ));
        let Some(saved) = option_env!("MBOOT_PRIOR_DATA_DECISION") else { return exit };
        let (identity, operation) = saved.rsplit_once(':').expect("missing Data operation");
        if operation.parse::<u32>().ok() != Some(request.operation) {
            return exit;
        }

        let (epoch, sequence) = identity.split_once(':').expect("missing Data decision");
        exit.arg1 = epoch.parse().expect("invalid Data epoch");
        exit.arg2 = sequence.parse().expect("invalid Data exchange");
        super::serial::print(format_args!("[mBoot] replaying Data approval {}\n", saved));
        exit
    }

    fn begin_file(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
        exit: VmExit,
    ) -> Option<()> {
        if !self.accepted || run[self.system] || run[self.adapter] || self.buffer.is_some() {
            return None;
        }
        let request = if exit.hypercall_number == FILE_READ {
            self.channel.begin_file_read(&self.decisions, exit.arg0, exit.arg1, exit.arg2)?
        } else {
            self.channel.begin_file(&self.decisions, exit.arg0, exit.arg1, exit.arg2)?
        };
        run[self.monitor] = false;
        self.start(guests, run, request)
    }

    fn finish_file(&mut self, guests: &mut [RuntimeDomain], run: &mut [bool]) -> Option<()> {
        let request = self.channel.confirming()?;
        if request.operation == READ {
            if run[self.adapter] || run[self.system] || run[self.monitor] {
                return None;
            }
            let source = Self::adapter_page(guests, self.adapter, 0x30000)?;
            let destination = ea_control_page(&guests[self.monitor], 4096)?;
            // 管理情報は指定された部分だけを測定し、隣接する内容は渡さない。
            if self.channel.deferred() {
                let bytes = unsafe { core::slice::from_raw_parts(source as *const u8, request.bytes()) };
                let digest = self.channel.metadata_digest(bytes)?;
                unsafe { (destination as *mut [u8; 32]).write(digest) };
            } else {
                unsafe { core::ptr::copy_nonoverlapping(source as *const u8, destination as *mut u8, request.bytes()) };
            }
        }
        self.checking_report = false;
        if let Some(flush) = self.channel.confirm_file()? {
            return self.start(guests, run, flush);
        }
        // System は停止したまま。公開と開示の判定は IPM に戻す。
        guests[self.monitor].pending_result = 0;
        run[self.monitor] = true;
        Some(())
    }

    fn prepare_data(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
        exit: VmExit,
    ) -> Option<Outcome> {
        if !self.accepted || self.checking_report || run[self.system] || run[self.adapter] {
            return None;
        }
        match exit.hypercall_number {
            DEFER => {
                let count = self.pending_metadata.count();
                if count != 0 && count != exit.arg0 {
                    return None;
                }
                if !self.channel.defer(&mut self.decisions, exit.arg0, exit.arg1, exit.arg2) {
                    return None;
                }
                #[cfg(feature = "ea-data-file-test")]
                { self.metadata_reads = exit.arg0; }
            }
            METADATA_READ => {
                if self.pending_metadata.count() != 0 && !self.pending_metadata.matches(exit.arg0, exit.arg1) {
                    return None;
                }
                let request = self.channel.begin_metadata(&self.decisions, exit.arg0, exit.arg1, exit.arg2)?;
                run[self.monitor] = false;
                self.start(guests, run, request)?;
            }
            RESUME => {
                let frame = self.channel.resume(&self.decisions, exit.arg0, exit.arg1, exit.arg2)?;
                self.pending_metadata = Metadata::default();
                self.send(guests, run, frame)?;
                super::serial::print(format_args!("[mBoot] IPM verified Data metadata ranges={}\n", exit.arg0));
                return Some(Outcome::Monitor(SUBMIT));
            }
            _ => return None,
        }
        Some(Outcome::Handled)
    }

    pub fn dispatch(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
        caller: usize,
        exit: VmExit,
    ) -> Option<Outcome> {
        match exit.hypercall_number {
            #[cfg(feature = "ea-data-file-test")]
            TEST_FILE if caller == self.monitor && !run[self.system] && !run[self.adapter]
                && !self.channel.file_pending() && exit.arg0 == 5 + self.metadata_reads
                && exit.arg2 == 6 + self.metadata_reads + u64::from(self.metadata_reads != 0)
                && self.decisions.current(exit.arg1, exit.arg2) => {
                super::serial::print(format_args!("[mBoot] IPM published Data test file version 2 and verified readback\n"));
                guests[self.system].pending_result = 0;
                run[self.system] = true;
                run[self.monitor] = false;
                Some(())
            }
            DEFER..=RESUME if caller == self.monitor => {
                return self.prepare_data(guests, run, exit).or_else(|| {
                    self.stop();
                    Some(Outcome::InvalidDecision)
                });
            }
            MEASURE_WRITE if caller == self.monitor => {
                if self.measure_write(guests, run, exit).is_none() {
                    self.stop();
                    return Some(Outcome::InvalidDecision);
                }
                Some(())
            }
            FILE_REJECTED if caller == self.monitor => {
                if self.accepted && !run[self.system] && !run[self.adapter]
                    && self.decisions.current(exit.arg1, exit.arg2)
                    && self.channel.reject_file_read(exit.arg0)
                {
                    return Some(if self.channel.deferred() {
                        Outcome::MetadataRejected
                    } else {
                        Outcome::ContentRejected
                    });
                }
                self.stop();
                return Some(Outcome::InvalidDecision);
            }
            FILE_WRITE | FILE_READ if caller == self.monitor => {
                if self.begin_file(guests, run, exit).is_none() {
                    self.stop();
                    return Some(Outcome::TransferFailed);
                }
                Some(())
            }
            SUBMIT if caller == self.system => self.submit(guests, run, exit),
            FETCH if caller == self.adapter && self.channel.running() => Some(()),
            REPORT if caller == self.adapter && self.claimed && exit.arg1 <= 1 => {
                #[cfg(feature = "ea-data-replay-test")]
                let exit = self.replay_report(exit);
                let Some(frame) = self.decisions.adapter_report(
                    &mut self.channel, exit.arg2, exit.arg0, exit.arg1 == 1,
                ) else {
                    self.stop();
                    return Some(Outcome::InvalidReport);
                };

                self.checking_report = true;
                self.send(guests, run, frame)
            }
            DECIDE if caller == self.monitor => {
                #[cfg(feature = "ea-data-replay-test")]
                let exit = self.replay_decision(exit);
                // 照合中に許可できるのは、管理情報の読み出し完了だけ。
                let premature = self.pending_metadata.count() != 0 && !self.checking_report && exit.arg0 == 1;
                if premature || exit.arg0 > 1 || !self.decisions.consume(exit.arg1, exit.arg2) {
                    self.stop();
                    return Some(Outcome::InvalidDecision);
                }
                return self.decide(guests, run, exit.arg0 == 1);
            }
            _ => None,
        }.map(|_| Outcome::Handled)
    }

    fn decide(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
        approved: bool,
    ) -> Option<Outcome> {
        run[self.monitor] = false;
        // 拒否は正当な判定。どちらの VM も再開せず、未確定の要求を残す。
        if self.checking_report && !approved {
            self.stop();
            return Some(Outcome::CompletionDenied);
        }
        #[cfg(feature = "ea-data-file-test")]
        let first_read = !self.channel.file_pending() && self.channel.confirming()
            .is_some_and(|r| r.serial == 1 + self.metadata_reads && r.operation == READ);
        let transfer = if self.checking_report && self.channel.file_pending() {
            self.finish_file(guests, run)
        } else if self.checking_report {
            self.finish(guests, run)
        } else if let Some(request) = self.channel.authorize(approved) {
            self.start(guests, run, request)
        } else if !approved {
            #[cfg(feature = "ea-data-file-test")]
            super::serial::print(format_args!("[mBoot] IPM denied Data request before issue\n"));
            self.buffer = None;
            guests[self.system].pending_result = HYPERCALL_INVALID_ARGUMENT;
            run[self.system] = true;
            return Some(Outcome::Handled);
        } else {
            None
        };

        if transfer.is_none() {
            self.stop();
            return Some(Outcome::TransferFailed);
        }
        #[cfg(feature = "ea-data-file-test")]
        if first_read {
            // 最初の読み取りを返す直前に、IPM の試験用要求を一件だけ実行する。
            run[self.system] = false;
            run[self.monitor] = true;
            return Some(Outcome::Monitor(TEST_FILE));
        }
        Some(Outcome::Handled)
    }
}
