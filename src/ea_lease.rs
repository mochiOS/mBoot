//! 表示・入力の再検査。IPM の制御ページが空いている間だけ要求を渡す。

use super::{ea_control_page, ea_display, ea_input, RuntimeDomain};
use mboot::effect::{device_window::{Window, MAX_OBSERVATION}, isolated::{Assignment, Phase}};
use mboot::iommu::DmaRemapper;
use mboot::pci::{AssignmentTable, QuarantineReport};

pub const REVIEW: u64 = 0x4541_0128;
pub const DECIDE: u64 = 0x4541_0129;

// 再検査中は IPM を単独で実行する。出力を遮断後まで遅らせて実行時間に含めない。
#[derive(Default)]
pub struct ReviewTime {
    count: u64,
    total: u64,
    longest: u64,
    last: u64,
}

impl ReviewTime {
    pub fn record(&mut self, start: u64, end: u64) {
        if let Some(elapsed) = end.checked_sub(start) {
            self.count = self.count.saturating_add(1);
            self.total = self.total.saturating_add(elapsed);
            self.longest = self.longest.max(elapsed);
            self.last = elapsed;
        }
    }

    pub fn report(&self, (mode, period): (&str, u64)) {
        if self.count == 0 {
            return;
        }
        super::serial::print(format_args!(
            "[mBoot] review timer={} period={} dispatches={} total={} longest={} last={}\n",
            mode, period, self.count, self.total, self.longest, self.last
        ));
    }
}

// 再認可中は出力も動的確保も行わない。満杯なら総件数だけを更新する。
#[derive(Default)]
pub struct Renewals {
    start: u64,
    count: u64,
    samples: [(u64, u64); 32],
}

impl Renewals {
    pub fn begin(&mut self, now: u64) {
        self.start = now;
    }

    pub fn accepted(&mut self, now: u64, review: &ReviewTime) {
        if let Some(sample) = self.samples.get_mut(self.count as usize) {
            *sample = (now.saturating_sub(self.start), review.total);
        }
        self.count = self.count.saturating_add(1);
    }

    pub fn report(&self, rate: u64) {
        if self.count == 0 {
            return;
        }
        let saved = self.samples.len().min(self.count as usize);
        for (index, (elapsed, ipm)) in self.samples[..saved].iter().enumerate() {
            super::serial::print(format_args!(
                "[mBoot] renewal serial={} elapsed={} ipm={}\n", index + 1, elapsed, ipm
            ));
        }
        super::serial::print(format_args!(
            "[mBoot] renewals ticks/ms={} accepted={} saved={}\n", rate, self.count, saved
        ));
    }
}

// 期限切れと VM 障害で同じ起点を使い、診断出力の時間を含めない。
pub fn report_cutoff(rate: u64, sample: super::pci_shutdown::Cutoff, shared: u64) {
    let super::pci_shutdown::Cutoff { start, masked, detached: dma } = sample;
    if rate == 0 || start > masked || masked > dma || dma > shared {
        super::serial::print(format_args!("[mBoot] PCI cutoff clock unavailable\n"));
        return;
    }

    super::serial::print(format_args!(
        "[mBoot] PCI shutdown ticks/ms={} start={} irq={} dma={} shared={}\n",
        rate, start, masked - start, dma - start, shared - start
    ));
}

pub fn report_stop(lease: mboot::effect::lease::Lease, detached: Option<u64>, revoked: u64) {
    if let Some(cause) = lease.failure() {
        report_failure(cause);
    }
    if let Some(sample) = detached.and_then(|time| lease.cutoff(time, revoked)) {
        super::serial::print(format_args!(
            "[mBoot] cutoff ticks/ms={} detection={} dma={} shared={}\n",
            sample.ticks_per_ms, sample.detection, sample.dma, sample.shared
        ));
    } else if let Some(sample) = detached.and_then(|time| lease.denied_cutoff(time, revoked)) {
        super::serial::print(format_args!(
            "[mBoot] denied cutoff ticks/ms={} dma={} shared={}\n",
            sample.ticks_per_ms, sample.dma, sample.shared
        ));
    }
}

fn report_failure(failure: mboot::effect::lease::Failure) {
    use mboot::effect::lease::Failure;
    use super::serial;

    match failure {
        Failure::ClockRollback => serial::print(format_args!("[mBoot] device clock moved backwards\n")),
        Failure::SignedLimit => serial::print(format_args!("[mBoot] signed device limit reached\n")),
        Failure::ReviewTimeout(Some(ticket)) => {
            serial::print(format_args!("[mBoot] device review timed out: {}\n", ticket))
        }
        Failure::ReviewTimeout(None) => serial::print(format_args!("[mBoot] device review not dispatched in time\n")),
        Failure::InspectionFailed => serial::print(format_args!("[mBoot] device inspection failed\n")),
        Failure::Denied => serial::print(format_args!("[mBoot] device review denied\n")),
    }
}

fn unchanged(table: &AssignmentTable, assignment: Assignment, window: &Window) -> bool {
    let owner = assignment.owner();
    if !assignment.permits(owner, window.requester()) {
        return false;
    }
    match assignment.phase() {
        Phase::Reserved => !table.has_active_for_domain(owner),
        Phase::Claimed | Phase::Active => {
            // 全 vCPU が停止中。設定空間の読み取りだけを行う。
            unsafe { table.window_unchanged(owner, window, assignment.phase() == Phase::Active) }
        }
        _ => false,
    }
}

// IPM の評価中も機器は動作する。許可を反映する直前にも設定を読み直す。
pub fn devices_match(
    domains: &[RuntimeDomain],
    remapper: Option<&DmaRemapper>,
    table: &AssignmentTable,
    quarantine: &QuarantineReport,
    assignments: &[Assignment],
    windows: &[Window],
) -> bool {
    let Some(remapper) = remapper else { return false; };
    if windows.is_empty() || assignments.len() != windows.len() {
        return false;
    }

    for (&assignment, window) in assignments.iter().zip(windows) {
        let Some(vm) = domains.iter().find(|vm| {
            assignment.permits_runtime(vm.domain.id().get(), vm.restart_count)
        }) else { return false; };
        // VM は停止中。機器と同じ所有者の RAM とコード除外範囲を使う。
        let intact = unsafe {
            remapper.window_intact(assignment, vm.domain.nested_pages(), &vm.excluded)
        };
        // 初回の割り当てを待つ予約中も、同じスロットに機能が増えていないか確認する。
        let isolated = unsafe { quarantine.isolated_slot_unchanged(window.requester()) };
        if !intact || !isolated || !unchanged(table, assignment, window) {
            return false;
        }
    }
    true
}

// 申請時と更新直前に、公開中の全端点の物理ページとアクセス権を照合する。
pub fn checked_plans(
    domains: &[RuntimeDomain],
    display: Option<&ea_display::Surface>,
    inputs: &[Option<ea_input::Channel>; 2],
    windows: &[Window],
) -> Option<[[u8; 24]; 2]> {
    use mboot::effect::device_window::{DISPLAY_PROFILE, INPUT_PROFILE};
    if windows.is_empty() || windows.len() != usize::from(display.is_some()) + inputs.iter().flatten().count() {
        return None;
    }
    let mut plans = [[0; 24]; 2];
    let regions = [
        display.map(|s| (DISPLAY_PROFILE, &s.region)),
        inputs[0].as_ref().map(|c| (INPUT_PROFILE, &c.region)),
        inputs[1].as_ref().map(|c| (INPUT_PROFILE, &c.region)),
    ];
    for (slot, (profile, region)) in regions.into_iter().flatten().enumerate() {
        let owner = domains.get(region.driver)?.domain.id().get();
        let window = &windows[slot];
        if !window.matches_owner(profile, owner, window.requester()) {
            return None;
        }
        plans[slot] = region.checked_plan(domains)?;
    }
    Some(plans)
}

// 初回の正当な更新応答を記録し、次回の同じ通番でだけ旧応答を再提示する。
#[cfg(feature = "ea-window-replay-test")]
pub fn replay_epoch(lease: &mboot::effect::lease::Lease, serial: u64, approved: u64, epoch: u64) -> u64 {
    if serial != 1 || approved != 1 || !lease.awaiting(epoch, serial) {
        return epoch;
    }

    super::serial::print(format_args!("[mBoot] device renewal approval {}:{}\n", epoch, serial));
    let Some(saved) = option_env!("MBOOT_PRIOR_WINDOW_EPOCH") else { return epoch };
    super::serial::print(format_args!("[mBoot] replaying device renewal {}:{}\n", saved, serial));
    saved.parse().expect("invalid device renewal epoch")
}

pub fn request(
    domains: &[RuntimeDomain],
    ipm: usize,
    display: Option<&ea_display::Surface>,
    inputs: &[Option<ea_input::Channel>; 2],
    remapper: Option<&DmaRemapper>,
    table: &AssignmentTable,
    quarantine: &QuarantineReport,
    assignments: &[Assignment],
    windows: &[Window],
    measured: &[[u8; MAX_OBSERVATION]; 2],
    (serial, elapsed): (u64, u64),
    boot_epoch: u64,
) -> Option<()> {
    let plans = checked_plans(domains, display, inputs, windows)?;
    if !devices_match(domains, remapper, table, quarantine, assignments, windows) {
        return None;
    }

    let mut buffer = [0u8; 264 + 4 * 32];
    let body = 256 + windows.iter().map(|w| 2 * (w.span() - 48)).sum::<usize>();
    let frame = buffer.get_mut(..body + 8)?;
    frame[..8].copy_from_slice(&serial.to_le_bytes());
    frame[8..16].copy_from_slice(&elapsed.to_le_bytes());
    mboot::effect::device_window::encode_windows(
        &mut frame[16..body], windows, &measured[..windows.len()], &plans[..windows.len()],
    )?;
    frame[body..].copy_from_slice(&boot_epoch.to_le_bytes());
    let address = ea_control_page(&domains[ipm], frame.len() as u64)?;
    // IPM の停止中に専用ページの検証済み範囲だけを更新する。
    unsafe { core::ptr::copy_nonoverlapping(frame.as_ptr(), address as *mut u8, frame.len()) };
    Some(())
}
