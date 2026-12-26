//! 表示・入力の再検査。IPM の制御ページが空いている間だけ要求を渡す。

use super::{ea_control_page, ea_display, ea_input, RuntimeDomain};
use mboot::effect::{device_window::Window, isolated::{Assignment, Phase, OFFER_BYTES}};
use mboot::pci::AssignmentTable;

pub const REVIEW: u64 = 0x4541_0128;
pub const DECIDE: u64 = 0x4541_0129;

pub fn report_stop(lease: mboot::effect::lease::Lease, detached: Option<u64>, revoked: u64) {
    if let Some(cause) = lease.failure() {
        report_failure(cause);
    }
    if let Some(sample) = detached.and_then(|time| lease.cutoff(time, revoked)) {
        super::serial::print(format_args!(
            "[mBoot] cutoff ticks/ms={} detection={} dma={} shared={}\n",
            sample.ticks_per_ms, sample.detection, sample.dma, sample.shared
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
pub fn devices_match(table: &AssignmentTable, assignments: &[Assignment], windows: &[Window]) -> bool {
    !windows.is_empty()
        && assignments.len() == windows.len()
        && assignments.iter().zip(windows).all(|(assignment, window)| {
            unchanged(table, *assignment, window)
        })
}

pub fn request(
    domains: &[RuntimeDomain],
    ipm: usize,
    display: &ea_display::Surface,
    input: Option<&ea_input::Channel>,
    table: &AssignmentTable,
    assignments: &[Assignment],
    windows: &[Window],
    measured: &[[u8; OFFER_BYTES]; 2],
    (serial, elapsed): (u64, u64),
) -> Option<()> {
    if windows.len() != 1 + usize::from(input.is_some())
        || !devices_match(table, assignments, windows)
    {
        return None;
    }

    let mut frame = [0u8; 256];
    frame[..8].copy_from_slice(&serial.to_le_bytes());
    frame[8..16].copy_from_slice(&elapsed.to_le_bytes());
    let pixels = display.region.checked_plan(domains)?;
    let plans: &[[u8; 24]] = match input {
        Some(channel) => &[pixels, channel.region.checked_plan(domains)?],
        None => &[pixels],
    };

    mboot::effect::device_window::encode_windows(
        &mut frame[16..], windows, &measured[..windows.len()], plans,
    )?;
    let address = ea_control_page(&domains[ipm], frame.len() as u64)?;
    // IPM の停止中に専用ページの検証済み範囲だけを更新する。
    unsafe { core::ptr::copy_nonoverlapping(frame.as_ptr(), address as *mut u8, frame.len()) };
    Some(())
}
