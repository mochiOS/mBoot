//! AMD-Vi の異常記録。最初の記録を消費せず、機器の再利用も許さない。

use super::*;

const BASE: u64 = 0x10;
const HEAD: u64 = 0x2010;
const TAIL: u64 = 0x2018;
const STATUS: u64 = 0x2020;
const OVERFLOW: u64 = 1;
const PENDING: u64 = 1 << 1;
const RUNNING: u64 = 1 << 3;
const ENABLE: u64 = 1 << 2;
const SIZE: u64 = 9 << 56; // 16 バイト × 512 件

// 保護起動ではコマンド領域の直後に独立した 8 KiB を確保する。
pub(super) const PAGES: usize = if cfg!(any(feature = "ea-protected", test)) { 2 } else { 0 };
pub(super) const CONTROL: u64 = if PAGES == 0 { 0 } else { ENABLE };

fn buffer(resources: IommuResources) -> u64 {
    resources.command_buffer + AMD_COMMAND_BUFFER_SIZE as u64
}

pub(super) unsafe fn prepare(unit: &IommuUnit, resources: IommuResources) -> Result<(), Error> {
    if PAGES == 0 {
        return Ok(());
    }
    let address = buffer(resources);
    if address > (1 << 52) - PAGES as u64 * 4096 {
        return Err(Error::InvalidResources);
    }

    let base = unit.register_base;
    // 以前の書き込みが続く間は記録先を変更しない。異常フラグも消去しない。
    if unsafe { mmio_read_u64(base, STATUS) } & (RUNNING | OVERFLOW | PENDING) != 0 {
        return Err(Error::RegisterWriteFailed);
    }
    unsafe {
        mmio_write_u64(base, BASE, address | SIZE);
        mmio_write_u64(base, HEAD, 0);
        mmio_write_u64(base, TAIL, 0);
    }
    Ok(())
}

// 先頭の 1 件は読み取り専用で保持する。部分的に届いた記録も異常として扱う。
unsafe fn recorded(resources: IommuResources) -> bool {
    let first = buffer(resources) as *const u64;
    let low = unsafe { read_volatile(first) };
    #[cfg(any(feature = "ea-window-event-test", feature = "ea-late-event-test"))]
    let low = low | TEST_EVENT.load(core::sync::atomic::Ordering::Acquire);
    low != 0 || unsafe { read_volatile(first.add(1)) != 0 }
}

pub(super) unsafe fn clean(unit: &IommuUnit, resources: IommuResources) -> bool {
    // 定期監視と再認可で同じ変換表、コマンド領域、記録先を確認する。
    let base = unit.register_base;
    let control = unsafe { mmio_read_u64(base, AMD_CONTROL) };
    let required = AMD_IOMMU_ENABLE | AMD_COMMAND_BUFFER_ENABLE | CONTROL;
    if control & (required | AMD_DEVICE_TABLE_SEGMENT_ENABLE) != required
        || !unsafe { amd_bases_match(unit, resources) }
    {
        return false;
    }
    if PAGES == 0 {
        return true;
    }
    unsafe {
        mmio_read_u64(base, BASE) == buffer(resources) | SIZE
            && mmio_read_u64(base, HEAD) == 0
            && mmio_read_u64(base, TAIL) == 0
            && mmio_read_u64(base, STATUS) & (RUNNING | OVERFLOW | PENDING) == RUNNING
            && !recorded(resources)
    }
}

// 試験では読み取った記録に 1 ビットだけ加える。機器が書き込む領域は変更しない。
#[cfg(any(feature = "ea-window-event-test", feature = "ea-late-event-test"))]
static TEST_EVENT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

impl DmaRemapper {
    #[cfg(any(feature = "ea-window-event-test", feature = "ea-late-event-test"))]
    pub fn simulate_event(&self) -> bool {
        self.topology.kind == IommuKind::AmdVi
            && TEST_EVENT.swap(1, core::sync::atomic::Ordering::AcqRel) == 0
    }

    /// # Safety
    /// mBoot が確保した記録領域とレジスタを初期化時のまま保持すること。
    pub unsafe fn device_fault(&self, inspect_registers: bool) -> bool {
        if self.protected_intel() {
            return inspect_registers && self.topology.units().iter()
                .any(|unit| unsafe { ensure_intel_no_faults(unit) }.is_err());
        }
        if PAGES == 0 || self.topology.kind != IommuKind::AmdVi {
            return false;
        }
        for (unit, runtime) in self.topology.units().iter().zip(&self.units) {
            if !runtime.enabled {
                return true;
            }
            let fault = if inspect_registers {
                !unsafe { clean(unit, runtime.resources) }
            } else {
                unsafe { recorded(runtime.resources) }
            };
            if fault {
                return true;
            }
        }
        false
    }
}
