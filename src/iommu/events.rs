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
    unsafe { read_volatile(first) != 0 || read_volatile(first.add(1)) != 0 }
}

pub(super) unsafe fn clean(unit: &IommuUnit, resources: IommuResources) -> bool {
    if PAGES == 0 {
        return true;
    }
    let base = unit.register_base;
    unsafe {
        mmio_read_u64(base, AMD_CONTROL) & ENABLE != 0
            && mmio_read_u64(base, BASE) == buffer(resources) | SIZE
            && mmio_read_u64(base, HEAD) == 0
            && mmio_read_u64(base, TAIL) == 0
            && mmio_read_u64(base, STATUS) & (RUNNING | OVERFLOW | PENDING) == RUNNING
            && !recorded(resources)
    }
}

impl DmaRemapper {
    /// # Safety
    /// mBoot が確保した記録領域とレジスタを初期化時のまま保持すること。
    pub unsafe fn device_fault(&self, inspect_registers: bool) -> bool {
        if PAGES == 0 || self.topology.kind != IommuKind::AmdVi {
            return false;
        }
        for (unit, runtime) in self.topology.units().iter().zip(&self.units) {
            if !runtime.enabled || unsafe { recorded(runtime.resources) } {
                return true;
            }
            if inspect_registers && !unsafe { clean(unit, runtime.resources) } {
                return true;
            }
        }
        false
    }
}
