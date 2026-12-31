//! Q35 試験用の機器識別と公開範囲。実機には適用しない。

use super::*;

/// 試験用コントローラーの MSI-X テーブルと保留ビットが別ページにあることを確認する。
///
/// # Safety
/// mBoot が PCI 設定空間を排他的に保持していること。
pub unsafe fn matches_layout(requester: u16) -> bool {
    if !crate::effect::isolated::valid_requester(requester) || __cpuid(1).ecx & (1 << 31) == 0 {
        return false;
    }
    let Ok(pcie) = (unsafe { find_capability(requester, CAPABILITY_PCIE) }) else {
        return false;
    };
    let Ok(msix) = (unsafe { find_capability(requester, CAPABILITY_MSIX) }) else {
        return false;
    };
    if !(0x40..=0xf4).contains(&pcie) || !(0x40..=0xf4).contains(&msix) {
        return false;
    }

    let Ok((bus, slot, function)) = requester_parts(requester) else {
        return false;
    };
    // Q35 と QEMU の NVMe の組み合わせだけを許可する。
    unsafe {
        read_u32(0, 0, 0, 0) == 0x29c0_8086
            && read_u32(bus, slot, function, 0) == 0x0010_1b36
            && read_u32(bus, slot, function, 0x2c) == 0x1100_1af4
            && read_u32(bus, slot, function, pcie + 4) & PCIE_DEVICE_CAP_FLR != 0
            && (read_u16(bus, slot, function, msix + 2) & 0x07ff) + 1
                == u16::from(crate::effect::isolated::NVME.interrupts)
            && read_u32(bus, slot, function, msix + 4) == 0x2000
            && read_u32(bus, slot, function, msix + 8) == 0x3000
    }
}

impl PciDescriptor {
    pub fn restrict_nvme(&mut self) -> Option<()> {
        let bar = self.bars[0];
        if self.bar_count != 1 || bar.index != 0 || bar.length != 0x4000
            || bar.physical_address & 0x3fff != 0
        {
            return None;
        }
        self.restrict_registers(crate::effect::isolated::NVME, 0x2000)
    }
}
