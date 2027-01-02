//! 署名された割り当てと機器の能力を照合する。拒否時は割り当てを変更しない。

use super::{
    ApprovedWindow, CAPABILITY_MSI, CAPABILITY_MSIX, MSI_ENABLE, PCIE_DEVICE_CAP_FLR,
    PciDescriptor, config_read, select_interrupt_mode,
};
use crate::effect::device_window::{INPUT_PROFILE, Window};
use crate::effect::isolated::Access;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowError {
    RequesterMismatch,
    AlreadyAssigned,
    DmaSizeMismatch,
    MissingPcie,
    MissingFunctionReset,
    MissingMsi,
    MissingMsix,
    MsiBarSize(u64),
    MsixOnMsiOnlyContract,
    MsiEnabled,
    InvalidCapability,
    InterruptCountMismatch,
    InputRegisterRange,
    BarLayout,
    SignedRegionMismatch,
}

impl PciDescriptor {
    /// Never fall back to MSI on a device that advertises MSI-X.
    pub fn msi_only_bar0(&self) -> Option<u64> {
        if !self.supports_window(true) {
            return None;
        }
        self.bars.get(..self.bar_count)?.iter().find(|bar| bar.index == 0).map(|bar| bar.length)
    }

    /// # Safety
    /// Caller owns the stopped device until inspect_window rechecks the entire layout.
    pub unsafe fn measure_input(&self, policy: &mut Window) -> Result<(), WindowError> {
        if self.requester != policy.requester() { return Err(WindowError::RequesterMismatch); }
        let (entries, table, pending) = self.interrupt_layout(policy.single_msi(), |offset| unsafe {
            config_read(self.requester, offset).ok()
        })?;
        let mode = select_interrupt_mode(usize::from(entries), entries == 0)
            .ok_or(WindowError::InvalidCapability)?;
        let bytes = self.input_register_bytes(table, pending).ok_or(WindowError::BarLayout)?;
        policy.narrow_input(bytes, mode.interrupt_count() as u8).ok_or(WindowError::InputRegisterRange)
    }

    /// # Safety
    /// 機器を停止し、PCI 設定空間を排他的に保持すること。
    pub unsafe fn inspect_window(
        &mut self,
        policy: &Window,
        dma_bytes: u64,
    ) -> Result<Access, WindowError> {
        let requester = self.requester;
        self.check_window(policy, dma_bytes, |offset| unsafe {
            config_read(requester, offset).ok()
        })
    }

    /// # Safety
    /// inspect_window と同じ。呼び出し側が拒否理由を必要としない場合に使う。
    pub unsafe fn restrict_window(&mut self, policy: &Window, dma_bytes: u64) -> Option<Access> {
        unsafe { self.inspect_window(policy, dma_bytes) }.ok()
    }

    fn check_window(
        &mut self,
        policy: &Window,
        dma_bytes: u64,
        read: impl Fn(u16) -> Option<u32>,
    ) -> Result<Access, WindowError> {
        let access = policy.access();
        if self.requester == 0 || self.requester != policy.requester() {
            return Err(WindowError::RequesterMismatch);
        }
        if self.mapping.is_some() || self.guest_window.is_some() || self.approved.is_some() {
            return Err(WindowError::AlreadyAssigned);
        }
        if dma_bytes != access.dma_bytes {
            return Err(WindowError::DmaSizeMismatch);
        }
        if policy.is_physical() {
            self.require_reset(&read)?;
        }

        let (entries, table, pending) = self.interrupt_layout(policy.single_msi(), read)?;
        let approved = ApprovedWindow {
            policy: *policy.policy(),
            entries,
            table,
            pending,
        };
        let mode = select_interrupt_mode(usize::from(entries), entries == 0)
            .ok_or(WindowError::InvalidCapability)?;
        if mode.interrupt_count() != usize::from(access.interrupts) {
            return Err(WindowError::InterruptCountMismatch);
        }

        // テーブルと保留ビットを含むページはどの BAR でも公開しない。
        let observed = if let Some(regions) = &policy.regions {
            let mapping = self
                .measure_regions(regions, access, approved)
                .ok_or(WindowError::SignedRegionMismatch)?;
            self.mapping = Some(mapping);
            access
        } else {
            if policy.policy()[1] == INPUT_PROFILE {
                self.check_input_window(access, table, pending)
                    .ok_or(WindowError::InputRegisterRange)?;
            }
            let window = self
                .checked_interrupt_bar(access, entries, table, pending, false)
                .ok_or(WindowError::BarLayout)?;
            let original = self.bars[..self.bar_count]
                .iter()
                .find(|bar| bar.index == window.index)
                .ok_or(WindowError::BarLayout)?;
            let offset = window
                .physical_address
                .checked_sub(original.physical_address)
                .and_then(|bytes| u32::try_from(bytes).ok())
                .ok_or(WindowError::BarLayout)?;
            self.guest_window = Some(window);
            Access {
                dma_bytes,
                mmio_bytes: window.length,
                bar: window.index,
                interrupts: mode.interrupt_count() as u8,
                mmio_offset: offset,
            }
        };
        self.approved = Some(approved);
        Ok(observed)
    }

    fn require_reset(&self, read: impl Fn(u16) -> Option<u32>) -> Result<(), WindowError> {
        if !(0x40..=0xf4).contains(&self.pcie_capability) {
            return Err(WindowError::MissingPcie);
        }
        let flags = read(u16::from(self.pcie_capability) + 4)
            .filter(|&word| word != u32::MAX)
            .ok_or(WindowError::InvalidCapability)?;
        if flags & PCIE_DEVICE_CAP_FLR == 0 {
            return Err(WindowError::MissingFunctionReset);
        }
        Ok(())
    }

    fn interrupt_layout(
        &self,
        single: bool,
        read: impl Fn(u16) -> Option<u32>,
    ) -> Result<(u16, u32, u32), WindowError> {
        if single && self.msix_capability != 0 {
            return Err(WindowError::MsixOnMsiOnlyContract);
        }
        if !self.supports_window(single) {
            return Err(if single {
                WindowError::MissingMsi
            } else {
                WindowError::MissingMsix
            });
        }

        let word = |offset| {
            read(offset)
                .filter(|&value| value != u32::MAX)
                .ok_or(WindowError::InvalidCapability)
        };
        let (cap, kind) = if single {
            (u16::from(self.msi_capability), CAPABILITY_MSI)
        } else {
            (u16::from(self.msix_capability), CAPABILITY_MSIX)
        };
        let header = word(cap)?;
        if header as u8 != kind {
            return Err(WindowError::InvalidCapability);
        }
        let control = (header >> 16) as u16;
        if !single {
            return Ok(((control & 0x7ff) + 1, word(cap + 4)?, word(cap + 8)?));
        }
        if control & MSI_ENABLE != 0 {
            return Err(WindowError::MsiEnabled);
        }
        Ok((0, 0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect::device_window::tests::signed_regions;

    #[test]
    fn msi_selection_requires_a_measured_bar_and_no_msix() {
        let mut device = PciDescriptor::default();
        device.msi_capability = 0x80;
        assert_eq!(device.msi_only_bar0(), None);
        device.bar_count = 1;
        device.bars[0].length = 65536;
        assert_eq!(device.msi_only_bar0(), Some(65536));
        device.msix_capability = 0x90;
        assert_eq!(device.msi_only_bar0(), None);
    }

    #[test]
    fn physical_reset_support_requires_readable_device_capabilities() {
        let mut device = PciDescriptor::default();
        assert_eq!(
            device.require_reset(|_| unreachable!()),
            Err(WindowError::MissingPcie)
        );
        device.pcie_capability = 0x80;
        for flags in [None, Some(u32::MAX)] {
            assert_eq!(
                device.require_reset(|_| flags),
                Err(WindowError::InvalidCapability)
            );
        }
        assert_eq!(
            device.require_reset(|_| Some(0)),
            Err(WindowError::MissingFunctionReset)
        );
        assert_eq!(
            device.require_reset(|at| (at == 0x84).then_some(PCIE_DEVICE_CAP_FLR)),
            Ok(())
        );
    }

    #[test]
    fn wrong_interrupt_type_or_unreadable_table_is_not_a_fallback() {
        let mut device = PciDescriptor::default();
        assert_eq!(
            device.interrupt_layout(true, |_| None),
            Err(WindowError::MissingMsi)
        );
        device.msi_capability = 0x40;
        assert_eq!(
            device.interrupt_layout(false, |_| None),
            Err(WindowError::MissingMsix)
        );
        assert_eq!(
            device.interrupt_layout(true, |_| Some(0x10005)),
            Err(WindowError::MsiEnabled)
        );
        assert_eq!(device.interrupt_layout(true, |_| Some(5)), Ok((0, 0, 0)));

        device.msix_capability = 0x80;
        assert_eq!(
            device.interrupt_layout(true, |_| None),
            Err(WindowError::MsixOnMsiOnlyContract)
        );
        for missing in [0x80, 0x84, 0x88] {
            assert_eq!(
                device.interrupt_layout(false, |at| {
                    Some(if at == missing { u32::MAX } else { 0x10011 })
                }),
                Err(WindowError::InvalidCapability)
            );
        }
        assert_eq!(
            device.interrupt_layout(false, |_| Some(5)),
            Err(WindowError::InvalidCapability)
        );
    }

    #[test]
    fn failed_measurement_leaves_no_mapping_or_approval() {
        let (file, key) = signed_regions();
        let policy = Window::authenticate(&file, key).unwrap();
        let bytes = policy.access().dma_bytes;
        let mut device = PciDescriptor::default();
        device.requester = policy.requester();
        device.msix_capability = 0x80;
        let before = device;
        assert_eq!(
            device.check_window(&policy, bytes - 1, |_| unreachable!()),
            Err(WindowError::DmaSizeMismatch)
        );
        assert_eq!(
            device.check_window(&policy, bytes, |_| Some(0x11)),
            Err(WindowError::InterruptCountMismatch)
        );
        assert_eq!(
            device.check_window(&policy, bytes, |_| Some(0x10011)),
            Err(WindowError::SignedRegionMismatch)
        );
        assert_eq!(device, before);
    }
}
