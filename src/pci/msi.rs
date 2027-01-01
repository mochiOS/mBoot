//! 署名で指定した MSI 専用機器の配送先を設定後と更新時に照合する。

use super::{ApprovedWindow, MSI_64_BIT, PciDescriptor, PciInterruptMode, select_interrupt_mode};

impl PciDescriptor {
    pub(super) fn supports_window(&self, single_msi: bool) -> bool {
        if single_msi {
            self.msix_capability == 0 && (0x40..=0xec).contains(&self.msi_capability)
        } else {
            (0x40..=0xf4).contains(&self.msix_capability)
        }
    }
}

impl ApprovedWindow {
    pub(super) fn mode(&self) -> Option<PciInterruptMode> {
        select_interrupt_mode(usize::from(self.entries), self.entries == 0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Route(u32);

impl Route {
    // 割り込み再マッピング表の先頭に 1 本だけ登録する。サブハンドルは使わない。
    pub(super) fn protected(intel: bool) -> Self {
        Self(if intel { 0xfee0_0010 } else { 0xfee0_0000 })
    }

    pub(super) fn matches(self, capability: u8, read: impl Fn(u16) -> Option<u32>) -> bool {
        if !(0x40..=0xec).contains(&capability) {
            return false;
        }

        let cap = u16::from(capability);
        let Some(header) = read(cap) else { return false };
        let control = (header >> 16) as u16;
        if header as u8 != super::CAPABILITY_MSI || control & (7 << 4) != 0
            || read(cap + 4) != Some(self.0) {
            return false;
        }

        let wide = control & MSI_64_BIT != 0;
        if wide && read(cap + 8) != Some(0) {
            return false;
        }

        let data = cap + if wide { 12 } else { 8 };
        read(data).is_some_and(|value| value as u16 == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msi_only_devices_require_an_explicit_contract() {
        let mut d = PciDescriptor::default();
        assert!(!d.supports_window(true));
        d.msi_capability = 0x40;
        assert!(d.supports_window(true));
        assert!(!d.supports_window(false));
        d.msix_capability = 0x80;
        assert!(!d.supports_window(true));
        assert!(d.supports_window(false));
    }

    #[test]
    fn msi_route_checks_message_count_and_both_address_widths() {
        for intel in [false, true] {
            let route = Route::protected(intel);
            for wide in [false, true] {
                let control = if wide { u32::from(MSI_64_BIT) } else { 0 };
                let mut words = [5 | control << 16, route.0, 0, 0];
                let valid = |w: &[u32; 4]| route.matches(0x40, |offset| {
                    w.get(usize::from(offset - 0x40) / 4).copied()
                });
                assert!(valid(&words));
                for index in 0..if wide { 4 } else { 3 } {
                    let bit = if index == 0 { 1 << 20 } else { 1 };
                    words[index] ^= bit;
                    assert!(!valid(&words));
                    words[index] ^= bit;
                }
            }
        }
    }
}
