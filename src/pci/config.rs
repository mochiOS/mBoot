//! 割り当てた PCI 機能の公開範囲。未定義の領域はホストから転送しない。

use super::{PciError, CAPABILITY_MSI, CAPABILITY_MSIX, CAPABILITY_PCIE, STATUS_CAPABILITIES};

const POWER_MANAGEMENT: u8 = 1;
const VENDOR_SPECIFIC: u8 = 0x09;
const XHCI_CLASS: u32 = 0x0c0330;

// A zero-length vendor entry on an xHCI controller has no usable payload.
// Keep its slot occupied for validation but unlink it from the guest list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HiddenVendor {
    previous: u8,
    offset: u8,
    next: u8,
}

const HEADER: u64 = 0xffff;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Config {
    visible: u64,
    hidden_vendor: Option<HiddenVendor>,
    power: Option<u16>,
    msi: u8,
    msix: u8,
    pcie: u8,
    msi_layout: u8,
    power_features: u16,
    pcie_features: u16,
    msix_size: u16,
}

impl Config {
    pub(super) fn inspect(
        mut read: impl FnMut(u16) -> Result<u32, PciError>,
    ) -> Result<Self, PciError> {
        let mut config = Self {
            visible: HEADER,
            hidden_vendor: None,
            power: None,
            msi: 0,
            msix: 0,
            pcie: 0,
            msi_layout: 0,
            power_features: 0,
            pcie_features: 0,
            msix_size: 0,
        };
        if read(4)? >> 16 & u32::from(STATUS_CAPABILITIES) == 0 {
            return Ok(config);
        }

        let mut previous = 0x34;
        let mut offset = read(0x34)? as u8;
        while offset != 0 {
            if offset < 0x40 || offset & 3 != 0 || config.visible & (1 << (offset / 4)) != 0 {
                return Err(PciError::Probe(offset, "Invalid or repeated capability pointer"));
            }

            let entry = read(u16::from(offset))?;
            let next = (entry >> 8) as u8;
            let range = if entry as u8 == VENDOR_SPECIFIC && (entry >> 16) as u8 == 0
                && config.hidden_vendor.is_none() && read(8)? >> 8 == XHCI_CLASS
            {
                config.hidden_vendor = Some(HiddenVendor { previous, offset, next });
                1u64 << (offset / 4)
            } else {
                capability(offset, entry)?
            };
            if range & config.visible != 0 {
                return Err(PciError::Probe(offset, "Overlapping PCI capabilities"));
            }
            match entry as u8 {
                POWER_MANAGEMENT => {
                    config.power_features = (entry >> 16) as u16;
                    if config.power.replace(u16::from(offset)).is_some() {
                        return Err(PciError::Probe(offset, "Duplicate power capability"));
                    }
                }
                CAPABILITY_MSI => {
                    record_offset(&mut config.msi, offset)?;
                    // 有効化ビットと使用中の本数は可変。対応本数、アドレス幅、マスクだけを保存する。
                    config.msi_layout = ((entry >> 17) & 0xc7) as u8;
                }
                CAPABILITY_MSIX => {
                    record_offset(&mut config.msix, offset)?;
                    // 制御ビットを除き、テーブルの大きさだけを照合する。
                    config.msix_size = (entry >> 16) as u16 & 0x7ff;
                }
                CAPABILITY_PCIE => {
                    record_offset(&mut config.pcie, offset)?;
                    config.pcie_features = (entry >> 16) as u16;
                }
                _ => {}
            }
            config.visible |= range;
            previous = offset;
            offset = next;
        }
        if let Some(hidden) = config.hidden_vendor {
            config.visible &= !(1u64 << (hidden.offset / 4));
        }
        Ok(config)
    }

    pub(super) fn guest_link(self, offset: u16, word: u32) -> u32 {
        let Some(hidden) = self.hidden_vendor else { return word };
        if offset != u16::from(hidden.previous) {
            return word;
        }
        // The list head is at byte 0x34. Subsequent links occupy byte 1.
        let shift = if offset == 0x34 { 0 } else { 8 };
        (word & !(0xff << shift)) | (u32::from(hidden.next) << shift)
    }

    // 電源管理能力のない機器は D0 固定。状態の変更や復帰は要求しない。
    pub(super) fn ready(self, read: impl Fn(u16) -> Option<u32>) -> bool {
        let Some(offset) = self.power else { return true };
        read(offset).is_some_and(|header| header as u8 == POWER_MANAGEMENT)
            && read(offset + 4).is_some_and(|status| status & 3 == 0)
    }

    pub(super) fn permits(self, offset: u16) -> bool {
        offset < 256 && offset & 3 == 0 && self.visible & (1 << (offset / 4)) != 0
    }
}

impl super::PciDescriptor {
    // 以前の位置に同じ値が残っていても、現在の能力一覧から外れた機能は使わない。
    pub(super) fn configuration_intact(&self, read: impl Fn(u16) -> Option<u32>) -> bool {
        let Some(expected) = self.config else { return false };
        if expected.msi != self.msi_capability || expected.msix != self.msix_capability
            || expected.pcie != self.pcie_capability {
            return false;
        }

        Config::inspect(|offset| read(offset).ok_or(PciError::InvalidState)) == Ok(expected)
            && expected.ready(read)
    }

    // 設定空間のコピーにはゲストの配置だけを渡す。ROM と電源操作は公開しない。
    pub(super) fn guest_register(&self, config: Config, offset: u16) -> Option<u32> {
        if offset == 0x30 || config.power.is_some_and(|cap| offset == cap + 4) {
            return Some(0);
        }
        if !(0x10..0x28).contains(&offset) {
            return None;
        }

        let index = ((offset - 0x10) / 4) as u8;
        for bar in self.guest_bars() {
            let flags = self.original_bars[usize::from(bar.index)] & 15;
            if index == bar.index {
                return Some(bar.guest_address as u32 | flags);
            }
            if flags & 7 == 4 && index == bar.index + 1 {
                return Some((bar.guest_address >> 32) as u32);
            }
        }
        Some(0)
    }
}

fn record_offset(slot: &mut u8, offset: u8) -> Result<(), PciError> {
    if *slot != 0 {
        return Err(PciError::Probe(offset, "Duplicate MSI/MSI-X or PCIe capability"));
    }
    *slot = offset;
    Ok(())
}

fn capability(offset: u8, entry: u32) -> Result<u64, PciError> {
    // 機器独自のデータは長さを明示した能力だけ。未知の能力は先頭語に限定する。
    let bytes = match entry as u8 {
        POWER_MANAGEMENT => 8,
        VENDOR_SPECIFIC => (entry >> 16) & 255,
        CAPABILITY_MSIX => 12,
        CAPABILITY_MSI => {
            let control = (entry >> 16) as u16;
            let address = if control & super::MSI_64_BIT != 0 {
                8
            } else {
                4
            };
            let data = if control & super::MSI_PER_VECTOR_MASK != 0 {
                12
            } else {
                4
            };
            4 + address + data
        }
        CAPABILITY_PCIE => 12,
        _ => 4,
    };
    if bytes < 4 || bytes & 3 != 0 || u32::from(offset) + bytes > 256 {
        return Err(PciError::CapabilitySize { offset, id: entry as u8, bytes: bytes as u8 });
    }
    Ok(((1u64 << (bytes / 4)) - 1) << (offset / 4))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(entries: &[(u16, u32)]) -> Result<Config, PciError> {
        Config::inspect(|offset| match offset {
            4 => Ok(u32::from(STATUS_CAPABILITIES) << 16),
            0x34 => Ok(0x80),
            _ => entries
                .iter()
                .find(|item| item.0 == offset)
                .map(|item| item.1)
                .ok_or(PciError::InvalidState),
        })
    }

    #[test]
    fn power_management_accepts_only_d0_and_rechecks_the_capability() {
        let config = inspect(&[(0x80, 1)]).unwrap();
        for state in 0..4 {
            assert_eq!(config.ready(|offset| match offset {
                0x80 => Some(1),
                0x84 => Some(0x8000 | state),
                _ => None,
            }), state == 0);
        }
        assert!(!config.ready(|_| None));
        assert!(!config.ready(|_| Some(0)));
        assert!(inspect(&[(0x80, 0x9001), (0x90, 1)]).is_err());
        assert!(inspect(&[(0x80, 0x8401), (0x84, 5)]).is_err());
    }

    #[test]
    fn renewal_reads_the_current_power_chain_before_using_the_old_registers() {
        let mut device = super::super::PciDescriptor::default();
        device.config = Some(inspect(&[(0x80, 0x9005), (0x90, 1)]).unwrap());
        device.msi_capability = 0x80;

        let mut words = [0u32; 64];
        words[1] = u32::from(STATUS_CAPABILITIES) << 16;
        words[0x34 / 4] = 0x80;
        words[0x80 / 4] = 0x9005 | (1 << 16);
        words[0x90 / 4] = 1;
        let intact = |config: &[u32; 64]| {
            device.configuration_intact(|offset| config.get(usize::from(offset / 4)).copied())
        };
        assert!(intact(&words));

        for (offset, changed) in [
            (4, 0), (0x34, 0), (0x80, 5), (0x80, 0x9005 | (2 << 16)),
            (0x90, 0x8001), (0x94, 3), (0x94, u32::MAX),
        ] {
            let mut replacement = words;
            replacement[offset / 4] = changed;
            assert!(!intact(&replacement), "offset {offset:#x}");
        }

        // 古い PMCSR は D0 のまま、現在の一覧では別の位置を指している。
        words[0x80 / 4] = 0xa005;
        words[0xa0 / 4] = 1;
        assert!(!intact(&words));
    }

    #[test]
    fn renewal_checks_static_capabilities_even_at_the_same_offsets() {
        let mut device = super::super::PciDescriptor::default();
        let entries = [(0x80, 0x0003_9001), (0x90, 0x0002_a010), (0xa0, 0x0007_0011)];
        device.config = Some(inspect(&entries).unwrap());
        device.pcie_capability = 0x90;
        device.msix_capability = 0xa0;

        let intact = |power: u32, pcie: u32, msix: u32| device.configuration_intact(|offset| match offset {
            4 => Some(u32::from(STATUS_CAPABILITIES) << 16),
            0x34 => Some(0x80),
            0x80 => Some(power | 0x9001),
            0x84 => Some(0x8000),
            0x90 => Some(pcie | 0xa010),
            0xa0 => Some(msix | 0x11),
            _ => None,
        });

        // MSI-X の有効化と一括マスクは稼働中に変化する。
        assert!(intact(3 << 16, 2 << 16, 0xc007_0000));
        assert!(!intact(2 << 16, 2 << 16, 7 << 16));
        assert!(!intact(3 << 16, 1 << 16, 7 << 16));
        assert!(!intact(3 << 16, 2 << 16, 3 << 16));
    }

    #[test]
    fn renewal_rejects_new_power_controls_and_ambiguous_interrupts() {
        let mut device = super::super::PciDescriptor::default();
        device.config = Some(inspect(&[(0x80, 0x11)]).unwrap());
        device.msix_capability = 0x80;
        assert!(!device.configuration_intact(|offset| match offset {
            4 => Some(u32::from(STATUS_CAPABILITIES) << 16),
            0x34 => Some(0x80),
            0x80 => Some(0x9011),
            0x90 => Some(1),
            0x94 => Some(0),
            _ => None,
        }));

        for kind in [CAPABILITY_MSI, CAPABILITY_MSIX, CAPABILITY_PCIE] {
            let id = u32::from(kind);
            assert!(inspect(&[(0x80, 0xa000 | id), (0xa0, id)]).is_err());
        }
    }

    #[test]
    fn guest_config_hides_unmapped_bars_rom_and_power_controls() {
        let config = inspect(&[(0x80, 1)]).unwrap();
        let mut device = super::super::PciDescriptor::default();
        device.original_bars = [0xabcd0000, 0, 0xf000000c, 1, 0, 0];
        device.guest_window = Some(super::super::PciBar {
            index: 2, guest_address: 0x2000_0000, physical_address: 0x1_f000_0000, length: 4096,
        });
        for offset in [0x10, 0x1c, 0x30, 0x84] {
            assert_eq!(device.guest_register(config, offset), Some(0));
        }
        assert_eq!(device.guest_register(config, 0x18), Some(0x2000_000c));
        assert_eq!(device.guest_register(config, 0x80), None);
    }

    #[test]
    fn gaps_and_firmware_words_are_private() {
        let config = inspect(&[(0x80, 0x0010_4009), (0x40, 0x11)]).unwrap();
        for offset in [0, 0x3c, 0x40, 0x48, 0x80, 0x8c] {
            assert!(config.permits(offset));
        }
        for offset in [1, 0x4c, 0x7c, 0x90, 0xfc, 256] {
            assert!(!config.permits(offset));
        }
    }

    #[test]
    fn msi_control_selects_address_and_mask_words() {
        for (flags, size) in [(0, 12), (0x80, 16), (0x100, 20), (0x180, 24)] {
            let config = inspect(&[(0x80, flags << 16 | 5)]).unwrap();
            assert!(config.permits(0x80 + size - 4));
            assert!(!config.permits(0x80 + size));
        }
    }

    #[test]
    fn header_without_capabilities_never_probes_private_registers() {
        let config = Config::inspect(|offset| {
            assert_eq!(offset, 4);
            Ok(0)
        })
        .unwrap();
        assert!(config.permits(0x3c));
        assert!(!config.permits(0x40));
    }

    #[test]
    fn reports_the_rejected_capability_without_exposing_its_contents() {
        assert_eq!(inspect(&[(0x80, 0x0007_0009)]),
            Err(PciError::CapabilitySize { offset: 0x80, id: 9, bytes: 7 }));
        assert_eq!(inspect(&[(0x80, 0x8011)]),
            Err(PciError::Probe(0x80, "Invalid or repeated capability pointer")));
    }

    #[test]
    fn xhci_omits_empty_vendor_entry_and_checks_the_remaining_chain() {
        let class = (8, XHCI_CLASS << 8);
        let config = inspect(&[class, (0x80, 0xb005), (0xb0, 0xab00_9009), (0x90, 0x11)]).unwrap();
        assert!(!config.permits(0xb0));
        assert!(!config.permits(0xb4));
        assert_eq!(config.guest_link(0x80, 0x1234_b005), 0x1234_9005);
        assert_eq!(config.guest_link(0x34, 0x80), 0x80);
        assert_eq!(config.msix, 0x90);
        assert!(config.permits(0x98));
        let head = inspect(&[class, (0x80, 0x9009), (0x90, 1)]).unwrap();
        assert_eq!(head.guest_link(0x34, 0x80), 0x90);
        assert!(!head.ready(|_| Some(1)));
        let tail = inspect(&[class, (0x80, 0xb005), (0xb0, 9)]).unwrap();
        assert_eq!(tail.guest_link(0x80, 0xb005), 5);
        assert!(!tail.permits(0xb0));
    }

    #[test]
    fn empty_vendor_entry_cannot_hide_a_bad_list_or_change_other_device_classes() {
        let class = (8, XHCI_CLASS << 8);
        for entry in [0x8009, 0x8109, 0x3009, 0x0007_0009] {
            assert!(inspect(&[class, (0x80, entry)]).is_err());
        }
        assert!(inspect(&[class, (0x80, 0x7c09), (0x7c, 0x11)]).is_err());
        assert!(inspect(&[class, (0x80, 0x9009), (0x90, 0x8005)]).is_err());
        assert!(inspect(&[class, (0x80, 0x9009), (0x90, 9)]).is_err());
        assert!(inspect(&[(8, 0x01080200), (0x80, 9)]).is_err());
    }

    #[test]
    fn malformed_lists_never_publish_a_partial_mask() {
        for entry in [0x8011, 0x8411, 0x4111, 0x0090_0009, 0x0000_0009] {
            assert!(inspect(&[(0x80, entry)]).is_err());
        }
    }
}
