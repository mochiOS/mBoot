//! 割り当てた PCI 機能の公開範囲。未定義の領域はホストから転送しない。

use super::{PciError, CAPABILITY_MSI, CAPABILITY_MSIX, CAPABILITY_PCIE, STATUS_CAPABILITIES};

const VENDOR_SPECIFIC: u8 = 0x09;
const HEADER: u64 = 0xffff;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Config(u64);

impl Config {
    pub(super) fn inspect(
        mut read: impl FnMut(u16) -> Result<u32, PciError>,
    ) -> Result<Self, PciError> {
        let mut visible = HEADER;
        if read(4)? >> 16 & u32::from(STATUS_CAPABILITIES) == 0 {
            return Ok(Self(visible));
        }

        let mut offset = read(0x34)? as u8;
        while offset != 0 {
            if offset < 0x40 || offset & 3 != 0 || visible & (1 << (offset / 4)) != 0 {
                return Err(PciError::InvalidState);
            }

            let entry = read(u16::from(offset))?;
            let range = capability(offset, entry)?;
            if range & visible != 0 {
                return Err(PciError::InvalidState);
            }
            visible |= range;
            offset = (entry >> 8) as u8;
        }
        Ok(Self(visible))
    }

    pub(super) fn permits(self, offset: u16) -> bool {
        offset < 256 && offset & 3 == 0 && self.0 & (1 << (offset / 4)) != 0
    }
}

fn capability(offset: u8, entry: u32) -> Result<u64, PciError> {
    // 機器独自のデータは長さを明示した能力だけ。未知の能力は先頭語に限定する。
    let bytes = match entry as u8 {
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
        return Err(PciError::InvalidState);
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
    fn malformed_lists_never_publish_a_partial_mask() {
        for entry in [0x8011, 0x8411, 0x4111, 0x0090_0009, 0x0000_0009] {
            assert!(inspect(&[(0x80, entry)]).is_err());
        }
    }
}
