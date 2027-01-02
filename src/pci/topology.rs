//! 起動時の隔離集合と、機器の取得・有効化直前の構成を照合する。

use super::{config_read, PciFunction, QuarantineReport};
use crate::iommu::DmaAlias;

impl QuarantineReport {
    /// # Safety
    /// 全 VM を停止し、PCI 設定空間を排他して呼び出す。
    pub unsafe fn group_unchanged(
        &self,
        requester: u16,
        approved: &[u16],
        aliases: &[DmaAlias],
    ) -> bool {
        self.check_group(requester, approved, aliases, |id, at| unsafe {
            config_read(id, at).ok()
        })
    }

    pub(super) fn check_group(
        &self,
        requester: u16,
        approved: &[u16],
        aliases: &[DmaAlias],
        read: impl Fn(u16, u16) -> Option<u32>,
    ) -> bool {
        let Some(groups) = self.requester_groups(aliases) else {
            return false;
        };
        let Some(members) = groups.members(requester) else {
            return false;
        };
        if approved.is_empty() || approved.len() > self.inventory().len() {
            return false;
        }
        // 別名で到達できる DMA 経路は単一 RID のマッピングでは保護できない。
        let mut count = 0;
        for id in members {
            if !approved.contains(&id)
                || aliases
                    .iter()
                    .any(|a| a.target == id || (a.first..=a.last).contains(&id))
            {
                return false;
            }
            count += 1;
        }
        if count != approved.len() {
            return false;
        }

        let mut buses = [false; 256];
        for &id in approved {
            let bus = usize::from(id >> 8);
            if bus == 0 {
                if !self.slot_matches(id, &read) {
                    return false;
                }
            } else {
                buses[bus] = true;
            }
        }

        // 下流では未使用だったスロットへの追加も同じ隔離集合に影響する。
        for (bus, present) in buses.iter().enumerate().skip(1) {
            if *present
                && !(0..32).all(|slot| self.slot_matches((bus as u16) << 8 | slot << 3, &read))
            {
                return false;
            }
        }
        self.inventory()
            .iter()
            .find(|f| f.requester == requester)
            .is_some_and(|f| read(requester, 0) == Some(identity(f)))
    }

    fn slot_matches(&self, id: u16, read: &impl Fn(u16, u16) -> Option<u32>) -> bool {
        let base = id & !7;
        (base..=base + 7).all(|rid| {
            let Some((index, device)) = self.inventory().iter().enumerate().find(|(_, f)| f.requester == rid) else {
                return read(rid, 0) == Some(u32::MAX);
            };
            if matches!(device.vendor, 0 | 0xffff) || read(rid, 0) != Some(identity(device)) {
                return false;
            }
            let class = u32::from_le_bytes([
                device.revision,
                device.programming_interface,
                device.subclass,
                device.class,
            ]);
            let bridge = (device.class, device.subclass) == (6, 4);
            if read(rid, 8) != Some(class)
                || !self.header_matches(index, bridge, read(rid, 12))
            {
                return false;
            }
            if !bridge && !self.subsystem_matches(index, read(rid, 0x2c)) {
                return false;
            }
            if bridge && !self.bridge_matches(rid, read) {
                return false;
            }
            read(rid, 0) == Some(identity(device))
        })
    }

    fn bridge_matches(&self, rid: u16, read: &impl Fn(u16, u16) -> Option<u32>) -> bool {
        let Some(route) = read(rid, 0x18) else {
            return false;
        };
        let secondary = usize::from((route >> 8) as u8);
        secondary != 0
            && self.upstream[secondary] == Some(rid)
            && self.bridge_buses[secondary] == route & 0x00ff_ffff
    }
}

fn identity(device: &PciFunction) -> u32 {
    u32::from(device.vendor) | (u32::from(device.device) << 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(ids: &[u16]) -> QuarantineReport {
        let mut report = QuarantineReport {
            functions: ids.len() as u32,
            inventory_count: ids.len(),
            ..Default::default()
        };
        report.upstream[1] = Some(0x20);
        report.bridge_buses[1] = 0x010100;
        for (index, (device, &rid)) in report.inventory.iter_mut().zip(ids).enumerate() {
            device.requester = rid;
            device.vendor = 0x1234;
            if rid == 0x20 {
                report.header_types[index] = 1;
                device.class = 6;
                device.subclass = 4;
            }
        }
        report
    }

    fn read(id: u16, offset: u16) -> Option<u32> {
        match (id, offset) {
            (0x20 | 0x108 | 0x109, 0) => Some(0x1234),
            (0x20, 8) => Some(0x06040000),
            (0x20, 12) => Some(0x10000),
            (0x20, 0x18) => Some(0x010100),
            (0x108 | 0x109, 8 | 12 | 0x2c) => Some(0),
            (_, 0) => Some(u32::MAX),
            _ => None,
        }
    }

    #[test]
    fn order_does_not_change_membership() {
        let approved = [0x20, 0x108, 0x109];
        for ids in [approved, [0x109, 0x20, 0x108], [0x108, 0x109, 0x20]] {
            let report = fixture(&ids);
            assert!(report.check_group(0x109, &approved, &[], read));
            assert!(!report.check_group(0x109, &approved[1..], &[], read));
            assert!(!report.check_group(0x109, &[0x20, 0x108, 0x108], &[], read));
        }
        assert!(fixture(&[0x20, 0x108, 0x108])
            .requester_groups(&[])
            .is_none());
    }

    #[test]
    fn changed_subtree_or_alias_stays_quarantined() {
        let ids = [0x20, 0x108, 0x109];
        let report = fixture(&ids);
        for (id, offset, value) in [
            (0x20, 12, Some(0x0081_0000)),
            (0x108, 12, Some(0x0080_0000)),
            (0x109, 12, None),
            (0x20, 0x18, Some(0x020100)),
            (0x20, 0x18, None),
            (0x109, 0, Some(0x2222)),
            (0x108, 8, None),
            (0x109, 0x2c, Some(0x10001)),
            (0x108, 0x2c, None),
            (0x10a, 0, Some(0x1234)),
            (0x1ff, 0, Some(0x1234)),
        ] {
            assert!(!report.check_group(0x109, &ids, &[], |rid, at| {
                if (rid, at) == (id, offset) {
                    value
                } else {
                    read(rid, at)
                }
            }));
        }
        let alias = DmaAlias {
            first: 0x109,
            last: 0x109,
            target: 0x300,
        };
        assert!(!report.check_group(0x109, &ids, &[alias], read));
    }
}
