use super::{QuarantineReport, MAX_INVENTORY_FUNCTIONS};
use crate::iommu::{DmaAlias, MAX_ALIAS_RANGES};

const MAX_NODES: usize = MAX_INVENTORY_FUNCTIONS + MAX_ALIAS_RANGES;

/// Lower bound on which functions must remain together. Membership alone
/// proves neither interrupt isolation nor independent reset capability.
pub struct RequesterGroups<'a> {
    report: &'a QuarantineReport,
    aliases: &'a [DmaAlias],
    parent: [u16; MAX_NODES],
    count: usize,
}

#[cfg(feature = "ea-data-slot-test")]
static DATA_READ_FAILURE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

impl QuarantineReport {
    #[cfg(feature = "ea-data-slot-test")]
    pub fn simulate_data_read_failure(&self) {
        DATA_READ_FAILURE.store(true, core::sync::atomic::Ordering::Release);
    }

    /// ルートバスの単独機能として承認した機器を再確認する。
    ///
    /// # Safety
    /// 全 VM を停止し、設定空間へのアクセスを直列化すること。
    pub unsafe fn isolated_slot_unchanged(&self, requester: u16) -> bool {
        self.check_slot(requester, |id, offset| {
            // 試験時だけ、同じスロットの最後の機能を読み取れない状態にする。
            #[cfg(feature = "ea-data-slot-test")]
            if id == (crate::effect::data::REQUESTER | 7)
                && DATA_READ_FAILURE.load(core::sync::atomic::Ordering::Acquire)
            {
                return None;
            }
            unsafe { super::config_read(id, offset).ok() }
        })
    }

    fn check_slot(&self, requester: u16, read: impl Fn(u16, u16) -> Option<u32>) -> bool {
        if matches!(requester, 0 | u16::MAX) || self.ambiguous_bus || self.inventory().len() != self.functions as usize {
            return false;
        }
        // A downstream function needs its complete path revalidated. Today
        // upstream bridges share their children's group, so fail closed.
        if requester >> 8 != 0 {
            return self.check_group(requester, &[requester], &[], read);
        }
        let mut slot = self.inventory().iter().enumerate().filter(|(_, item)| item.requester >> 3 == requester >> 3);
        let Some((index, device)) = slot.next() else { return false; };
        if device.requester != requester || slot.next().is_some() || matches!(device.vendor, 0 | 0xffff) {
            return false;
        }

        let identity = u32::from(device.vendor) | (u32::from(device.device) << 16);
        let class_revision = u32::from_le_bytes([
            device.revision, device.programming_interface, device.subclass, device.class,
        ]);

        // 多機能ビットに依存せず、列挙後に出現した機能も拒否する。
        read(requester, 0) == Some(identity)
            && read(requester, 8) == Some(class_revision)
            && self.header_matches(index, false, read(requester, 12))
            && self.subsystem_matches(index, read(requester, 0x2c))
            && (0..8).map(|function| (requester & !7) | function)
                .all(|rid| rid == requester || read(rid, 0) == Some(u32::MAX))
            && read(requester, 0) == Some(identity)
    }

    // ヘッダー種別と多機能ビットを起動時の値に照合する。他の可変フィールドは除く。
    pub(super) fn header_matches(&self, index: usize, bridge: bool, current: Option<u32>) -> bool {
        let expected = self.header_types[index];
        expected & 0x7f == u8::from(bridge) && current.map(|value| (value >> 16) as u8) == Some(expected)
    }

    pub(super) fn subsystem_matches(&self, index: usize, current: Option<u32>) -> bool {
        current != Some(u32::MAX) && current == Some(self.subsystems[index])
    }

    pub fn requester_groups<'a>(&'a self, aliases: &'a [DmaAlias]) -> Option<RequesterGroups<'a>> {
        let functions = self.inventory();
        if self.ambiguous_bus
            || functions.len() != self.functions as usize
            || aliases.len() > MAX_ALIAS_RANGES
        {
            return None;
        }

        let mut groups = RequesterGroups {
            report: self,
            aliases,
            parent: core::array::from_fn(|index| index as u16),
            count: functions.len(),
        };

        // 列挙順に依存せず、同じスロットと上流ブリッジをまとめる。
        // 入力は最大 256 機能。認可に渡す元の列挙番号は変更しない。
        let mut order = [0u8; MAX_INVENTORY_FUNCTIONS];
        let order = &mut order[..functions.len()];
        for (index, entry) in order.iter_mut().enumerate() {
            *entry = index as u8;
        }
        let id = |i: &u8| functions[usize::from(*i)].requester;
        order.sort_unstable_by_key(id);
        let mut previous = None;
        for &index in order.iter() {
            let requester = id(&index);
            if let Some(peer) = previous {
                if id(&peer) == requester {
                    return None;
                }
                if id(&peer) >> 3 == requester >> 3 {
                    groups.join(usize::from(peer), usize::from(index));
                }
            }
            previous = Some(index);

            let bus = requester >> 8;
            if bus != 0 {
                let bridge = self.upstream[usize::from(bus)]?;
                if bridge >> 8 >= bus {
                    return None;
                }
                let parent = order.binary_search_by_key(&bridge, id).ok()?;
                groups.join(usize::from(order[parent]), usize::from(index));
            }
        }

        // One node per range also connects aliases through IDs which have
        // no visible PCI function. Never expand a range into all 65536 IDs.
        for (index, alias) in aliases.iter().enumerate() {
            if alias.first > alias.last {
                return None;
            }
            let node = functions.len() + index;
            for (other, previous) in aliases[..index].iter().enumerate() {
                if alias.target == previous.target
                    || (alias.first <= previous.last && previous.first <= alias.last)
                    || contains(alias, previous.target)
                    || contains(previous, alias.target)
                {
                    groups.join(node, functions.len() + other);
                }
            }
            for (member, function) in functions.iter().enumerate() {
                if contains(alias, function.requester) || alias.target == function.requester {
                    groups.join(node, member);
                }
            }
        }

        for index in 0..functions.len() {
            groups.parent[index] = groups.root(index) as u16;
        }
        Some(groups)
    }
}

fn contains(alias: &DmaAlias, requester: u16) -> bool {
    (alias.first..=alias.last).contains(&requester)
}

impl RequesterGroups<'_> {
    fn root(&self, mut index: usize) -> usize {
        while usize::from(self.parent[index]) != index {
            index = usize::from(self.parent[index]);
        }
        index
    }

    fn join(&mut self, first: usize, second: usize) {
        let a = self.root(first);
        let b = self.root(second);
        if a != b {
            if a.max(b) < self.report.inventory_count {
                self.count -= 1;
            }
            self.parent[a.max(b)] = a.min(b) as u16;
        }
    }

    pub fn count(&self) -> usize {
        self.count
    }

    /// A single-requester adapter cannot program another DMA identity,
    /// even when the other ID has no corresponding PCI function.
    pub fn single_requester(&self, id: u16) -> bool {
        self.members(id).is_some_and(|members| members.eq([id]))
            && !self
                .aliases
                .iter()
                .any(|a| a.target == id || contains(a, id))
    }

    /// 他の機能や DMA 別名と共有しない要求元だけを IPM の機器番号に変換する。
    pub(crate) fn isolated_index(&self, requester: u16) -> Option<u8> {
        let functions = self.report.inventory();
        if functions.len() > 256 || !self.single_requester(requester) {
            return None;
        }

        let mut matches = functions.iter().enumerate().filter(|(_, f)| f.requester == requester);
        let (index, _) = matches.next()?;
        matches.next().is_none().then_some(index as u8)
    }

    pub fn members(&self, requester: u16) -> Option<impl Iterator<Item = u16> + '_> {
        let functions = self.report.inventory();
        let index = functions.iter().position(|f| f.requester == requester)?;
        let root = self.parent[index];
        Some(
            functions
                .iter()
                .enumerate()
                .filter_map(move |(i, function)| {
                    (self.parent[i] == root).then_some(function.requester)
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inventory(ids: &[u16]) -> QuarantineReport {
        let mut report = QuarantineReport {
            functions: ids.len() as u32,
            inventory_count: ids.len(),
            ..Default::default()
        };
        for (function, id) in report.inventory.iter_mut().zip(ids) {
            function.requester = *id;
        }
        report
    }

    #[test]
    fn data_slot_requires_the_boot_device_and_all_peer_reads() {
        use crate::effect::data::REQUESTER;
        let mut report = inventory(&[0x10, REQUESTER]);
        let device = &mut report.inventory[1];
        device.vendor = 0x1af4;
        device.device = 0x1042;
        device.class = 1;
        device.revision = 1;

        let read = |id, offset| match (id, offset) {
            (0x18, 0) => Some(0x1042_1af4),
            (0x18, 8) => Some(0x0100_0001),
            (0x18, 12 | 0x2c) => Some(0),
            (0x19..=0x1f, 0) => Some(u32::MAX),
            _ => None,
        };
        assert!(report.check_slot(REQUESTER, read));
        for (id, offset, changed) in [(0x18, 0, Some(0x1001_1af4)), (0x18, 8, Some(0x0100_0002)),
                                      (0x1f, 0, Some(0x1042_1af4)), (0x19, 0, None), (0x18, 0x2c, None)] {
            assert!(!report.check_slot(REQUESTER, |r, address| {
                if (r, address) == (id, offset) { changed } else { read(r, address) }
            }));
        }
    }

    #[test]
    fn slot_retains_the_original_multifunction_bit() {
        let mut report = inventory(&[0x28]);
        report.inventory[0].vendor = 0x1234;
        for original in [0, 0x80] {
            report.header_types[0] = original;
            for current in [0, 0x80] {
                let matches = report.check_slot(0x28, |id, offset| match (id, offset) {
                    (0x28, 0) => Some(0x1234),
                    (0x28, 8 | 0x2c) => Some(0),
                    (0x28, 12) => Some((u32::from(current) << 16) | 0x0100_0040),
                    (_, 0) => Some(u32::MAX),
                    _ => None,
                });
                assert_eq!(matches, original == current);
            }
        }
    }

    #[test]
    fn assigned_slot_requires_the_original_function_and_no_new_peers() {
        let mut report = inventory(&[0x18, 0x28]);
        let device = &mut report.inventory[1];
        device.vendor = 0x1234;
        device.device = 0x5678;
        device.class = 3;
        device.subclass = 2;
        device.programming_interface = 1;
        device.revision = 7;

        let read = |id, offset| match (id, offset) {
            (0x28, 0) => Some(0x5678_1234),
            (0x28, 8) => Some(0x0302_0107),
            (0x28, 12 | 0x2c) => Some(0),
            (0x29..=0x2f, 0) => Some(u32::MAX),
            _ => None,
        };
        assert!(report.check_slot(0x28, read));
        for id in 0x29..=0x2f {
            assert!(!report.check_slot(0x28, |r, offset| if id == r { Some(0x5678_1234) } else { read(r, offset) }));
            assert!(!report.check_slot(0x28, |r, offset| if id == r { None } else { read(r, offset) }));
        }
        for (offset, changed) in [(0, u32::MAX), (0, 0x5679_1234), (12, 1 << 16), (0x2c, 1), (0x2c, u32::MAX)] {
            assert!(!report.check_slot(0x28, |r, address| {
                if r == 0x28 && offset == address { Some(changed) } else { read(r, address) }
            }));
        }

        // クラス、サブクラス、プログラミングインターフェース、リビジョンを個別に照合する。
        for bit in 0..32 {
            assert!(!report.check_slot(0x28, |id, offset| {
                let value = read(id, offset)?;
                Some(if offset == 8 { value ^ (1 << bit) } else { value })
            }));
        }

        let samples = core::cell::Cell::new(0);
        assert!(!report.check_slot(0x28, |r, offset| {
            if samples.get() == 10 { return None; }
            samples.set(samples.get() + 1);
            read(r, offset)
        }));
        assert!(!report.check_slot(0x29, read));
        report.inventory[0].requester = 0x2f;
        assert!(!report.check_slot(0x28, read));
        report.inventory[0].requester = 0x18;
        report.functions += 1;
        assert!(!report.check_slot(0x28, read));
    }

    #[test]
    fn isolated_function_probes_every_other_function_including_zero() {
        let mut report = inventory(&[0x2b]);
        report.inventory[0].vendor = 1;
        let read = |id, offset| match (id, offset) {
            (0x2b, 0) => Some(1),
            (0x2b, 8 | 12 | 0x2c) => Some(0),
            (0x28..=0x2f, 0) => Some(u32::MAX),
            _ => None,
        };
        assert!(report.check_slot(0x2b, read));
        assert!(!report.check_slot(0x2b, |id, off| if id == 0x28 { Some(1) } else { read(id, off) }));
        let mut shared = inventory(&[0x20, 0x100]);
        shared.upstream[1] = Some(0x20);
        assert!(!shared.check_slot(0x100, read));
    }

    #[test]
    fn joins_multifunction_slots_and_nested_bridges() {
        let mut report = inventory(&[8, 9, 16, 24, 0x100, 0x108, 0x200]);
        report.upstream[1] = Some(16);
        report.upstream[2] = Some(0x108);
        let groups = report.requester_groups(&[]).unwrap();

        assert_eq!(groups.count(), 3);
        assert!(groups.members(9).unwrap().eq([8, 9]));
        assert!(groups.members(0x200).unwrap().eq([16, 0x100, 0x108, 0x200]));
        assert!(groups.members(24).unwrap().eq([24]));
        assert_eq!(groups.isolated_index(24), Some(3));
        assert_eq!(groups.isolated_index(8), None);
        assert_eq!(groups.isolated_index(0x300), None);
        assert!(groups.members(0x300).is_none());
    }

    #[test]
    fn connects_overlapping_ranges_and_invisible_alias_targets() {
        let report = inventory(&[8, 16, 24, 32, 40]);
        let aliases = [
            DmaAlias {
                first: 8,
                last: 15,
                target: 80,
            },
            DmaAlias {
                first: 15,
                last: 16,
                target: 88,
            },
            DmaAlias {
                first: 24,
                last: 24,
                target: 88,
            },
            DmaAlias {
                first: 80,
                last: 80,
                target: 32,
            },
        ];
        let groups = report.requester_groups(&aliases).unwrap();

        assert_eq!(groups.count(), 2);
        assert!(groups.members(24).unwrap().eq([8, 16, 24, 32]));
        assert!(groups.members(40).unwrap().eq([40]));
    }

    #[test]
    fn single_requester_adapter_rejects_invisible_aliases() {
        let report = inventory(&[8, 16, 24]);
        let aliases = [
            DmaAlias {
                first: 8,
                last: 8,
                target: 80,
            },
            DmaAlias {
                first: 88,
                last: 88,
                target: 16,
            },
        ];
        let groups = report.requester_groups(&aliases).unwrap();

        assert!(!groups.single_requester(8));
        assert!(!groups.single_requester(16));
        assert_eq!(groups.isolated_index(16), None);
        assert!(groups.single_requester(24));
        assert!(!groups.single_requester(32));
    }

    #[test]
    fn rejects_partial_inventory_and_ambiguous_routes() {
        let mut report = inventory(&[8, 0x100]);
        assert!(report.requester_groups(&[]).is_none());
        report.upstream[1] = Some(8);
        report.functions += 1;
        assert!(report.requester_groups(&[]).is_none());
        report.functions -= 1;
        report.ambiguous_bus = true;
        assert!(report.requester_groups(&[]).is_none());
    }
}
