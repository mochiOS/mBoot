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

impl QuarantineReport {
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

        // Enumeration visits a slot's functions consecutively. Keep the
        // entire subtree behind each bridge together until ACS is verified.
        for (index, function) in functions.iter().enumerate() {
            let bus = usize::from(function.requester >> 8);
            if index != 0 && functions[index - 1].requester >> 3 == function.requester >> 3 {
                groups.join(index - 1, index);
            }
            if bus != 0 {
                let bridge = self.upstream[bus]?;
                let upstream = functions[..index]
                    .iter()
                    .position(|f| f.requester == bridge)?;
                groups.join(upstream, index);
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
