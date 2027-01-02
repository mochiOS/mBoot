//! 起動時の観測専用。BAR のサイズ測定や機器の有効化は行わない。

use super::{CAPABILITY_MSI, CAPABILITY_MSIX, STATUS_CAPABILITIES};
use crate::iommu::{IommuKind, IommuTopology};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Interrupts {
    pub pin: u8,
    pub msi: bool,
    pub msix: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Header {
    pub id: u32,
    pub class: u32,
    pub command: u16,
    pub bars: [u32; 6],
    pub interrupts: Interrupts,
}

impl Header {
    pub fn read(mut read: impl FnMut(u16) -> Option<u32>) -> Result<Self, &'static str> {
        let mut word = |offset| read(offset).ok_or("config-read-failed");
        let id = word(0)?;
        if matches!(id as u16, 0 | 0xffff) {
            return Err("no-vendor");
        }
        if word(0x0c)? >> 16 & 0x7f != 0 {
            return Err("non-endpoint");
        }

        let status = word(4)?;
        let class = word(8)? >> 8;
        let mut bars = [0; 6];
        for (index, bar) in bars.iter_mut().enumerate() {
            *bar = word(0x10 + 4 * index as u16)?;
        }

        let mut interrupts = Interrupts {
            pin: (word(0x3c)? >> 8) as u8,
            ..Default::default()
        };
        if status >> 16 & u32::from(STATUS_CAPABILITIES) != 0 {
            let mut next = word(0x34)? as u8;
            let mut seen = 0u64;
            while next != 0 {
                let bit = 1u64 << (next / 4);
                if next < 0x40 || next & 3 != 0 || seen & bit != 0 {
                    return Err("invalid-capability-list");
                }
                seen |= bit;
                let entry = word(u16::from(next))?;
                interrupts.msi |= entry as u8 == CAPABILITY_MSI;
                interrupts.msix |= entry as u8 == CAPABILITY_MSIX;
                next = (entry >> 8) as u8;
            }
        }
        Ok(Self {
            id,
            class,
            command: status as u16,
            bars,
            interrupts,
        })
    }

    pub fn blocker(&self) -> &'static str {
        if self.bars.iter().all(|bar| *bar == 0) {
            return "no-assigned-bar";
        }
        if !self.interrupts.msi && !self.interrupts.msix {
            return "no-msi-or-msix";
        }
        "bar-size-unverified"
    }
}

pub fn scope(topology: Option<&IommuTopology>, segment: u16, rid: u16) -> &'static str {
    let Some(table) = topology else {
        return "no-iommu-table";
    };
    if !table.covers_requester(segment, rid) {
        return "outside-iommu-scope";
    }
    if table.kind() == IommuKind::IntelVtd {
        return "DMAR-covered";
    }
    // IVRS のセグメント一致だけでは、個別の IVHD 経路は保証できない。
    let Some(aliases) = table.dma_aliases().filter(|_| segment == 0) else {
        return "IVRS-aliases-unknown";
    };
    if aliases
        .iter()
        .any(|a| (a.first..=a.last).contains(&rid) || a.target == rid)
    {
        return "IVRS-shared-requester";
    }
    "IVRS-segment"
}

/// Firmware input paths only rank controllers already admitted by PCI policy.
/// Duplicate interfaces must not give a composite device extra weight.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputPorts {
    pub keyboard: bool,
    pub pointer: bool,
}

impl InputPorts {
    pub fn observe(&mut self, descriptor: &[u8; 9]) {
        if descriptor[0..2] == [9, 4] && descriptor[5..7] == [3, 1] {
            self.keyboard |= descriptor[7] == 1;
            self.pointer |= descriptor[7] == 2;
        }
    }

    pub fn label(self) -> &'static str {
        match (self.keyboard, self.pointer) {
            (true, true) => "Keyboard and mouse",
            (true, false) => "Keyboard",
            (false, true) => "Mouse",
            _ => "No input detected",
        }
    }

    pub fn preferred(ports: &[Self]) -> Option<usize> {
        // Prefer both on one controller. If split, preserve keyboard navigation.
        let rank = |p: &Self| (p.keyboard, p.pointer);
        let best = ports.iter().map(rank).max()?;
        if best == (false, false) { return None; }
        let mut matches = ports.iter().enumerate().filter(|(_, p)| rank(p) == best);
        let (index, _) = matches.next()?;
        matches.next().is_none().then_some(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rank_distinct_input_functions_only() {
        let none = InputPorts::default();
        let mut key = none;
        for _ in 0..2 { key.observe(&[9, 4, 0, 0, 1, 3, 1, 1, 0]); }
        let mut mouse = none;
        mouse.observe(&[9, 4, 0, 0, 1, 3, 1, 2, 0]);
        let mut both = key;
        both.observe(&[9, 4, 1, 0, 1, 3, 1, 2, 0]);
        let mut unrelated = none;
        unrelated.observe(&[9, 4, 0, 0, 1, 8, 1, 1, 0]);
        unrelated.observe(&[8, 4, 0, 0, 1, 3, 1, 1, 0]);
        assert_eq!(unrelated, none);
        assert_eq!(InputPorts::preferred(&[none, unrelated]), None);
        assert_eq!(InputPorts::preferred(&[mouse, key]), Some(1));
        assert_eq!(InputPorts::preferred(&[key, key, mouse]), None);
        assert_eq!(InputPorts::preferred(&[key, both, mouse]), Some(1));
        assert_eq!(InputPorts::preferred(&[both, none, both]), None);
    }

    fn endpoint(offset: u16) -> Option<u32> {
        Some(match offset {
            0 => 0x1234_5678,
            4 => 1 << 20,
            0x10 => 0x8000_0000,
            0x34 => 0x40,
            0x40 => 0x4811,
            0x48 => 5,
            _ => 0,
        })
    }

    #[test]
    fn observation_never_certifies_bar_sizes() {
        let h = Header::read(endpoint).unwrap();
        assert!(h.interrupts.msix && h.interrupts.msi);
        assert_eq!(h.blocker(), "bar-size-unverified");
        assert_eq!(scope(None, 0, 0x38), "no-iommu-table");
    }

    #[test]
    fn malformed_or_unreadable_config_is_rejected() {
        for (offset, value, error) in [
            (0x48, Some(0x4005), "invalid-capability-list"),
            (0x34, Some(0x3c), "invalid-capability-list"),
            (0x10, None, "config-read-failed"),
            (0x0c, Some(1 << 16), "non-endpoint"),
        ] {
            assert_eq!(
                Header::read(|at| if at == offset { value } else { endpoint(at) }),
                Err(error)
            );
        }
    }
}
