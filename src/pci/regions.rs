//! 署名済みの BAR 部分範囲だけを連続するゲストページに配置する。

use super::{ApprovedWindow, MAX_BARS, PciBar, PciDescriptor};
use crate::effect::device_window::{BAR_BYTES, INPUT_PROFILE, Regions};
use crate::effect::isolated::Access;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Mapping {
    pub bars: [PciBar; MAX_BARS],
    pub count: usize,
    pub digest: [u8; 32],
}

impl Mapping {
    pub fn place(&mut self, start: u64, end: u64) -> Option<()> {
        let mut next = start;
        for bar in &mut self.bars[..self.count] {
            bar.guest_address = next;
            next = next.checked_add(bar.length).filter(|&limit| limit <= end)?;
        }
        Some(())
    }
}

impl PciDescriptor {
    pub fn region_digest(&self) -> Option<[u8; 32]> {
        self.mapping.as_ref().map(|mapping| mapping.digest)
    }

    pub(super) fn measure_regions(
        &self, regions: &Regions, access: Access, approved: ApprovedWindow,
    ) -> Option<Mapping> {
        let mut mapping = Mapping::default();
        let mut digest = Sha256::new();
        let mut total = 0u64;
        for row in &regions.rows[..regions.count] {
            let bar = self.measure_region(row, access, approved, &mut digest)?;
            total = total.checked_add(bar.length)?;
            mapping.bars[mapping.count] = bar;
            mapping.count += 1;
        }
        mapping.digest = digest.finalize().into();
        if total != access.mmio_bytes || mapping.digest != regions.digest {
            return None;
        }
        Some(mapping)
    }

    fn measure_region(
        &self, row: &[u8; BAR_BYTES], mut access: Access, approved: ApprovedWindow, digest: &mut Sha256,
    ) -> Option<PciBar> {
        let index = row[0];
        let raw = *self.original_bars.get(usize::from(index))?;
        let width = match raw & 7 {
            0 => 32,
            4 => 64,
            _ => return None,
        };
        // 先読み可能な領域を制御レジスタとして扱わない。マッピングは UC に限定する。
        let purpose = if raw & 8 == 0 { 1 } else { 2 };
        if row[1..4] != [width, 1, purpose] {
            return None;
        }

        access.bar = index;
        access.mmio_offset = u32::from_le_bytes(row[4..8].try_into().ok()?);
        access.mmio_bytes = u64::from(u32::from_le_bytes(row[8..].try_into().ok()?));
        if approved.policy[1] == INPUT_PROFILE && index == 0 {
            self.check_input_window(access, approved.table, approved.pending)?;
        }
        let bar = self.checked_interrupt_bar(access, approved.entries, approved.table, approved.pending, true)?;
        let original = self.bars[..self.bar_count].iter().find(|b| b.index == index)?;
        let offset = u32::try_from(bar.physical_address.checked_sub(original.physical_address)?).ok()?;
        if width == 32 && original.physical_address.checked_add(original.length)? > 1 << 32 {
            return None;
        }

        digest.update([bar.index, width, 1, purpose]);
        digest.update(offset.to_le_bytes());
        digest.update(u32::try_from(bar.length).ok()?.to_le_bytes());
        Some(bar)
    }
}
