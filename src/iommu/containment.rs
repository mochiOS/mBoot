//! 停止を証明できないときの最終処理。変換表を閉じても旧アクセスの停止とは扱わない。

use super::*;

impl DmaRemapper {
    /// 所有者が一致する変換だけを閉じる。戻り値は表の変更数と無効化の応答数。
    ///
    /// # Safety
    /// 全 VM を停止し、IOMMU と変換表を排他する。割り当て表の範囲内で呼ぶ。
    /// 以後は機器もメモリも再利用しない。
    pub unsafe fn contain_before_halt(
        &mut self,
        devices: impl Iterator<Item = (u16, u32)> + Clone,
    ) -> (usize, usize) {
        let mut changed = 0;
        let mut acknowledged = 0;
        for index in 0..self.topology.unit_count {
            if !self.units[index].enabled {
                continue;
            }
            let targets = devices.clone().filter_map(|(id, owner)| {
                let domain = u16::try_from(owner).ok()?;
                (domain != 0 && self.topology.unit_handles_requester(index, 0, id))
                    .then_some((id, domain))
            });
            let unit = &self.topology.units[index];
            let runtime = &mut self.units[index];
            let result = unsafe { contain_unit(self.topology.kind, unit, runtime, targets) };
            changed += result.0;
            acknowledged += result.1;
            runtime.revocation_error.get_or_insert(Error::InvalidResources);
        }
        (changed, acknowledged)
    }
}

// 応答が止まった機器を待つ前に、同じユニットの全対象から許可を外す。
pub(super) unsafe fn contain_unit(
    kind: IommuKind,
    unit: &IommuUnit,
    runtime: &mut UnitRuntime,
    targets: impl Iterator<Item = (u16, u16)>,
) -> (usize, usize) {
    let mut withdrawn = [(0, 0); crate::pci::MAX_ASSIGNMENTS];
    let mut count = 0;
    for (id, domain) in targets {
        if !unsafe { withdraw(kind, runtime.resources.remapping_table, id, domain) } {
            continue;
        }
        if let Some(slot) = withdrawn.get_mut(count) {
            *slot = (id, domain);
        }
        count += 1;
    }
    if kind == IommuKind::IntelVtd && runtime.intel_irq_pages != 0 {
        let pages = runtime.intel_irq_pages;
        if runtime.revocation_error.is_some() {
            let _ = unsafe { intel_irq::clear_entries(pages) };
        } else if let Err(error) = unsafe { intel_irq::withdraw(unit, pages) } {
            runtime.revocation_error = Some(error);
        }
    }
    if count == 0 {
        return (0, 0);
    }
    unsafe { dma_table_fence() };
    if kind == IommuKind::IntelVtd {
        unsafe { flush_intel_table_cache(unit, runtime.resources.remapping_table, runtime.next_domain_page) };
    }
    // 失効処理が既に失敗していた場合は、同じキューに命令を追加しない。
    if runtime.revocation_error.is_some() {
        return (count, 0);
    }
    if kind == IommuKind::IntelVtd {
        let result = unsafe { invalidate_intel_runtime(unit, runtime) };
        return (count, if runtime.confirm_revocation(result).is_ok() { count } else { 0 });
    }

    for (index, &(id, domain)) in withdrawn.iter().take(count).enumerate() {
        let result = unsafe { invalidate_amd_requester(unit, runtime, id, Some(domain)) };
        if runtime.confirm_revocation(result).is_err() {
            return (count, index);
        }
    }
    (count, count.min(withdrawn.len()))
}

// 所有者情報やページ表を保持したまま有効ビットを落とし、AMD の割り込みも遮断する。
unsafe fn withdraw(kind: IommuKind, base: u64, id: u16, domain: u16) -> bool {
    let (entry, shift) = match kind {
        IommuKind::IntelVtd => {
            let root = (base + u64::from(id >> 8) * 16) as *const u64;
            let value = unsafe { read_volatile(root) };
            if value & 1 == 0 || (value & !0xfff) <= base || (value & !0xfff) >= base + INTEL_TABLE_PAGES as u64 * 4096 {
                return false;
            }
            (((value & !0xfff) + u64::from(id & 0xff) * 16) as *mut u64, 8)
        }
        IommuKind::AmdVi => ((base + u64::from(id) * 32) as *mut u64, 0),
    };
    let valid = unsafe { read_volatile(entry) } & 1 != 0;
    let owner = unsafe { read_volatile(entry.add(1)) } >> shift;
    if !valid || owner as u16 != domain {
        return false;
    }

    unsafe { write_volatile(entry, 0) };
    if kind == IommuKind::AmdVi {
        unsafe { write_volatile(entry.add(2), AMD_INTERRUPT_BLOCKED) };
    }
    true
}
