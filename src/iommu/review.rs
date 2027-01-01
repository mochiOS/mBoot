//! 機器の再認可時に、起動時の割り当てと現在の DMA・割り込み設定を照合する。

use super::*;
use crate::effect::isolated::{Assignment, Phase};
use crate::memory::NestedPageTable;

impl DmaRemapper {
    /// # Safety
    /// 全 VM を停止し、初期化時のレジスタと変換表を排他的に保持すること。
    pub unsafe fn window_intact(
        &self, assignment: Assignment, memory: &NestedPageTable, code: &CodeRanges,
    ) -> bool {
        let requester = assignment.requester();
        let index = match self.topology.kind {
            IommuKind::IntelVtd if self.topology.live_requester == Some(requester) => {
                let Some(i) = self.topology.intel_unit(requester) else { return false; };
                i
            }
            IommuKind::AmdVi if self.topology.unit_count == 1 => 0,
            _ => return false,
        };
        if !self.unit_handles(index, 0, requester) || self.check_revocation().is_err()
        {
            return false;
        }

        let unit = &self.topology.units[index];
        let runtime = &self.units[index];
        if self.topology.kind == IommuKind::IntelVtd {
            if !self.protected_intel() || requester > 255
                || unsafe { mmio_read_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS) }
                    != runtime.resources.remapping_table
                || unsafe { ensure_intel_no_faults(unit) }.is_err()
                || !unsafe { self.intel_interrupts_intact(requester, assignment.phase() == Phase::Active) }
            {
                return false;
            }
            if assignment.phase() == Phase::Reserved {
                return runtime.next_domain_page == 1 && unsafe {
                    page_matches(runtime.resources.remapping_table, None)
                };
            }
            let Ok(owner) = u16::try_from(assignment.owner()) else { return false; };
            if !matches!(assignment.phase(), Phase::Claimed | Phase::Active)
                || !unsafe { self.intel_context_matches(requester, owner) } {
                return false;
            }
            let layout = DmaLayout {
                kind: IommuKind::IntelVtd, host_base: memory.guest_base(),
                size: memory.guest_memory_size(), code,
            };
            let mapping = &runtime.domains[0];
            let arena = TableArena {
                base: runtime.resources.remapping_table,
                page_count: INTEL_TABLE_PAGES, next_page: mapping.end_page,
            };
            return mapping.size == layout.size && mapping.host_base == layout.host_base
                && unsafe { layout.verify(mapping.root, &arena) }.is_ok();
        }
        if !unsafe { events::clean(unit, runtime.resources) } {
            return false;
        }

        let layout = DmaLayout {
            kind: IommuKind::AmdVi,
            host_base: memory.guest_base(),
            size: memory.guest_memory_size(),
            code,
        };
        unsafe { self.check_attachment(assignment.owner(), requester, assignment.phase(), layout) }
    }

    // A single live guest gets the first translation tree and one context
    // page immediately after it. Never dereference a device-supplied pointer.
    pub(super) unsafe fn intel_context_matches(&self, requester: u16, domain: u16) -> bool {
        let Some(index) = self.topology.intel_unit(requester) else { return false; };
        let runtime = &self.units[index];
        let mapping = &runtime.domains[0];
        let base = runtime.resources.remapping_table;
        if requester > 255 || domain == 0 || mapping.domain_id != domain || !mapping.restricted
            || mapping.root != base + 4096 || mapping.end_page < 2
            || mapping.end_page >= INTEL_TABLE_PAGES || runtime.next_domain_page != mapping.end_page + 1 {
            return false;
        }
        let context = base + mapping.end_page as u64 * 4096;
        unsafe {
            page_matches(base, Some((0, context | 1, 0)))
                && page_matches(context, Some((requester, mapping.root | 1, (u64::from(domain) << 8) | 2)))
        }
    }

    unsafe fn check_attachment(
        &self, owner: u32, requester: u16, phase: Phase, layout: DmaLayout<'_>,
    ) -> bool {
        let runtime = &self.units[0];
        let address = runtime.resources.remapping_table + u64::from(requester) * 32;
        let dte = core::array::from_fn::<_, 4, _>(|i| unsafe {
            read_volatile((address as *const u64).add(i))
        });
        if phase == Phase::Reserved {
            return dte == [0; 4];
        }

        let Some(mapping) = runtime.domains.iter().find(|row| u32::from(row.domain_id) == owner)
        else { return false; };
        if !mapping.restricted || mapping.host_base != layout.host_base || mapping.size != layout.size
            || mapping.end_page > runtime.next_domain_page || mapping.root == 0
        {
            return false;
        }

        let mut expected = amd_dte(mapping.root, mapping.domain_id);
        match phase {
            Phase::Claimed => {}
            Phase::Active => {
                let Some(route) = self.interrupt_tables.iter().find(|row| row.requester == requester)
                else { return false; };
                if !unsafe { route.intact() } {
                    return false;
                }
                expected[2] = route.address | AMD_INTERRUPT_VALID | AMD_INTERRUPT_TABLE_LENGTH | AMD_INTERRUPT_REMAP;
            }
            _ => return false,
        }

        // 後から確保した他の VM の表や割り込み表は検査範囲に含めない。
        let arena = TableArena {
            base: runtime.resources.domain_tables,
            page_count: runtime.resources.domain_table_pages,
            next_page: mapping.end_page,
        };
        dte == expected && unsafe { layout.verify(mapping.root, &arena) }.is_ok()
    }
}

pub(super) unsafe fn page_matches(base: u64, allowed: Option<(u16, u64, u64)>) -> bool {
    (0..256u16).all(|index| {
        let p = (base + u64::from(index) * 16) as *const u64;
        let expected = allowed.filter(|a| a.0 == index).map_or((0, 0), |a| (a.1, a.2));
        unsafe { (read_volatile(p), read_volatile(p.add(1))) == expected }
    })
}

impl InterruptTable {
    unsafe fn intact(&self) -> bool {
        if self.address == 0 || self.entries[0] == 0 {
            return false;
        }
        // 機器側のポインタは使わず、mBoot が割り当てた表の未使用部分まで確認する。
        (0..512).all(|i| {
            let entry = unsafe { read_volatile((self.address as *const u32).add(i)) };
            entry == self.entries.get(i).copied().unwrap_or(0)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect::isolated::DRIVER;
    use crate::manifest::ISOLATED_DMA_BYTES;
    use crate::pci::PciFunction;

    #[repr(align(4096))]
    struct Page([u64; 512]);

    fn reserved(requester: u16) -> Assignment {
        let mut assignment = Assignment::new(DRIVER, requester).unwrap();
        let function = PciFunction {
            requester, vendor: 0x1b36, device: 0x10, class: 1, subclass: 8,
            ..PciFunction::default()
        };
        assignment.offer(&[function], ISOLATED_DMA_BYTES).unwrap();
        assert!(assignment.advance(Phase::Reserved));
        assignment
    }

    #[test]
    fn renewal_checks_live_registers_dma_exclusions_and_interrupt_routes() {
        #[repr(align(4096))]
        struct Registers([u64; 0x2028 / 8]);
        let mut mmio = Registers([0; 0x2028 / 8]);
        let registers = &mut mmio.0;
        let mut queues = [const { Page([0; 512]) }; 4];
        let mut devices = Page([0; 512]);
        let mut tables = [const { Page([0; 512]) }; 8];
        let mut interrupts = Page([0; 512]);
        let unit = IommuUnit { register_base: registers.as_mut_ptr() as u64, ..EMPTY_UNIT };
        let resources = IommuResources {
            remapping_table: devices.0.as_mut_ptr() as u64,
            domain_tables: tables.as_mut_ptr() as u64,
            domain_table_pages: tables.len(),
            command_buffer: queues.as_mut_ptr() as u64,
            ..EMPTY_RESOURCES
        };
        let mut topology = IommuTopology::new(IommuKind::AmdVi);
        topology.push(unit).unwrap();
        let mut remapper = DmaRemapper {
            topology,
            units: [EMPTY_UNIT_RUNTIME; MAX_IOMMU_UNITS],
            interrupt_tables: [InterruptTable::default(); crate::pci::MAX_ASSIGNMENTS],
        };
        let runtime = &mut remapper.units[0];
        runtime.resources = resources;
        runtime.enabled = true;
        let mut code = CodeRanges::default();
        code.insert(4096, 4096).unwrap();
        let host = 0x4000_0000;
        let root = ensure_domain_mapping(
            IommuKind::AmdVi, runtime, DRIVER as u16, host, ISOLATED_DMA_BYTES, &code,
        ).unwrap();
        runtime.next_domain_page += 1;

        let memory = NestedPageTable::test_new(
            crate::BackendKind::AmdSvm, 0, host, (ISOLATED_DMA_BYTES / 4096) as usize,
        );
        let mut assignment = reserved(0x18);
        let slot = usize::from(assignment.requester()) * 4;
        // 模擬レジスタと変換表は試験中だけ有効。実機への DMA は発行しない。
        unsafe { enable_amd_protection(&unit, resources).unwrap() };
        registers[0x2020 / 8] = 8; // 記録開始を模擬する。
        assert!(!unsafe { remapper.device_fault(true) });
        for word in 0..2 {
            queues[2].0[word] = 1;
            assert!(unsafe { remapper.device_fault(false) });
            assert!(unsafe { remapper.device_fault(true) });
            queues[2].0[word] = 0;
        }
        let intact = |dma: &DmaRemapper, access| unsafe { dma.window_intact(access, &memory, &code) };
        assert!(intact(&remapper, assignment));
        devices.0[slot..slot + 4].copy_from_slice(&amd_dte(root, DRIVER as u16));
        assert!(!intact(&remapper, assignment));
        assert!(assignment.advance(Phase::Claimed));
        assert!(intact(&remapper, assignment));

        for (offset, bit) in [
            (AMD_CONTROL, AMD_IOMMU_ENABLE), (AMD_CONTROL, AMD_COMMAND_BUFFER_ENABLE),
            (AMD_CONTROL, AMD_DEVICE_TABLE_SEGMENT_ENABLE), (AMD_DEVICE_TABLE_BASE, 4096),
            (AMD_COMMAND_BUFFER_BASE, 4096), (AMD_CONTROL, 4), (0x10, 4096),
            (0x2010, 16), (0x2018, 16), (0x2020, 1), (0x2020, 2), (0x2020, 8),
        ] {
            registers[offset as usize / 8] ^= bit;
            assert!(unsafe { remapper.device_fault(true) });
            assert!(!intact(&remapper, assignment));
            registers[offset as usize / 8] ^= bit;
        }
        for i in 0..4 {
            devices.0[slot + i] ^= 1;
            assert!(!intact(&remapper, assignment));
            devices.0[slot + i] ^= 1;
        }

        assert_eq!(tables[3].0[1], 0);
        tables[3].0[1] = (host + 4096) | AMD_PTE_PRESENT | AMD_PTE_READ_WRITE;
        assert!(!intact(&remapper, assignment));
        unsafe { write_volatile(&mut tables[3].0[1], 0) };
        assert!(intact(&remapper, assignment));

        assert!(assignment.advance(Phase::Active));
        assert!(!intact(&remapper, assignment));
        let address = interrupts.0.as_mut_ptr() as u64;
        let entries = unsafe { &mut *(address as *mut [u32; 512]) };
        let control = amd_interrupt_table(entries, address, 3, &[0x50, 0x51]).unwrap();
        unsafe { write_volatile(&mut devices.0[slot + 2], control) };
        remapper.interrupt_tables[0] = InterruptTable {
            address, requester: assignment.requester(), entries: [entries[0], entries[1]],
        };
        assert!(intact(&remapper, assignment));
        for i in [0, 1, 511] {
            entries[i] ^= 1;
            assert!(!intact(&remapper, assignment));
            entries[i] ^= 1;
        }
        remapper.units[0].revocation_error = Some(Error::CommandTimeout);
        assert!(!intact(&remapper, assignment));
    }
}
