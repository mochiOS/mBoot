//! 実行を許可する前に、機器から対象ページへの書き込みを遮断する。

use super::*;

pub(super) unsafe fn exclude_amd_dma_page(
    mapping: DomainMapping,
    iova: u64,
    arena: &mut TableArena,
) -> Result<(), Error> {
    let flags = AMD_PTE_PRESENT | AMD_PTE_READ_WRITE;
    let table_limit = arena.base + arena.next_page as u64 * 4096;
    let mut table = mapping.root;
    for (shift, child_level) in [(39, 3), (30, 2)] {
        let entry = unsafe { read_volatile((table + ((iova >> shift) & 511) * 8) as *const u64) };
        let child = entry & 0x000f_ffff_ffff_f000;
        if child < arena.base || child >= table_limit || entry != child | flags | (child_level << 9)
        {
            return Err(Error::InvalidResources);
        }
        table = child;
    }

    let large_base = iova & !(DMA_LARGE_PAGE - 1);
    let entry_ptr = (table + ((iova >> 21) & 511) * 8) as *mut u64;
    let entry = unsafe { read_volatile(entry_ptr) };
    if entry == 0 {
        return Ok(());
    }

    let level = (entry >> 9) & 7;
    let leaf = if level == 0 {
        if entry != mapping.host_base + large_base | flags {
            return Err(Error::InvalidResources);
        }
        // 大ページの残りは直接 DMA のまま維持する。
        let child = unsafe { arena.allocate()? };
        for page in 0..512 {
            let address = (child + page * 8) as *mut u64;
            let value = mapping.host_base + large_base + page * 4096 | flags;
            unsafe { write_volatile(address, value) };
        }
        unsafe {
            dma_table_fence();
            write_volatile(entry_ptr, child | flags | (1 << 9));
        }
        child
    } else {
        let child = entry & 0x000f_ffff_ffff_f000;
        if level != 1
            || child < arena.base
            || child >= table_limit
            || entry != child | flags | (1 << 9)
        {
            return Err(Error::InvalidResources);
        }
        child
    };
    let page_ptr = (leaf + ((iova >> 12) & 511) * 8) as *mut u64;
    let expected = mapping.host_base + iova | flags;
    let current = unsafe { read_volatile(page_ptr) };
    if current != 0 && current != expected {
        return Err(Error::InvalidResources);
    }
    unsafe { write_volatile(page_ptr, 0) };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::boxed::Box;

    #[repr(align(4096))]
    struct Tables([u8; 16 * 4096]);

    fn mapped_domain() -> (Box<Tables>, TableArena, DomainMapping) {
        let mut tables = Box::new(Tables([0; 16 * 4096]));
        let base = tables.0.as_mut_ptr() as u64;
        let mut arena = TableArena {
            base,
            next_page: 0,
            page_count: 16,
        };
        let root = unsafe { arena.allocate().unwrap() };
        let host_base = 0x4000_0000;
        let size = DMA_LARGE_PAGE * 2;
        unsafe {
            map_domain_memory(
                IommuKind::AmdVi,
                root,
                host_base,
                size,
                &mut arena,
                &CodeRanges::default(),
            )
            .unwrap();
        }
        let mapping = DomainMapping {
            restricted: false,
            end_page: arena.next_page,
            domain_id: 7,
            root,
            host_base,
            size,
        };
        (tables, arena, mapping)
    }

    #[test]
    fn revocation_splits_only_the_requested_large_leaf() {
        let (_tables, mut arena, mapping) = mapped_domain();
        let directory = (arena.base + 2 * 4096) as *const u64;
        let before = arena.next_page;
        unsafe { exclude_amd_dma_page(mapping, 4096, &mut arena).unwrap() };
        assert_eq!(arena.next_page, before + 1);
        let child = unsafe { read_volatile(directory) } & 0x000f_ffff_ffff_f000;
        let flags = AMD_PTE_PRESENT | AMD_PTE_READ_WRITE;
        unsafe {
            assert_eq!(
                read_volatile(child as *const u64),
                mapping.host_base | flags
            );
            assert_eq!(read_volatile((child + 8) as *const u64), 0);
            assert_eq!(
                read_volatile((child + 16) as *const u64),
                mapping.host_base + 8192 | flags
            );
            assert_eq!(
                read_volatile(directory.add(1)),
                mapping.host_base + DMA_LARGE_PAGE | flags
            );
        }
        unsafe { exclude_amd_dma_page(mapping, 8192, &mut arena).unwrap() };
        assert_eq!(arena.next_page, before + 1);
        assert_eq!(unsafe { read_volatile((child + 16) as *const u64) }, 0);
    }

    #[test]
    fn exhausted_arena_leaves_large_mapping_untouched() {
        let (_tables, mut arena, mapping) = mapped_domain();
        arena.page_count = arena.next_page;
        let directory = (arena.base + 2 * 4096) as *const u64;
        let old = unsafe { read_volatile(directory) };
        assert_eq!(
            unsafe { exclude_amd_dma_page(mapping, 0, &mut arena) },
            Err(Error::TableExhausted)
        );
        assert_eq!(unsafe { read_volatile(directory) }, old);
    }

    #[test]
    fn unexpected_mapping_is_never_overwritten() {
        let (_tables, mut arena, mapping) = mapped_domain();
        let directory = (arena.base + 2 * 4096) as *mut u64;
        let old = unsafe { read_volatile(directory) };
        unsafe { write_volatile(directory, old + DMA_LARGE_PAGE) };
        assert_eq!(
            unsafe { exclude_amd_dma_page(mapping, 0, &mut arena) },
            Err(Error::InvalidResources)
        );
        assert_eq!(arena.next_page, mapping.end_page);
        assert_eq!(unsafe { read_volatile(directory) }, old + DMA_LARGE_PAGE);
    }

    #[test]
    fn failed_invalidation_keeps_revocation_error() {
        let (_tables, arena, mapping) = mapped_domain();
        let mut device_table = Box::new(Tables([0; 16 * 4096]));
        let mut registers = Box::new(Tables([0; 16 * 4096]));
        let mut commands = [0_u32; AMD_COMMAND_BUFFER_SIZE / 4];
        let mut completion = 0_u64;
        let mut topology = IommuTopology::new(IommuKind::AmdVi);
        topology
            .push(IommuUnit {
                register_base: registers.0.as_mut_ptr() as u64,
                include_all: true,
                ..EMPTY_UNIT
            })
            .unwrap();
        let mut remapper = DmaRemapper {
            topology,
            units: [EMPTY_UNIT_RUNTIME; MAX_IOMMU_UNITS],
            interrupt_tables: [InterruptTable::default(); crate::pci::MAX_ASSIGNMENTS],
        };
        let runtime = &mut remapper.units[0];
        runtime.enabled = true;
        runtime.resources.remapping_table = device_table.0.as_mut_ptr() as u64;
        runtime.resources.domain_tables = arena.base;
        runtime.resources.domain_table_pages = arena.page_count;
        runtime.resources.command_buffer = commands.as_mut_ptr() as u64;
        runtime.resources.completion = (&mut completion as *mut u64) as u64;
        runtime.next_domain_page = arena.next_page;
        runtime.domains[0] = mapping;
        let dte = (runtime.resources.remapping_table + 32) as *mut u64;
        let expected = amd_dte(mapping.root, mapping.domain_id);
        unsafe {
            for (index, word) in expected.iter().enumerate() {
                write_volatile(dte.add(index), *word);
            }
        }

        let result = unsafe { remapper.exclude_dma_pages(0, 1, 7, &[4096, 8192]) };
        assert_eq!(result, Err(Error::CommandTimeout));
        assert_eq!(remapper.check_revocation(), Err(Error::CommandTimeout));
        assert_eq!(
            unsafe { remapper.exclude_dma_pages(0, 1, 7, &[12288]) },
            Err(Error::CommandTimeout)
        );
        let child =
            unsafe { read_volatile((arena.base + 2 * 4096) as *const u64) } & 0x000f_ffff_ffff_f000;
        assert_eq!(unsafe { read_volatile((child + 8) as *const u64) }, 0);
        assert_eq!(unsafe { read_volatile((child + 16) as *const u64) }, 0);
        assert_ne!(unsafe { read_volatile((child + 24) as *const u64) }, 0);
        assert_eq!(remapper.units[0].command_tail, 64);
    }

    #[repr(align(4096))]
    struct LargeTables([u8; 260 * 4096]);

    #[test]
    fn dynamic_pool_can_split_every_large_leaf() {
        let mut tables = Box::<LargeTables>::new_uninit();
        let mut tables = unsafe {
            tables.as_mut_ptr().write_bytes(0, 1);
            tables.assume_init()
        };
        let base = tables.0.as_mut_ptr() as u64;
        let size = 512 * 1024 * 1024;
        let mut arena = TableArena {
            base,
            next_page: 0,
            page_count: IommuResources::isolated_amd_dynamic_pages(
                0x4000_0000,
                size,
                &CodeRanges::default(),
            ),
        };
        let root = unsafe { arena.allocate().unwrap() };
        unsafe {
            map_domain_memory(
                IommuKind::AmdVi,
                root,
                0x4000_0000,
                size,
                &mut arena,
                &CodeRanges::default(),
            )
            .unwrap();
        }
        let mapping = DomainMapping {
            restricted: false,
            end_page: arena.next_page,
            domain_id: 7,
            root,
            host_base: 0x4000_0000,
            size,
        };
        for index in 0..256 {
            unsafe { exclude_amd_dma_page(mapping, index * DMA_LARGE_PAGE, &mut arena).unwrap() };
        }
        assert_eq!(arena.next_page, arena.page_count - 1);
    }
}
