//! VT-d legacy interrupt remapping for a single, directly attached input VM.
//! The interrupt table, invalidation queue and status cell are private to
//! mBoot. The guest never supplies the MSI address, vector or destination.

use super::*;

const IQH: u64 = 0x80;
const IQT: u64 = 0x88;
const IQA: u64 = 0x90;
const IRTA: u64 = 0xb8;
const SET_IRTA: u32 = 1 << 24;
const COMPATIBLE: u32 = 1 << 23;
const TRANSLATING: u32 = INTEL_TRANSLATION_ENABLE | INTEL_QUEUED_INVALIDATION_ENABLE;
const ACTIVE: u32 = TRANSLATING | INTEL_INTERRUPT_REMAP_ENABLE;
const PAGE: u64 = 4096;
const IRQ_ENTRIES: usize = 256;
const TABLE_SIZE: u64 = 7; // 2^(7+1) 16-byte entries, xAPIC mode
const QUEUE_MASK: u64 = PAGE - 16;
const WAIT: u64 = 5 | (1 << 5) | (1 << 6) | (1 << 32); // status write, fence, data=1
const GLOBAL_IEC: u64 = 4;
const GLOBAL_CONTEXT: u64 = 1 | (1 << 4);
const GLOBAL_IOTLB: u64 = 2 | (1 << 4) | (1 << 6) | (1 << 7);

fn valid_pages(pages: u64) -> bool {
    pages != 0 && pages & (PAGE - 1) == 0 && pages <= (1 << 52) - 3 * PAGE
}

unsafe fn idle_tail(unit: &IommuUnit, pages: u64) -> Result<u64, Error> {
    let base = unit.register_base;
    let tail = unsafe { mmio_read_u64(base, IQT) };
    if !valid_pages(pages)
        || tail & !QUEUE_MASK != 0
        || unsafe { mmio_read_u64(base, IQH) } != tail
        || unsafe { mmio_read_u64(base, IQA) } != pages + PAGE
        || unsafe { mmio_read_u32(base, INTEL_GLOBAL_STATUS) } & TRANSLATING != TRANSLATING
    {
        return Err(Error::InvalidResources);
    }
    unsafe { ensure_intel_no_faults(unit)? };
    Ok(tail)
}

// The queue has one producer and is empty between batches. Each batch ends
// with a completion write. A head advance alone is not proof of completion.
unsafe fn submit(unit: &IommuUnit, pages: u64, commands: &[u64]) -> Result<(), Error> {
    if commands.is_empty() || commands.len() >= 255 {
        return Err(Error::InvalidResources);
    }
    let mut tail = unsafe { idle_tail(unit, pages)? };
    let status = pages + 2 * PAGE;
    unsafe { write_volatile(status as *mut u32, 0) };
    for (low, high) in commands
        .iter()
        .map(|&cmd| (cmd, 0))
        .chain(core::iter::once((WAIT, status)))
    {
        let address = (pages + PAGE + tail) as *mut u64;
        unsafe {
            write_volatile(address, low);
            write_volatile(address.add(1), high);
        }
        tail = (tail + 16) & QUEUE_MASK;
    }
    unsafe {
        dma_table_fence();
        mmio_write_u64(unit.register_base, IQT, tail);
    }
    for _ in 0..REGISTER_WAIT_LIMIT {
        unsafe { ensure_intel_no_faults(unit)? };
        if unsafe { read_volatile(status as *const u32) } == 1
            && unsafe { mmio_read_u64(unit.register_base, IQH) } == tail
        {
            unsafe { dma_table_fence() };
            return if unsafe { idle_tail(unit, pages)? } == tail {
                Ok(())
            } else {
                Err(Error::RegisterWriteFailed)
            };
        }
        spin_loop();
    }
    Err(Error::CommandTimeout)
}

// VT-d requires all invalidations to use the queue as long as QIES is set.
pub(super) unsafe fn invalidate(unit: &IommuUnit, pages: u64) -> Result<(), Error> {
    unsafe { submit(unit, pages, &[GLOBAL_CONTEXT, GLOBAL_IOTLB]) }
}

unsafe fn enabled(unit: &IommuUnit, pages: u64) -> bool {
    let base = unit.register_base;
    unsafe {
        idle_tail(unit, pages).is_ok()
            && mmio_read_u32(base, INTEL_GLOBAL_STATUS) & (ACTIVE | COMPATIBLE) == ACTIVE
            && mmio_read_u64(base, IRTA) == pages | TABLE_SIZE
    }
}

unsafe fn enable(unit: &IommuUnit, pages: u64) -> Result<(), Error> {
    let base = unit.register_base;
    // Both QI and IR must start disabled. Never adopt a firmware queue.
    let ext = unsafe { mmio_read_u64(base, INTEL_EXTENDED_CAPABILITY) };
    if ext & 0xb != 0xb // coherent table walks, queued invalidation, interrupt remapping
        || unsafe { mmio_read_u32(base, INTEL_GLOBAL_STATUS) } & ACTIVE != INTEL_TRANSLATION_ENABLE
        || unsafe { mmio_read_u64(base, IQH) } != 0
    {
        return Err(Error::UnsupportedHardware);
    }
    unsafe {
        ensure_intel_no_faults(unit)?;
        core::ptr::write_bytes(pages as *mut u8, 0, (3 * PAGE) as usize);
        dma_table_fence();
        mmio_write_u64(base, IQT, 0);
        mmio_write_u64(base, IQA, pages + PAGE);
        mmio_write_u32(base, INTEL_GLOBAL_COMMAND, TRANSLATING);
        wait_intel_status(base, INTEL_QUEUED_INVALIDATION_ENABLE, true)?;
        idle_tail(unit, pages)?;
        mmio_write_u64(base, IRTA, pages | TABLE_SIZE);
        mmio_write_u32(base, INTEL_GLOBAL_COMMAND, TRANSLATING | SET_IRTA);
        wait_intel_status(base, SET_IRTA, true)?;
        submit(unit, pages, &[GLOBAL_IEC])?;
        mmio_write_u32(base, INTEL_GLOBAL_COMMAND, ACTIVE);
        wait_intel_status(base, INTEL_INTERRUPT_REMAP_ENABLE, true)?;
        wait_intel_status(base, COMPATIBLE, false)?;
        if !enabled(unit, pages) {
            return Err(Error::RegisterWriteFailed);
        }
    }
    Ok(())
}

// Each MSI-X entry has a distinct handle. Fixed physical delivery with exact
// Source ID validation (SVT=01, SQ=00), fault processing enabled, no posting.
fn irte(requester: u16, entry: u32) -> [u64; 2] {
    if entry == 0 {
        return [0, 0];
    }
    [
        1 | (u64::from(entry & 255) << 16) | (u64::from(entry >> 8) << 40),
        u64::from(requester) | (1 << 18),
    ]
}

unsafe fn table_matches(table: &InterruptTable) -> bool {
    (0..IRQ_ENTRIES).all(|i| {
        let p = (table.address as *const u64).wrapping_add(2 * i);
        let expected = irte(table.requester, table.entries.get(i).copied().unwrap_or(0));
        unsafe { read_volatile(p) == expected[0] && read_volatile(p.add(1)) == expected[1] }
    })
}

const UNIT_BYTES: u64 = 3 * PAGE;

fn unit_pages(first: u64, index: usize) -> Option<u64> {
    if index >= MAX_IOMMU_UNITS || !valid_pages(first) {
        return None;
    }
    let pages = first + index as u64 * UNIT_BYTES;
    valid_pages(pages).then_some(pages)
}

unsafe fn empty_root(runtime: &UnitRuntime) -> bool {
    runtime.next_domain_page == 1
        && runtime.domains.iter().all(|d| d.domain_id == 0)
        && unsafe { review::page_matches(runtime.resources.remapping_table, None) }
}

impl DmaRemapper {
    /// Install one deny-all IR table and one queue per DRHD before any claim.
    ///
    /// # Safety
    /// All devices must be quiescent and all guests stopped. The caller
    /// supplies three contiguous, private, identity-mapped pages per DRHD
    /// in one allocation. Never reclaim them, including on partial failure.
    pub unsafe fn prepare_intel_interrupts(&mut self, pages: u64) -> Result<(), Error> {
        self.check_revocation()?;
        if self.topology.kind != IommuKind::IntelVtd
            || self.topology.unit_count == 0
            || self
                .topology
                .live_requester
                .and_then(|id| self.topology.intel_unit(id))
                .is_none()
            || !self.topology.aliases_complete
            || self.interrupt_tables[0].address != 0
        {
            return Err(Error::InvalidResources);
        }
        let end = unit_pages(pages, self.topology.unit_count - 1).ok_or(Error::InvalidResources)?
            + UNIT_BYTES;
        if self.topology.intersects_private(pages, end - 1)
            || self.topology.overlaps_reservation(pages, end - pages)
        {
            return Err(Error::InvalidResources);
        }

        // Validate the entire allocation against every translation arena
        // before installing the first queue. Reserved ranges are exclusions,
        // never firmware identity mappings in a protected live system.
        for (index, unit) in self.topology.units().iter().enumerate() {
            let runtime = &self.units[index];
            let root = runtime.resources.remapping_table;
            let own = unit_pages(pages, index).ok_or(Error::InvalidResources)?;
            let limits =
                unsafe { read_intel_capabilities(unit, self.topology.intel_host_address_width)? };
            if unit.segment != 0
                || !runtime.enabled
                || runtime.intel_irq_pages != 0
                || !limits.accepts_host_range(own, UNIT_BYTES)
                || root == 0
                || (pages < root + INTEL_TABLE_PAGES as u64 * PAGE && root < end)
                || unsafe { mmio_read_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS) } != root
                || !unsafe { empty_root(runtime) }
            {
                return Err(Error::InvalidResources);
            }
        }
        for (index, unit) in self.topology.units().iter().enumerate() {
            let runtime = &mut self.units[index];
            let own = unit_pages(pages, index).ok_or(Error::InvalidResources)?;
            runtime.confirm_revocation(unsafe { enable(unit, own) })?;
            runtime.intel_irq_pages = own;
        }
        Ok(())
    }

    /// # Safety
    /// Hold exclusive ownership of the stopped controller and its VT-d
    /// unit until publication and completion of IEC invalidation.
    pub(crate) unsafe fn route_intel_interrupts(
        &mut self,
        slot: usize,
        requester: u16,
        domain: u32,
        destination: u8,
        vectors: &[u8],
    ) -> Result<(), Error> {
        self.check_revocation()?;
        let allowed = crate::pci::DEVICE_VECTOR_FIRST..=crate::pci::DEVICE_VECTOR_LAST;
        if slot != 0
            || self.topology.live_requester != Some(requester)
            || domain == 0
            || domain > u32::from(u16::MAX)
            || destination == u8::MAX
            || !(1..=2).contains(&vectors.len())
            || vectors.iter().any(|v| !allowed.contains(v))
            || (vectors.len() == 2 && vectors[0] == vectors[1])
            || !unsafe { self.intel_interrupts_intact(requester, false) }
            || !unsafe { self.intel_context_matches(requester, domain as u16) }
        {
            return Err(Error::InvalidResources);
        }
        let index = self
            .topology
            .intel_unit(requester)
            .ok_or(Error::DeviceNotCovered)?;
        let runtime = &mut self.units[index];
        let table = &mut self.interrupt_tables[0];
        table.address = runtime.intel_irq_pages;
        table.requester = requester;
        for (i, &vector) in vectors.iter().enumerate() {
            table.entries[i] = (u32::from(destination) << 8) | u32::from(vector);
            let [low, high] = irte(requester, table.entries[i]);
            let entry = (table.address as *mut u64).wrapping_add(2 * i);
            unsafe {
                write_volatile(entry.add(1), high);
                dma_table_fence();
                write_volatile(entry, low);
            }
        }
        let unit = &self.topology.units[index];
        runtime.confirm_revocation(unsafe { submit(unit, table.address, &[GLOBAL_IEC]) })?;
        if !unsafe { self.intel_interrupts_intact(requester, true) } {
            return self.units[index].confirm_revocation(Err(Error::RegisterWriteFailed));
        }
        Ok(())
    }

    pub(super) unsafe fn intel_interrupts_intact(&self, requester: u16, active: bool) -> bool {
        let Some(owner) = self.topology.intel_unit(requester) else {
            return false;
        };
        let table = &self.interrupt_tables[0];
        if !self.protected_intel()
            || self.topology.live_requester != Some(requester)
            || requester == 0
            || self.check_revocation().is_err()
        {
            return false;
        }
        if active {
            if table.requester != requester
                || table.entries[0] == 0
                || table.address != self.units[owner].intel_irq_pages
            {
                return false;
            }
        } else if table.address != 0 || table.requester != 0 || table.entries != [0; 2] {
            return false;
        }
        // A route for the same SID on a second DRHD is never valid. Check
        // every table, including units that never received a USB assignment.
        let first = self.units[owner]
            .intel_irq_pages
            .checked_sub(owner as u64 * UNIT_BYTES);
        self.topology
            .units()
            .iter()
            .enumerate()
            .all(|(index, unit)| {
                let runtime = &self.units[index];
                let pages = runtime.intel_irq_pages;
                if !runtime.enabled
                    || first.and_then(|start| unit_pages(start, index)) != Some(pages)
                    || unsafe { mmio_read_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS) }
                        != runtime.resources.remapping_table
                    || !unsafe { enabled(unit, pages) }
                    || (index != owner && !unsafe { empty_root(runtime) })
                {
                    return false;
                }
                let empty = InterruptTable {
                    address: pages,
                    ..Default::default()
                };
                unsafe {
                    table_matches(if index == owner && active {
                        table
                    } else {
                        &empty
                    })
                }
            })
    }

    // Keep IRE enabled with no valid delivery targets. Never revert to
    // compatibility-format MSI while the live system still owns the device.
    pub(super) unsafe fn revoke_intel_interrupts(&mut self, requester: u16) -> Result<(), Error> {
        let index = self
            .topology
            .intel_unit(requester)
            .ok_or(Error::DeviceNotCovered)?;
        if !self.protected_intel()
            || self.topology.live_requester != Some(requester)
            || requester == 0
        {
            return Err(Error::InvalidResources);
        }
        let table = &mut self.interrupt_tables[0];
        let runtime = &mut self.units[index];
        let pages = runtime.intel_irq_pages;
        // Detach may also follow a claim with no activation.
        if !valid_pages(pages)
            || (table.address != 0 && (table.address != pages || table.requester != requester))
        {
            return Err(Error::InvalidResources);
        }
        let unit = &self.topology.units[index];
        runtime.confirm_revocation(unsafe { withdraw(unit, pages) })?;
        *table = InterruptTable::default();
        if !unsafe { self.intel_interrupts_intact(requester, false) } {
            return self.units[index].confirm_revocation(Err(Error::RegisterWriteFailed));
        }
        Ok(())
    }
}

// Also usable by the terminal containment path after another fault. Clear
// present bits before touching the source fields; never trust stale entries.
pub(super) unsafe fn clear_entries(pages: u64) -> Result<(), Error> {
    if !valid_pages(pages) {
        return Err(Error::InvalidResources);
    }
    let base = pages as *mut u64;
    unsafe {
        for i in 0..IRQ_ENTRIES {
            write_volatile(base.add(2 * i), 0);
        }
        dma_table_fence();
        for i in 0..IRQ_ENTRIES {
            write_volatile(base.add(2 * i + 1), 0);
        }
        dma_table_fence();
    }
    Ok(())
}

pub(super) unsafe fn withdraw(unit: &IommuUnit, pages: u64) -> Result<(), Error> {
    unsafe {
        clear_entries(pages)?;
        submit(unit, pages, &[GLOBAL_IEC])?;
        if !enabled(unit, pages)
            || !table_matches(&InterruptTable {
                address: pages,
                ..Default::default()
            })
        {
            return Err(Error::RegisterWriteFailed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct Page([u64; 512]);

    #[test]
    fn irq_pages_are_disjoint_and_bounded() {
        assert_eq!(unit_pages(PAGE, 1), Some(4 * PAGE));
        assert_eq!(unit_pages(0, 1), None);
        assert_eq!(unit_pages(PAGE + 1, 0), None);
        assert_eq!(unit_pages(PAGE, MAX_IOMMU_UNITS), None);
        let last = (1 << 52) - UNIT_BYTES;
        assert_eq!(unit_pages(last, 0), Some(last));
        assert_eq!(unit_pages(last, 1), None);
    }

    #[test]
    fn check_all_drhds_including_non_owner_during_renewal() {
        let mut regs = [Page([0; 512]), Page([0; 512])];
        let mut roots = [Page([0; 512]), Page([0; 512])];
        let mut memory: [Page; 6] = core::array::from_fn(|_| Page([0; 512]));
        let mut topology = IommuTopology::new(IommuKind::IntelVtd);
        topology.unit_count = 2;
        topology.aliases_complete = true;

        topology.units[0].scope_count = 1;
        topology.units[0].scope_requesters[0] = 0x10;
        topology.units[1].include_all = true;
        assert_eq!(topology.select_intel_input(0xa0), Ok(1));
        let mut remapper = DmaRemapper {
            topology,
            units: [EMPTY_UNIT_RUNTIME; MAX_IOMMU_UNITS],
            interrupt_tables: [InterruptTable::default(); crate::pci::MAX_ASSIGNMENTS],
        };
        let first = memory.as_mut_ptr() as u64;
        for index in 0..2 {
            let base = regs[index].0.as_mut_ptr() as u64;
            remapper.topology.units[index].register_base = base;
            let runtime = &mut remapper.units[index];
            let pages = unit_pages(first, index).unwrap();
            let root = roots[index].0.as_mut_ptr() as u64;
            runtime.resources.remapping_table = root;
            runtime.next_domain_page = 1;
            runtime.enabled = true;
            runtime.intel_irq_pages = pages;
            unsafe {
                mmio_write_u32(base, INTEL_GLOBAL_STATUS, ACTIVE);
                mmio_write_u64(base, INTEL_ROOT_TABLE_ADDRESS, root);
                mmio_write_u64(base, IRTA, pages | TABLE_SIZE);
                mmio_write_u64(base, IQA, pages + PAGE);
            }
        }
        unsafe {
            assert!(remapper.intel_interrupts_intact(0xa0, false));
            assert!(!remapper.intel_interrupts_intact(0x10, false));
            memory[3].0[..2].copy_from_slice(&irte(0xa0, 0x151));
            remapper.interrupt_tables[0] = InterruptTable {
                requester: 0xa0,
                address: first + UNIT_BYTES,
                entries: [0x151, 0],
            };
            assert!(remapper.intel_interrupts_intact(0xa0, true));
            assert!(!remapper.intel_interrupts_intact(0xa0, false));
            write_volatile(&mut memory[0].0[0], 1);
            assert!(!remapper.intel_interrupts_intact(0xa0, true));
            write_volatile(&mut memory[0].0[0], 0);
            write_volatile(&mut roots[0].0[511], 1);
            assert!(!remapper.intel_interrupts_intact(0xa0, true));
            write_volatile(&mut roots[0].0[511], 0);
            let base = regs[0].0.as_mut_ptr() as u64;
            for offset in [INTEL_ROOT_TABLE_ADDRESS, IRTA, IQA] {
                let saved = mmio_read_u64(base, offset);
                mmio_write_u64(base, offset, saved + UNIT_BYTES);
                assert!(!remapper.intel_interrupts_intact(0xa0, true));
                mmio_write_u64(base, offset, saved);
            }
            assert!(remapper.intel_interrupts_intact(0xa0, true));
            mmio_write_u32(base, INTEL_FAULT_STATUS, 1 << 4);
            assert!(!remapper.intel_interrupts_intact(0xa0, true));
        }
    }

    #[test]
    fn intel_interrupt_entries_require_exact_source_and_destination() {
        let mut page = Page([0; 512]);
        let table = InterruptTable {
            address: page.0.as_mut_ptr() as u64,
            requester: 0xa0,
            entries: [0x0251, 0x0252],
        };
        let first = irte(table.requester, table.entries[0]);
        assert_eq!(first, [0x0200_0051_0001, 0x400a0]);
        page.0[..2].copy_from_slice(&first);
        page.0[2..4].copy_from_slice(&irte(table.requester, table.entries[1]));
        assert!(unsafe { table_matches(&table) });
        for (index, mask) in [(0, 1 << 16), (0, 1 << 40), (1, 1), (1, 1 << 18), (511, 1)] {
            page.0[index] ^= mask;
            assert!(!unsafe { table_matches(&table) });
            page.0[index] ^= mask;
        }
    }

    #[test]
    fn intel_interrupt_renewal_requires_active_isolation_and_idle_queue() {
        let mut mmio = Page([0; 512]);
        let base = mmio.0.as_mut_ptr() as u64;
        let unit = IommuUnit {
            register_base: base,
            ..EMPTY_UNIT
        };
        let pages = 0x10000;
        unsafe {
            mmio_write_u32(base, INTEL_GLOBAL_STATUS, ACTIVE);
            mmio_write_u64(base, IRTA, pages | TABLE_SIZE);
            mmio_write_u64(base, IQA, pages + PAGE);
            assert!(enabled(&unit, pages));
            for bit in [
                COMPATIBLE,
                INTEL_TRANSLATION_ENABLE,
                INTEL_INTERRUPT_REMAP_ENABLE,
                INTEL_QUEUED_INVALIDATION_ENABLE,
            ] {
                mmio_write_u32(base, INTEL_GLOBAL_STATUS, ACTIVE ^ bit);
                assert!(!enabled(&unit, pages));
            }
            mmio_write_u32(base, INTEL_GLOBAL_STATUS, ACTIVE);
            for (offset, mask) in [(IQT, 16), (IQH, 16), (IRTA, PAGE), (IQA, 1)] {
                let saved = mmio_read_u64(base, offset);
                mmio_write_u64(base, offset, saved ^ mask);
                assert!(!enabled(&unit, pages));
                mmio_write_u64(base, offset, saved);
            }
            mmio_write_u32(base, INTEL_FAULT_STATUS, 1 << 4);
            assert!(!enabled(&unit, pages));
        }
    }
}
