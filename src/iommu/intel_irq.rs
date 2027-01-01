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

impl DmaRemapper {
    /// Install a deny-all IR table before the first protected PCI claim.
    ///
    /// # Safety
    /// All devices must be quiescent and all guests stopped. The caller
    /// supplies three private contiguous identity-mapped pages, exclusively
    /// owned for the lifetime of this unit. On failure do not reuse them.
    pub unsafe fn prepare_intel_interrupts(&mut self, pages: u64) -> Result<(), Error> {
        self.check_revocation()?;
        if self.topology.kind != IommuKind::IntelVtd
            || self.topology.unit_count != 1
            || !self.topology.aliases_complete
            || !self.topology.reserved_mappings().is_empty()
            || !self.units[0].enabled
            || self.interrupt_tables[0].address != 0
            || self.topology.units[0].segment != 0
            || !valid_pages(pages)
        {
            return Err(Error::InvalidResources);
        }
        let unit = &self.topology.units[0];
        let runtime = &mut self.units[0];
        let root = runtime.resources.remapping_table;
        let limits =
            unsafe { read_intel_capabilities(unit, self.topology.intel_host_address_width)? };
        if !limits.accepts_host_range(pages, 3 * PAGE)
            || (pages < root + INTEL_TABLE_PAGES as u64 * PAGE && root < pages + 3 * PAGE)
            || runtime.domains.iter().any(|d| d.domain_id != 0)
            || unsafe { mmio_read_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS) } != root
        {
            return Err(Error::InvalidResources);
        }
        runtime.confirm_revocation(unsafe { enable(unit, pages) })?;
        runtime.intel_irq_pages = pages;
        self.interrupt_tables[0].address = pages;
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
        let runtime = &mut self.units[0];
        let table = &mut self.interrupt_tables[0];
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
        let unit = &self.topology.units[0];
        runtime.confirm_revocation(unsafe { submit(unit, table.address, &[GLOBAL_IEC]) })?;
        if !unsafe { self.intel_interrupts_intact(requester, true) } {
            return self.units[0].confirm_revocation(Err(Error::RegisterWriteFailed));
        }
        Ok(())
    }

    pub(super) unsafe fn intel_interrupts_intact(&self, requester: u16, active: bool) -> bool {
        let table = &self.interrupt_tables[0];
        if self.topology.kind != IommuKind::IntelVtd
            || self.topology.unit_count != 1
            || !self.units[0].enabled
            || requester == 0
            || !self.unit_handles(0, 0, requester)
            || !valid_pages(table.address)
            || table.address != self.units[0].intel_irq_pages
            || self.check_revocation().is_err()
        {
            return false;
        }
        if active {
            if table.requester != requester || table.entries[0] == 0 {
                return false;
            }
        } else if table.requester != 0 || table.entries != [0; 2] {
            return false;
        }
        unsafe { enabled(&self.topology.units[0], table.address) && table_matches(table) }
    }

    // Keep IRE enabled with no valid delivery targets. Never revert to
    // compatibility-format MSI while the live system still owns the device.
    pub(super) unsafe fn revoke_intel_interrupts(&mut self, requester: u16) -> Result<(), Error> {
        if self.topology.kind != IommuKind::IntelVtd
            || self.topology.unit_count != 1
            || requester == 0
            || !self.unit_handles(0, 0, requester)
        {
            return Err(Error::InvalidResources);
        }
        let table = &mut self.interrupt_tables[0];
        let runtime = &mut self.units[0];
        if !valid_pages(table.address)
            || table.address != runtime.intel_irq_pages
            || (table.requester != 0 && table.requester != requester)
        {
            return Err(Error::InvalidResources);
        }
        let unit = &self.topology.units[0];
        let result = unsafe { withdraw(unit, table.address) };
        runtime.confirm_revocation(result)?;
        table.requester = 0;
        table.entries = [0; 2];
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
