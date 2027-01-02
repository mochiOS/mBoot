use crate::fdt::memory::Region;
use crate::memory::CodeRanges;
use core::slice;
use core::{
    arch::asm,
    hint::spin_loop,
    ptr::{read_volatile, write_bytes, write_volatile},
};

mod assignment;
mod containment;
mod events;
mod intel_irq;
mod review;
mod revoke;

const ACPI_HEADER_SIZE: usize = 36;
const IOMMU_TABLE_HEADER_SIZE: usize = 48;
const MAX_ACPI_TABLE_SIZE: usize = 1024 * 1024;
const MAX_IOMMU_UNITS: usize = 16;
const MAX_UNIT_SCOPES: usize = 8;
pub(crate) const MAX_ALIAS_RANGES: usize = 64;
const MAX_RESERVED_MAPPINGS: usize = 32;
// The same arena holds the root/context tables, the temporary firmware-display
// address space, and Hardware Domain address spaces. The 512 MiB mDriver Domain
// needs 259 pages when an IOMMU cannot use 2 MiB leaves; the remaining pages
// cover firmware ranges and a second mapping without weakening isolation.
const INTEL_TABLE_PAGES: usize = 544;
const AMD_DEVICE_TABLE_PAGES: usize = 512;
const DOMAIN_TABLE_PAGES: usize = 288;
const DMA_LARGE_PAGE: u64 = 2 * 1024 * 1024;
pub const DMA_ALIGNMENT_PAGES: usize = (DMA_LARGE_PAGE / 4096) as usize;
const AMD_COMMAND_BUFFER_PAGES: usize = 2;
const MAX_DOMAIN_MAPPINGS: usize = 8;
const INTEL_VERSION: u64 = 0x00;
const INTEL_CAPABILITY: u64 = 0x08;
const INTEL_EXTENDED_CAPABILITY: u64 = 0x10;
const INTEL_EXTENDED_CAPABILITY_COHERENT: u64 = 1;
const INTEL_GLOBAL_COMMAND: u64 = 0x18;
const INTEL_GLOBAL_STATUS: u64 = 0x1c;
const INTEL_ROOT_TABLE_ADDRESS: u64 = 0x20;
const INTEL_CONTEXT_COMMAND: u64 = 0x28;
const INTEL_FAULT_STATUS: u64 = 0x34;
const INTEL_FAULT_EVENT_CONTROL: u64 = 0x38;
const INTEL_PROTECTED_MEMORY_ENABLE: u64 = 0x64;
const INTEL_TRANSLATION_ENABLE: u32 = 1 << 31;
const INTEL_SET_ROOT_POINTER: u32 = 1 << 30;
const INTEL_WRITE_BUFFER_FLUSH: u32 = 1 << 27;
const INTEL_QUEUED_INVALIDATION_ENABLE: u32 = 1 << 26;
const INTEL_INTERRUPT_REMAP_ENABLE: u32 = 1 << 25;
const INTEL_PROTECTED_MEMORY_ENABLED: u32 = 1 << 31;
const INTEL_PROTECTED_MEMORY_STATUS: u32 = 1;
const INTEL_FAULT_EVENT_MASK: u32 = 1 << 31;
const INTEL_FAULT_STATUS_ERRORS: u32 = 0x7f;
const INTEL_FAULT_RECORD_VALID: u64 = 1 << 63;
const INTEL_CAPABILITY_PROTECTED_MEMORY: u64 = (1 << 5) | (1 << 6);
const INTEL_CAPABILITY_WRITE_BUFFER_FLUSH: u64 = 1 << 4;
const INTEL_INVALIDATE_CONTEXT: u64 = 1 << 63;
const INTEL_CONTEXT_GLOBAL: u64 = 1 << 61;
const INTEL_CONTEXT_ACTUAL_GRANULARITY: u64 = 0b11 << 59;
const INTEL_CONTEXT_ACTUAL_GLOBAL: u64 = 0b01 << 59;
const INTEL_INVALIDATE_IOTLB: u64 = 1 << 63;
const INTEL_IOTLB_GLOBAL: u64 = 1 << 60;
const INTEL_IOTLB_ACTUAL_GRANULARITY: u64 = 0b11 << 57;
const INTEL_IOTLB_ACTUAL_GLOBAL: u64 = 0b01 << 57;
const INTEL_IOTLB_DRAIN_WRITES: u64 = 1 << 49;
const INTEL_IOTLB_DRAIN_READS: u64 = 1 << 48;
const INTEL_CONTEXT_PRESENT: u64 = 1;
const AMD_DEVICE_TABLE_BASE: u64 = 0x00;
const AMD_COMMAND_BUFFER_BASE: u64 = 0x08;
const AMD_CONTROL: u64 = 0x18;
const AMD_COMMAND_BUFFER_HEAD: u64 = 0x2000;
const AMD_COMMAND_BUFFER_TAIL: u64 = 0x2008;
const AMD_IOMMU_ENABLE: u64 = 1;
const AMD_COMMAND_BUFFER_ENABLE: u64 = 1 << 12;
const AMD_DEVICE_TABLE_SEGMENT_ENABLE: u64 = 0b111 << 34;
const AMD_DEVICE_TABLE_SIZE: u64 = AMD_DEVICE_TABLE_PAGES as u64 - 1;
const AMD_COMMAND_BUFFER_SIZE: usize = AMD_COMMAND_BUFFER_PAGES * 4096;
const AMD_COMMAND_BUFFER_ENCODING: u64 = 0x9 << 56;
const AMD_DTE_VALID: u64 = 1;
const AMD_DTE_TRANSLATION_VALID: u64 = 1 << 1;
const AMD_DTE_MODE_4_LEVEL: u64 = 4 << 9;
const AMD_DTE_READ_WRITE: u64 = (1 << 61) | (1 << 62);
const AMD_PTE_PRESENT: u64 = 1;
const AMD_PTE_READ_WRITE: u64 = (1 << 61) | (1 << 62);
const AMD_COMMAND_COMPLETION_WAIT: u32 = 1;
const AMD_COMMAND_INVALIDATE_DTE: u32 = 2;
const AMD_COMMAND_INVALIDATE_PAGES: u32 = 3;
const AMD_COMMAND_INVALIDATE_IRT: u32 = 5;
const AMD_INTERRUPT_VALID: u64 = 1;
const AMD_INTERRUPT_REMAP: u64 = 2 << 60;
const AMD_INTERRUPT_TABLE_LENGTH: u64 = 9 << 1; // 512 legacy entries
const AMD_INTERRUPT_BLOCKED: u64 = if cfg!(feature = "ea-protected") {
    AMD_INTERRUPT_VALID
} else {
    0
};
const AMD_INVALIDATE_ALL_PAGES: u64 = 0x7fff_ffff_ffff_f000 | 3;
const REGISTER_WAIT_LIMIT: usize = 1_000_000;
const INTEL_ENABLE_WAIT_LIMIT: usize = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IntelVtdCapabilities {
    major: u8,
    minor: u8,
    maximum_guest_address_width: u8,
    maximum_host_address_width: u8,
    maximum_domain_id: u16,
    supports_2m_pages: bool,
    coherent_page_walks: bool,
    write_drain: bool,
    read_drain: bool,
}

impl IntelVtdCapabilities {
    fn decode(version: u32, capability: u64, extended: u64, dmar_host_width: u8) -> Result<Self, Error> {
        let major = ((version >> 4) & 0xf) as u8;
        let minor = (version & 0xf) as u8;
        // mBoot currently implements legacy root/context tables and register
        // invalidation. VT-d version 6 and later require queued invalidation for
        // this operation, so they must not silently enter the legacy path.
        if major == 0 || major >= 6 || capability >> 8 & 0x04 == 0 {
            return Err(Error::UnsupportedHardware);
        }
        let maximum_guest_address_width = ((capability >> 16) & 0x3f) as u8 + 1;
        // SAGAW selects the page-table format. MGAW independently limits the
        // addresses software may place in that format; hardware may support a
        // four-level (48-bit adjusted) table while reporting a 39-bit MGAW.
        if !(30..=64).contains(&maximum_guest_address_width)
            || !(1..=64).contains(&dmar_host_width)
        {
            return Err(Error::UnsupportedHardware);
        }
        let domain_encoding = (capability & 0x7) as u8;
        if domain_encoding == 7 {
            return Err(Error::UnsupportedHardware);
        }
        let domain_bits = 4 + domain_encoding * 2;
        let maximum_domain_id = if domain_bits >= 16 {
            u16::MAX
        } else {
            (1_u16 << domain_bits) - 1
        };
        Ok(Self {
            major,
            minor,
            maximum_guest_address_width,
            maximum_host_address_width: dmar_host_width,
            maximum_domain_id,
            supports_2m_pages: capability >> 34 & 1 != 0,
            coherent_page_walks: extended & INTEL_EXTENDED_CAPABILITY_COHERENT != 0,
            write_drain: capability >> 54 & 1 != 0,
            read_drain: capability >> 55 & 1 != 0,
        })
    }

    fn accepts_host_range(self, base: u64, size: u64) -> bool {
        if size == 0 {
            return false;
        }
        let Some(last) = base.checked_add(size.saturating_sub(1)) else {
            return false;
        };
        self.maximum_host_address_width == 64
            || last < (1_u64 << self.maximum_host_address_width)
    }

    fn accepts_guest_range(self, base: u64, size: u64) -> bool {
        if size == 0 {
            return false;
        }
        let Some(last) = base.checked_add(size - 1) else {
            return false;
        };
        self.maximum_guest_address_width == 64
            || last < (1_u64 << self.maximum_guest_address_width)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IommuKind {
    IntelVtd,
    AmdVi,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalRoute {
    Ivhd(u16),
    Drhd(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IommuUnit {
    pub segment: u16,
    pub register_base: u64,
    pub include_all: bool,
    scope_requesters: [u16; MAX_UNIT_SCOPES],
    scope_count: usize,
}

impl IommuUnit {
    pub fn covers_requester(&self, requester: u16) -> bool {
        self.scope_requesters[..self.scope_count].contains(&requester)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReservedMapping {
    pub segment: u16,
    pub requester: u16,
    pub base: u64,
    pub limit: u64,
}

const EMPTY_RESERVED_MAPPING: ReservedMapping = ReservedMapping {
    segment: 0,
    requester: 0,
    base: 0,
    limit: 0,
};

const EMPTY_UNIT: IommuUnit = IommuUnit {
    segment: 0,
    register_base: 0,
    include_all: false,
    scope_requesters: [0; MAX_UNIT_SCOPES],
    scope_count: 0,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DmaAlias {
    pub first: u16,
    pub last: u16,
    pub target: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IommuTopology {
    aliases: [DmaAlias; MAX_ALIAS_RANGES],
    alias_count: usize,
    aliases_complete: bool,
    intel_scope_issue: Option<&'static str>,
    unparsed_reservations: bool,
    amd_unit_id: Option<u16>,
    live_requester: Option<u16>,
    kind: IommuKind,
    intel_host_address_width: u8,
    units: [IommuUnit; MAX_IOMMU_UNITS],
    unit_count: usize,
    reserved_mappings: [ReservedMapping; MAX_RESERVED_MAPPINGS],
    reserved_mapping_count: usize,
    private_ram: [Option<Region>; crate::manifest::MAX_DOMAIN_COUNT],
}

impl IommuTopology {
    const fn new(kind: IommuKind) -> Self {
        Self {
            kind,
            aliases: [DmaAlias { first: 0, last: 0, target: 0 }; MAX_ALIAS_RANGES],
            alias_count: 0,
            live_requester: None,
            intel_scope_issue: None,
            aliases_complete: matches!(kind, IommuKind::AmdVi),
            unparsed_reservations: false,
            amd_unit_id: None,
            intel_host_address_width: 64,
            units: [EMPTY_UNIT; MAX_IOMMU_UNITS],
            unit_count: 0,
            reserved_mappings: [EMPTY_RESERVED_MAPPING; MAX_RESERVED_MAPPINGS],
            reserved_mapping_count: 0,
            private_ram: [None; crate::manifest::MAX_DOMAIN_COUNT],
        }
    }

    /// 機器が参照しない物理 RAM を IOMMU 初期化前に固定する。
    /// 既存の予約と後から作る変換表のいずれにも同じ境界を適用する。
    pub fn exclude_private_ram(&mut self, base: u64, size: u64) -> Result<(), Error> {
        let region = Region::new(base, size).map_err(|_| Error::InvalidResources)?;
        if base == 0 || (base | size) & 0xfff != 0 || self.intersects_private(base, region.end() - 1) {
            return Err(Error::InvalidResources);
        }
        if self.reserved_mappings().iter().any(|entry| {
            entry.base < region.end() && base <= entry.limit
        }) {
            return Err(Error::InvalidResources);
        }

        let slot = self.private_ram.iter_mut().find(|entry| entry.is_none())
            .ok_or(Error::InvalidResources)?;
        *slot = Some(region);
        Ok(())
    }

    // ACPI の予約上限は末尾を含み、Region の終端は含まない。
    fn intersects_private(&self, base: u64, limit: u64) -> bool {
        self.private_ram.iter().flatten().any(|region| {
            base < region.end() && region.start() <= limit
        })
    }

    /// Segment zero only. None means the firmware description is incomplete.
    pub fn dma_aliases(&self) -> Option<&[DmaAlias]> {
        self.aliases_complete.then_some(&self.aliases[..self.alias_count])
    }

    // A direct endpoint scope takes priority over the segment fallback.
    // Never select a unit by its position in the firmware table.
    fn intel_unit(&self, requester: u16) -> Option<usize> {
        if self.kind != IommuKind::IntelVtd { return None; }
        let mut matches = (0..self.unit_count)
            .filter(|&i| self.unit_handles_requester(i, 0, requester));
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    /// 個別の機器を照合する前に、割り当て全体を拒否する理由を返す。
    pub fn physical_rejection(&self) -> Option<&'static str> {
        if self.units().iter().any(|unit| unit.segment != 0) {
            return Some("only PCI segment 0 is supported");
        }
        if self.kind == IommuKind::AmdVi && self.unit_count != 1 {
            return Some("AMD-Vi requires exactly one remapping unit");
        }
        if self.unparsed_reservations {
            return Some("unresolved firmware DMA reservations");
        }
        if !self.aliases_complete {
            return Some(match self.kind {
                IommuKind::AmdVi => "incomplete AMD-Vi requester or alias information",
                IommuKind::IntelVtd => self.intel_scope_issue.unwrap_or("unsupported or ambiguous VT-d scopes"),
            });
        }
        None
    }

    /// 物理機能の担当を照合する。VT-d の番号は今回の起動内でのみ有効。
    pub fn physical_route(&self, requester: u16, ivhd: Option<u16>) -> Result<PhysicalRoute, &'static str> {
        if let Some(reason) = self.physical_rejection() {
            return Err(reason);
        }
        if self.reserved_mappings().iter().any(|r| r.segment == 0 && r.requester == requester) {
            return Err("firmware DMA reservation");
        }
        if self.kind == IommuKind::IntelVtd {
            return self.intel_unit(requester).map(PhysicalRoute::Drhd)
                .ok_or("no unique VT-d unit");
        }

        let unit = ivhd.ok_or("missing or ambiguous IVHD scope")?;
        if ivhd != self.amd_unit_id || unit == u16::MAX || unit == requester {
            return Err("invalid IVHD unit");
        }
        if self.aliases[..self.alias_count].iter().any(|alias| {
            (alias.first..=alias.last).contains(&requester) || requester == alias.target
        }) {
            return Err("DMA alias source or target");
        }
        Ok(PhysicalRoute::Ivhd(unit))
    }

    pub fn physical_scope(&self, requester: u16, ivhd: Option<u16>) -> bool {
        self.physical_route(requester, ivhd).is_ok()
    }

    fn direct_intel_layout(&self) -> bool {
        self.units().iter().filter(|u| u.include_all).count() == 1
            && self.units().iter().all(|u| {
                u.segment == 0 && (u.include_all == (u.scope_count == 0))
                    && u.scope_requesters[..u.scope_count].iter().enumerate().all(|(i, &id)| {
                        id != 0 && !u.scope_requesters[..i].contains(&id)
                            && self.intel_unit(id).is_some()
                    })
            })
            && self.reserved_mappings().iter().all(|r| {
                r.segment == 0 && r.requester != 0 && r.limit >> 52 == 0
                    && self.intel_unit(r.requester).is_some()
            })
    }

    /// Called after signed device selection and PCI quarantine. Keep firmware
    /// reservations as exclusions, never as DMA grants in the live profile.
    pub fn select_intel_input(&mut self, requester: u16) -> Result<usize, Error> {
        if !self.aliases_complete || self.live_requester.is_some()
            || requester == 0 || requester > 255 || requester & 7 != 0
            || self.reserved_mappings().iter().any(|r| r.requester == requester)
        {
            return Err(Error::ReservedDevice);
        }
        let index = self.intel_unit(requester).ok_or(Error::DeviceNotCovered)?;
        self.live_requester = Some(requester);
        Ok(index)
    }

    fn initial_mappings(&self) -> &[ReservedMapping] {
        if self.live_requester.is_some() { &[] } else { self.reserved_mappings() }
    }

    pub fn overlaps_reservation(&self, start: u64, bytes: u64) -> bool {
        bytes != 0 && start.checked_add(bytes).is_none_or(|end| {
            self.reserved_mappings().iter().any(|r| start <= r.limit && r.base < end)
        })
    }

    fn record_alias(&mut self, alias: DmaAlias) {
        if self.aliases[..self.alias_count].contains(&alias) {
            return;
        }
        if let Some(slot) = self.aliases.get_mut(self.alias_count) {
            *slot = alias;
            self.alias_count += 1;
        } else {
            self.aliases_complete = false;
        }
    }

    pub const fn kind(&self) -> IommuKind {
        self.kind
    }

    pub const fn unit_count(&self) -> usize {
        self.unit_count
    }

    pub fn units(&self) -> &[IommuUnit] {
        &self.units[..self.unit_count]
    }

    pub fn reserved_mappings(&self) -> &[ReservedMapping] {
        &self.reserved_mappings[..self.reserved_mapping_count]
    }

    /// Adds one firmware-owned identity range for a specific requester. This is
    /// used for boot resources such as a GOP framebuffer that are discovered
    /// outside DMAR but must remain reachable during a controlled handoff.
    pub fn reserve_identity_range(
        &mut self,
        segment: u16,
        requester: u16,
        base: u64,
        limit: u64,
    ) -> Result<(), Error> {
        if self.kind != IommuKind::IntelVtd
            || requester == 0
            || base & 0xfff != 0
            || limit & 0xfff != 0xfff
            || limit < base
            || limit >> 52 != 0
            || !self.covers_requester(segment, requester)
        {
            return Err(Error::InvalidResources);
        }
        if self.reserved_mappings().iter().any(|mapping| {
            mapping.segment == segment
                && mapping.requester == requester
                && mapping.base <= base
                && mapping.limit >= limit
        }) {
            return Ok(());
        }
        self.push_reserved_mapping(ReservedMapping {
            segment,
            requester,
            base,
            limit,
        })
    }

    /// Returns whether one remapping unit is authoritative for a requester.
    /// Explicit VT-d scopes take precedence over an include-all unit.
    fn unit_handles_requester(&self, index: usize, segment: u16, requester: u16) -> bool {
        let unit = self.units[index];
        if unit.segment != segment {
            return false;
        }
        if self.kind == IommuKind::AmdVi {
            return true;
        }
        let has_explicit = self.units().iter().any(|candidate| {
            candidate.segment == segment && candidate.covers_requester(requester)
        });
        if has_explicit {
            unit.covers_requester(requester)
        } else {
            unit.include_all
        }
    }

    pub fn covers_requester(&self, segment: u16, requester: u16) -> bool {
        (0..self.unit_count)
            .any(|index| self.unit_handles_requester(index, segment, requester))
    }

    fn push(&mut self, unit: IommuUnit) -> Result<(), Error> {
        if self.units[..self.unit_count]
            .iter()
            .any(|known| known.segment == unit.segment && known.register_base == unit.register_base)
        {
            return Ok(());
        }
        if self.unit_count == self.units.len() {
            return Err(Error::TooManyUnits);
        }
        if unit.register_base == 0 || unit.register_base & 0xfff != 0 {
            return Err(Error::InvalidTable);
        }
        self.units[self.unit_count] = unit;
        self.unit_count += 1;
        Ok(())
    }
    fn push_reserved_mapping(&mut self, mapping: ReservedMapping) -> Result<(), Error> {
        if self.intersects_private(mapping.base, mapping.limit) {
            return Err(Error::InvalidResources);
        }
        let mut merged = mapping;
        let mut index = 0;
        while index < self.reserved_mapping_count {
            let known = self.reserved_mappings[index];
            let same_requester = known.segment == merged.segment
                && known.requester == merged.requester;
            let touches = known.base <= merged.limit.saturating_add(1)
                && merged.base <= known.limit.saturating_add(1);
            if same_requester && touches {
                merged.base = merged.base.min(known.base);
                merged.limit = merged.limit.max(known.limit);
                let last = self.reserved_mapping_count - 1;
                for position in index..last {
                    self.reserved_mappings[position] = self.reserved_mappings[position + 1];
                }
                self.reserved_mapping_count = last;
                self.reserved_mappings[self.reserved_mapping_count] = EMPTY_RESERVED_MAPPING;
                continue;
            }
            index += 1;
        }
        if self.reserved_mapping_count == self.reserved_mappings.len() {
            return Err(Error::TooManyReservedMappings);
        }
        self.reserved_mappings[self.reserved_mapping_count] = merged;
        self.reserved_mapping_count += 1;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRsdp,
    InvalidTable,
    TooManyUnits,
    TooManyReservedMappings,
    InvalidResources,
    UnsupportedHardware,
    RegisterWriteFailed,
    CommandTimeout,
    DeviceNotCovered,
    ReservedDevice,
    DomainIdUnavailable,
    TableExhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntelTransitionStage {
    Tables,
    Disable,
    WriteBuffer,
    Root,
    Context,
    Iotlb,
    Enable {
        global_status: u32,
        fault_status: u32,
        root_table: u64,
    },
    ProtectedMemory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IommuResources {
    pub remapping_table: u64,
    pub domain_tables: u64,
    pub domain_table_pages: usize,
    pub command_buffer: u64,
    pub completion: u64,
}

impl IommuResources {
    /// One exclusive requester, starting at IOVA zero. Reserve one interrupt
    /// table in addition to the root, level 3 and level 2 translation pages.
    pub fn single_amd_domain_pages(host_base: u64, size: u64) -> usize {
        if size == 0 || size > 1 << 30 {
            return DOMAIN_TABLE_PAGES;
        }

        let small_tables = if host_base.is_multiple_of(DMA_LARGE_PAGE) {
            usize::from(!size.is_multiple_of(DMA_LARGE_PAGE))
        } else {
            size.div_ceil(DMA_LARGE_PAGE) as usize
        };
        4 + small_tables
    }

    /// 大ページ境界にかかる実行区間だけ 4 KiB リーフに分割する。
    pub fn isolated_amd_pages(host: u64, size: u64, code: &CodeRanges) -> usize {
        let mut pages = Self::single_amd_domain_pages(host, size);
        if !host.is_multiple_of(DMA_LARGE_PAGE) || size > 1 << 30 {
            return pages;
        }
        for index in 0..size / DMA_LARGE_PAGE {
            let start = index * DMA_LARGE_PAGE;
            let end = start + DMA_LARGE_PAGE;
            pages += usize::from(code.overlaps(start, end) && !code.covers(start, end));
        }
        pages
    }

    /// 実行中にどの大ページを分割しても足りるだけの変換表を予約する。
    pub fn isolated_amd_dynamic_pages(host: u64, size: u64, code: &CodeRanges) -> usize {
        let initial = Self::isolated_amd_pages(host, size, code);
        if size == 0 || size > 1 << 30 {
            return initial;
        }
        initial.max(4 + size.div_ceil(DMA_LARGE_PAGE) as usize)
    }

    pub const fn required_pages(kind: IommuKind) -> (usize, usize, usize, usize) {
        match kind {
            IommuKind::IntelVtd => (INTEL_TABLE_PAGES, 0, 0, 0),
            IommuKind::AmdVi => (
                AMD_DEVICE_TABLE_PAGES,
                DOMAIN_TABLE_PAGES,
                AMD_COMMAND_BUFFER_PAGES + events::PAGES,
                1,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DomainMapping {
    restricted: bool,
    end_page: usize,
    domain_id: u16,
    root: u64,
    host_base: u64,
    size: u64,
}

const EMPTY_DOMAIN_MAPPING: DomainMapping = DomainMapping {
    restricted: false,
    end_page: 0,
    domain_id: 0,
    root: 0,
    host_base: 0,
    size: 0,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct UnitRuntime {
    intel_irq_pages: u64,
    resources: IommuResources,
    enabled: bool,
    next_domain_page: usize,
    command_tail: usize,
    completion_value: u64,
    revocation_error: Option<Error>,
    domains: [DomainMapping; MAX_DOMAIN_MAPPINGS],
}

impl UnitRuntime {
    // 変換表を消しても、無効化が完了するまで機器のアクセスは否定できない。
    // 完了を確認できなかった場合は再初期化まで失敗を保持する。
    fn confirm_revocation(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        if let Err(error) = result {
            self.revocation_error = Some(error);
        }
        result
    }
}

const EMPTY_RESOURCES: IommuResources = IommuResources {
    remapping_table: 0,
    domain_tables: 0,
    domain_table_pages: 0,
    command_buffer: 0,
    completion: 0,
};

const EMPTY_UNIT_RUNTIME: UnitRuntime = UnitRuntime {
    resources: EMPTY_RESOURCES,
    intel_irq_pages: 0,
    enabled: false,
    next_domain_page: 0,
    command_tail: 0,
    completion_value: 0,
    revocation_error: None,
    domains: [EMPTY_DOMAIN_MAPPING; MAX_DOMAIN_MAPPINGS],
};

#[derive(Clone, Copy, Default)]
struct InterruptTable {
    address: u64,
    requester: u16,
    entries: [u32; 2],
}

pub struct DmaRemapper {
    interrupt_tables: [InterruptTable; crate::pci::MAX_ASSIGNMENTS],
    topology: IommuTopology,
    units: [UnitRuntime; MAX_IOMMU_UNITS],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IntelRegisterSnapshot {
    pub global_status: u32,
    pub fault_status: u32,
    pub root_table: u64,
}

pub const fn deny_all_table_pages(kind: IommuKind) -> usize {
    match kind {
        IommuKind::IntelVtd => INTEL_TABLE_PAGES,
        IommuKind::AmdVi => AMD_DEVICE_TABLE_PAGES,
    }
}

impl DmaRemapper {
    pub(crate) fn protected_intel(&self) -> bool {
        self.topology.kind == IommuKind::IntelVtd && self.topology.aliases_complete
            && self.topology.live_requester.is_some()
            && self.units[..self.topology.unit_count].iter().all(|u| u.enabled && u.intel_irq_pages != 0)
    }

    pub fn check_revocation(&self) -> Result<(), Error> {
        match self.units[..self.topology.unit_count].iter().find_map(|unit| unit.revocation_error) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Firmware identity ranges retained when assigning their requester.
    pub fn reserved_mappings(&self) -> &[ReservedMapping] {
        self.topology.reserved_mappings()
    }

    /// Captures the small VT-d register set needed to diagnose a failed
    /// requester transition. The values are read only and do not acknowledge
    /// or clear faults.
    ///
    /// # Safety
    /// IOMMU MMIO must remain mapped and exclusively owned by mBoot.
    pub unsafe fn intel_register_snapshot(
        &self,
        segment: u16,
        requester: u16,
    ) -> Option<IntelRegisterSnapshot> {
        if self.topology.kind != IommuKind::IntelVtd {
            return None;
        }
        let index = (0..self.topology.unit_count)
            .find(|index| self.unit_handles(*index, segment, requester))?;
        let base = self.topology.units[index].register_base;
        Some(IntelRegisterSnapshot {
            global_status: unsafe { mmio_read_u32(base, INTEL_GLOBAL_STATUS) },
            fault_status: unsafe { mmio_read_u32(base, INTEL_FAULT_STATUS) },
            root_table: unsafe { mmio_read_u64(base, INTEL_ROOT_TABLE_ADDRESS) },
        })
    }

    /// Installs deny-by-default tables and takes ownership of every described
    /// remapping unit except a firmware display unit that was explicitly deferred.
    ///
    /// # Safety
    /// Every resource range must contain the zeroed, contiguous pages reported by
    /// [`IommuResources::required_pages`]. IOMMU MMIO must remain identity-mapped,
    /// and PCI bus mastering must already be disabled.
    pub unsafe fn initialize(
        topology: IommuTopology,
        resources: &[IommuResources],
        deferred_requester: Option<u16>,
    ) -> Result<Self, Error> {
        if resources.len() != topology.unit_count
            || (deferred_requester.is_some() && (topology.private_ram[0].is_some() || topology.live_requester.is_some()))
        {
            return Err(Error::InvalidResources);
        }
        let mut remapper = Self {
            interrupt_tables: [InterruptTable::default(); crate::pci::MAX_ASSIGNMENTS],
            topology,
            units: [EMPTY_UNIT_RUNTIME; MAX_IOMMU_UNITS],
        };
        for (index, (unit, resource)) in topology
            .units()
            .iter()
            .copied()
            .zip(resources.iter().copied())
            .enumerate()
        {
            validate_resources(topology.kind, resource)?;
            let deferred = topology.kind == IommuKind::IntelVtd
                && deferred_requester.is_some_and(|requester| {
                    topology.unit_handles_requester(index, 0, requester)
                });
            if deferred {
                remapper.units[index].resources = resource;
                continue;
            }
            let next_domain_page = match topology.kind {
                IommuKind::IntelVtd => unsafe {
                    enable_intel_protection(
                        &unit,
                        resource.remapping_table,
                        topology.initial_mappings(),
                        topology.intel_host_address_width,
                    )?
                },
                IommuKind::AmdVi => {
                    unsafe { enable_amd_protection(&unit, resource)? };
                    0
                }
            };
            remapper.units[index] = UnitRuntime {
                resources: resource,
                enabled: true,
                next_domain_page,
                ..EMPTY_UNIT_RUNTIME
            };
        }
        Ok(remapper)
    }

    /// Connects one requester to a Domain IOVA space while PCI bus mastering
    /// remains disabled. IOVA zero maps to the first byte of Domain RAM.
    ///
    /// # Safety
    /// Domain RAM must remain exclusively owned at `host_base..host_base+size`,
    /// and this remapper must retain exclusive access to its tables and MMIO.
    pub unsafe fn assign(
        &mut self,
        segment: u16,
        requester: u16,
        domain_id: u32,
        host_base: u64,
        size: u64,
    ) -> Result<(), Error> {
        unsafe { self.assign_excluding(segment, requester, domain_id, host_base, size, &CodeRanges::default()) }
    }

    /// # Safety
    /// assign と同じ所有条件で、ロード済みイメージから確定した除外区間を渡す。
    pub unsafe fn assign_excluding(
        &mut self,
        segment: u16,
        requester: u16,
        domain_id: u32,
        host_base: u64,
        size: u64,
        code: &CodeRanges,
    ) -> Result<(), Error> {
        self.check_revocation()?;
        if !code.fits(size) {
            return Err(Error::InvalidResources);
        }
        if self.topology.kind == IommuKind::IntelVtd && (self.topology.live_requester.is_some() || !code.is_empty()) {
            let index = self.topology.intel_unit(requester).ok_or(Error::DeviceNotCovered)?;
            let runtime = &self.units[index];
            if self.topology.live_requester != Some(requester)
                || self.topology.overlaps_reservation(host_base, size)
                || !self.protected_intel() || code.is_empty() || segment != 0
                || requester > 0xff || requester & 7 != 0
                || runtime.next_domain_page != 1
                || !unsafe { review::page_matches(runtime.resources.remapping_table, None) }
                || !unsafe { self.intel_interrupts_intact(requester, false) }
            {
                return Err(Error::InvalidResources);
            }
        }
        let domain_id = u16::try_from(domain_id)
            .ok()
            .filter(|domain_id| *domain_id != 0)
            .ok_or(Error::DomainIdUnavailable)?;
        if requester == 0
            || host_base == 0
            || host_base & 0xfff != 0
            || size == 0
            || size & 0xfff != 0
            || host_base.checked_add(size).is_none()
            || self.topology.intersects_private(host_base, host_base + (size - 1))
        {
            return Err(Error::InvalidResources);
        }
        let request = assignment::Assignment {
            segment, requester, domain: domain_id, base: host_base, size, code,
        };
        unsafe { self.attach_units(request) }
    }

    /// 実行許可の前に、指定ページ群への DMA をまとめて停止する。
    ///
    /// # Safety
    /// 呼び出し側は機器とドメインを所有すること。バスマスターを停止し、
    /// 保留中の書き込みを排出してから呼ぶ。失敗時は機器を停止したままにする。
    pub unsafe fn exclude_dma_pages(
        &mut self,
        segment: u16,
        requester: u16,
        domain_id: u32,
        pages: &[u64],
    ) -> Result<(), Error> {
        self.check_revocation()?;
        if self.topology.kind != IommuKind::AmdVi || requester == 0 || pages.is_empty()
            || pages.iter().any(|page| page & 0xfff != 0)
            || pages.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::InvalidResources);
        }
        let domain_id = u16::try_from(domain_id).ok().filter(|id| *id != 0)
            .ok_or(Error::DomainIdUnavailable)?;
        let mut matched = false;
        for index in 0..self.topology.unit_count {
            if !self.unit_handles(index, segment, requester) {
                continue;
            }
            matched = true;
            let unit = &self.topology.units[index];
            let runtime = &mut self.units[index];
            let mapping = runtime.domains.iter().find(|mapping| mapping.domain_id == domain_id)
                .copied().ok_or(Error::InvalidResources)?;
            if pages.last().is_none_or(|page| *page >= mapping.size) {
                return Err(Error::InvalidResources);
            }
            let dte = (runtime.resources.remapping_table + u64::from(requester) * 32) as *const u64;
            if unsafe { read_volatile(dte) } != amd_dte(mapping.root, domain_id)[0]
                || unsafe { read_volatile(dte.add(1)) } as u16 != domain_id
            {
                return Err(Error::InvalidResources);
            }
            let mut arena = TableArena {
                base: runtime.resources.domain_tables,
                next_page: runtime.next_domain_page,
                page_count: runtime.resources.domain_table_pages,
            };
            for &page in pages {
                if let Err(error) = unsafe { revoke::exclude_amd_dma_page(mapping, page, &mut arena) } {
                    runtime.revocation_error = Some(error);
                    return Err(error);
                }
            }
            runtime.next_domain_page = arena.next_page;
            unsafe {
                dma_table_fence();
                let result = invalidate_amd_requester(unit, runtime, requester, Some(domain_id));
                runtime.confirm_revocation(result)?;
            }
        }
        if matched { Ok(()) } else { Err(Error::DeviceNotCovered) }
    }

    /// Replaces the firmware VT-d state kept for the boot display with mBoot's
    /// deny-by-default table. The display function must have memory decoding and
    /// bus mastering disabled before this transition.
    ///
    /// # Safety
    /// PCI configuration and IOMMU MMIO must be exclusively owned by mBoot. No
    /// code may access the firmware framebuffer after this call begins.
    pub unsafe fn take_over_deferred_display(
        &mut self,
        segment: u16,
        requester: u16,
        mut progress: impl FnMut(IntelTransitionStage),
    ) -> Result<bool, Error> {
        self.check_revocation()?;
        if self.topology.kind != IommuKind::IntelVtd || requester == 0 {
            return Ok(false);
        }
        let mut matched = false;
        let mut changed = false;
        for index in 0..self.topology.unit_count {
            let unit = self.topology.units[index];
            if !self
                .topology
                .unit_handles_requester(index, segment, requester)
            {
                continue;
            }
            matched = true;
            if self.units[index].enabled {
                continue;
            }
            let resources = self.units[index].resources;
            let status = unsafe { mmio_read_u32(unit.register_base, INTEL_GLOBAL_STATUS) };
            let next_domain_page = if status & INTEL_TRANSLATION_ENABLE != 0 {
                unsafe {
                    replace_intel_protection(
                        &unit,
                        resources.remapping_table,
                        self.topology.reserved_mappings(),
                        Some(requester),
                        self.topology.intel_host_address_width,
                        &mut progress,
                    )?
                }
            } else {
                unsafe {
                    enable_intel_protection_with_progress(
                        &unit,
                        resources.remapping_table,
                        self.topology.reserved_mappings(),
                        Some(requester),
                        self.topology.intel_host_address_width,
                        &mut progress,
                    )?
                }
            };
            self.units[index] = UnitRuntime {
                resources,
                enabled: true,
                next_domain_page,
                ..EMPTY_UNIT_RUNTIME
            };
            changed = true;
        }
        if matched {
            Ok(changed)
        } else {
            Err(Error::DeviceNotCovered)
        }
    }

    /// The assignment slot and physical vectors are selected by mBoot.
    /// A detached slot can reuse its page after the invalidation completes.
    ///
    /// # Safety
    /// The caller must own this slot exclusively, with bus mastering disabled
    /// and the interrupt sources masked until this call succeeds.
    pub(crate) unsafe fn route_amd_interrupts(
        &mut self,
        slot: usize,
        requester: u16,
        domain: u32,
        destination: u8,
        vectors: &[u8],
    ) -> Result<(), Error> {
        self.check_revocation()?;
        if self.topology.kind != IommuKind::AmdVi || self.topology.unit_count != 1 {
            return Err(Error::UnsupportedHardware);
        }
        if !self.unit_handles(0, 0, requester) {
            return Err(Error::DeviceNotCovered);
        }
        let domain = u16::try_from(domain).ok().filter(|id| *id != 0)
            .ok_or(Error::DomainIdUnavailable)?;
        let runtime = &mut self.units[0];
        let dte = (runtime.resources.remapping_table + u64::from(requester) * 32) as *mut u64;
        if unsafe { read_volatile(dte) } & AMD_DTE_VALID == 0
            || unsafe { read_volatile(dte.add(1)) } as u16 != domain
            || unsafe { read_volatile(dte.add(2)) } != AMD_INTERRUPT_VALID
        {
            return Err(Error::InvalidResources);
        }

        let table = self.interrupt_tables.get_mut(slot).ok_or(Error::InvalidResources)?;
        if table.address == 0 {
            let mut arena = TableArena {
                base: runtime.resources.domain_tables,
                next_page: runtime.next_domain_page,
                page_count: runtime.resources.domain_table_pages,
            };
            table.address = unsafe { arena.allocate()? };
            runtime.next_domain_page = arena.next_page;
        }
        // Only detached slots are reused. The device cannot access this
        // host-only page until its interrupt descriptor is published.
        let entries = unsafe { &mut *(table.address as *mut [u32; 512]) };
        let control = amd_interrupt_table(entries, table.address, destination, vectors)?;
        // 転送先の照合には、機器が参照する表と独立した控えを使う。
        table.requester = requester;
        table.entries = [entries[0], entries[1]];
        unsafe {
            dma_table_fence();
            write_volatile(dte.add(2), control);
            dma_table_fence();
            let result = invalidate_amd_requester(&self.topology.units[0], runtime, requester, None);
            runtime.confirm_revocation(result)
        }
    }

    /// Restores a requester to deny-all and invalidates cached translations.
    ///
    /// # Safety
    /// PCI bus mastering must be disabled before this function is called.
    pub unsafe fn detach(
        &mut self,
        segment: u16,
        requester: u16,
        domain_id: u32,
    ) -> Result<(), Error> {
        self.check_revocation()?;
        let domain_id = u16::try_from(domain_id)
            .ok()
            .filter(|domain_id| *domain_id != 0)
            .ok_or(Error::DomainIdUnavailable)?;
        let mut matched = false;
        for index in 0..self.topology.unit_count {
            if !self.unit_handles(index, segment, requester) {
                continue;
            }
            matched = true;
            unsafe { self.detach_unit(index, requester, domain_id)? };
        }
        if matched {
            Ok(())
        } else {
            Err(Error::DeviceNotCovered)
        }
    }

    unsafe fn detach_unit(&mut self, index: usize, requester: u16, domain: u16) -> Result<(), Error> {
        if self.protected_intel() {
            if !unsafe { self.intel_context_matches(requester, domain) } {
                return Err(Error::InvalidResources);
            }
            unsafe { self.revoke_intel_interrupts(requester)? };
        }
        let unit = &self.topology.units[index];
        let runtime = &mut self.units[index];
        match self.topology.kind {
            IommuKind::IntelVtd => unsafe { detach_intel_requester(unit, runtime, requester, domain) },
            IommuKind::AmdVi => unsafe { detach_amd_requester(unit, runtime, requester, domain) },
        }
    }

    fn unit_handles(&self, index: usize, segment: u16, requester: u16) -> bool {
        if !self.units[index].enabled {
            return false;
        }
        self.topology
            .unit_handles_requester(index, segment, requester)
    }
}

unsafe fn map_domain_reserved_identity(
    runtime: &mut UnitRuntime,
    root: u64,
    base: u64,
    limit: u64,
    supports_2m_pages: bool,
) -> Result<(), Error> {
    if base & 0xfff != 0 || limit & 0xfff != 0xfff || limit < base {
        return Err(Error::InvalidResources);
    }
    let end = limit.checked_add(1).ok_or(Error::InvalidResources)?;
    let mut arena = TableArena {
        base: runtime.resources.remapping_table,
        next_page: runtime.next_domain_page,
        page_count: INTEL_TABLE_PAGES,
    };
    unsafe { identity_map_intel(root, base, end, &mut arena, supports_2m_pages)? };
    runtime.next_domain_page = arena.next_page;
    Ok(())
}

fn validate_resources(kind: IommuKind, resources: IommuResources) -> Result<(), Error> {
    let aligned = |address: u64| address != 0 && address & 0xfff == 0;
    if !aligned(resources.remapping_table) {
        return Err(Error::InvalidResources);
    }
    match kind {
        IommuKind::IntelVtd
            if resources.domain_tables == 0
                && resources.domain_table_pages == 0
                && resources.command_buffer == 0
                && resources.completion == 0 =>
        {
            Ok(())
        }
        IommuKind::AmdVi
            if aligned(resources.domain_tables)
                && (1..=DOMAIN_TABLE_PAGES * (crate::manifest::MAX_DOMAIN_COUNT - 2))
                    .contains(&resources.domain_table_pages)
                && aligned(resources.command_buffer)
                && aligned(resources.completion) =>
        {
            Ok(())
        }
        _ => Err(Error::InvalidResources),
    }
}

/// Enables DMA remapping with no valid device mappings.
///
/// # Safety
/// Each table address must name the zeroed, contiguous number of pages returned
/// by [`deny_all_table_pages`]. IOMMU MMIO ranges must remain identity-mapped,
/// PCI bus mastering must be disabled except for requesters covered by a parsed
/// reserved mapping, and no other agent may program the units.
pub unsafe fn enable_deny_all(
    topology: &IommuTopology,
    table_addresses: &[u64],
    deferred_requester: Option<u16>,
) -> Result<(), Error> {
    if table_addresses.len() != topology.unit_count {
        return Err(Error::InvalidResources);
    }
    for (index, (unit, table_address)) in topology
        .units()
        .iter()
        .zip(table_addresses)
        .enumerate()
    {
        if topology.kind == IommuKind::IntelVtd
            && deferred_requester
                .is_some_and(|requester| topology.unit_handles_requester(index, 0, requester))
        {
            continue;
        }
        if unit.segment != 0 || *table_address == 0 || *table_address & 0xfff != 0 {
            return Err(Error::InvalidResources);
        }
        // SAFETY: The public function contract grants exclusive access to the
        // matching remapping unit and its correctly sized zeroed table.
        unsafe {
            match topology.kind {
                IommuKind::IntelVtd => {
                    let _ = enable_intel_protection(
                        unit,
                        *table_address,
                        topology.reserved_mappings(),
                        topology.intel_host_address_width,
                    )?;
                }
                IommuKind::AmdVi => enable_amd_deny_all(unit, *table_address)?,
            }
        }
    }
    Ok(())
}

unsafe fn enable_intel_protection(
    unit: &IommuUnit,
    root_table: u64,
    mappings: &[ReservedMapping],
    dmar_host_width: u8,
) -> Result<usize, Error> {
    unsafe {
        enable_intel_protection_with_progress(
            unit,
            root_table,
            mappings,
            None,
            dmar_host_width,
            &mut |_| {},
        )
    }
}

unsafe fn enable_intel_protection_with_progress(
    unit: &IommuUnit,
    root_table: u64,
    mappings: &[ReservedMapping],
    temporary_identity_requester: Option<u16>,
    dmar_host_width: u8,
    progress: &mut impl FnMut(IntelTransitionStage),
) -> Result<usize, Error> {
    let capabilities = unsafe { read_intel_capabilities(unit, dmar_host_width)? };
    if !capabilities.accepts_host_range(root_table, INTEL_TABLE_PAGES as u64 * 4096) {
        return Err(Error::InvalidResources);
    }
    let capability = unsafe { mmio_read_u64(unit.register_base, INTEL_CAPABILITY) };

    // SAFETY: The caller supplied INTEL_TABLE_PAGES zeroed contiguous pages.
    progress(IntelTransitionStage::Tables);
    let next_page = unsafe {
        build_intel_tables(
            root_table,
            mappings,
            temporary_identity_requester,
            capabilities,
        )?
    };
    unsafe { flush_intel_table_cache(unit, root_table, next_page) };

    // Start from a known state. Requesters without an RMRR are unable to issue
    // new DMA; firmware-reserved requesters are immediately restored below.
    // SAFETY: GCMD is the command register of this exclusively owned unit.
    progress(IntelTransitionStage::Disable);
    unsafe {
        mask_intel_fault_event(unit)?;
        mmio_write_u32(unit.register_base, INTEL_GLOBAL_COMMAND, 0);
    }
    // SAFETY: GSTS is readable while the unit processes the disable command.
    unsafe {
        wait_intel_status(unit.register_base, INTEL_TRANSLATION_ENABLE, false)?;
        wait_intel_status(
            unit.register_base,
            INTEL_QUEUED_INVALIDATION_ENABLE,
            false,
        )?;
        wait_intel_status(
            unit.register_base,
            INTEL_INTERRUPT_REMAP_ENABLE,
            false,
        )?;
        clear_intel_fault_records(unit, capability)?;
        flush_intel_write_buffer(unit, capability, 0, progress)?;
        progress(IntelTransitionStage::Root);
        mmio_write_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS, root_table);
        if mmio_read_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS) & !0xfff != root_table {
            return Err(Error::RegisterWriteFailed);
        }
        dma_table_fence();
        mmio_write_u32(
            unit.register_base,
            INTEL_GLOBAL_COMMAND,
            INTEL_SET_ROOT_POINTER,
        );
        wait_intel_status(unit.register_base, INTEL_SET_ROOT_POINTER, true)?;
        invalidate_intel_caches_with_progress(unit, progress)?;
        progress(IntelTransitionStage::Enable {
            global_status: mmio_read_u32(unit.register_base, INTEL_GLOBAL_STATUS),
            fault_status: mmio_read_u32(unit.register_base, INTEL_FAULT_STATUS),
            root_table: mmio_read_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS),
        });
        mmio_write_u32(
            unit.register_base,
            INTEL_GLOBAL_COMMAND,
            INTEL_TRANSLATION_ENABLE,
        );
        wait_intel_status_with_limit(
            unit.register_base,
            INTEL_TRANSLATION_ENABLE,
            true,
            INTEL_ENABLE_WAIT_LIMIT,
        )?;
        ensure_intel_no_faults(unit)?;
        disable_intel_protected_memory(unit, capability, progress)?;
    }
    Ok(next_page)
}

unsafe fn replace_intel_protection(
    unit: &IommuUnit,
    root_table: u64,
    mappings: &[ReservedMapping],
    temporary_identity_requester: Option<u16>,
    dmar_host_width: u8,
    progress: &mut impl FnMut(IntelTransitionStage),
) -> Result<usize, Error> {
    let capabilities = unsafe { read_intel_capabilities(unit, dmar_host_width)? };
    if !capabilities.accepts_host_range(root_table, INTEL_TABLE_PAGES as u64 * 4096) {
        return Err(Error::InvalidResources);
    }
    let capability = unsafe { mmio_read_u64(unit.register_base, INTEL_CAPABILITY) };

    progress(IntelTransitionStage::Tables);
    let next_page = unsafe {
        build_intel_tables(
            root_table,
            mappings,
            temporary_identity_requester,
            capabilities,
        )?
    };
    unsafe { flush_intel_table_cache(unit, root_table, next_page) };

    // Firmware may leave translation, queued invalidation, and interrupt
    // remapping active on the display unit. Keep translation enabled throughout
    // the handoff, but stop the two optional engines before using register-based
    // invalidation. Non-reserved PCI bus masters are disabled, and the new root
    // reproduces every firmware-reserved requester mapping before the switch.
    progress(IntelTransitionStage::Disable);
    unsafe {
        mask_intel_fault_event(unit)?;
        mmio_write_u32(
            unit.register_base,
            INTEL_GLOBAL_COMMAND,
            INTEL_TRANSLATION_ENABLE,
        );
        wait_intel_status(
            unit.register_base,
            INTEL_QUEUED_INVALIDATION_ENABLE,
            false,
        )?;
        wait_intel_status(
            unit.register_base,
            INTEL_INTERRUPT_REMAP_ENABLE,
            false,
        )?;
        clear_intel_fault_records(unit, capability)?;
        flush_intel_write_buffer(
            unit,
            capability,
            INTEL_TRANSLATION_ENABLE,
            progress,
        )?;

        progress(IntelTransitionStage::Root);
        mmio_write_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS, root_table);
        if mmio_read_u64(unit.register_base, INTEL_ROOT_TABLE_ADDRESS) & !0xfff != root_table {
            return Err(Error::RegisterWriteFailed);
        }
        dma_table_fence();
        mmio_write_u32(
            unit.register_base,
            INTEL_GLOBAL_COMMAND,
            INTEL_TRANSLATION_ENABLE | INTEL_SET_ROOT_POINTER,
        );
        wait_intel_status(unit.register_base, INTEL_SET_ROOT_POINTER, true)?;
        invalidate_intel_caches_with_progress(unit, progress)?;
        ensure_intel_no_faults(unit)?;
        disable_intel_protected_memory(unit, capability, progress)?;
    }
    Ok(next_page)
}

unsafe fn flush_intel_write_buffer(
    unit: &IommuUnit,
    capability: u64,
    active_commands: u32,
    progress: &mut impl FnMut(IntelTransitionStage),
) -> Result<(), Error> {
    if capability & INTEL_CAPABILITY_WRITE_BUFFER_FLUSH == 0 {
        return Ok(());
    }
    progress(IntelTransitionStage::WriteBuffer);
    unsafe {
        mmio_write_u32(
            unit.register_base,
            INTEL_GLOBAL_COMMAND,
            active_commands | INTEL_WRITE_BUFFER_FLUSH,
        );
        wait_intel_status(unit.register_base, INTEL_WRITE_BUFFER_FLUSH, false)
    }
}

unsafe fn disable_intel_protected_memory(
    unit: &IommuUnit,
    capability: u64,
    progress: &mut impl FnMut(IntelTransitionStage),
) -> Result<(), Error> {
    if capability & INTEL_CAPABILITY_PROTECTED_MEMORY == 0 {
        return Ok(());
    }
    progress(IntelTransitionStage::ProtectedMemory);
    let mut value = unsafe { mmio_read_u32(unit.register_base, INTEL_PROTECTED_MEMORY_ENABLE) };
    let expected_status = value & INTEL_PROTECTED_MEMORY_ENABLED != 0;
    wait_intel_protected_memory_status(unit, expected_status)?;
    value = unsafe { mmio_read_u32(unit.register_base, INTEL_PROTECTED_MEMORY_ENABLE) };
    if value & INTEL_PROTECTED_MEMORY_ENABLED == 0 {
        return Ok(());
    }
    unsafe {
        mmio_write_u32(
            unit.register_base,
            INTEL_PROTECTED_MEMORY_ENABLE,
            value & !INTEL_PROTECTED_MEMORY_ENABLED,
        );
    }
    wait_intel_protected_memory_status(unit, false)
}

unsafe fn wait_intel_protected_memory_status(
    unit: &IommuUnit,
    enabled: bool,
) -> Result<(), Error> {
    for _ in 0..REGISTER_WAIT_LIMIT {
        let value = unsafe {
            mmio_read_u32(unit.register_base, INTEL_PROTECTED_MEMORY_ENABLE)
        };
        if (value & INTEL_PROTECTED_MEMORY_STATUS != 0) == enabled {
            return Ok(());
        }
        spin_loop();
    }
    Err(Error::CommandTimeout)
}

unsafe fn mask_intel_fault_event(unit: &IommuUnit) -> Result<(), Error> {
    let value = unsafe { mmio_read_u32(unit.register_base, INTEL_FAULT_EVENT_CONTROL) };
    unsafe {
        mmio_write_u32(
            unit.register_base,
            INTEL_FAULT_EVENT_CONTROL,
            value | INTEL_FAULT_EVENT_MASK,
        )
    };
    if unsafe { mmio_read_u32(unit.register_base, INTEL_FAULT_EVENT_CONTROL) }
        & INTEL_FAULT_EVENT_MASK
        == 0
    {
        return Err(Error::RegisterWriteFailed);
    }
    Ok(())
}

unsafe fn clear_intel_fault_records(unit: &IommuUnit, capability: u64) -> Result<(), Error> {
    let first_offset = (capability >> 24 & 0x3ff) * 16;
    let record_count = (capability >> 40 & 0xff) + 1;
    if first_offset == 0 {
        return Err(Error::UnsupportedHardware);
    }
    for index in 0..record_count {
        let high = first_offset + index * 16 + 8;
        if unsafe { mmio_read_u64(unit.register_base, high) } & INTEL_FAULT_RECORD_VALID != 0 {
            // FRCDH.F is RW1C. All other bits in this write are kept clear.
            unsafe { mmio_write_u64(unit.register_base, high, INTEL_FAULT_RECORD_VALID) };
        }
    }
    let status = unsafe { mmio_read_u32(unit.register_base, INTEL_FAULT_STATUS) };
    if status & INTEL_FAULT_STATUS_ERRORS != 0 {
        unsafe {
            mmio_write_u32(
                unit.register_base,
                INTEL_FAULT_STATUS,
                status & INTEL_FAULT_STATUS_ERRORS,
            )
        };
    }
    ensure_intel_no_faults(unit)
}

unsafe fn ensure_intel_no_faults(unit: &IommuUnit) -> Result<(), Error> {
    if unsafe { mmio_read_u32(unit.register_base, INTEL_FAULT_STATUS) }
        & INTEL_FAULT_STATUS_ERRORS
        != 0
    {
        return Err(Error::RegisterWriteFailed);
    }
    Ok(())
}

unsafe fn invalidate_intel_runtime(unit: &IommuUnit, runtime: &UnitRuntime) -> Result<(), Error> {
    let pages = runtime.intel_irq_pages;
    if pages == 0 {
        unsafe { invalidate_intel_caches(unit) }
    } else {
        unsafe { intel_irq::invalidate(unit, pages) }
    }
}

unsafe fn invalidate_intel_caches(unit: &IommuUnit) -> Result<(), Error> {
    unsafe { invalidate_intel_caches_with_progress(unit, &mut |_| {}) }
}

unsafe fn invalidate_intel_caches_with_progress(
    unit: &IommuUnit,
    progress: &mut impl FnMut(IntelTransitionStage),
) -> Result<(), Error> {
    unsafe {
        progress(IntelTransitionStage::Context);
        mmio_write_u64(
            unit.register_base,
            INTEL_CONTEXT_COMMAND,
            INTEL_INVALIDATE_CONTEXT | INTEL_CONTEXT_GLOBAL,
        );
        wait_u64_clear(
            unit.register_base,
            INTEL_CONTEXT_COMMAND,
            INTEL_INVALIDATE_CONTEXT,
        )?;
        if !intel_context_global_invalidation_completed(mmio_read_u64(
            unit.register_base,
            INTEL_CONTEXT_COMMAND,
        )) {
            return Err(Error::RegisterWriteFailed);
        }
        let extended = mmio_read_u64(unit.register_base, INTEL_EXTENDED_CAPABILITY);
        let iotlb_offset = (extended >> 8 & 0x3ff) * 16;
        if iotlb_offset == 0 {
            return Err(Error::UnsupportedHardware);
        }
        progress(IntelTransitionStage::Iotlb);
        let command = iotlb_offset + 8;
        let capability = mmio_read_u64(unit.register_base, INTEL_CAPABILITY);
        let invalidate = intel_iotlb_global_invalidation_command(
            capability >> 54 & 1 != 0,
            capability >> 55 & 1 != 0,
        );
        mmio_write_u64(
            unit.register_base,
            command,
            invalidate,
        );
        wait_u64_clear(unit.register_base, command, INTEL_INVALIDATE_IOTLB)?;
        if !intel_iotlb_global_invalidation_completed(mmio_read_u64(
            unit.register_base,
            command,
        )) {
            return Err(Error::RegisterWriteFailed);
        }
    }
    Ok(())
}

fn intel_context_global_invalidation_completed(value: u64) -> bool {
    value & INTEL_CONTEXT_ACTUAL_GRANULARITY == INTEL_CONTEXT_ACTUAL_GLOBAL
}

fn intel_iotlb_global_invalidation_completed(value: u64) -> bool {
    value & INTEL_IOTLB_ACTUAL_GRANULARITY == INTEL_IOTLB_ACTUAL_GLOBAL
}

fn intel_iotlb_global_invalidation_command(write_drain: bool, read_drain: bool) -> u64 {
    INTEL_INVALIDATE_IOTLB
        | INTEL_IOTLB_GLOBAL
        | if write_drain {
            INTEL_IOTLB_DRAIN_WRITES
        } else {
            0
        }
        | if read_drain {
            INTEL_IOTLB_DRAIN_READS
        } else {
            0
        }
}

struct TableArena {
    base: u64,
    next_page: usize,
    page_count: usize,
}

impl TableArena {
    unsafe fn allocate(&mut self) -> Result<u64, Error> {
        if self.next_page >= self.page_count {
            return Err(Error::TableExhausted);
        }
        let address = self.base + self.next_page as u64 * 4096;
        self.next_page += 1;
        unsafe { write_bytes(address as *mut u8, 0, 4096) };
        Ok(address)
    }
}

unsafe fn build_intel_tables(
    root_table: u64,
    mappings: &[ReservedMapping],
    temporary_identity_requester: Option<u16>,
    capabilities: IntelVtdCapabilities,
) -> Result<usize, Error> {
    let mut arena = TableArena {
        base: root_table,
        next_page: 1,
        page_count: INTEL_TABLE_PAGES,
    };
    if let Some(requester) = temporary_identity_requester {
        let bus = usize::from(requester >> 8);
        let device_function = usize::from(requester & 0xff);
        let context_table = unsafe { ensure_root_entry(root_table, bus, &mut arena)? };
        let context_low = (context_table + device_function as u64 * 16) as *mut u64;
        let second_level = unsafe { arena.allocate()? };
        // Domain 1 exists only while the bus-master-disabled firmware display
        // is handed over. It receives only firmware-declared RMRR, GOP, and
        // graphics-reserved ranges below; mapping all low memory would weaken
        // isolation and makes a 4 KiB fallback unbounded.
        unsafe {
            write_volatile(context_low.add(1), (1_u64 << 8) | 2);
            write_volatile(context_low, second_level | INTEL_CONTEXT_PRESENT);
        }
    }
    for mapping in mappings.iter().filter(|mapping| mapping.segment == 0) {
        if mapping.base & 0xfff != 0
            || mapping.limit & 0xfff != 0xfff
            || mapping.limit < mapping.base
            || mapping.limit >> 52 != 0
        {
            return Err(Error::InvalidTable);
        }
        let map_base = mapping.base;
        let bus = usize::from(mapping.requester >> 8);
        let device_function = usize::from(mapping.requester & 0xff);
        // SAFETY: Root and context entries are inside the caller-owned arena.
        let context_table = unsafe { ensure_root_entry(root_table, bus, &mut arena)? };
        let context_low = (context_table + device_function as u64 * 16) as *mut u64;
        // SAFETY: A PCI requester indexes one of 256 16-byte context entries.
        let mut second_level = unsafe { read_volatile(context_low) } & !0xfff;
        if second_level == 0 {
            // SAFETY: The arena returns a fresh zeroed page.
            second_level = unsafe { arena.allocate()? };
            // Present, multi-level translation. The upper word selects a
            // 48-bit adjusted guest-address width and Domain ID 1.
            unsafe {
                write_volatile(context_low.add(1), (1_u64 << 8) | 2);
                write_volatile(context_low, second_level | 1);
            }
        }
        // SAFETY: The second-level root and all children belong to this arena.
        let mapping_size = mapping.limit - map_base + 1;
        if !capabilities.accepts_host_range(map_base, mapping_size)
            || !capabilities.accepts_guest_range(map_base, mapping_size)
        {
            return Err(Error::InvalidResources);
        }
        unsafe {
            identity_map_intel(
                second_level,
                map_base,
                mapping.limit + 1,
                &mut arena,
                capabilities.supports_2m_pages,
            )?
        };
    }
    Ok(arena.next_page)
}

unsafe fn ensure_root_entry(
    root_table: u64,
    bus: usize,
    arena: &mut TableArena,
) -> Result<u64, Error> {
    let root_low = (root_table + bus as u64 * 16) as *mut u64;
    // SAFETY: A PCI bus indexes one of 256 16-byte root entries.
    let mut context_table = unsafe { read_volatile(root_low) } & !0xfff;
    if context_table == 0 {
        // SAFETY: The arena returns a fresh zeroed page.
        context_table = unsafe { arena.allocate()? };
        // SAFETY: The root entry is within the first arena page.
        unsafe { write_volatile(root_low, context_table | 1) };
    }
    Ok(context_table)
}

unsafe fn identity_map_intel(
    level4: u64,
    mut address: u64,
    end: u64,
    arena: &mut TableArena,
    supports_2m_pages: bool,
) -> Result<(), Error> {
    while address < end {
        let level3 = unsafe { ensure_page_entry(level4, (address >> 39) & 0x1ff, arena)? };
        let level2 = unsafe { ensure_page_entry(level3, (address >> 30) & 0x1ff, arena)? };
        let level2_index = (address >> 21) & 0x1ff;
        let level2_entry = (level2 + level2_index * 8) as *mut u64;
        let remaining = end - address;
        // Use a 2 MiB second-level leaf for aligned interiors. RMRR edges that
        // are only 4 KiB aligned use a final page table.
        if supports_2m_pages && address & 0x1f_ffff == 0 && remaining >= 0x20_0000 {
            // SAFETY: The entry is in the mapped level-two table.
            let current = unsafe { read_volatile(level2_entry) };
            if current == 0 || current & (1 << 7) != 0 {
                unsafe { write_volatile(level2_entry, address | 0x83) };
                address += 0x20_0000;
                continue;
            }
        }
        // SAFETY: The level-two entry either is empty or points to our page table.
        let level1 = unsafe { ensure_page_entry(level2, level2_index, arena)? };
        let level1_entry = (level1 + ((address >> 12) & 0x1ff) * 8) as *mut u64;
        // SAFETY: The leaf entry is inside the level-one page table.
        unsafe { write_volatile(level1_entry, address | 3) };
        address += 4096;
    }
    Ok(())
}

unsafe fn ensure_page_entry(table: u64, index: u64, arena: &mut TableArena) -> Result<u64, Error> {
    let entry = (table + index * 8) as *mut u64;
    // SAFETY: Every x86 page-table index is in 0..512.
    let mut child = unsafe { read_volatile(entry) } & 0x000f_ffff_ffff_f000;
    if child == 0 {
        // SAFETY: The arena returns a fresh zeroed page.
        child = unsafe { arena.allocate()? };
        // Read and write permissions are required at every second-level table.
        unsafe { write_volatile(entry, child | 3) };
    }
    Ok(child)
}

fn ensure_domain_mapping(
    kind: IommuKind,
    runtime: &mut UnitRuntime,
    domain_id: u16,
    host_base: u64,
    size: u64,
    code: &CodeRanges,
) -> Result<u64, Error> {
    if let Some(mapping) = runtime
        .domains
        .iter()
        .find(|mapping| mapping.domain_id == domain_id)
    {
        // 専用 VM では古い除外条件で作った変換表を再利用しない。
        return if !mapping.restricted && code.is_empty()
            && mapping.host_base == host_base && mapping.size == size
        {
            Ok(mapping.root)
        } else {
            Err(Error::InvalidResources)
        };
    }
    let slot = runtime
        .domains
        .iter()
        .position(|mapping| mapping.domain_id == 0)
        .ok_or(Error::TableExhausted)?;
    let (base, page_count) = match kind {
        IommuKind::IntelVtd => (runtime.resources.remapping_table, INTEL_TABLE_PAGES),
        IommuKind::AmdVi => (
            runtime.resources.domain_tables,
            runtime.resources.domain_table_pages,
        ),
    };
    let mut arena = TableArena {
        base,
        next_page: runtime.next_domain_page,
        page_count,
    };
    let root = unsafe { arena.allocate()? };
    unsafe { map_domain_memory(kind, root, host_base, size, &mut arena, code)? };
    if !code.is_empty() {
        let layout = DmaLayout { kind, host_base, size, code };
        unsafe { layout.verify(root, &arena)? };
    }

    runtime.next_domain_page = arena.next_page;
    runtime.domains[slot] = DomainMapping {
        restricted: !code.is_empty(),
        end_page: arena.next_page,
        domain_id,
        root,
        host_base,
        size,
    };
    Ok(root)
}

/// 割り当て前に全エントリを読み戻し、コードへの別名や範囲外の転送も拒否する。
struct DmaLayout<'a> {
    kind: IommuKind,
    host_base: u64,
    size: u64,
    code: &'a CodeRanges,
}

impl DmaLayout<'_> {
    // 変換表は上位から順に連続して確保される。読み出したポインタは辿らない。
    unsafe fn verify(&self, root: u64, arena: &TableArena) -> Result<(), Error> {
        let end = arena.base + arena.next_page as u64 * 4096;
        let mut next = root + 4096;
        unsafe { self.check_table(root, 4, 0, &mut next, end)? };
        if next != end {
            return Err(Error::InvalidResources);
        }
        Ok(())
    }

    unsafe fn check_table(
        &self,
        table: u64,
        level: u32,
        base: u64,
        next: &mut u64,
        end: u64,
    ) -> Result<(), Error> {
        let stride = 4096_u64 << (9 * (level - 1));
        let flags = match self.kind {
            IommuKind::AmdVi => AMD_PTE_PRESENT | AMD_PTE_READ_WRITE,
            IommuKind::IntelVtd => 3,
        };
        for index in 0..512 {
            let entry = unsafe { read_volatile((table + index * 8) as *const u64) };
            let start = base + index * stride;
            if let Some(expected) = self.leaf(start, stride) {
                if entry != expected {
                    return Err(Error::InvalidResources);
                }
                continue;
            }

            let child = *next;
            let levels = if self.kind == IommuKind::IntelVtd { 0 } else { u64::from(level - 1) << 9 };
            if child >= end || entry != child | levels | flags {
                return Err(Error::InvalidResources);
            }
            *next += 4096;
            unsafe { self.check_table(child, level - 1, start, next, end)? };
        }
        Ok(())
    }

    fn leaf(&self, start: u64, stride: u64) -> Option<u64> {
        if start >= self.size {
            return Some(0);
        }
        if stride > DMA_LARGE_PAGE {
            return None;
        }

        let end = start + stride;
        if self.code.covers(start, end.min(self.size))
            || (stride == 4096 && self.code.overlaps(start, end))
        {
            return Some(0);
        }
        let host = self.host_base + start;
        if end > self.size || !host.is_multiple_of(stride) || self.code.overlaps(start, end) {
            return None;
        }
        match self.kind {
            IommuKind::IntelVtd if stride != 4096 => None,
            IommuKind::IntelVtd => Some(host | 3),
            IommuKind::AmdVi => Some(host | AMD_PTE_PRESENT | AMD_PTE_READ_WRITE),
        }
    }
}

unsafe fn map_domain_memory(
    kind: IommuKind,
    level4: u64,
    host_base: u64,
    size: u64,
    arena: &mut TableArena,
    code: &CodeRanges,
) -> Result<(), Error> {
    if !code.fits(size) || size == 0
        || (size | host_base) & 0xfff != 0
        || size > 1 << 48
        || host_base.checked_add(size).is_none_or(|end| end > 1 << 52)
    {
        return Err(Error::InvalidResources);
    }

    let flags = match kind {
        IommuKind::IntelVtd => 3,
        IommuKind::AmdVi => AMD_PTE_PRESENT | AMD_PTE_READ_WRITE,
    };
    let large = kind == IommuKind::AmdVi && host_base.is_multiple_of(DMA_LARGE_PAGE);
    let mut iova = 0_u64;
    while iova < size {
        let level3 =
            unsafe { ensure_dma_page_entry(kind, level4, (iova >> 39) & 0x1ff, 3, arena)? };
        let level2 =
            unsafe { ensure_dma_page_entry(kind, level3, (iova >> 30) & 0x1ff, 2, arena)? };
        let index = (iova >> 21) & 0x1ff;
        let span = (size - iova).min(DMA_LARGE_PAGE);
        let host = host_base + iova;
        if code.covers(iova, iova + span) {
            iova += span;
            continue;
        }

        // In AMD-Vi a zero next-level field terminates the walk at the
        // current level. Never round a partial final leaf up to 2 MiB.
        if large && span == DMA_LARGE_PAGE && !code.overlaps(iova, iova + span) {
            let entry = (level2 + index * 8) as *mut u64;
            unsafe { write_volatile(entry, host | flags) };
        } else {
            let level1 = unsafe { ensure_dma_page_entry(kind, level2, index, 1, arena)? };
            for page in 0..span / 4096 {
                let start = iova + page * 4096;
                if code.overlaps(start, start + 4096) {
                    continue;
                }
                let entry = (level1 + page * 8) as *mut u64;
                unsafe { write_volatile(entry, (host + page * 4096) | flags) };
            }
        }
        iova += span;
    }
    Ok(())
}

unsafe fn ensure_dma_page_entry(
    kind: IommuKind,
    table: u64,
    index: u64,
    child_level: u64,
    arena: &mut TableArena,
) -> Result<u64, Error> {
    let entry = (table + index * 8) as *mut u64;
    let mut child = unsafe { read_volatile(entry) } & 0x000f_ffff_ffff_f000;
    if child == 0 {
        child = unsafe { arena.allocate()? };
        let flags = match kind {
            IommuKind::IntelVtd => 3,
            IommuKind::AmdVi => AMD_PTE_PRESENT | AMD_PTE_READ_WRITE | (child_level << 9),
        };
        unsafe { write_volatile(entry, child | flags) };
    }
    Ok(child)
}

unsafe fn attach_intel_requester(
    unit: &IommuUnit,
    runtime: &mut UnitRuntime,
    requester: u16,
    domain_id: u16,
    root: u64,
) -> Result<(), Error> {
    let mut arena = TableArena {
        base: runtime.resources.remapping_table,
        next_page: runtime.next_domain_page,
        page_count: INTEL_TABLE_PAGES,
    };
    let context_table = unsafe {
        ensure_root_entry(
            runtime.resources.remapping_table,
            usize::from(requester >> 8),
            &mut arena,
        )?
    };
    let context_low = (context_table + u64::from(requester & 0xff) * 16) as *mut u64;
    if unsafe { read_volatile(context_low) } & 1 != 0 {
        return Err(Error::InvalidResources);
    }
    runtime.next_domain_page = arena.next_page;
    unsafe {
        write_volatile(context_low.add(1), (u64::from(domain_id) << 8) | 2);
        dma_table_fence();
        write_volatile(context_low, root | 1);
        flush_intel_table_cache(
            unit,
            runtime.resources.remapping_table,
            runtime.next_domain_page,
        );
        runtime.confirm_revocation(invalidate_intel_runtime(unit, runtime))
    }
}

unsafe fn detach_intel_requester(
    unit: &IommuUnit,
    runtime: &mut UnitRuntime,
    requester: u16,
    domain_id: u16,
) -> Result<(), Error> {
    let root_entry =
        (runtime.resources.remapping_table + u64::from(requester >> 8) * 16) as *const u64;
    let context_table = unsafe { read_volatile(root_entry) } & !0xfff;
    if context_table == 0 {
        return Ok(());
    }
    let context_low = (context_table + u64::from(requester & 0xff) * 16) as *mut u64;
    let low = unsafe { read_volatile(context_low) };
    if low & 1 == 0 {
        return Ok(());
    }
    let high = unsafe { read_volatile(context_low.add(1)) };
    if (high >> 8) as u16 != domain_id {
        return Err(Error::InvalidResources);
    }
    unsafe {
        write_volatile(context_low, 0);
        dma_table_fence();
        write_volatile(context_low.add(1), 0);
        flush_intel_table_cache(
            unit,
            runtime.resources.remapping_table,
            runtime.next_domain_page,
        );
        runtime.confirm_revocation(invalidate_intel_runtime(unit, runtime))
    }
}

unsafe fn attach_amd_requester(
    unit: &IommuUnit,
    runtime: &mut UnitRuntime,
    requester: u16,
    domain_id: u16,
    root: u64,
) -> Result<(), Error> {
    let dte = (runtime.resources.remapping_table + u64::from(requester) * 32) as *mut u64;
    if unsafe { read_volatile(dte) } != 0 {
        return Err(Error::InvalidResources);
    }
    let entry = amd_dte(root, domain_id);
    unsafe {
        write_volatile(dte.add(3), entry[3]);
        write_volatile(dte.add(2), entry[2]);
        write_volatile(dte.add(1), entry[1]);
        dma_table_fence();
        write_volatile(dte, entry[0]);
        dma_table_fence();
        let result = invalidate_amd_requester(unit, runtime, requester, Some(domain_id));
        runtime.confirm_revocation(result)?;
    }
    Ok(())
}

fn amd_interrupt_table(
    entries: &mut [u32; 512],
    address: u64,
    destination: u8,
    vectors: &[u8],
) -> Result<u64, Error> {
    let allowed = crate::pci::DEVICE_VECTOR_FIRST..=crate::pci::DEVICE_VECTOR_LAST;
    if address == 0
        || address & 0xfff != 0
        || address >> 52 != 0
        || destination == u8::MAX
        || !(1..=2).contains(&vectors.len())
        || vectors.iter().any(|v| !allowed.contains(v))
        || (vectors.len() == 2 && vectors[0] == vectors[1])
    {
        return Err(Error::InvalidResources);
    }

    // Index zero is the configuration interrupt, index one the queue.
    // Use fixed delivery and physical destination, with no guest mode.
    entries.fill(0);
    for (entry, &vector) in entries.iter_mut().zip(vectors) {
        *entry = 1 | (u32::from(destination) << 8) | (u32::from(vector) << 16);
    }
    Ok(address | AMD_INTERRUPT_VALID | AMD_INTERRUPT_TABLE_LENGTH | AMD_INTERRUPT_REMAP)
}

fn amd_dte(root: u64, domain_id: u16) -> [u64; 4] {
    [
        root | AMD_DTE_VALID
            | AMD_DTE_TRANSLATION_VALID
            | AMD_DTE_MODE_4_LEVEL
            | AMD_DTE_READ_WRITE,
        u64::from(domain_id),
        AMD_INTERRUPT_BLOCKED,
        0,
    ]
}

unsafe fn detach_amd_requester(
    unit: &IommuUnit,
    runtime: &mut UnitRuntime,
    requester: u16,
    domain_id: u16,
) -> Result<(), Error> {
    let dte = (runtime.resources.remapping_table + u64::from(requester) * 32) as *mut u64;
    let low = unsafe { read_volatile(dte) };
    if low & AMD_DTE_VALID == 0 {
        return Ok(());
    }
    if unsafe { read_volatile(dte.add(1)) } as u16 != domain_id {
        return Err(Error::InvalidResources);
    }
    unsafe {
        write_volatile(dte, 0);
        dma_table_fence();
        write_volatile(dte.add(1), 0);
        write_volatile(dte.add(2), AMD_INTERRUPT_BLOCKED);
        write_volatile(dte.add(3), 0);
        dma_table_fence();
        let result = invalidate_amd_requester(unit, runtime, requester, Some(domain_id));
        runtime.confirm_revocation(result)
    }
}

unsafe fn enable_amd_deny_all(unit: &IommuUnit, device_table: u64) -> Result<(), Error> {
    if device_table >> 52 != 0 {
        return Err(Error::InvalidResources);
    }
    // Disable translation and table segmentation before replacing firmware
    // state with one invalid entry for every possible DeviceID.
    // SAFETY: The caller exclusively owns this mapped AMD-Vi MMIO range.
    unsafe { mmio_write_u64(unit.register_base, AMD_CONTROL, 0) };
    // SAFETY: Read-back detects locked or non-writable control registers.
    let disabled = unsafe { mmio_read_u64(unit.register_base, AMD_CONTROL) };
    if disabled & (AMD_IOMMU_ENABLE | AMD_DEVICE_TABLE_SEGMENT_ENABLE) != 0 {
        return Err(Error::RegisterWriteFailed);
    }
    let table_register = device_table | AMD_DEVICE_TABLE_SIZE;
    // SAFETY: The 2 MiB zeroed Device Table is contiguous and exclusively owned.
    unsafe {
        mmio_write_u64(unit.register_base, AMD_DEVICE_TABLE_BASE, table_register);
        dma_table_fence();
    }
    // SAFETY: Read-back verifies both the base and the 4 KiB size count.
    let installed = unsafe { mmio_read_u64(unit.register_base, AMD_DEVICE_TABLE_BASE) };
    if installed & 0x000f_ffff_ffff_f1ff != table_register {
        return Err(Error::RegisterWriteFailed);
    }
    // SAFETY: Bit zero enables translation with the installed invalid DTE table.
    unsafe { mmio_write_u64(unit.register_base, AMD_CONTROL, AMD_IOMMU_ENABLE) };
    // SAFETY: Read-back verifies that translation was accepted.
    if unsafe { mmio_read_u64(unit.register_base, AMD_CONTROL) } & AMD_IOMMU_ENABLE == 0 {
        return Err(Error::RegisterWriteFailed);
    }
    Ok(())
}

unsafe fn amd_bases_match(unit: &IommuUnit, resources: IommuResources) -> bool {
    let devices = unsafe { mmio_read_u64(unit.register_base, AMD_DEVICE_TABLE_BASE) };
    let commands = unsafe { mmio_read_u64(unit.register_base, AMD_COMMAND_BUFFER_BASE) };
    devices & 0x000f_ffff_ffff_f1ff == resources.remapping_table | AMD_DEVICE_TABLE_SIZE
        && commands & 0x0fff_ffff_ffff_f000 == resources.command_buffer | AMD_COMMAND_BUFFER_ENCODING
}

unsafe fn enable_amd_protection(unit: &IommuUnit, resources: IommuResources) -> Result<(), Error> {
    if resources.remapping_table >> 52 != 0
        || resources.domain_tables >> 52 != 0
        || resources.command_buffer >> 52 != 0
        || resources.completion >> 52 != 0
    {
        return Err(Error::InvalidResources);
    }
    unsafe { mmio_write_u64(unit.register_base, AMD_CONTROL, 0) };
    let disabled = unsafe { mmio_read_u64(unit.register_base, AMD_CONTROL) };
    if disabled & (AMD_IOMMU_ENABLE | AMD_DEVICE_TABLE_SEGMENT_ENABLE) != 0 {
        return Err(Error::RegisterWriteFailed);
    }
    let device_table = resources.remapping_table | AMD_DEVICE_TABLE_SIZE;
    unsafe { events::prepare(unit, resources)? };
    let command_buffer = resources.command_buffer | AMD_COMMAND_BUFFER_ENCODING;
    unsafe {
        mmio_write_u64(unit.register_base, AMD_DEVICE_TABLE_BASE, device_table);
        mmio_write_u64(unit.register_base, AMD_COMMAND_BUFFER_BASE, command_buffer);
        dma_table_fence();
    }
    if !unsafe { amd_bases_match(unit, resources) } {
        return Err(Error::RegisterWriteFailed);
    }
    unsafe {
        mmio_write_u64(
            unit.register_base,
            AMD_CONTROL,
            AMD_IOMMU_ENABLE | AMD_COMMAND_BUFFER_ENABLE | events::CONTROL,
        )
    };
    let enabled = unsafe { mmio_read_u64(unit.register_base, AMD_CONTROL) };
    if enabled & (AMD_IOMMU_ENABLE | AMD_COMMAND_BUFFER_ENABLE)
        != AMD_IOMMU_ENABLE | AMD_COMMAND_BUFFER_ENABLE
    {
        return Err(Error::RegisterWriteFailed);
    }
    Ok(())
}

unsafe fn invalidate_amd_requester(
    unit: &IommuUnit,
    runtime: &mut UnitRuntime,
    requester: u16,
    dma_domain: Option<u16>,
) -> Result<(), Error> {
    runtime.completion_value = runtime.completion_value.wrapping_add(1).max(1);
    let completion = runtime.completion_value;
    unsafe { write_volatile(runtime.resources.completion as *mut u64, 0) };
    let commands = amd_invalidation_commands(
        requester,
        dma_domain.unwrap_or_default(),
        runtime.resources.completion,
        completion,
    );
    // 割り込み経路だけを変更する場合は DMA の変換を維持する。
    if dma_domain.is_some() {
        unsafe { queue_amd_commands(unit, runtime, &commands)? };
    } else {
        let [device, _, interrupts, wait] = commands;
        unsafe { queue_amd_commands(unit, runtime, &[device, interrupts, wait])? };
    }

    for _ in 0..REGISTER_WAIT_LIMIT {
        if unsafe { read_volatile(runtime.resources.completion as *const u64) } == completion {
            // 試験は割り込み経路の更新だけ完了を観測できない状態にする。
            #[cfg(feature = "ea-nvme-route-test")]
            if dma_domain.is_none() {
                continue;
            }
            return Ok(());
        }
        spin_loop();
    }
    Err(Error::CommandTimeout)
}

fn amd_invalidation_commands(
    requester: u16,
    domain_id: u16,
    completion_address: u64,
    completion_value: u64,
) -> [[u32; 4]; 4] {
    [
        [u32::from(requester), AMD_COMMAND_INVALIDATE_DTE << 28, 0, 0],
        [
            0,
            (AMD_COMMAND_INVALIDATE_PAGES << 28) | u32::from(domain_id),
            AMD_INVALIDATE_ALL_PAGES as u32,
            (AMD_INVALIDATE_ALL_PAGES >> 32) as u32,
        ],
        [u32::from(requester), AMD_COMMAND_INVALIDATE_IRT << 28, 0, 0],
        [
            completion_address as u32 | 1,
            ((completion_address >> 32) as u32) | (AMD_COMMAND_COMPLETION_WAIT << 28),
            completion_value as u32,
            (completion_value >> 32) as u32,
        ],
    ]
}

// 空と満杯を区別するため、読み取り位置の手前に必ず一枠残す。
fn amd_command_space(head: usize, tail: usize) -> Result<usize, Error> {
    if head >= AMD_COMMAND_BUFFER_SIZE || tail >= AMD_COMMAND_BUFFER_SIZE || (head | tail) & 15 != 0 {
        return Err(Error::InvalidResources);
    }
    let distance = if head > tail { head - tail } else { AMD_COMMAND_BUFFER_SIZE - tail + head };
    Ok(distance / 16 - 1)
}

unsafe fn queue_amd_commands(
    unit: &IommuUnit,
    runtime: &mut UnitRuntime,
    commands: &[[u32; 4]],
) -> Result<(), Error> {
    let mut tail = runtime.command_tail;
    for _ in 0..REGISTER_WAIT_LIMIT {
        let head = unsafe { mmio_read_u64(unit.register_base, AMD_COMMAND_BUFFER_HEAD) } as usize;
        if amd_command_space(head, tail)? < commands.len() {
            spin_loop();
            continue;
        }

        // 発行元は mBoot のみ。全命令を書き終えてから末尾を一度だけ公開する。
        for &command in commands {
            let destination = (runtime.resources.command_buffer + tail as u64) as *mut [u32; 4];
            unsafe { write_volatile(destination, command) };
            tail = (tail + 16) % AMD_COMMAND_BUFFER_SIZE;
        }
        unsafe {
            dma_table_fence();
            mmio_write_u64(unit.register_base, AMD_COMMAND_BUFFER_TAIL, tail as u64);
        }
        runtime.command_tail = tail;
        return Ok(());
    }
    Err(Error::CommandTimeout)
}

unsafe fn wait_intel_status(base: u64, mask: u32, set: bool) -> Result<(), Error> {
    unsafe { wait_intel_status_with_limit(base, mask, set, REGISTER_WAIT_LIMIT) }
}

unsafe fn wait_intel_status_with_limit(
    base: u64,
    mask: u32,
    set: bool,
    limit: usize,
) -> Result<(), Error> {
    for _ in 0..limit {
        // SAFETY: The caller guarantees the Intel VT-d register range is mapped.
        let status = unsafe { mmio_read_u32(base, INTEL_GLOBAL_STATUS) };
        if (status & mask != 0) == set {
            return Ok(());
        }
        spin_loop();
    }
    Err(Error::CommandTimeout)
}

unsafe fn wait_u64_clear(base: u64, offset: u64, mask: u64) -> Result<(), Error> {
    for _ in 0..REGISTER_WAIT_LIMIT {
        if unsafe { mmio_read_u64(base, offset) } & mask == 0 {
            return Ok(());
        }
        spin_loop();
    }
    Err(Error::CommandTimeout)
}

unsafe fn mmio_read_u32(base: u64, offset: u64) -> u32 {
    // SAFETY: The caller provides a mapped register base and valid aligned offset.
    unsafe { read_volatile((base + offset) as *const u32) }
}

unsafe fn mmio_read_u64(base: u64, offset: u64) -> u64 {
    // SAFETY: The caller provides a mapped register base and valid aligned offset.
    unsafe { read_volatile((base + offset) as *const u64) }
}

unsafe fn mmio_write_u32(base: u64, offset: u64, value: u32) {
    // SAFETY: The caller provides a mapped register base and writable aligned offset.
    unsafe { write_volatile((base + offset) as *mut u32, value) };
}

unsafe fn mmio_write_u64(base: u64, offset: u64, value: u64) {
    // SAFETY: The caller provides a mapped register base and writable aligned offset.
    unsafe { write_volatile((base + offset) as *mut u64, value) };
}

unsafe fn read_intel_capabilities(
    unit: &IommuUnit,
    dmar_host_width: u8,
) -> Result<IntelVtdCapabilities, Error> {
    let version = unsafe { mmio_read_u32(unit.register_base, INTEL_VERSION) };
    let capability = unsafe { mmio_read_u64(unit.register_base, INTEL_CAPABILITY) };
    let extended = unsafe { mmio_read_u64(unit.register_base, INTEL_EXTENDED_CAPABILITY) };
    IntelVtdCapabilities::decode(version, capability, extended, dmar_host_width)
}

unsafe fn flush_intel_table_cache(unit: &IommuUnit, base: u64, pages: usize) {
    let coherent = unsafe {
        mmio_read_u64(unit.register_base, INTEL_EXTENDED_CAPABILITY)
            & INTEL_EXTENDED_CAPABILITY_COHERENT
            != 0
    };
    if !coherent {
        let end = base + pages as u64 * 4096;
        let mut address = base;
        while address < end {
            // SAFETY: Every cache line belongs to the caller-owned VT-d table
            // allocation. CLFLUSH writes back and invalidates it before the
            // non-snooping remapping hardware walks the structure.
            unsafe {
                asm!("clflush [{}]", in(reg) address, options(nostack, preserves_flags));
            }
            address += 64;
        }
    }
    unsafe { dma_table_fence() };
}

unsafe fn dma_table_fence() {
    // SAFETY: MFENCE is available in x86_64 mode and serializes prior table writes
    // before the following MMIO command.
    unsafe { asm!("mfence", options(nostack, preserves_flags)) };
}

/// Finds and copies the IOMMU description from ACPI-owned memory.
///
/// # Safety
/// `rsdp_address` and every ACPI pointer reachable from it must remain
/// identity-mapped and readable for the duration of this call.
pub unsafe fn discover(rsdp_address: u64) -> Result<Option<IommuTopology>, Error> {
    unsafe { discover_with_ivhd(rsdp_address, |_, _, _| {}) }
}

/// IVHD の対象範囲を診断用に通知する。認可判定には使わない。
///
/// # Safety
/// discover と同じく、呼び出し中は ACPI テーブルを読み取り可能に保つ。
pub unsafe fn discover_with_ivhd(
    rsdp_address: u64,
    visit: impl FnMut(u16, u16, u16),
) -> Result<Option<IommuTopology>, Error> {
    let Some(table) = (unsafe { find_acpi_table(rsdp_address, &[b"DMAR", b"IVRS"])? }) else {
        return Ok(None);
    };
    if &table[..4] == b"DMAR" { parse_dmar(table).map(Some) } else { parse_ivrs_with(table, visit).map(Some) }
}

/// # Safety
/// Same identity-mapped ACPI tables as discover. No blind port probing.
pub unsafe fn has_i8042(rsdp_address: u64) -> bool {
    let Ok(Some(table)) = (unsafe { find_acpi_table(rsdp_address, &[b"FACP"]) }) else { return false };
    table[8] >= 2 && read_u16(table, 109).is_ok_and(|flags| flags & 2 != 0)
}

unsafe fn find_acpi_table(rsdp_address: u64, signatures: &[&[u8; 4]]) -> Result<Option<&'static [u8]>, Error> {
    // ACPI 1.0 defines a 20-byte RSDP. Read no further until its revision says
    // the extended ACPI 2.0 fields are present.
    let rsdp = unsafe { table_bytes(rsdp_address, 20)? };
    if &rsdp[..8] != b"RSD PTR " || !checksum_is_zero(rsdp) {
        return Err(Error::InvalidRsdp);
    }

    let (root_address, root_signature, entry_size) = if rsdp[15] >= 2 {
        let rsdp = unsafe { table_bytes(rsdp_address, 36)? };
        let rsdp_length = read_u32(rsdp, 20)? as usize;
        if !(36..=MAX_ACPI_TABLE_SIZE).contains(&rsdp_length) {
            return Err(Error::InvalidRsdp);
        }
        let rsdp = unsafe { table_bytes(rsdp_address, rsdp_length)? };
        if !checksum_is_zero(rsdp) {
            return Err(Error::InvalidRsdp);
        }
        let xsdt_address = read_u64(rsdp, 24)?;
        if xsdt_address != 0 {
            (xsdt_address, b"XSDT" as &[u8], 8)
        } else {
            (u64::from(read_u32(rsdp, 16)?), b"RSDT" as &[u8], 4)
        }
    } else {
        (u64::from(read_u32(rsdp, 16)?), b"RSDT" as &[u8], 4)
    };
    if root_address == 0 {
        return Err(Error::InvalidRsdp);
    }
    let root = unsafe { acpi_table(root_address)? };
    if &root[..4] != root_signature
        || !(root.len() - ACPI_HEADER_SIZE).is_multiple_of(entry_size)
    {
        return Err(Error::InvalidTable);
    }
    for entry in root[ACPI_HEADER_SIZE..].chunks_exact(entry_size) {
        let address = if entry_size == 8 {
            u64::from_le_bytes(entry.try_into().map_err(|_| Error::InvalidTable)?)
        } else {
            u64::from(u32::from_le_bytes(
                entry.try_into().map_err(|_| Error::InvalidTable)?,
            ))
        };
        // SAFETY: XSDT entries are firmware-provided physical pointers covered by
        // the discover contract.
        let header = unsafe { table_bytes(address, ACPI_HEADER_SIZE)? };
        if signatures.iter().any(|sig| &header[..4] == *sig) {
            // SAFETY: The fixed header above validated that this pointer is readable.
            let table = unsafe { acpi_table(address)? };
            return Ok(Some(table));
        }
    }
    Ok(None)
}

pub fn parse_dmar(table: &[u8]) -> Result<IommuTopology, Error> {
    validate_acpi_table(table, b"DMAR", IOMMU_TABLE_HEADER_SIZE)?;
    let mut topology = IommuTopology::new(IommuKind::IntelVtd);
    topology.intel_host_address_width = table[36]
        .checked_add(1)
        .filter(|width| *width <= 64)
        .ok_or(Error::InvalidTable)?;
    // Only direct root endpoints behind a single catch-all DRHD are eligible.
    // Unmodelled structures cannot establish requester isolation.
    let mut direct = table[37] & 1 != 0;
    if !direct {
        topology.intel_scope_issue = Some("VT-d: interrupt remapping not advertised");
    }
    walk_structures(
        &table[IOMMU_TABLE_HEADER_SIZE..],
        |kind, structure| match kind {
            0 => {
                if structure.len() < 16 {
                    return Err(Error::InvalidTable);
                }
                // A dedicated unit may own direct endpoint scopes. The
                // catch-all may only describe interrupt sources.
                direct &= structure[4] <= 1 && structure[5] == 0
                    && structure[16..].chunks(8).all(|s| s.len() == 8 && s[1] == 8
                        && s[2..4] == [0, 0] && s[6] < 32 && s[7] < 8
                        && match s[0] {
                            1 => structure[4] == 0 && s[5] == 0,
                            3 | 4 => true,
                            _ => false,
                        });
                if !direct {
                    topology.intel_scope_issue.get_or_insert("VT-d: unsupported DRHD device scope");
                }
                if topology.units().iter().any(|u| Some(u.register_base) == read_u64(structure, 8).ok()) {
                    return Err(Error::InvalidTable);
                }
                topology.push(IommuUnit {
                    segment: read_u16(structure, 6)?,
                    register_base: read_u64(structure, 8)?,
                    include_all: structure[4] & 1 != 0,
                    scope_requesters: parse_direct_scopes(&structure[16..])?,
                    scope_count: count_direct_scopes(&structure[16..])?,
                })
            }
            1 => {
                parse_rmrr(structure, &mut topology)?;
                direct &= structure.len() > 24 && structure[24..].chunks(8).all(|s|
                    s.len() == 8 && s[..5] == [1, 8, 0, 0, 0] && s[5] == 0);
                if !direct {
                    topology.intel_scope_issue.get_or_insert("VT-d: unsupported RMRR device scope");
                }
                Ok(())
            }
            _ => {
                direct = false;
                topology.intel_scope_issue.get_or_insert(match kind {
                    2 => "VT-d: ATSR scope not supported",
                    3 => "VT-d: RHSA structure not supported",
                    4 => "VT-d: ANDD structure not supported",
                    5 => "VT-d: SATC structure not supported",
                    _ => "VT-d: unknown DMAR structure",
                });
                Ok(())
            }

        },
    )?;
    if topology.unit_count == 0 {
        return Err(Error::InvalidTable);
    }
    topology.aliases_complete = direct && topology.direct_intel_layout();
    Ok(topology)
}

fn parse_direct_scopes(scopes: &[u8]) -> Result<[u16; MAX_UNIT_SCOPES], Error> {
    let mut requesters = [0_u16; MAX_UNIT_SCOPES];
    let mut count = 0;
    walk_device_scopes(scopes, |requester| {
        if count == requesters.len() {
            return Err(Error::TooManyUnits);
        }
        requesters[count] = requester;
        count += 1;
        Ok(())
    })?;
    Ok(requesters)
}

fn count_direct_scopes(scopes: &[u8]) -> Result<usize, Error> {
    let mut count = 0;
    walk_device_scopes(scopes, |_| {
        count += 1;
        Ok(())
    })?;
    Ok(count)
}

fn walk_device_scopes(
    mut scopes: &[u8],
    mut visit: impl FnMut(u16) -> Result<(), Error>,
) -> Result<(), Error> {
    while !scopes.is_empty() {
        if scopes.len() < 6 {
            return Err(Error::InvalidTable);
        }
        let length = usize::from(scopes[1]);
        if length < 8 || length > scopes.len() || !(length - 6).is_multiple_of(2) {
            return Err(Error::InvalidTable);
        }
        if matches!(scopes[0], 1 | 2) && length != 8 {
            // A multi-hop PCI path cannot be reduced to a requester ID without
            // walking bridge secondary-bus registers. Silently dropping it can
            // select the wrong remapping unit, so fail closed for now.
            return Err(Error::UnsupportedHardware);
        }
        if matches!(scopes[0], 1 | 2) {
            let bus = u16::from(scopes[5]);
            let device = u16::from(scopes[6]);
            let function = u16::from(scopes[7]);
            if device >= 32 || function >= 8 {
                return Err(Error::InvalidTable);
            }
            visit(bus << 8 | device << 3 | function)?;
        }
        scopes = &scopes[length..];
    }
    Ok(())
}

fn parse_rmrr(structure: &[u8], topology: &mut IommuTopology) -> Result<(), Error> {
    if structure.len() < 24 {
        return Err(Error::InvalidTable);
    }
    let segment = read_u16(structure, 6)?;
    let base = read_u64(structure, 8)?;
    let limit = read_u64(structure, 16)?;
    if base & 0xfff != 0 || limit & 0xfff != 0xfff || limit < base {
        return Err(Error::InvalidTable);
    }
    let mut scopes = &structure[24..];
    while !scopes.is_empty() {
        if scopes.len() < 6 {
            return Err(Error::InvalidTable);
        }
        let length = usize::from(scopes[1]);
        if length < 8 || length > scopes.len() || !(length - 6).is_multiple_of(2) {
            return Err(Error::InvalidTable);
        }
        // A direct endpoint scope is sufficient for integrated graphics and
        // other devices attached to the root bus. Multi-hop paths remain denied
        // until PCI bridge resolution is available.
        if scopes[0] == 1 && length != 8 {
            return Err(Error::UnsupportedHardware);
        }
        if scopes[0] == 1 {
            let bus = u16::from(scopes[5]);
            let device = u16::from(scopes[6]);
            let function = u16::from(scopes[7]);
            if device >= 32 || function >= 8 {
                return Err(Error::InvalidTable);
            }
            topology.push_reserved_mapping(ReservedMapping {
                segment,
                requester: bus << 8 | device << 3 | function,
                base,
                limit,
            })?;
        }
        scopes = &scopes[length..];
    }
    Ok(())
}

// An IVHD range uses one start entry followed by an inclusive end entry.
// Keep ranges compressed even when firmware describes an entire PCI bus.
#[cfg(test)]
fn read_ivhd_aliases(entries: &[u8], topology: &mut IommuTopology) -> Result<(), Error> {
    walk_ivhd(entries, topology, |_, _| {})
}

fn walk_ivhd(
    mut entries: &[u8],
    topology: &mut IommuTopology,
    mut visit: impl FnMut(u16, u16),
) -> Result<(), Error> {
    while let Some(&kind) = entries.first() {
        let size = match kind {
            0..=3 => 4,
            0x40 | 0x42 | 0x43 | 0x46..=0x48 => 8,
            4 => return Err(Error::InvalidTable),
            _ => {
                // Unknown layouts cannot be skipped by guessing an entry size.
                topology.aliases_complete = false;
                break;
            }
        };
        let entry = entries.get(..size).ok_or(Error::InvalidTable)?;
        entries = &entries[size..];
        let first = read_u16(entry, 1)?;
        let last = if matches!(kind, 3 | 0x43 | 0x47) {
            let end = entries.get(..4).ok_or(Error::InvalidTable)?;
            let last = read_u16(end, 1)?;
            if end[0] != 4 || last < first {
                return Err(Error::InvalidTable);
            }
            entries = &entries[4..];
            last
        } else {
            first
        };

        match kind {
            1 => visit(0, u16::MAX),
            2 | 3 | 0x42 | 0x43 | 0x46 | 0x47 => visit(first, last),
            _ => {}
        }
        if matches!(kind, 0x42 | 0x43) {
            topology.record_alias(DmaAlias {
                first,
                last,
                target: read_u16(entry, 5)?,
            });
        }
    }
    Ok(())
}

pub fn parse_ivrs(table: &[u8]) -> Result<IommuTopology, Error> {
    parse_ivrs_with(table, |_, _, _| {})
}

fn parse_ivrs_with(
    table: &[u8],
    mut visit: impl FnMut(u16, u16, u16),
) -> Result<IommuTopology, Error> {
    validate_acpi_table(table, b"IVRS", IOMMU_TABLE_HEADER_SIZE)?;
    let mut topology = IommuTopology::new(IommuKind::AmdVi);
    walk_structures(&table[IOMMU_TABLE_HEADER_SIZE..], |kind, structure| {
        if !matches!(kind as u8, 0x10 | 0x11 | 0x40) {
            // IVMD などの予約を解釈できない場合は実機に割り当てない。
            topology.unparsed_reservations = true;
            return Ok(());
        }
        let header = if kind as u8 == 0x10 { 24 } else { 40 };
        let entries = structure.get(header..).ok_or(Error::InvalidTable)?;
        let segment = read_u16(structure, 16)?;
        if segment == 0 {
            let unit = read_u16(structure, 4)?;
            // 同じレジスタ範囲を指す複数形式の IVHD でも、機能番号は一致させる。
            if topology.amd_unit_id.is_some_and(|known| known != unit) {
                topology.aliases_complete = false;
            }
            topology.amd_unit_id = Some(unit);
            walk_ivhd(entries, &mut topology, |first, last| visit(unit, first, last))?;
        }
        topology.push(IommuUnit {
            segment,
            register_base: read_u64(structure, 8)?,
            include_all: true,
            scope_requesters: [0; MAX_UNIT_SCOPES],
            scope_count: 0,
        })
    })?;
    if topology.unit_count == 0 {
        return Err(Error::InvalidTable);
    }
    Ok(topology)
}

fn walk_structures(
    mut bytes: &[u8],
    mut visit: impl FnMut(u16, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(Error::InvalidTable);
        }
        let kind = read_u16(bytes, 0)?;
        let length = read_u16(bytes, 2)? as usize;
        if length < 4 || length > bytes.len() {
            return Err(Error::InvalidTable);
        }
        visit(kind, &bytes[..length])?;
        bytes = &bytes[length..];
    }
    Ok(())
}

fn validate_acpi_table(
    table: &[u8],
    signature: &[u8; 4],
    minimum_size: usize,
) -> Result<(), Error> {
    if table.len() < minimum_size
        || &table[..4] != signature
        || read_u32(table, 4)? as usize != table.len()
        || !checksum_is_zero(table)
    {
        return Err(Error::InvalidTable);
    }
    Ok(())
}

unsafe fn acpi_table(address: u64) -> Result<&'static [u8], Error> {
    // SAFETY: The caller guarantees that this ACPI table pointer remains readable.
    let header = unsafe { table_bytes(address, ACPI_HEADER_SIZE)? };
    let length = read_u32(header, 4)? as usize;
    if !(ACPI_HEADER_SIZE..=MAX_ACPI_TABLE_SIZE).contains(&length) {
        return Err(Error::InvalidTable);
    }
    // SAFETY: The length came from the readable header and passed the size limit.
    let table = unsafe { table_bytes(address, length)? };
    if !checksum_is_zero(table) {
        return Err(Error::InvalidTable);
    }
    Ok(table)
}

unsafe fn table_bytes(address: u64, length: usize) -> Result<&'static [u8], Error> {
    if address == 0 || length == 0 || address.checked_add(length as u64).is_none() {
        return Err(Error::InvalidTable);
    }
    // SAFETY: The caller guarantees this identity-mapped range is readable, and
    // the arithmetic above rejected null and wrapping ranges.
    Ok(unsafe { slice::from_raw_parts(address as *const u8, length) })
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    let value = bytes.get(offset..offset + 2).ok_or(Error::InvalidTable)?;
    Ok(u16::from_le_bytes(
        value.try_into().map_err(|_| Error::InvalidTable)?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let value = bytes.get(offset..offset + 4).ok_or(Error::InvalidTable)?;
    Ok(u32::from_le_bytes(
        value.try_into().map_err(|_| Error::InvalidTable)?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    let value = bytes.get(offset..offset + 8).ok_or(Error::InvalidTable)?;
    Ok(u64::from_le_bytes(
        value.try_into().map_err(|_| Error::InvalidTable)?,
    ))
}

fn checksum_is_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::boxed::Box;

    fn intel_test_capabilities(supports_2m_pages: bool) -> IntelVtdCapabilities {
        IntelVtdCapabilities {
            major: 1,
            minor: 0,
            maximum_guest_address_width: 48,
            maximum_host_address_width: 48,
            maximum_domain_id: u16::MAX,
            supports_2m_pages,
            coherent_page_walks: true,
            write_drain: true,
            read_drain: true,
        }
    }

    fn intel_test_tables() -> Box<TablesForTest> {
        let mut tables = Box::<TablesForTest>::new_uninit();
        unsafe {
            tables.as_mut_ptr().write_bytes(0, 1);
            tables.assume_init()
        }
    }

    fn domain_test_tables() -> Box<DomainTablesForTest> {
        let mut tables = Box::<DomainTablesForTest>::new_uninit();
        unsafe {
            tables.as_mut_ptr().write_bytes(0, 1);
            tables.assume_init()
        }
    }

    #[repr(align(4096))]
    struct TablesForTest([u8; INTEL_TABLE_PAGES * 4096]);

    #[repr(align(4096))]
    struct DomainTablesForTest([u8; DOMAIN_TABLE_PAGES * 4096]);

    fn finish_table(table: &mut [u8], signature: &[u8; 4]) {
        table[..4].copy_from_slice(signature);
        let length = table.len() as u32;
        table[4..8].copy_from_slice(&length.to_le_bytes());
        table[9] = 0;
        table[9] = 0_u8.wrapping_sub(table.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte)));
    }

    // 呼び出し側は検査が終わるまで表とレジスタを保持し、無効化の完了を通知しない。
    fn unresponsive_remapper(
        kind: IommuKind,
        tables: &mut TablesForTest,
        registers: &mut TablesForTest,
        commands: &mut [u32; AMD_COMMAND_BUFFER_SIZE / 4],
        completion: &mut u64,
    ) -> DmaRemapper {
        let mut topology = IommuTopology::new(kind);
        topology.push(IommuUnit {
            register_base: registers.0.as_mut_ptr() as u64,
            include_all: true,
            ..EMPTY_UNIT
        }).unwrap();
        let mut remapper = DmaRemapper {
            topology,
            units: [EMPTY_UNIT_RUNTIME; MAX_IOMMU_UNITS],
            interrupt_tables: [InterruptTable::default(); crate::pci::MAX_ASSIGNMENTS],
        };
        let runtime = &mut remapper.units[0];
        runtime.enabled = true;
        runtime.resources.remapping_table = tables.0.as_mut_ptr() as u64;
        runtime.resources.command_buffer = commands.as_mut_ptr() as u64;
        runtime.resources.completion = (completion as *mut u64) as u64;
        remapper
    }

    #[test]
    fn failed_assignment_does_not_detach_a_preexisting_entry() {
        let mut tables = intel_test_tables();
        let mut registers = intel_test_tables();
        let mut commands = [0; AMD_COMMAND_BUFFER_SIZE / 4];
        let mut completion = 0;
        let mut remapper = unresponsive_remapper(
            IommuKind::AmdVi, &mut tables, &mut registers, &mut commands, &mut completion,
        );

        // 変換表の確保に失敗しても、同じ所有者の既存の設定を巻き戻さない。
        tables.0[32] = 1;
        tables.0[40] = 7;
        assert!(unsafe { remapper.assign(0, 1, 7, 4096, 4096) }.is_err());
        assert_eq!(tables.0[32], 1);
        assert_eq!(remapper.units[0].command_tail, 0);
        assert_eq!(remapper.check_revocation(), Ok(()));
    }

    #[test]
    fn timed_out_assignment_closes_the_published_entry_without_reusing_the_queue() {
        let mut tables = intel_test_tables();
        let mut registers = intel_test_tables();
        let mut commands = [0; AMD_COMMAND_BUFFER_SIZE / 4];
        let mut completion = 0;
        let mut remapper = unresponsive_remapper(
            IommuKind::AmdVi, &mut tables, &mut registers, &mut commands, &mut completion,
        );
        let mut pages = domain_test_tables();
        let runtime = &mut remapper.units[0];
        runtime.resources.domain_tables = pages.0.as_mut_ptr() as u64;
        runtime.resources.domain_table_pages = DOMAIN_TABLE_PAGES;

        let timeout = Err(Error::CommandTimeout);
        assert_eq!(unsafe { remapper.assign(0, 1, 7, 4096, 4096) }, timeout);
        assert_eq!(tables.0[32], 0);
        assert_eq!(tables.0[40], 7);
        assert_eq!(remapper.check_revocation(), timeout);
        assert_eq!(unsafe { remapper.assign(0, 1, 8, 4096, 4096) }, timeout);
        assert_eq!(remapper.units[0].completion_value, 1);
    }

    #[test]
    fn rollback_visits_every_published_unit_and_preserves_the_failed_slot() {
        let mut tables = [intel_test_tables(), intel_test_tables(), intel_test_tables()];
        let mut registers = [intel_test_tables(), intel_test_tables(), intel_test_tables()];
        let mut commands = [[0; AMD_COMMAND_BUFFER_SIZE / 4]; 3];
        let mut completion = [0; 3];
        let mut remapper = DmaRemapper {
            topology: IommuTopology::new(IommuKind::AmdVi),
            units: [EMPTY_UNIT_RUNTIME; MAX_IOMMU_UNITS],
            interrupt_tables: [InterruptTable::default(); crate::pci::MAX_ASSIGNMENTS],
        };
        for index in 0..3 {
            let unit = unresponsive_remapper(
                IommuKind::AmdVi, &mut tables[index], &mut registers[index],
                &mut commands[index], &mut completion[index],
            );
            remapper.topology.push(unit.topology.units[0]).unwrap();
            remapper.units[index] = unit.units[0];
            tables[index].0[32] = 1;
            tables[index].0[40] = 7;
        }

        // 前の二台は公開済み。三台目には、申請前から同じ所有者の設定がある。
        let request = assignment::Assignment {
            segment: 0, requester: 1, domain: 7, base: 4096, size: 4096, code: &CodeRanges::default(),
        };
        unsafe { remapper.rollback_units(2, &request) };
        assert_eq!([tables[0].0[32], tables[1].0[32], tables[2].0[32]], [0, 0, 1]);
        assert_eq!(remapper.units[0].revocation_error, Some(Error::CommandTimeout));
        assert_eq!(remapper.units[1].revocation_error, Some(Error::CommandTimeout));
        assert_eq!(remapper.units[2].completion_value, 0);
    }

    #[test]
    fn timed_out_interrupt_publication_blocks_further_commands() {
        let mut tables = intel_test_tables();
        let mut registers = intel_test_tables();
        let mut commands = [0; AMD_COMMAND_BUFFER_SIZE / 4];
        let mut completion = 0;
        let mut remapper = unresponsive_remapper(
            IommuKind::AmdVi, &mut tables, &mut registers, &mut commands, &mut completion,
        );
        let mut interrupts = domain_test_tables();
        let runtime = &mut remapper.units[0];
        runtime.resources.domain_tables = interrupts.0.as_mut_ptr() as u64;
        runtime.resources.domain_table_pages = DOMAIN_TABLE_PAGES;
        tables.0[32] = 1;
        tables.0[40] = 7;
        tables.0[48] = AMD_INTERRUPT_VALID as u8;

        let timeout = Err(Error::CommandTimeout);
        assert_eq!(unsafe { remapper.route_amd_interrupts(0, 1, 7, 0, &[0x51]) }, timeout);
        assert_eq!(remapper.check_revocation(), timeout);
        assert_eq!(unsafe { remapper.detach(0, 1, 7) }, timeout);
        assert_eq!(remapper.units[0].completion_value, 1);
        assert_eq!(unsafe { remapper.contain_before_halt([(1, 7)].into_iter()) }, (1, 0));
        assert_eq!(tables.0[32], 0);
        assert_eq!(remapper.units[0].completion_value, 1);
    }

    #[test]
    fn terminal_stop_closes_all_matching_entries_before_a_timeout() {
        let mut tables = intel_test_tables();
        let mut registers = intel_test_tables();
        let mut commands = [0_u32; AMD_COMMAND_BUFFER_SIZE / 4];
        let mut completion = 0_u64;
        let mut remapper = unresponsive_remapper(
            IommuKind::AmdVi, &mut tables, &mut registers, &mut commands, &mut completion,
        );
        for (id, owner) in [(1, 7), (2, 8), (3, 9)] {
            tables.0[id * 32] = 1;
            tables.0[id * 32 + 8] = owner;
        }

        // 最初の無効化が応答しなくても、別の所有者を指定した 2 番だけが残る。
        let targets = [(1, 7), (2, 7), (3, 9)];
        assert_eq!(unsafe { remapper.contain_before_halt(targets.into_iter()) }, (2, 0));
        assert_eq!([tables.0[32], tables.0[64], tables.0[96]], [0, 1, 0]);
        assert_eq!([tables.0[40], tables.0[72], tables.0[104]], [7, 8, 9]);
        assert_eq!(remapper.units[0].completion_value, 1);
        assert_eq!(remapper.check_revocation(), Err(Error::CommandTimeout));
    }

    #[test]
    fn cleared_entry_is_not_proof_of_completed_dma_revocation() {
        for kind in [IommuKind::IntelVtd, IommuKind::AmdVi] {
            let mut tables = intel_test_tables();
            let base = tables.0.as_mut_ptr() as u64;
            let mut registers = intel_test_tables();
            let mut commands = [0_u32; AMD_COMMAND_BUFFER_SIZE / 4];
            let mut completion = 0_u64;

            let mut remapper = unresponsive_remapper(
                kind, &mut tables, &mut registers, &mut commands, &mut completion,
            );

            let (entry, stride, shift) = match kind {
                IommuKind::IntelVtd => {
                    tables.0[..8].copy_from_slice(&(base + 4096 + 1).to_le_bytes());
                    (4096 + 16, 16, 8)
                }
                IommuKind::AmdVi => (32, 32, 0),
            };
            let peer = entry + stride;
            for (offset, owner) in [(entry, 7_u64), (peer, 8_u64)] {
                tables.0[offset] = 1;
                tables.0[offset + 8..offset + 16].copy_from_slice(&(owner << shift).to_le_bytes());
            }

            assert_eq!(unsafe { remapper.detach(0, 1, 8) }, Err(Error::InvalidResources));
            assert_eq!(remapper.check_revocation(), Ok(()));
            assert_eq!(tables.0[entry], 1);

            let timeout = Err(Error::CommandTimeout);
            assert_eq!(unsafe { remapper.detach(0, 1, 7) }, timeout);
            assert_eq!(tables.0[entry], 0);

            // 先の失効が未確認のまま、別の機器の割り当てを解除済みにしない。
            assert_eq!(unsafe { remapper.detach(0, 2, 8) }, timeout);
            assert_eq!(tables.0[peer], 1);
            assert_eq!(unsafe { remapper.detach(0, 1, 7) }, timeout);
            assert_eq!(unsafe { remapper.assign(0, 1, 8, 4096, 4096) }, timeout);
            assert_eq!(unsafe { remapper.route_amd_interrupts(0, 1, 7, 0, &[64]) }, timeout);

            // 終了専用の遮断は別所有者に触れず、失効失敗後も残る表を閉じる。
            let tail = remapper.units[0].command_tail;
            assert_eq!(unsafe { remapper.contain_before_halt([(2, 7)].into_iter()) }, (0, 0));
            assert_eq!(tables.0[peer], 1);
            assert_eq!(unsafe { remapper.contain_before_halt([(2, 8)].into_iter()) }, (1, 0));
            assert_eq!(tables.0[peer], 0);
            assert_eq!(remapper.units[0].command_tail, tail);
            assert_eq!(remapper.check_revocation(), timeout);
            assert_eq!(unsafe { remapper.assign(0, 2, 8, 4096, 4096) }, timeout);
        }
    }

    #[test]
    fn protected_intel_needs_one_catch_all_and_interrupt_remapping() {
        let mut table = [0u8; 64];
        table[36] = 47;
        table[50] = 16;
        table[56..64].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
        for (ir, all, segment, allowed) in [(1,1,0,true), (0,1,0,false), (1,0,0,false), (1,1,1,false)] {
            table[37] = ir;
            table[52] = all;
            table[54] = segment;
            table[9] = 0;
            finish_table(&mut table, b"DMAR");
            assert_eq!(parse_dmar(&table).unwrap().dma_aliases().is_some(), allowed);
        }
    }

    #[test]
    fn live_dmar_routes_by_scope_and_keeps_firmware_memory_private() {
        let mut table = [0_u8; 120];
        table[36] = 47;
        table[37] = 1;
        // A graphics endpoint, a fallback unit and a 2-page graphics RMRR.
        table[50] = 24;
        table[56..64].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
        table[64..72].copy_from_slice(&[1, 8, 0, 0, 0, 0, 2, 0]);
        table[74] = 16;
        table[76] = 1;
        table[80..88].copy_from_slice(&0xfed9_1000u64.to_le_bytes());
        table[88] = 1;
        table[90] = 32;
        table[96..104].copy_from_slice(&0x100000u64.to_le_bytes());
        table[104..112].copy_from_slice(&0x101fffu64.to_le_bytes());
        table[112..120].copy_from_slice(&[1, 8, 0, 0, 0, 0, 2, 0]);
        finish_table(&mut table, b"DMAR");
        let mut topology = parse_dmar(&table).unwrap();
        assert_eq!(topology.initial_mappings().len(), 1);
        assert_eq!(topology.intel_unit(0x10), Some(0));
        assert_eq!(topology.physical_route(0x10, None), Err("firmware DMA reservation"));
        assert_eq!(topology.physical_route(0xa0, None), Ok(PhysicalRoute::Drhd(1)));
        assert_eq!(topology.select_intel_input(0x10), Err(Error::ReservedDevice));
        assert_eq!(topology.select_intel_input(0xa0), Ok(1));
        assert!(topology.initial_mappings().is_empty());
        assert_eq!(topology.reserved_mappings().len(), 1);
        assert!(!topology.overlaps_reservation(0xff000, 4096));
        assert!(topology.overlaps_reservation(0x101000, 4096));
        assert!(!topology.overlaps_reservation(0x102000, 4096));
        assert!(topology.exclude_private_ram(0x100000, 4096).is_err());
        assert!(topology.select_intel_input(0xb0).is_err());
        table[70] = 20;
        finish_table(&mut table, b"DMAR");
        assert_eq!(parse_dmar(&table).unwrap().select_intel_input(0xa0), Ok(0));
        table[118] = 20;
        finish_table(&mut table, b"DMAR");
        assert_eq!(parse_dmar(&table).unwrap().select_intel_input(0xa0), Err(Error::ReservedDevice));
        table[76] = 0;
        finish_table(&mut table, b"DMAR");
        assert!(parse_dmar(&table).unwrap().dma_aliases().is_none());
    }

    #[test]
    fn intel_input_rejects_unknown_and_pci_scopes() {
        let mut table = [0u8; 72];
        table[36] = 47;
        table[37] = 1;
        table[50] = 24;
        table[52] = 1;
        table[56..64].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
        table[65] = 8;
        for kind in [1, 2, 3, 4, 5, 255] {
            table[64] = kind;
            finish_table(&mut table, b"DMAR");
            let topology = parse_dmar(&table).unwrap();
            assert_eq!(topology.dma_aliases().is_some(), matches!(kind, 3 | 4));
        }
    }

    #[test]
    fn parses_intel_dmar_units() {
        let mut table = [0_u8; 64];
        table[48..50].copy_from_slice(&0_u16.to_le_bytes());
        table[50..52].copy_from_slice(&16_u16.to_le_bytes());
        table[52] = 1;
        table[54..56].copy_from_slice(&2_u16.to_le_bytes());
        table[56..64].copy_from_slice(&0xfed9_0000_u64.to_le_bytes());
        finish_table(&mut table, b"DMAR");
        let topology = parse_dmar(&table).unwrap();
        assert_eq!(topology.kind(), IommuKind::IntelVtd);
        assert_eq!(topology.units()[0].segment, 2);
        assert!(topology.units()[0].include_all);
        assert!(topology.covers_requester(2, 0x00f8));
        assert!(!topology.covers_requester(0, 0x00f8));
    }

    #[test]
    fn parses_a_direct_requester_scope_for_an_intel_unit() {
        let mut table = [0_u8; 72];
        table[48..50].copy_from_slice(&0_u16.to_le_bytes());
        table[50..52].copy_from_slice(&24_u16.to_le_bytes());
        table[56..64].copy_from_slice(&0xfed9_0000_u64.to_le_bytes());
        table[64] = 1;
        table[65] = 8;
        table[69] = 0;
        table[70] = 2;
        table[71] = 0;
        finish_table(&mut table, b"DMAR");
        let topology = parse_dmar(&table).unwrap();
        assert!(topology.units()[0].covers_requester(0x0010));
        assert!(!topology.units()[0].covers_requester(0x0018));
    }

    #[test]
    fn rejects_an_unresolved_multi_hop_intel_scope() {
        let mut table = [0_u8; 74];
        table[36] = 47;
        table[48..50].copy_from_slice(&0_u16.to_le_bytes());
        table[50..52].copy_from_slice(&26_u16.to_le_bytes());
        table[56..64].copy_from_slice(&0xfed9_0000_u64.to_le_bytes());
        table[64] = 1;
        table[65] = 10;
        table[69] = 0;
        table[70] = 1;
        table[72] = 2;
        finish_table(&mut table, b"DMAR");
        assert_eq!(parse_dmar(&table), Err(Error::UnsupportedHardware));
    }

    #[test]
    fn parses_the_dmar_host_address_width() {
        let mut table = [0_u8; 64];
        table[36] = 38;
        table[48..50].copy_from_slice(&0_u16.to_le_bytes());
        table[50..52].copy_from_slice(&16_u16.to_le_bytes());
        table[52] = 1;
        table[56..64].copy_from_slice(&0xfed9_0000_u64.to_le_bytes());
        finish_table(&mut table, b"DMAR");
        assert_eq!(parse_dmar(&table).unwrap().intel_host_address_width, 39);
    }

    #[test]
    fn explicit_intel_scope_precedes_the_include_all_unit() {
        let mut topology = IommuTopology::new(IommuKind::IntelVtd);
        topology
            .push(IommuUnit {
                segment: 0,
                register_base: 0xfed9_0000,
                include_all: true,
                scope_requesters: [0; MAX_UNIT_SCOPES],
                scope_count: 0,
            })
            .unwrap();
        let mut scoped = [0; MAX_UNIT_SCOPES];
        scoped[0] = 0x0010;
        topology
            .push(IommuUnit {
                segment: 0,
                register_base: 0xfed9_1000,
                include_all: false,
                scope_requesters: scoped,
                scope_count: 1,
            })
            .unwrap();
        assert!(!topology.unit_handles_requester(0, 0, 0x0010));
        assert!(topology.unit_handles_requester(1, 0, 0x0010));
        assert!(topology.unit_handles_requester(0, 0, 0x0018));
        assert!(topology.covers_requester(0, 0x0018));
    }

    #[test]
    fn parses_intel_rmrr_for_a_direct_pci_endpoint() {
        let mut table = [0_u8; 96];
        table[48..50].copy_from_slice(&0_u16.to_le_bytes());
        table[50..52].copy_from_slice(&16_u16.to_le_bytes());
        table[52] = 1;
        table[56..64].copy_from_slice(&0xfed9_0000_u64.to_le_bytes());
        table[64..66].copy_from_slice(&1_u16.to_le_bytes());
        table[66..68].copy_from_slice(&32_u16.to_le_bytes());
        table[72..80].copy_from_slice(&0x7a00_0000_u64.to_le_bytes());
        table[80..88].copy_from_slice(&0x7bff_ffff_u64.to_le_bytes());
        table[88] = 1;
        table[89] = 8;
        table[93] = 0;
        table[94] = 2;
        table[95] = 0;
        finish_table(&mut table, b"DMAR");
        let topology = parse_dmar(&table).unwrap();
        assert_eq!(
            topology.reserved_mappings(),
            &[ReservedMapping {
                segment: 0,
                requester: 0x0010,
                base: 0x7a00_0000,
                limit: 0x7bff_ffff,
            }]
        );
    }

    #[test]
    fn ivhd_report_preserves_unit_and_inclusive_ranges() {
        let mut table = [0_u8; 84];
        table[48] = 0x10;
        table[50] = 36;
        table[52] = 0x18;
        table[56..64].copy_from_slice(&0xfeb8_0000_u64.to_le_bytes());
        table[72..].copy_from_slice(&[2, 8, 0, 0, 3, 0x20, 1, 0, 4, 0x27, 1, 0]);
        finish_table(&mut table, b"IVRS");

        let mut ranges = [(0, 0, 0); 2];
        let mut count = 0;
        parse_ivrs_with(&table, |unit, first, last| {
            ranges[count] = (unit, first, last);
            count += 1;
        }).unwrap();
        assert_eq!(ranges, [(0x18, 8, 8), (0x18, 0x120, 0x127)]);
    }

    #[test]
    fn physical_assignment_distinguishes_multiple_units_from_multiple_segments() {
        let mut table = [0_u8; 96];
        for (start, base) in [(48, 0xfeb8_0000_u64), (72, 0xfeb9_0000)] {
            table[start] = 0x10;
            table[start + 2] = 24;
            table[start + 4] = 0x18;
            table[start + 8..start + 16].copy_from_slice(&base.to_le_bytes());
        }
        finish_table(&mut table, b"IVRS");
        let units = parse_ivrs(&table).unwrap();
        assert_eq!(units.physical_rejection(), Some("AMD-Vi requires exactly one remapping unit"));
        assert!(!units.physical_scope(0x38, Some(0x18)));

        table[88] = 1;
        finish_table(&mut table, b"IVRS");
        let segments = parse_ivrs(&table).unwrap();
        assert_eq!(segments.physical_rejection(), Some("only PCI segment 0 is supported"));
        assert!(!segments.physical_scope(0x38, Some(0x18)));
    }

    #[test]
    fn physical_assignment_requires_one_consistent_amd_unit() {
        let mut table = [0_u8; 104];
        for start in [48, 76] {
            table[start] = 0x10;
            table[start + 2] = 28;
            table[start + 4] = 0x18;
            table[start + 8..start + 16].copy_from_slice(&0xfeb8_0000_u64.to_le_bytes());
            table[start + 24..start + 28].copy_from_slice(&[2, 0x38, 0, 0]);
        }
        finish_table(&mut table, b"IVRS");
        let mut topology = parse_ivrs(&table).unwrap();
        assert_eq!(topology.physical_route(0x38, Some(0x18)), Ok(PhysicalRoute::Ivhd(0x18)));
        assert!(topology.physical_scope(0x38, Some(0x18)));
        assert!(!topology.physical_scope(0x38, None));
        assert!(!topology.physical_scope(0x38, Some(0x19)));
        assert!(!topology.physical_scope(0x18, Some(0x18)));
        topology.record_alias(DmaAlias { first: 0x30, last: 0x37, target: 0x38 });
        assert!(!topology.physical_scope(0x38, Some(0x18)));
        assert!(!topology.physical_scope(0x31, Some(0x18)));

        table[80] = 0x19;
        finish_table(&mut table, b"IVRS");
        let ambiguous = parse_ivrs(&table).unwrap();
        assert!(!ambiguous.physical_scope(0x38, Some(0x19)));

        table[76] = 0x20;
        finish_table(&mut table, b"IVRS");
        assert!(!parse_ivrs(&table).unwrap().physical_scope(0x38, Some(0x18)));
    }

    #[test]
    fn parses_single_and_range_aliases_after_extended_ivhd_header() {
        let mut table = [0_u8; 108];
        table[48] = 0x11;
        table[50] = 60;
        table[56..64].copy_from_slice(&0xfeb8_0000_u64.to_le_bytes());
        table[88..96].copy_from_slice(&[0x42, 8, 1, 0, 0, 16, 2, 0]);
        table[96..104].copy_from_slice(&[0x43, 24, 3, 0, 0, 32, 4, 0]);
        table[104..].copy_from_slice(&[4, 31, 3, 0]);
        finish_table(&mut table, b"IVRS");

        let topology = parse_ivrs(&table).unwrap();
        assert_eq!(topology.dma_aliases().unwrap(), &[
            DmaAlias { first: 0x108, last: 0x108, target: 0x210 },
            DmaAlias { first: 0x318, last: 0x31f, target: 0x420 },
        ]);
    }

    #[test]
    fn rejects_truncated_and_reversed_ivhd_ranges() {
        let mut topology = IommuTopology::new(IommuKind::AmdVi);
        for entries in [
            &[0x42, 1, 0, 0][..],
            &[3, 8, 0, 0],
            &[3, 8, 0, 0, 4, 7, 0, 0],
            &[4, 8, 0, 0],
        ] {
            assert_eq!(read_ivhd_aliases(entries, &mut topology), Err(Error::InvalidTable));
        }
    }

    #[test]
    fn incomplete_alias_information_cannot_be_used_for_assignment() {
        let mut topology = IommuTopology::new(IommuKind::AmdVi);
        read_ivhd_aliases(&[0xf0, 0, 0, 0], &mut topology).unwrap();
        assert!(topology.dma_aliases().is_none());

        let mut topology = IommuTopology::new(IommuKind::AmdVi);
        for target in 0..=MAX_ALIAS_RANGES as u16 {
            topology.record_alias(DmaAlias { first: 8, last: 8, target });
        }
        assert!(topology.dma_aliases().is_none());
    }

    #[test]
    fn parses_amd_ivrs_units() {
        let mut table = [0_u8; 72];
        table[48..50].copy_from_slice(&0x10_u16.to_le_bytes());
        table[50..52].copy_from_slice(&24_u16.to_le_bytes());
        table[56..64].copy_from_slice(&0xfeb8_0000_u64.to_le_bytes());
        table[64..66].copy_from_slice(&1_u16.to_le_bytes());
        finish_table(&mut table, b"IVRS");
        let topology = parse_ivrs(&table).unwrap();
        assert_eq!(topology.kind(), IommuKind::AmdVi);
        assert_eq!(topology.units()[0].segment, 1);
    }

    #[test]
    fn rejects_a_bad_checksum() {
        let mut table = [0_u8; 64];
        finish_table(&mut table, b"DMAR");
        table[20] = 1;
        assert_eq!(parse_dmar(&table), Err(Error::InvalidTable));
    }

    #[test]
    fn rejects_zero_length_remapping_structures() {
        let mut table = [0_u8; 52];
        finish_table(&mut table, b"DMAR");
        assert_eq!(parse_dmar(&table), Err(Error::InvalidTable));
    }

    #[test]
    fn deny_all_tables_cover_each_architectures_requester_space() {
        assert_eq!(deny_all_table_pages(IommuKind::IntelVtd), INTEL_TABLE_PAGES);
        assert_eq!(deny_all_table_pages(IommuKind::AmdVi), 512);
        assert_eq!(AMD_DEVICE_TABLE_SIZE, 0x1ff);
        assert_eq!(
            IommuResources::required_pages(IommuKind::IntelVtd),
            (INTEL_TABLE_PAGES, 0, 0, 0)
        );
        assert_eq!(
            IommuResources::required_pages(IommuKind::AmdVi),
            (512, DOMAIN_TABLE_PAGES, 4, 1)
        );
    }

    #[test]
    fn intel_tables_map_only_the_reserved_requester_range() {
        let mut tables = intel_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let mapping = ReservedMapping {
            segment: 0,
            requester: 0x0010,
            base: 0x2000_0000,
            limit: 0x203f_ffff,
        };
        unsafe {
            build_intel_tables(base, &[mapping], None, intel_test_capabilities(true)).unwrap()
        };
        let root = unsafe { read_volatile(base as *const u64) };
        assert_ne!(root & 1, 0);
        let context = root & !0xfff;
        let display_context = unsafe { read_volatile((context + 0x10 * 16) as *const u64) };
        let unrelated_context = unsafe { read_volatile((context + 0x18 * 16) as *const u64) };
        assert_ne!(display_context & 1, 0);
        assert_eq!(unrelated_context, 0);
    }

    #[test]
    fn deferred_display_uses_a_temporary_translated_identity_context() {
        let mut tables = intel_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let mapping = ReservedMapping {
            segment: 0,
            requester: 0x0010,
            base: 0x4_2000_0000,
            limit: 0x4_203f_ffff,
        };
        let next_page = unsafe {
            build_intel_tables(
                base,
                &[mapping],
                Some(0x0010),
                intel_test_capabilities(true),
            )
            .unwrap()
        };
        let context = unsafe { read_volatile(base as *const u64) } & !0xfff;
        let low = unsafe { read_volatile((context + 0x10 * 16) as *const u64) };
        let high = unsafe { read_volatile((context + 0x10 * 16 + 8) as *const u64) };
        assert_ne!(low & !0xfff, 0);
        assert_eq!(low & 0xf, INTEL_CONTEXT_PRESENT);
        assert_eq!(high, (1_u64 << 8) | 2);
        assert_eq!(next_page, 5);
    }

    #[test]
    fn private_ram_and_firmware_reservations_are_disjoint_in_either_order() {
        let mut topology = IommuTopology::new(IommuKind::IntelVtd);
        topology.push(IommuUnit {
            register_base: 0xfed9_0000,
            include_all: true,
            ..EMPTY_UNIT
        }).unwrap();
        topology.reserve_identity_range(0, 1, 0x1000, 0x2fff).unwrap();
        let invalid = Err(Error::InvalidResources);
        assert_eq!(topology.exclude_private_ram(0x2000, 0x2000), invalid);
        topology.exclude_private_ram(0x3000, 0x2000).unwrap();
        assert_eq!(topology.reserve_identity_range(0, 2, 0x4000, 0x5fff), invalid);
        assert_eq!(topology.reserve_identity_range(0, 1, 0x1000, 0x5fff), invalid);
        topology.reserve_identity_range(0, 1, 0x5000, 0x5fff).unwrap();
        assert_eq!(topology.reserved_mappings().len(), 2);
    }

    #[test]
    fn device_assignment_checks_the_whole_physical_range_before_mmio() {
        for kind in [IommuKind::AmdVi, IommuKind::IntelVtd] {
            let mut topology = IommuTopology::new(kind);
            topology.exclude_private_ram(0x3000, 0x2000).unwrap();
            topology.exclude_private_ram(0x8000, 0x1000).unwrap();
            // ユニットがないため、境界検査を通った範囲だけが機器検索まで進む。
            let mut remapper = unsafe { DmaRemapper::initialize(topology, &[], None) }.unwrap();
            for (base, size) in [(0x2000, 0x2000), (0x4000, 0x2000), (0x1000, 0x9000),
                                 (0x8000, 0x1000), (u64::MAX - 4095, 4096)] {
                assert_eq!(unsafe { remapper.assign(0, 1, 3, base, size) }, Err(Error::InvalidResources));
            }
            for (base, size) in [(0x1000, 0x2000), (0x5000, 0x3000), (0x9000, 0x1000)] {
                assert_eq!(unsafe { remapper.assign(0, 1, 3, base, size) }, Err(Error::DeviceNotCovered));
            }
            assert!(matches!(unsafe { DmaRemapper::initialize(topology, &[], Some(1)) },
                             Err(Error::InvalidResources)));
        }
    }

    #[test]
    fn private_ram_exclusions_fail_closed_on_invalid_or_excess_ranges() {
        let mut topology = IommuTopology::new(IommuKind::AmdVi);
        let invalid = Err(Error::InvalidResources);
        for (base, size) in [(0, 4096), (1, 4096), (4096, 0), (4096, 4097), (u64::MAX - 4095, 4096)] {
            assert_eq!(topology.exclude_private_ram(base, size), invalid);
        }
        for page in 1..=crate::manifest::MAX_DOMAIN_COUNT {
            topology.exclude_private_ram(page as u64 * 4096, 4096).unwrap();
        }
        assert_eq!(topology.exclude_private_ram(0x100000, 4096), invalid);
        assert!(topology.intersects_private(0x1000, 0x1fff));
    }

    #[test]
    fn gop_identity_range_is_scoped_to_one_covered_requester() {
        let mut topology = IommuTopology::new(IommuKind::IntelVtd);
        topology
            .push(IommuUnit {
                segment: 0,
                register_base: 0xfed9_0000,
                include_all: true,
                ..EMPTY_UNIT
            })
            .unwrap();
        topology
            .reserve_identity_range(0, 0x0010, 0x8000_0000, 0x803f_ffff)
            .unwrap();
        assert_eq!(
            topology.reserved_mappings(),
            &[ReservedMapping {
                segment: 0,
                requester: 0x0010,
                base: 0x8000_0000,
                limit: 0x803f_ffff,
            }]
        );
        assert_eq!(
            topology.reserve_identity_range(0, 0x0010, 0x8000_1000, 0x8000_1fff),
            Ok(())
        );
        assert_eq!(topology.reserved_mappings().len(), 1);
    }

    #[test]
    fn overlapping_reserved_ranges_are_merged_before_table_construction() {
        let mut topology = IommuTopology::new(IommuKind::IntelVtd);
        topology
            .push(IommuUnit {
                segment: 0,
                register_base: 0xfed9_0000,
                include_all: true,
                ..EMPTY_UNIT
            })
            .unwrap();
        topology
            .reserve_identity_range(0, 0x0010, 0x7800_0000, 0x7fff_ffff)
            .unwrap();
        topology
            .reserve_identity_range(0, 0x0010, 0x7780_0000, 0x780f_ffff)
            .unwrap();
        assert_eq!(
            topology.reserved_mappings(),
            &[ReservedMapping {
                segment: 0,
                requester: 0x0010,
                base: 0x7780_0000,
                limit: 0x7fff_ffff,
            }]
        );
    }

    #[test]
    fn intel_domain_tables_translate_iova_to_domain_ram() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let mut arena = TableArena {
            base,
            next_page: 0,
            page_count: DOMAIN_TABLE_PAGES,
        };
        let root = unsafe { arena.allocate().unwrap() };
        unsafe {
            map_domain_memory(IommuKind::IntelVtd, root, 0x2000_0000, 8192, &mut arena, &CodeRanges::default()).unwrap()
        };
        let level3 = unsafe { read_volatile(root as *const u64) } & 0x000f_ffff_ffff_f000;
        let level2 = unsafe { read_volatile(level3 as *const u64) } & 0x000f_ffff_ffff_f000;
        let level1 = unsafe { read_volatile(level2 as *const u64) } & 0x000f_ffff_ffff_f000;
        assert_eq!(unsafe { read_volatile(level1 as *const u64) }, 0x2000_0003);
        assert_eq!(
            unsafe { read_volatile((level1 + 8) as *const u64) },
            0x2000_1003
        );
    }

    #[test]
    fn intel_domain_tables_keep_the_assigned_requesters_reserved_dma_range() {
        let mut tables = intel_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let mut runtime = UnitRuntime {
            resources: IommuResources {
                remapping_table: base,
                ..EMPTY_RESOURCES
            },
            next_domain_page: 1,
            ..EMPTY_UNIT_RUNTIME
        };
        let root = base;

        unsafe {
            map_domain_reserved_identity(
                &mut runtime,
                root,
                0x2000_0000,
                0x201f_ffff,
                false,
            )
            .unwrap()
        };

        let level3 = unsafe { read_volatile(root as *const u64) } & 0x000f_ffff_ffff_f000;
        let level2 = unsafe { read_volatile(level3 as *const u64) } & 0x000f_ffff_ffff_f000;
        let level1 = unsafe { read_volatile((level2 + 0x100 * 8) as *const u64) }
            & 0x000f_ffff_ffff_f000;
        assert_ne!(level1, 0);
        assert_eq!(unsafe { read_volatile(level1 as *const u64) }, 0x2000_0003);
    }

    #[test]
    fn intel_capabilities_reject_register_invalidation_on_version_six() {
        let capability = 6 | (1 << 10) | (47 << 16);
        assert_eq!(
            IntelVtdCapabilities::decode(0x60, capability, 0, 48),
            Err(Error::UnsupportedHardware)
        );
    }

    #[test]
    fn intel_capabilities_limit_domain_and_host_address_widths() {
        // Four-level SAGAW and a 39-bit MGAW is a valid combination on older
        // Intel client IOMMUs.
        let capability = 1 | (1 << 10) | (38 << 16);
        let decoded = IntelVtdCapabilities::decode(0x15, capability, 1, 48).unwrap();
        assert_eq!(decoded.major, 1);
        assert_eq!(decoded.minor, 5);
        assert_eq!(decoded.maximum_guest_address_width, 39);
        assert_eq!(decoded.maximum_host_address_width, 48);
        assert_eq!(decoded.maximum_domain_id, 63);
        assert!(!decoded.accepts_guest_range(1_u64 << 39, 4096));
        assert!(decoded.accepts_guest_range((1_u64 << 39) - 4096, 4096));
        assert!(decoded.accepts_host_range(1_u64 << 39, 4096));
        assert!(decoded.coherent_page_walks);
        assert!(!decoded.write_drain);
        assert!(!decoded.read_drain);
    }

    #[test]
    fn dma_width_constrains_device_addresses_independently_of_host_ram() {
        let limits = |bits: u64| {
            let capability = 1 | (1 << 10) | ((bits - 1) << 16);
            IntelVtdCapabilities::decode(0x15, capability, 1, 48).unwrap()
        };
        let narrow = limits(32);
        let wide = limits(64);
        let boundary = 1_u64 << 32;

        assert!(narrow.accepts_host_range(boundary, 4096));
        assert!(narrow.accepts_guest_range(boundary - 4096, 4096));
        assert!(!narrow.accepts_guest_range(boundary - 4096, 4097));
        assert!(!narrow.accepts_guest_range(boundary, 4096));
        assert!(wide.accepts_guest_range(boundary, 4096));
        assert!(wide.accepts_guest_range(u64::MAX - 4095, 4096));
        assert!(!wide.accepts_guest_range(u64::MAX - 4095, 4097));
        assert!(!wide.accepts_guest_range(0, 0));
        assert!(!wide.accepts_host_range(1_u64 << 48, 4096));
    }

    #[test]
    fn intel_invalidation_requires_reported_global_completion() {
        assert!(intel_context_global_invalidation_completed(
            INTEL_CONTEXT_ACTUAL_GLOBAL
        ));
        assert!(!intel_context_global_invalidation_completed(0));
        assert!(intel_iotlb_global_invalidation_completed(
            INTEL_IOTLB_ACTUAL_GLOBAL
        ));
        assert!(!intel_iotlb_global_invalidation_completed(0));
        assert_eq!(
            intel_iotlb_global_invalidation_command(true, true),
            INTEL_INVALIDATE_IOTLB
                | INTEL_IOTLB_GLOBAL
                | INTEL_IOTLB_DRAIN_WRITES
                | INTEL_IOTLB_DRAIN_READS
        );
    }

    #[test]
    fn intel_identity_map_falls_back_to_four_kib_pages() {
        let mut tables = intel_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let mapping = ReservedMapping {
            segment: 0,
            requester: 0x0010,
            base: 0x2000_0000,
            limit: 0x201f_ffff,
        };
        unsafe {
            build_intel_tables(base, &[mapping], None, intel_test_capabilities(false)).unwrap()
        };
        let context = unsafe { read_volatile(base as *const u64) } & !0xfff;
        let second_level = unsafe { read_volatile((context + 0x10 * 16) as *const u64) } & !0xfff;
        let level3 = unsafe { read_volatile(second_level as *const u64) } & !0xfff;
        let level2 = unsafe { read_volatile(level3 as *const u64) } & !0xfff;
        let entry = unsafe { read_volatile((level2 + 0x100 * 8) as *const u64) };
        assert_eq!(entry & (1 << 7), 0);
        let level1 = entry & !0xfff;
        assert_eq!(unsafe { read_volatile(level1 as *const u64) }, 0x2000_0003);
    }

    #[test]
    fn intel_tables_fit_the_hardware_domain_without_large_pages() {
        let mut tables = intel_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let reserved = ReservedMapping {
            segment: 0,
            requester: 0x0010,
            base: 0x8000_0000,
            limit: 0x87ff_ffff,
        };
        let next_page = unsafe {
            build_intel_tables(
                base,
                &[reserved],
                Some(0x0010),
                intel_test_capabilities(false),
            )
            .unwrap()
        };
        let mut runtime = UnitRuntime {
            resources: IommuResources {
                remapping_table: base,
                ..EMPTY_RESOURCES
            },
            next_domain_page: next_page,
            ..EMPTY_UNIT_RUNTIME
        };
        let domain_root = ensure_domain_mapping(
            IommuKind::IntelVtd,
            &mut runtime,
            2,
            0x4000_1000,
            512 * 1024 * 1024,
            &CodeRanges::default(),
        )
        .unwrap();
        unsafe {
            map_domain_reserved_identity(
                &mut runtime,
                domain_root,
                reserved.base,
                reserved.limit,
                false,
            )
            .unwrap()
        };
        assert!(runtime.next_domain_page < INTEL_TABLE_PAGES);
    }

    #[test]
    fn intel_live_context_permits_only_one_direct_requester() {
        let mut tables = intel_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let mut registers = intel_test_tables();
        let mut commands = [0; AMD_COMMAND_BUFFER_SIZE / 4];
        let mut completion = 0;
        let mut remapper = unresponsive_remapper(
            IommuKind::IntelVtd, &mut tables, &mut registers, &mut commands, &mut completion,
        );
        let runtime = &mut remapper.units[0];
        runtime.next_domain_page = 1;
        let mut code = CodeRanges::default();
        code.insert(4096, 4096).unwrap();
        let root = ensure_domain_mapping(
            IommuKind::IntelVtd, runtime, 6, 0x4000_0000, DMA_LARGE_PAGE, &code,
        ).unwrap();
        let context = runtime.next_domain_page * 4096;
        runtime.next_domain_page += 1;
        tables.0[..8].copy_from_slice(&(base + context as u64 + 1).to_le_bytes());
        let entry = context + 0xa0 * 16;
        tables.0[entry..entry + 8].copy_from_slice(&(root | 1).to_le_bytes());
        tables.0[entry + 8..entry + 16].copy_from_slice(&0x602u64.to_le_bytes());
        unsafe {
            assert!(remapper.intel_context_matches(0xa0, 6));
            assert!(!remapper.intel_context_matches(0xa0, 7));
            assert!(!remapper.intel_context_matches(0xa8, 6));
            tables.0[entry + 16] = 1;
            assert!(!remapper.intel_context_matches(0xa0, 6));
            tables.0[entry + 16] = 0;
            tables.0[16] = 1;
            assert!(!remapper.intel_context_matches(0xa0, 6));
        }
    }

    #[test]
    fn intel_dma_verifies_exclusions_and_adjacent_permissions() {
        let mut tables = intel_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let host_base = 0x4000_0000;
        let size = DMA_LARGE_PAGE * 2;
        let mut code = CodeRanges::default();
        code.insert(4096, 4096).unwrap();
        let mut arena = TableArena { base, next_page: 1, page_count: INTEL_TABLE_PAGES };
        let root = unsafe { arena.allocate().unwrap() };
        let kind = IommuKind::IntelVtd;
        let layout = DmaLayout { kind, host_base, size, code: &code };
        unsafe {
            map_domain_memory(kind, root, host_base, size, &mut arena, &code).unwrap();
            layout.verify(root, &arena).unwrap();
            let leaf = (root + 3 * 4096) as *mut u64;
            assert_eq!(leaf.read(), host_base | 3);
            assert_eq!(leaf.add(1).read(), 0);
            assert_eq!(leaf.add(2).read(), (host_base + 8192) | 3);
            leaf.add(1).write((host_base + 4096) | 3);
            assert!(layout.verify(root, &arena).is_err());
            leaf.add(1).write(0);
            leaf.write(host_base | 7);
            assert!(layout.verify(root, &arena).is_err());
        }
    }

    #[test]
    fn isolated_dma_skips_code_without_moving_adjacent_pages() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let host = 0x4000_0000;
        let bytes = DMA_LARGE_PAGE * 4;
        let mut code = CodeRanges::default();
        code.insert(DMA_LARGE_PAGE - 1, DMA_LARGE_PAGE + 2).unwrap();
        let pages = IommuResources::isolated_amd_pages(host, bytes, &code);
        assert_eq!(pages, 6);
        let mut arena = TableArena { base, next_page: 0, page_count: pages };
        let root = unsafe { arena.allocate().unwrap() };
        unsafe { map_domain_memory(IommuKind::AmdVi, root, host, bytes, &mut arena, &code).unwrap() };
        assert_eq!(arena.next_page, 5);

        // 第1・第3区間の端だけを分割し、第2区間は全体を空にする。
        let directory = (base + 8192) as *const u64;
        let flags = AMD_PTE_READ_WRITE | AMD_PTE_PRESENT;
        let first = (base + 3 * 4096) as *const u64;
        let third = (base + 4 * 4096) as *const u64;
        unsafe {
            assert_eq!(first.add(510).read(), (host + 510 * 4096) | flags);
            assert_eq!(first.add(511).read(), 0);
            assert_eq!(directory.add(1).read(), 0);
            assert_eq!(third.read(), 0);
            assert_eq!(third.add(1).read(), (host + DMA_LARGE_PAGE * 2 + 4096) | flags);
            assert_eq!(directory.add(3).read(), (host + DMA_LARGE_PAGE * 3) | flags);
        }
    }

    #[test]
    fn failed_second_dma_allocation_keeps_the_first_mapping_intact() {
        let mut tables = domain_test_tables();
        let mut runtime = EMPTY_UNIT_RUNTIME;
        runtime.resources.domain_tables = tables.0.as_mut_ptr() as u64;
        runtime.resources.domain_table_pages = DOMAIN_TABLE_PAGES;
        let mut code = CodeRanges::default();
        code.insert(4096, 4096).unwrap();

        // どちらも機器側は 0 番地から、ホスト側は 4 GiB を超える別々の領域を使う。
        let kind = IommuKind::AmdVi;
        let first = ensure_domain_mapping(kind, &mut runtime, 5, 1 << 33, 512 << 20, &code).unwrap();
        let used = runtime.next_domain_page;
        let original = tables.0[..used * 4096].to_vec();
        runtime.resources.domain_table_pages = used + 2;
        let before = runtime;
        assert_eq!(
            ensure_domain_mapping(kind, &mut runtime, 6, 1 << 34, 480 << 20, &code),
            Err(Error::TableExhausted)
        );
        assert_eq!(runtime, before);
        assert_eq!(&tables.0[..used * 4096], original.as_slice());

        runtime.resources.domain_table_pages = DOMAIN_TABLE_PAGES;
        let second = ensure_domain_mapping(kind, &mut runtime, 6, 1 << 34, 480 << 20, &code).unwrap();
        assert_eq!(second, first + used as u64 * 4096);
        assert_eq!(&tables.0[..used * 4096], original.as_slice());
    }

    #[test]
    fn isolated_dma_stops_at_the_last_page_of_linux_ram() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let host = 0x4000_0000;
        let size = 512 * 1024 * 1024;
        let windows = 32 * 1024 * 1024 + 64 * 4096;
        let limit = size - windows - crate::memory::CodeStaging::SIZE;
        let mut excluded = CodeRanges::default();
        excluded.insert(limit, size - limit).unwrap();

        let mut arena = TableArena { base, next_page: 0, page_count: 4 };
        let root = unsafe { arena.allocate().unwrap() };
        let layout = DmaLayout { kind: IommuKind::AmdVi, host_base: host, size, code: &excluded };
        unsafe {
            map_domain_memory(IommuKind::AmdVi, root, host, size, &mut arena, &excluded).unwrap();
            layout.verify(root, &arena).unwrap();
            let leaves = (base + 3 * 4096) as *mut u64;
            let first = ((limit % DMA_LARGE_PAGE) / 4096) as usize;
            let flags = AMD_PTE_PRESENT | AMD_PTE_READ_WRITE;
            assert_eq!(leaves.add(first - 1).read(), (host + limit - 4096) | flags);
            assert_eq!(leaves.add(first).read(), 0);

            // 共有窓の末端に大ページを復元した場合も、読み戻しで検出する。
            let directory = (base + 2 * 4096) as *mut u64;
            assert_eq!(directory.add(255).read(), 0);
            directory.add(255).write((host + size - DMA_LARGE_PAGE) | flags);
            assert_eq!(layout.verify(root, &arena), Err(Error::InvalidResources));
        }
    }

    #[test]
    fn extended_code_window_is_outside_device_dma() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let host = 0x4000_0000;
        let size = 512 * 1024 * 1024;
        let windows = 32 * 1024 * 1024 + crate::manifest::DEVICE_WINDOW_BYTES;
        let limit = size - windows - crate::memory::CodeStaging::LIST_SIZE;
        let mut excluded = CodeRanges::default();
        excluded.insert(limit, size - limit).unwrap();
        assert_eq!(limit % DMA_LARGE_PAGE, 0);

        let mut arena = TableArena { base, next_page: 0, page_count: 4 };
        let root = unsafe { arena.allocate().unwrap() };
        let layout = DmaLayout { kind: IommuKind::AmdVi, host_base: host, size, code: &excluded };
        unsafe {
            map_domain_memory(IommuKind::AmdVi, root, host, size, &mut arena, &excluded).unwrap();
            layout.verify(root, &arena).unwrap();
            let directory = (base + 2 * 4096) as *mut u64;
            let first = (limit / DMA_LARGE_PAGE) as usize;
            let flags = AMD_PTE_PRESENT | AMD_PTE_READ_WRITE;
            assert_eq!(directory.add(first - 1).read(), (host + limit - DMA_LARGE_PAGE) | flags);
            assert_eq!(directory.add(first).read(), 0);
            directory.add(first).write((host + limit) | flags);
            assert_eq!(layout.verify(root, &arena), Err(Error::InvalidResources));
        }
    }

    #[test]
    fn module_pages_below_the_staging_window_stay_outside_dma() {
        let size = 512 << 20;
        let stage = size - (32 << 20) - crate::manifest::DEVICE_WINDOW_BYTES
            - crate::memory::CodeStaging::LIST_SIZE;
        let limit = stage - 3 * 4096;
        let mut excluded = CodeRanges::default();
        excluded.insert(limit, size - limit).unwrap();

        for kind in [IommuKind::AmdVi, IommuKind::IntelVtd] {
            let mut tables = domain_test_tables();
            let base = tables.0.as_mut_ptr() as u64;
            let mut arena = TableArena { base, next_page: 0, page_count: DOMAIN_TABLE_PAGES };
            let host = 0x4000_0000;
            let layout = DmaLayout { kind, host_base: host, size, code: &excluded };
            let flags = if kind == IommuKind::AmdVi { AMD_PTE_PRESENT | AMD_PTE_READ_WRITE } else { 3 };

            // 試験用変換表の末尾で、通常 RAM の最後と予約した全ページを読み戻す。
            unsafe {
                let root = arena.allocate().unwrap();
                map_domain_memory(kind, root, host, size, &mut arena, &excluded).unwrap();
                layout.verify(root, &arena).unwrap();
                let leaf = (base + (arena.next_page - 1) as u64 * 4096) as *mut u64;
                assert_eq!(leaf.add(508).read(), (host + limit - 4096) | flags);
                assert_eq!(leaf.add(509).read(), 0);
                assert_eq!(leaf.add(510).read(), 0);
                assert_eq!(leaf.add(511).read(), 0);

                leaf.add(511).write((host + stage - 4096) | flags);
                assert_eq!(layout.verify(root, &arena), Err(Error::InvalidResources));
            }
        }
    }

    #[test]
    fn isolated_dma_reads_back_holes_aliases_and_unused_slots() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let host_base = 0x4000_0000;
        let size = DMA_LARGE_PAGE + 4096;
        let mut code = CodeRanges::default();
        code.insert(0, 4096).unwrap();
        let layout = DmaLayout { kind: IommuKind::AmdVi, host_base, size, code: &code };
        let mut arena = TableArena { base, next_page: 1, page_count: 6 };
        let root = unsafe { arena.allocate().unwrap() };
        unsafe { map_domain_memory(IommuKind::AmdVi, root, host_base, size, &mut arena, &code).unwrap() };
        let first = base + 4 * 4096;
        let last = base + 5 * 4096;
        let alias = host_base | AMD_PTE_PRESENT | AMD_PTE_READ_WRITE;

        for address in [root, root + 8, first, first + 8, last + 8] {
            let entry = address as *mut u64;
            unsafe {
                layout.verify(root, &arena).unwrap();
                let saved = entry.replace(alias);
                assert_eq!(layout.verify(root, &arena), Err(Error::InvalidResources));
                entry.write(saved);
            }
        }
    }

    #[test]
    fn independent_driver_windows_keep_high_host_pages_out_of_device_addresses() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let mut code = CodeRanges::default();
        code.insert(0, 4096).unwrap();
        let mut first = TableArena { base, next_page: 0, page_count: 4 };
        let mut second = TableArena { base: base + 4 * 4096, next_page: 0, page_count: 4 };

        // 4 GiB 以上の物理 RAM でも機器側はゼロ始まりの独立したアドレス空間を使う。
        let kind = IommuKind::AmdVi;
        let low = DmaLayout { kind, host_base: 1 << 32, size: 480 << 20, code: &code };
        let high = DmaLayout { kind, host_base: 1 << 33, size: 512 << 20, code: &code };
        for (layout, arena, mask) in [(&low, &mut first, u32::MAX as u64), (&high, &mut second, u64::MAX)] {
            let root = unsafe { arena.allocate().unwrap() };
            unsafe { map_domain_memory(kind, root, layout.host_base, layout.size, arena, &code).unwrap() };
            unsafe { layout.verify(root, arena).unwrap() };
            assert!(layout.size - 1 <= mask);
            assert_eq!(layout.leaf(0, 4096), Some(0));
            assert_eq!(layout.leaf(layout.size, 4096), Some(0));
            assert_eq!(layout.leaf(mask & !4095, 4096), Some(0));
            assert_eq!(layout.leaf(4096, 4096), Some((layout.host_base + 4096) | AMD_PTE_PRESENT | AMD_PTE_READ_WRITE));
        }

        assert_eq!(unsafe { second.allocate() }, Err(Error::TableExhausted));
        unsafe { low.verify(first.base, &first).unwrap() };
    }

    #[test]
    fn amd_full_driver_ram_needs_three_translation_tables_and_one_irq_page() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let host = 0x4000_0000;
        let bytes = 512 * 1024 * 1024;
        let pages = IommuResources::single_amd_domain_pages(host, bytes);
        assert_eq!(pages, 4);
        let mut arena = TableArena { base, next_page: 0, page_count: pages };
        let root = unsafe { arena.allocate().unwrap() };
        unsafe { map_domain_memory(IommuKind::AmdVi, root, host, bytes, &mut arena, &CodeRanges::default()).unwrap() };
        assert_eq!(arena.next_page, 3);

        let directory = (base + 8192) as *const u64;
        for i in 0..256 {
            let entry = unsafe { directory.add(i).read() };
            let address = host + i as u64 * DMA_LARGE_PAGE;
            assert_eq!(entry, address | AMD_PTE_READ_WRITE | AMD_PTE_PRESENT);
        }
        assert_eq!(unsafe { directory.add(256).read() }, 0);
        assert_eq!(unsafe { arena.allocate() }, Ok(base + 3 * 4096));
        assert_eq!(unsafe { arena.allocate() }, Err(Error::TableExhausted));
    }

    #[test]
    fn amd_partial_or_unaligned_ram_stops_at_the_last_permitted_page() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        for host in [0x4000_0000, 0x4000_1000] {
            let bytes = DMA_LARGE_PAGE + 4096;
            let pages = IommuResources::single_amd_domain_pages(host, bytes);
            let mut arena = TableArena { base, next_page: 0, page_count: pages };
            let root = unsafe { arena.allocate().unwrap() };
            unsafe { map_domain_memory(IommuKind::AmdVi, root, host, bytes, &mut arena, &CodeRanges::default()).unwrap() };
            assert_eq!(arena.next_page + 1, pages);

            let directory = (base + 8192) as *const u64;
            let first = unsafe { directory.read() };
            let tail = unsafe { directory.add(1).read() };
            assert_eq!((tail >> 9) & 7, 1);
            if host & (DMA_LARGE_PAGE - 1) != 0 {
                assert_eq!((first >> 9) & 7, 1);
                let entries = (first & 0x000f_ffff_ffff_f000) as *const u64;
                let last = unsafe { entries.add(511).read() };
                assert_eq!(
                    last,
                    (host + 511 * 4096) | AMD_PTE_READ_WRITE | AMD_PTE_PRESENT
                );
            } else {
                assert_eq!((first >> 9) & 7, 0);
            }
            let entries = (tail & 0x000f_ffff_ffff_f000) as *const u64;
            let last = unsafe { entries.read() };
            assert_eq!(
                last,
                (host + DMA_LARGE_PAGE) | AMD_PTE_READ_WRITE | AMD_PTE_PRESENT
            );
            assert_eq!(unsafe { entries.add(1).read() }, 0);
            assert_eq!(unsafe { directory.add(2).read() }, 0);
        }
    }

    #[test]
    fn amd_domain_tables_encode_levels_and_permissions() {
        let mut tables = domain_test_tables();
        let base = tables.0.as_mut_ptr() as u64;
        let mut arena = TableArena {
            base,
            next_page: 0,
            page_count: DOMAIN_TABLE_PAGES,
        };
        let root = unsafe { arena.allocate().unwrap() };
        unsafe {
            map_domain_memory(IommuKind::AmdVi, root, 0x3000_0000, 8192, &mut arena, &CodeRanges::default()).unwrap()
        };
        let root_entry = unsafe { read_volatile(root as *const u64) };
        assert_eq!(root_entry >> 9 & 7, 3);
        let level3 = root_entry & 0x000f_ffff_ffff_f000;
        let level3_entry = unsafe { read_volatile(level3 as *const u64) };
        assert_eq!(level3_entry >> 9 & 7, 2);
        let level2 = level3_entry & 0x000f_ffff_ffff_f000;
        let level2_entry = unsafe { read_volatile(level2 as *const u64) };
        assert_eq!(level2_entry >> 9 & 7, 1);
        let level1 = level2_entry & 0x000f_ffff_ffff_f000;
        assert_eq!(
            unsafe { read_volatile(level1 as *const u64) },
            0x3000_0000 | AMD_PTE_PRESENT | AMD_PTE_READ_WRITE
        );
    }

    #[test]
    fn amd_dte_encodes_domain_root_and_permissions() {
        let entry = amd_dte(0x1234_5000, 7);
        assert_eq!(entry[0] & 0x000f_ffff_ffff_f000, 0x1234_5000);
        assert_eq!(entry[0] >> 9 & 7, 4);
        assert_ne!(entry[0] & AMD_DTE_VALID, 0);
        assert_ne!(entry[0] & AMD_DTE_TRANSLATION_VALID, 0);
        assert_eq!(entry[0] & AMD_DTE_READ_WRITE, AMD_DTE_READ_WRITE);
        assert_eq!(entry[1], 7);
        assert_eq!(entry[2..], [AMD_INTERRUPT_BLOCKED, 0]);
    }

    #[test]
    fn interrupt_table_routes_only_the_assigned_vectors() {
        let mut entries = [u32::MAX; 512];
        let word = amd_interrupt_table(&mut entries, 0x1000, 3, &[0x50, 0x51]).unwrap();
        assert_eq!(word, 0x2000_0000_0000_1013);
        assert_eq!(&entries[..2], &[0x0050_0301, 0x0051_0301]);
        assert!(entries[2..].iter().all(|value| *value == 0));

        amd_interrupt_table(&mut entries, 0x1000, 0, &[0x52]).unwrap();
        assert!(entries[1..].iter().all(|value| *value == 0));
        assert!(amd_interrupt_table(&mut entries, 0x1000, 255, &[0x50]).is_err());
        assert!(amd_interrupt_table(&mut entries, 0x1000, 1, &[0x10]).is_err());
        assert!(amd_interrupt_table(&mut entries, 0x1000, 1, &[0x50, 0x50]).is_err());
        assert!(amd_interrupt_table(&mut entries, 0x1001, 1, &[0x50]).is_err());
    }

    #[test]
    fn amd_command_space_keeps_one_slot_free_across_wrap() {
        let size = AMD_COMMAND_BUFFER_SIZE;
        for tail in (0..size).step_by(16) {
            assert_eq!(amd_command_space(tail, tail), Ok(size / 16 - 1));
            for available in 0..=4 {
                let head = (tail + (available + 1) * 16) % size;
                assert_eq!(amd_command_space(head, tail), Ok(available));
            }
        }
        for invalid in [1, 15, size, usize::MAX] {
            assert_eq!(amd_command_space(invalid, 0), Err(Error::InvalidResources));
            assert_eq!(amd_command_space(0, invalid), Err(Error::InvalidResources));
        }
    }

    #[test]
    fn amd_invalidation_publishes_only_complete_batches() {
        let mut registers = [0u64; AMD_COMMAND_BUFFER_TAIL as usize / 8 + 1];
        let unit = IommuUnit { register_base: registers.as_mut_ptr() as u64, ..EMPTY_UNIT };
        let mut ring = [[0u32; 4]; AMD_COMMAND_BUFFER_SIZE / 16];
        let mut runtime = EMPTY_UNIT_RUNTIME;
        runtime.resources.command_buffer = ring.as_mut_ptr() as u64;
        runtime.command_tail = AMD_COMMAND_BUFFER_SIZE - 32;

        let head = AMD_COMMAND_BUFFER_HEAD as usize / 8;
        let tail = AMD_COMMAND_BUFFER_TAIL as usize / 8;
        registers[tail] = runtime.command_tail as u64;
        let commands = amd_invalidation_commands(0x28, 7, 0x1000, 9);

        // 空きが三枠しかないときに四命令の一部だけを発行してはならない。
        registers[head] = 32;
        let result = unsafe { queue_amd_commands(&unit, &mut runtime, &commands) };
        assert_eq!(result, Err(Error::CommandTimeout));
        assert_eq!(runtime.command_tail, AMD_COMMAND_BUFFER_SIZE - 32);
        assert_eq!(registers[tail], runtime.command_tail as u64);
        assert!(ring.iter().all(|entry| *entry == [0; 4]));

        registers[head] = 48;
        unsafe { queue_amd_commands(&unit, &mut runtime, &commands) }.unwrap();
        assert_eq!(runtime.command_tail, 32);
        assert_eq!(registers[tail], 32);
        assert_eq!(&ring[ring.len() - 2..], &commands[..2]);
        assert_eq!(&ring[..2], &commands[2..]);
        assert_eq!(ring[2], [0; 4]);
    }

    #[test]
    fn amd_interrupt_update_requires_a_fresh_completion() {
        let mut registers = [0u64; AMD_COMMAND_BUFFER_TAIL as usize / 8 + 1];
        let unit = IommuUnit { register_base: registers.as_mut_ptr() as u64, ..EMPTY_UNIT };
        let mut ring = [[0u32; 4]; AMD_COMMAND_BUFFER_SIZE / 16];
        let mut completion = 1u64;
        let mut runtime = EMPTY_UNIT_RUNTIME;
        runtime.resources.command_buffer = ring.as_mut_ptr() as u64;
        runtime.resources.completion = core::ptr::addr_of_mut!(completion) as u64;

        // 発行予定と同じ値が残っていても、機器が書き戻さない限り成功しない。
        let result = unsafe { invalidate_amd_requester(&unit, &mut runtime, 0x28, None) };
        assert_eq!(result, Err(Error::CommandTimeout));
        assert_eq!(completion, 0);
        assert_eq!(registers[AMD_COMMAND_BUFFER_TAIL as usize / 8], 48);
        let [device, _, interrupts, wait] = amd_invalidation_commands(0x28, 0, runtime.resources.completion, 1);
        assert_eq!(ring[..3], [device, interrupts, wait]);
        assert_eq!(ring[3], [0; 4]);
    }

    #[test]
    fn amd_invalidation_sequence_covers_device_domain_and_completion() {
        let commands = amd_invalidation_commands(0x1234, 7, 0x1_2345_6000, 9);
        assert_eq!(
            commands[0],
            [0x1234, AMD_COMMAND_INVALIDATE_DTE << 28, 0, 0]
        );
        assert_eq!(commands[1][1], (AMD_COMMAND_INVALIDATE_PAGES << 28) | 7);
        assert_eq!(
            u64::from(commands[1][2]) | (u64::from(commands[1][3]) << 32),
            AMD_INVALIDATE_ALL_PAGES
        );
        assert_eq!(commands[2], [0x1234, AMD_COMMAND_INVALIDATE_IRT << 28, 0, 0]);
        assert_eq!(commands[3][0], 0x2345_6001);
        assert_eq!(commands[3][1], (AMD_COMMAND_COMPLETION_WAIT << 28) | 1);
        assert_eq!(commands[3][2], 9);
        assert_eq!(commands[3][3], 0);
    }
}
