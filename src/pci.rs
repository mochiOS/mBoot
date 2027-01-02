use core::arch::{asm, x86_64::__cpuid};
use core::hint::spin_loop;
use core::ptr::write_volatile;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use mnu_abi::hypervisor::{
    PciDeviceResource, PCI_DEVICE_INTERRUPT_CONFIG, PCI_DEVICE_INTERRUPT_COUNT,
    PCI_DEVICE_INTERRUPT_QUEUE, PCI_RESOURCE_FLAG_READABLE, PCI_RESOURCE_FLAG_WRITABLE,
    PCI_RESOURCE_KIND_MMIO,
};

use crate::arch::x86_64::{read_msr, timer};

#[cfg(feature = "ea-pci-start-test")]
pub static SIMULATED_BUS_MASTER: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

const CONFIG_ADDRESS: u16 = 0x0cf8;
const CONFIG_DATA: u16 = 0x0cfc;
const COMMAND_BUS_MASTER: u16 = 1 << 2;
const COMMAND_IO: u16 = 1;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_INTERRUPT_DISABLE: u16 = 1 << 10;
const STATUS_CAPABILITIES: u16 = 1 << 4;
const CAPABILITY_MSI: u8 = 0x05;
const CAPABILITY_PCIE: u8 = 0x10;
const CAPABILITY_MSIX: u8 = 0x11;
const MSI_ENABLE: u16 = 1;
const MSI_64_BIT: u16 = 1 << 7;
const MSI_PER_VECTOR_MASK: u16 = 1 << 8;
const MSIX_FUNCTION_MASK: u16 = 1 << 14;
const MSIX_ENABLE: u16 = 1 << 15;
const MSIX_TABLE_BIR: u32 = 0x7;
const MSIX_TABLE_OFFSET: u32 = 0xffff_fff8;
const MSIX_ENTRY_MASKED: u32 = 1;
const PCIE_DEVICE_CAP_FLR: u32 = 1 << 28;
const PCIE_DEVICE_CONTROL_FLR: u16 = 1 << 15;
const PCIE_TRANSACTIONS_PENDING: u16 = 1 << 5;
#[cfg(not(feature = "ea-protected"))]
const PCI_CLASS_STORAGE_RAID: u16 = 0x0104;
#[cfg(not(feature = "ea-protected"))]
const VMD_VMCONFIG: u8 = 0x44;
#[cfg(not(feature = "ea-protected"))]
const VMD_VMCONFIG_MSI_REMAP: u16 = 1 << 1;
pub const MAX_DEVICE_BARS: usize = 6;
const MAX_BARS: usize = MAX_DEVICE_BARS;
pub(crate) const MAX_ASSIGNMENTS: usize = 32;
pub const DEVICE_VECTOR_FIRST: u8 = 0x50;
pub const DEVICE_VECTOR_LAST: u8 =
    DEVICE_VECTOR_FIRST + (MAX_ASSIGNMENTS * PCI_DEVICE_INTERRUPT_COUNT) as u8 - 1;
const X2APIC_ENABLE: u64 = 1 << 10;
const APIC_ENABLE: u64 = 1 << 11;
const IA32_APIC_BASE: u32 = 0x1b;
const X2APIC_ISR_BASE: u32 = 0x810;
const APIC_ISR_BASE: usize = 0x100;
const MAX_ACTIVE_REQUESTERS: usize = 32;
const MAX_INVENTORY_FUNCTIONS: usize = 256;

mod config;
pub mod inventory;
mod groups;
mod regions;
mod msi;
mod topology;
mod window;
pub use window::WindowError;
#[cfg(not(feature = "ea-protected"))]
mod firmware;
#[cfg(any(test, feature = "qemu-nvme-test"))]
pub mod qemu_nvme;
pub mod revocation;

#[cfg(not(feature = "ea-protected"))]
pub use firmware::{
    intel_graphics_opregion_address, intel_graphics_stolen_range, intel_opregion_version,
    firmware_pointer, INTEL_GRAPHICS_ASLS, INTEL_GRAPHICS_OPREGION_SIZE,
};
pub use groups::RequesterGroups;

static PENDING_DEVICE_INTERRUPTS: AtomicU64 = AtomicU64::new(0);
static BAR_FAILURE_VALID: AtomicU8 = AtomicU8::new(0);
static BAR_FAILURE_INDEX: AtomicU8 = AtomicU8::new(0);
static BAR_FAILURE_REASON: AtomicU8 = AtomicU8::new(0);
static BAR_FAILURE_LOW: AtomicU32 = AtomicU32::new(0);
static BAR_FAILURE_HIGH: AtomicU32 = AtomicU32::new(0);
static BAR_FAILURE_MASK_LOW: AtomicU32 = AtomicU32::new(0);
static BAR_FAILURE_MASK_HIGH: AtomicU32 = AtomicU32::new(0);

pub const BAR_FAILURE_ADDRESS_ZERO: u8 = 1;
pub const BAR_FAILURE_ADDRESS_ALIGNMENT: u8 = 2;
pub const BAR_FAILURE_LENGTH: u8 = 3;
pub const BAR_FAILURE_RANGE_OVERFLOW: u8 = 4;
pub const BAR_FAILURE_ADDRESS_WIDTH: u8 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BarProbeFailure {
    pub index: u8,
    pub reason: u8,
    pub low: u32,
    pub high: u32,
    pub mask_low: u32,
    pub mask_high: u32,
}

pub fn last_bar_probe_failure() -> Option<BarProbeFailure> {
    if BAR_FAILURE_VALID.load(Ordering::Acquire) == 0 {
        return None;
    }
    Some(BarProbeFailure {
        index: BAR_FAILURE_INDEX.load(Ordering::Relaxed),
        reason: BAR_FAILURE_REASON.load(Ordering::Relaxed),
        low: BAR_FAILURE_LOW.load(Ordering::Relaxed),
        high: BAR_FAILURE_HIGH.load(Ordering::Relaxed),
        mask_low: BAR_FAILURE_MASK_LOW.load(Ordering::Relaxed),
        mask_high: BAR_FAILURE_MASK_HIGH.load(Ordering::Relaxed),
    })
}

pub unsafe fn config_read(requester: u16, offset: u16) -> Result<u32, PciError> {
    if offset > 0xfc || offset & 3 != 0 {
        return Err(PciError::InvalidState);
    }
    let bus = (requester >> 8) as u8;
    let device = (requester >> 3 & 0x1f) as u8;
    let function = (requester & 7) as u8;
    Ok(unsafe { read_u32(bus, device, function, offset as u8) })
}

fn clear_bar_probe_failure() {
    BAR_FAILURE_VALID.store(0, Ordering::Release);
}

fn record_bar_probe_failure(
    index: u8,
    reason: u8,
    low: u32,
    high: u32,
    mask_low: u32,
    mask_high: u32,
) {
    BAR_FAILURE_INDEX.store(index, Ordering::Relaxed);
    BAR_FAILURE_REASON.store(reason, Ordering::Relaxed);
    BAR_FAILURE_LOW.store(low, Ordering::Relaxed);
    BAR_FAILURE_HIGH.store(high, Ordering::Relaxed);
    BAR_FAILURE_MASK_LOW.store(mask_low, Ordering::Relaxed);
    BAR_FAILURE_MASK_HIGH.store(mask_high, Ordering::Relaxed);
    BAR_FAILURE_VALID.store(1, Ordering::Release);
}

fn memory_bar_layout(mask: u64) -> Option<(u64, u64)> {
    if mask == 0 {
        return None;
    }
    let shift = mask.trailing_zeros();
    if shift < 4 {
        return None;
    }
    let implemented = mask >> shift;
    if implemented.checked_add(1).is_none_or(|value| !value.is_power_of_two()) {
        return None;
    }
    let length = 1_u64.checked_shl(shift)?;
    Some((length, mask | (length - 1)))
}

fn bar_failure_reason(address: u64, length: u64, address_mask: u64) -> Option<u8> {
    if address == 0 {
        Some(BAR_FAILURE_ADDRESS_ZERO)
    } else if length < 16 || !length.is_power_of_two() {
        Some(BAR_FAILURE_LENGTH)
    } else if address & (length - 1) != 0 {
        Some(BAR_FAILURE_ADDRESS_ALIGNMENT)
    } else if address & !address_mask != 0 {
        Some(BAR_FAILURE_ADDRESS_WIDTH)
    } else if address.checked_add(length).is_none() {
        Some(BAR_FAILURE_RANGE_OVERFLOW)
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PciBar {
    pub index: u8,
    pub physical_address: u64,
    pub length: u64,
    pub guest_address: u64,
}

impl PciBar {
    pub fn host_page_range(self) -> Option<(u64, u64)> {
        page_range(self.physical_address, self.length)
    }

    pub fn guest_page_range(self) -> Option<(u64, u64)> {
        page_range(self.guest_address, self.length)
    }
}

fn page_range(address: u64, length: u64) -> Option<(u64, u64)> {
    const PAGE_MASK: u64 = 4095;
    let start = address & !PAGE_MASK;
    let end = address
        .checked_add(length)?
        .checked_add(PAGE_MASK)?
        & !PAGE_MASK;
    (start != 0 && end > start).then_some((start, end - start))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PciDescriptor {
    pub requester: u16,
    pub original_command: u16,
    pub bars: [PciBar; MAX_BARS],
    pub bar_count: usize,
    msi_capability: u8,
    msix_capability: u8,
    pcie_capability: u8,
    #[cfg(not(feature = "ea-protected"))]
    original_vmd_config: Option<u16>,
    guest_window: Option<PciBar>,
    mapping: Option<regions::Mapping>,
    identity: u32,
    original_bars: [u32; MAX_BARS],
    approved: Option<ApprovedWindow>,
    config: Option<config::Config>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ApprovedWindow {
    policy: [u8; crate::effect::isolated::OFFER_BYTES],
    entries: u16,
    table: u32,
    pending: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Assignment {
    valid: bool,
    active: bool,
    domain_id: u32,
    guest_vectors: [u8; PCI_DEVICE_INTERRUPT_COUNT],
    interrupt_count: u8,
    interrupt_mode: Option<PciInterruptMode>,
    msi_route: Option<msi::Route>,
    descriptor: PciDescriptor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PciInterruptMode {
    Msi,
    MsixShared,
    MsixSplit,
}

impl PciInterruptMode {
    const fn interrupt_count(self) -> usize {
        match self {
            Self::Msi | Self::MsixShared => 1,
            Self::MsixSplit => PCI_DEVICE_INTERRUPT_COUNT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PciActivation {
    pub physical_vectors: [u8; PCI_DEVICE_INTERRUPT_COUNT],
    pub mode: PciInterruptMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PciError {
    InvalidRequester,
    InvalidState,
    Probe(u8, &'static str),
    CapabilitySize { offset: u8, id: u8, bytes: u8 },
    TransactionsPending(u8),
    UnsupportedHeader,
    DeviceNotReady,
    UnsupportedBar,
    MissingMemoryBar,
    InvalidBar,
    DeviceWindowExhausted,
    InterruptUnavailable,
    RegisterWriteFailed,
    QuarantineLost,
}

impl PciError {
    /// Format the failed check without exposing physical addresses on screen.
    pub fn describe_probe(self, bar: Option<BarProbeFailure>, out: &mut impl core::fmt::Write) -> core::fmt::Result {
        let reason = match self {
            Self::InvalidRequester => "Device not found",
            Self::InvalidState => "Invalid PCI configuration",
            Self::Probe(offset, reason) => return write!(out, "{reason} (0x{offset:02x})"),
            Self::CapabilitySize { offset, id, bytes } =>
                return write!(out, "Capability 0x{id:02x} at 0x{offset:02x}: invalid size {bytes}"),
            Self::TransactionsPending(offset) =>
                return write!(out, "PCIe transfers still pending (0x{offset:02x})"),
            Self::UnsupportedHeader => "Unsupported PCI header",
            Self::DeviceNotReady => "Power state D0 not confirmed",
            Self::UnsupportedBar => "Unsupported BAR type",
            Self::MissingMemoryBar => "No usable memory BAR",
            Self::InvalidBar => {
                if let Some(bar) = bar {
                    let detail = match bar.reason {
                        BAR_FAILURE_ADDRESS_ZERO => "no address assigned",
                        BAR_FAILURE_ADDRESS_ALIGNMENT => "misaligned address",
                        BAR_FAILURE_LENGTH => "invalid size",
                        BAR_FAILURE_RANGE_OVERFLOW => "range overflow",
                        BAR_FAILURE_ADDRESS_WIDTH => "invalid address width",
                        _ => "invalid range",
                    };
                    return write!(out, "BAR {}: {}", bar.index, detail);
                }
                "Invalid BAR"
            }
            Self::DeviceWindowExhausted => "Device window full",
            Self::InterruptUnavailable => "MSI and MSI-X unavailable",
            Self::RegisterWriteFailed => "Register write failed",
            Self::QuarantineLost => "Device isolation lost",
        };
        out.write_str(reason)
    }
}

/// リセット後の構成読み取り成功だけでは、旧データの消去は証明できない。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResetStatus {
    Pending,
    Unsupported,
    Unverified,
    Responsive,
}

pub struct AssignmentTable {
    assignments: [Assignment; MAX_ASSIGNMENTS],
}

/// DMA の一時停止を確認した機器だけを再開するための識別子。
#[derive(Debug, Eq, PartialEq)]
pub struct PausedDma {
    domain_id: u32,
    requester: u16,
    command: u16,
}

impl Default for AssignmentTable {
    fn default() -> Self {
        Self::new()
    }
}

impl AssignmentTable {
    pub const fn new() -> Self {
        Self {
            assignments: [Assignment {
                valid: false,
                active: false,
                domain_id: 0,
                guest_vectors: [0; PCI_DEVICE_INTERRUPT_COUNT],
                interrupt_count: 0,
                interrupt_mode: None,
                msi_route: None,
                descriptor: PciDescriptor {
                    requester: 0,
                    original_command: 0,
                    bars: [PciBar {
                        index: 0,
                        physical_address: 0,
                        length: 0,
                        guest_address: 0,
                    }; MAX_BARS],
                    bar_count: 0,
                    msi_capability: 0,
                    msix_capability: 0,
                    pcie_capability: 0,
                    #[cfg(not(feature = "ea-protected"))]
                    original_vmd_config: None,
                    guest_window: None,
                    mapping: None,
                    identity: 0,
                    original_bars: [0; MAX_BARS],
                    approved: None,
                    config: None,
                },
            }; MAX_ASSIGNMENTS],
        }
    }

    pub fn insert(
        &mut self,
        domain_id: u32,
        descriptor: PciDescriptor,
        window_start: u64,
        window_size: u64,
    ) -> Result<&[PciBar], PciError> {
        self.insert_bars(domain_id, descriptor, window_start, window_size, false)
    }

    pub fn insert_native(
        &mut self,
        domain_id: u32,
        descriptor: PciDescriptor,
        window_start: u64,
        window_size: u64,
    ) -> Result<&[PciBar], PciError> {
        if self.assignments.iter().any(|entry| entry.valid && entry.domain_id == domain_id) {
            return Err(PciError::InvalidState);
        }
        self.insert_bars(domain_id, descriptor, window_start, window_size, true)
    }

    fn insert_bars(
        &mut self,
        domain_id: u32,
        mut descriptor: PciDescriptor,
        window_start: u64,
        window_size: u64,
        compact: bool,
    ) -> Result<&[PciBar], PciError> {
        if domain_id == 0
            || descriptor.requester == 0
            || descriptor.bar_count == 0
            || descriptor.bar_count > MAX_BARS
            || window_start & 0xfff != 0
            || window_size == 0
            || window_size & 0xfff != 0
            || window_start.checked_add(window_size).is_none()
            || self.assignments.iter().any(|assignment| {
                assignment.valid && assignment.descriptor.requester == descriptor.requester
            })
        {
            return Err(PciError::InvalidState);
        }
        let slot = self
            .assignments
            .iter()
            .position(|assignment| !assignment.valid)
            .ok_or(PciError::DeviceWindowExhausted)?;
        let window_end = window_start
            .checked_add(window_size)
            .ok_or(PciError::DeviceWindowExhausted)?;
        descriptor.place_bars(window_start, window_end, compact)?;

        self.assignments[slot] = Assignment {
            valid: true,
            active: false,
            domain_id,
            guest_vectors: [0; PCI_DEVICE_INTERRUPT_COUNT],
            interrupt_count: 0,
            interrupt_mode: None,
            msi_route: None,
            descriptor,
        };
        Ok(self.assignments[slot].descriptor.guest_bars())
    }

    pub fn assigned_bar(&self, domain_id: u32, requester: u16, bar_index: u8) -> Option<PciBar> {
        let assignment = self.assignment(domain_id, requester)?;
        assignment.descriptor.guest_bars()
            .iter().find(|bar| bar.index == bar_index).copied()
    }

    pub fn resource(
        &self,
        domain_id: u32,
        requester: u16,
        index: usize,
    ) -> Option<PciDeviceResource> {
        let assignment = self.assignment(domain_id, requester)?;
        let bar = assignment.descriptor.guest_bars().get(index)?;
        let resource = PciDeviceResource {
            requester,
            bar_index: bar.index,
            kind: PCI_RESOURCE_KIND_MMIO,
            flags: PCI_RESOURCE_FLAG_READABLE | PCI_RESOURCE_FLAG_WRITABLE,
            guest_address: bar.guest_address,
            length: bar.length,
            _reserved0: 0,
        };
        resource.validate().then_some(resource)
    }

    /// # Safety
    /// 呼び出し元は PCI 構成空間へのアクセスを直列化する。
    pub unsafe fn config_read(
        &mut self,
        domain_id: u32,
        requester: u16,
        offset: u16,
    ) -> Result<u32, PciError> {
        if offset > 0xfc || offset & 3 != 0 {
            return Err(PciError::InvalidState);
        }
        let assignment = self.assignments.iter_mut().find(|item| {
            item.valid && item.domain_id == domain_id && item.descriptor.requester == requester
        }).ok_or(PciError::InvalidState)?;

        let read = |address| unsafe { config_read(requester, address) };
        let config = match assignment.descriptor.config {
            Some(config) => config,
            None => *assignment.descriptor.config.insert(config::Config::inspect(read)?),
        };
        if !config.permits(offset) {
            return Ok(0);
        }
        if assignment.descriptor.approved.is_some() {
            if let Some(value) = assignment.descriptor.guest_register(config, offset) {
                return Ok(value);
            }
        }
        read(offset).map(|word| config.guest_link(offset, word))
    }

    pub unsafe fn activate(
        &mut self,
        domain_id: u32,
        requester: u16,
        guest_vectors: [u8; PCI_DEVICE_INTERRUPT_COUNT],
        remapper: Option<&mut crate::iommu::DmaRemapper>,
        may_start_dma: impl FnOnce() -> bool,
    ) -> Result<PciActivation, PciError> {
        let slot = self
            .assignments
            .iter()
            .position(|assignment| {
                assignment.valid
                    && !assignment.active
                    && assignment.domain_id == domain_id
                    && assignment.descriptor.requester == requester
            })
            .ok_or(PciError::InvalidState)?;
        let descriptor = &self.assignments[slot].descriptor;
        if cfg!(feature = "ea-protected") {
            // 設定を書き戻す前に、取得時から停止状態が続いているか再確認する。
            unsafe { descriptor.check_activation(false)? };
        }
        let mode = unsafe { interrupt_mode(descriptor)? };
        if descriptor.approved.is_some_and(|w| w.mode() != Some(mode)) {
            return Err(PciError::QuarantineLost);
        }
        let interrupt_count = mode.interrupt_count();
        if !valid_guest_vectors(&guest_vectors, interrupt_count)
            || !self.vectors_available(domain_id, &guest_vectors[..interrupt_count]) {
            return Err(PciError::InvalidState);
        }
        let physical_vectors = [
            physical_vector(slot, PCI_DEVICE_INTERRUPT_CONFIG),
            physical_vector(slot, PCI_DEVICE_INTERRUPT_QUEUE),
        ];
        let pending_mask = 0b11_u64 << (slot * PCI_DEVICE_INTERRUPT_COUNT);
        PENDING_DEVICE_INTERRUPTS.fetch_and(!pending_mask, Ordering::AcqRel);
        let destination = unsafe { local_apic_id()? };
        let intel = remapper.as_ref().is_some_and(|r| r.protected_intel());
        let messages = if cfg!(feature = "ea-protected") {
            let remapper = remapper.ok_or(PciError::InterruptUnavailable)?;
            unsafe {
                if intel {
                    remapper.route_intel_interrupts(slot, requester, domain_id, destination, &physical_vectors[..interrupt_count])
                } else {
                    remapper.route_amd_interrupts(slot, requester, domain_id, destination, &physical_vectors[..interrupt_count])
                }
            }
            .map_err(|_| PciError::QuarantineLost)?;
            [0, 1]
        } else {
            physical_vectors
        };
        // 割り込み経路を公開した後は、一部だけ設定した機器をゲストに戻さない。
        let result = unsafe { activate_descriptor(descriptor, destination, messages, mode, intel, may_start_dma) };
        result.map_err(|error| if cfg!(feature = "ea-protected") { PciError::QuarantineLost } else { error })?;
        if mode == PciInterruptMode::Msi && cfg!(feature = "ea-protected") {
            self.assignments[slot].msi_route = Some(msi::Route::protected(intel));
        }
        self.assignments[slot].active = true;
        self.assignments[slot].guest_vectors = guest_vectors;
        self.assignments[slot].interrupt_count = interrupt_count as u8;
        self.assignments[slot].interrupt_mode = Some(mode);
        Ok(PciActivation {
            physical_vectors,
            mode,
        })
    }

    // 有効化前や停止に失敗した機器にも変換が残り得る。
    pub fn assigned_devices(&self) -> impl Iterator<Item = (u16, u32)> + Clone + '_ {
        self.assignments.iter().filter(|entry| entry.valid)
            .map(|entry| (entry.descriptor.requester, entry.domain_id))
    }

    /// 実行ページへの DMA 許可を取り消す間、機器を停止する。
    ///
    /// # Safety
    /// 呼び出し元は対象 VM と PCI 構成空間を排他し、失敗時は機器を隔離する。
    /// PCIe の未完了転送が消えるまで確認し、確認できない機器は再開しない。
    pub unsafe fn pause_dma(
        &self,
        domain_id: u32,
        requester: u16,
    ) -> Result<PausedDma, PciError> {
        let assignment = self.assignment(domain_id, requester).ok_or(PciError::InvalidState)?;
        if !assignment.active {
            return Err(PciError::InvalidState);
        }
        let descriptor = &assignment.descriptor;
        let cap = descriptor.pcie_capability;
        let wait = RESET_WAIT_TICKS.load(Ordering::Acquire);
        if !(0x40..=0xf4).contains(&cap) || wait == 0 {
            return Err(PciError::QuarantineLost);
        }
        let (bus, device, function) = requester_parts(requester)?;
        if unsafe { read_u32(bus, device, function, 0) } != descriptor.identity
            || unsafe { find_capability(requester, CAPABILITY_PCIE) } != Ok(cap)
        {
            return Err(PciError::QuarantineLost);
        }
        let command = descriptor.activation_command() | COMMAND_BUS_MASTER;
        if unsafe { read_u16(bus, device, function, 4) } != command {
            return Err(PciError::QuarantineLost);
        }

        unsafe { write_u16(bus, device, function, 4, command & !COMMAND_BUS_MASTER) };
        if unsafe { read_u16(bus, device, function, 4) } != (command & !COMMAND_BUS_MASTER) {
            return Err(PciError::QuarantineLost);
        }
        let start = timer::now();
        loop {
            let pending = unsafe { read_u16(bus, device, function, cap + 10) };
            if pending == u16::MAX {
                return Err(PciError::QuarantineLost);
            }
            if pending & PCIE_TRANSACTIONS_PENDING == 0 {
                break;
            }
            if timer::now().wrapping_sub(start) >= wait {
                return Err(PciError::QuarantineLost);
            }
            spin_loop();
        }
        asm_fence();
        Ok(PausedDma { domain_id, requester, command })
    }

    /// IOMMU の許可表を更新し、無効化を確認した後だけ DMA を再開する。
    ///
    /// # Safety
    /// 呼び出し元は対象 VM と PCI 構成空間を排他し、IOMMU の更新を確定していること。
    /// 失敗時はバスマスターを停止したまま機器を隔離する。
    pub unsafe fn resume_dma(&self, paused: PausedDma) -> Result<(), PciError> {
        let assignment = self.assignment(paused.domain_id, paused.requester)
            .ok_or(PciError::InvalidState)?;
        if !assignment.active || (assignment.descriptor.activation_command() | COMMAND_BUS_MASTER)
            != paused.command
        {
            return Err(PciError::QuarantineLost);
        }
        let descriptor = &assignment.descriptor;
        let (bus, device, function) = requester_parts(paused.requester)?;
        if unsafe { read_u32(bus, device, function, 0) } != descriptor.identity
            || unsafe { find_capability(paused.requester, CAPABILITY_PCIE) } != Ok(descriptor.pcie_capability)
            || unsafe { read_u16(bus, device, function, 4) } != (paused.command & !COMMAND_BUS_MASTER)
            || unsafe { read_u16(bus, device, function, descriptor.pcie_capability + 10) }
                & PCIE_TRANSACTIONS_PENDING != 0
        {
            return Err(PciError::QuarantineLost);
        }
        unsafe { write_u16(bus, device, function, 4, paused.command) };
        if unsafe { read_u16(bus, device, function, 4) } != paused.command {
            unsafe { write_u16(bus, device, function, 4, paused.command & !COMMAND_BUS_MASTER) };
            return Err(PciError::QuarantineLost);
        }
        Ok(())
    }

    pub unsafe fn deactivate(
        &mut self,
        domain_id: u32,
        requester: u16,
    ) -> Result<PciDescriptor, PciError> {
        let slot = self
            .assignments
            .iter()
            .position(|assignment| {
                assignment.valid
                    && assignment.domain_id == domain_id
                    && assignment.descriptor.requester == requester
            })
            .ok_or(PciError::InvalidState)?;
        let assignment = self.assignments[slot];
        unsafe { disable_descriptor(&assignment.descriptor)? };
        let pending_mask = 0b11_u64 << (slot * PCI_DEVICE_INTERRUPT_COUNT);
        PENDING_DEVICE_INTERRUPTS.fetch_and(!pending_mask, Ordering::AcqRel);
        self.assignments[slot].active = false;
        // 停止したベクターは仮想 APIC の保留を取り消すまで保持する。
        self.assignments[slot].interrupt_mode = None;
        self.assignments[slot].msi_route = None;
        Ok(assignment.descriptor)
    }

    fn vectors_available(&self, owner: u32, vectors: &[u8]) -> bool {
        self.assignments.iter().filter(|a| a.valid && a.domain_id == owner).all(|a| {
            a.guest_vectors[..usize::from(a.interrupt_count)].iter().all(|v| !vectors.contains(v))
        })
    }

    /// 全 CPU が停止し、配送元を遮断した後に旧所有者の未配信分だけを回収する。
    pub fn cancel_stopped_interrupts(
        &mut self, owner: u32, requester: u16, apic: &mut crate::interrupt::VirtualLocalApic,
    ) -> Result<(), PciError> {
        let assignment = self.assignments.iter_mut().find(|a| {
            a.valid && !a.active && a.domain_id == owner && a.descriptor.requester == requester
        }).ok_or(PciError::InvalidState)?;

        for &vector in &assignment.guest_vectors[..usize::from(assignment.interrupt_count)] {
            apic.cancel_pending(vector).map_err(|_| PciError::InvalidState)?;
        }
        assignment.guest_vectors.fill(0);
        assignment.interrupt_count = 0;
        Ok(())
    }

    /// Keeps the physical MSI source in the same masked state as the guest
    /// vector. Vectors that do not belong to an assigned PCI function are left
    /// to the virtual APIC alone.
    ///
    /// # Safety
    /// PCI configuration and the MSI-X table mappings must remain exclusively
    /// owned by mBoot while the assignment is active.
    pub unsafe fn set_interrupt_mask(
        &self,
        domain_id: u32,
        guest_vector: u8,
        masked: bool,
    ) -> Result<(), PciError> {
        let Some(assignment) = self.assignments.iter().find(|assignment| {
            assignment.valid
                && assignment.active
                && assignment.domain_id == domain_id
                && assignment.guest_vectors[..usize::from(assignment.interrupt_count)]
                    .contains(&guest_vector)
        }) else {
            return Ok(());
        };
        let vector_index = assignment.guest_vectors
            [..usize::from(assignment.interrupt_count)]
            .iter()
            .position(|vector| *vector == guest_vector)
            .ok_or(PciError::InvalidState)?;
        match assignment.interrupt_mode.ok_or(PciError::InvalidState)? {
            PciInterruptMode::Msi => unsafe {
                set_msi_mask(&assignment.descriptor, masked)
            },
            PciInterruptMode::MsixShared | PciInterruptMode::MsixSplit => unsafe {
                set_msix_mask(&assignment.descriptor, vector_index, masked)
            },
        }
    }

    pub fn remove(&mut self, domain_id: u32, requester: u16) -> Result<(), PciError> {
        let slot = self
            .assignments
            .iter()
            .position(|assignment| {
                assignment.valid
                    && !assignment.active && assignment.interrupt_count == 0
                    && assignment.domain_id == domain_id
                    && assignment.descriptor.requester == requester
            })
            .ok_or(PciError::InvalidState)?;
        self.assignments[slot] = Assignment::default();
        Ok(())
    }

    fn pending_vectors(&self, mut pending: u64) -> impl Iterator<Item = (&Assignment, usize)> + '_ {
        core::iter::from_fn(move || {
            while pending != 0 {
                let bit = pending.trailing_zeros() as usize;
                pending &= pending - 1;

                let assignment = &self.assignments[bit / PCI_DEVICE_INTERRUPT_COUNT];
                let index = bit % PCI_DEVICE_INTERRUPT_COUNT;
                if assignment.valid && assignment.active
                    && index < usize::from(assignment.interrupt_count)
                {
                    return Some((assignment, index));
                }
            }
            None
        })
    }

    pub fn route_pending(&self, pending: u64) -> impl Iterator<Item = (u32, u8)> + '_ {
        self.pending_vectors(pending)
            .map(|(assignment, index)| (assignment.domain_id, assignment.guest_vectors[index]))
    }

    /// ゲストへ転送する前に、割り込みを受けた直接割り当て機器だけを照合する。
    ///
    /// # Safety
    /// 全 VM を停止し、PCI 設定空間を排他的に保持すること。
    pub unsafe fn pending_windows_intact(&self, pending: u64, report: &QuarantineReport) -> bool {
        self.check_pending_windows(pending, |descriptor| {
            let requester = descriptor.requester;
            let read = |offset| unsafe { config_read(requester, offset).ok() };
            descriptor.config.is_some_and(|config| config.ready(read))
                && unsafe { report.isolated_slot_unchanged(requester) }
        })
    }

    fn check_pending_windows(&self, pending: u64, mut check: impl FnMut(&PciDescriptor) -> bool) -> bool {
        // ビットの昇順で同じ機器のベクターが連続する。複数本でも設定は一度だけ読む。
        let mut previous = None;
        for (assignment, _) in self.pending_vectors(pending) {
            if assignment.descriptor.approved.is_none() || previous == Some(assignment.descriptor.requester) {
                continue;
            }
            let requester = assignment.descriptor.requester;
            if !check(&assignment.descriptor) {
                return false;
            }
            previous = Some(requester);
        }
        true
    }

    pub fn has_active(&self) -> bool {
        self.assignments
            .iter()
            .any(|assignment| assignment.valid && assignment.active)
    }

    // 別の VM のコード審査で待機した所有者を、取得途中でも元の段階から再開する。
    // ここでは DMA を開始しない。機器の有効化には通常の検査を要求する。
    pub fn can_resume_driver(&self, owner: u32, assignments: &[crate::effect::isolated::Assignment]) -> bool {
        use crate::effect::isolated::Phase;

        let mut owned = assignments.iter().filter(|entry| entry.owner() == owner).peekable();
        if owned.peek().is_none() {
            return false;
        }

        owned.all(|entry| {
            let active = self.assignment(owner, entry.requester()).map(|record| record.active);
            matches!((entry.phase(), active),
                (Phase::Reserved, None) | (Phase::Claimed, Some(false)) | (Phase::Active, Some(true)))
        })
    }

    pub fn has_active_for_domain(&self, domain_id: u32) -> bool {
        self.assignments.iter().any(|assignment| {
            assignment.valid && assignment.active && assignment.domain_id == domain_id
        })
    }

    /// 許可時の割り当てと現在の設定を照合する。BAR のサイズは再測定しない。
    ///
    /// # Safety
    /// 全 VM を停止し、PCI 設定空間を排他的に保持すること。
    pub unsafe fn window_unchanged(
        &self,
        owner: u32,
        window: &crate::effect::device_window::Window,
        active: bool,
    ) -> bool {
        let requester = window.requester();
        let Some(assignment) = self.assignment(owner, requester) else {
            return false;
        };
        let descriptor = &assignment.descriptor;
        let Some(approved) = descriptor.approved else {
            return false;
        };
        if assignment.active != active || &approved.policy != window.policy()
            || approved.policy[12..16] != owner.to_le_bytes()
            || !assignment.matches_interrupts(approved.entries)
            || !descriptor.matches_regions(window, approved)
        {
            return false;
        }

        let read = |offset| unsafe { config_read(requester, offset).ok() };
        if !descriptor.configuration_intact(read) {
            return false;
        }
        if active && approved.entries == 0 && !assignment.msi_route.is_some_and(|route| {
            route.matches(descriptor.msi_capability, read)
        }) {
            return false;
        }
        descriptor.matches_registers(approved, active, |offset| {
            // 割り当て時の PCI 設定レジスタに限り、機器の MMIO には触れない。
            unsafe { config_read(requester, offset).ok() }
        }).is_some()
    }

    fn assignment(&self, domain_id: u32, requester: u16) -> Option<&Assignment> {
        self.assignments.iter().find(|assignment| {
            assignment.valid
                && assignment.domain_id == domain_id
                && assignment.descriptor.requester == requester
        })
    }
}

impl Assignment {
    fn matches_interrupts(&self, entries: u16) -> bool {
        if !self.active {
            return self.interrupt_mode.is_none() && self.interrupt_count == 0
                && self.guest_vectors == [0; PCI_DEVICE_INTERRUPT_COUNT];
        }

        let Some(mode) = select_interrupt_mode(usize::from(entries), entries == 0) else {
            return false;
        };
        self.interrupt_mode == Some(mode)
            && usize::from(self.interrupt_count) == mode.interrupt_count()
            && valid_guest_vectors(&self.guest_vectors, mode.interrupt_count())
    }
}

fn physical_vector(slot: usize, index: usize) -> u8 {
    DEVICE_VECTOR_FIRST + (slot * PCI_DEVICE_INTERRUPT_COUNT + index) as u8
}

fn valid_guest_vectors(vectors: &[u8; PCI_DEVICE_INTERRUPT_COUNT], count: usize) -> bool {
    count > 0
        && count <= vectors.len()
        && vectors[..count]
            .iter()
            .all(|vector| (0x20..=0xef).contains(vector) && !matches!(vector, 0x40 | 0x41))
        && (count == 1 || vectors[0] != vectors[1])
        && vectors[count..].iter().all(|vector| *vector == 0)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PciFunction {
    pub requester: u16,
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
    pub programming_interface: u8,
    pub revision: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuarantineReport {
    pub functions: u32,
    pub bus_masters_disabled: u32,
    pub bus_masters_active: u32,
    pub first_active_requester: Option<u16>,
    pub display_requester: Option<u16>,
    active_requesters: [u16; MAX_ACTIVE_REQUESTERS],
    active_requester_count: usize,
    inventory: [PciFunction; MAX_INVENTORY_FUNCTIONS],
    inventory_count: usize,
    header_types: [u8; MAX_INVENTORY_FUNCTIONS],
    subsystems: [u32; MAX_INVENTORY_FUNCTIONS],
    upstream: [Option<u16>; 256],
    bridge_buses: [u32; 256],
    ambiguous_bus: bool,
}

impl Default for QuarantineReport {
    fn default() -> Self {
        Self {
            functions: 0,
            bus_masters_disabled: 0,
            bus_masters_active: 0,
            first_active_requester: None,
            display_requester: None,
            active_requesters: [0; MAX_ACTIVE_REQUESTERS],
            active_requester_count: 0,
            inventory: [PciFunction::default(); MAX_INVENTORY_FUNCTIONS],
            inventory_count: 0,
            header_types: [0; MAX_INVENTORY_FUNCTIONS],
            subsystems: [0; MAX_INVENTORY_FUNCTIONS],
            upstream: [None; 256],
            bridge_buses: [0; 256],
            ambiguous_bus: false,
        }
    }
}

impl QuarantineReport {
    pub fn active_requesters(&self) -> &[u16] {
        &self.active_requesters[..self.active_requester_count]
    }

    pub const fn recorded_every_active_requester(&self) -> bool {
        self.active_requester_count as u32 == self.bus_masters_active
    }

    pub fn inventory(&self) -> &[PciFunction] {
        &self.inventory[..self.inventory_count]
    }
}

impl PciDescriptor {
    /// The host keeps the physical BARs for MSI-X and reset. Mapping, resource
    /// queries and teardown must all use the same restricted guest view.
    pub fn guest_bars(&self) -> &[PciBar] {
        if let Some(mapping) = &self.mapping {
            return &mapping.bars[..mapping.count];
        }
        match &self.guest_window {
            Some(window) => core::slice::from_ref(window),
            None => &self.bars[..self.bar_count],
        }
    }

    fn place_bars(&mut self, window_start: u64, window_end: u64, compact: bool) -> Result<(), PciError> {
        if let Some(mapping) = &mut self.mapping {
            if !compact || self.guest_window.is_some() {
                return Err(PciError::InvalidState);
            }
            mapping.place(window_start, window_end).ok_or(PciError::DeviceWindowExhausted)?;
            self.bars[0].guest_address = window_start;
            return Ok(());
        }

        let mut next = window_start;
        for bar in &mut self.bars[..self.bar_count] {
            if compact {
                // Native guests use the resource table, so high host BARs can
                // occupy disjoint low guest pages without rewriting PCI config.
                let (_, len) = bar.host_page_range().ok_or(PciError::InvalidBar)?;
                bar.guest_address = next.checked_add(bar.physical_address & 0xfff)
                    .ok_or(PciError::DeviceWindowExhausted)?;
                next = next.checked_add(len).filter(|end| *end <= window_end)
                    .ok_or(PciError::DeviceWindowExhausted)?;
                continue;
            }
            let end = bar
                .physical_address
                .checked_add(bar.length)
                .ok_or(PciError::DeviceWindowExhausted)?;
            if bar.physical_address < window_start || end > window_end {
                return Err(PciError::DeviceWindowExhausted);
            }
            // The guest sees the firmware-assigned BAR address, but nested page
            // tables still expose only this exact range. Keeping the address
            // avoids truncating 32-bit BARs and naturally preserves the
            // alignment required by large GPU apertures.
            bar.guest_address = bar.physical_address;
        }
        if let Some(window) = self.guest_window.as_mut() {
            let bar = self.bars[..self.bar_count]
                .iter()
                .find(|bar| bar.index == window.index)
                .ok_or(PciError::InvalidBar)?;
            window.guest_address = bar.guest_address
                .checked_add(window.physical_address - bar.physical_address)
                .ok_or(PciError::DeviceWindowExhausted)?;
        }
        Ok(())
    }

    fn restrict_registers(&mut self, access: crate::effect::isolated::Access, limit: u64) -> Option<()> {
        let mut bar = self.bars[..self.bar_count].iter().find(|bar| bar.index == access.bar).copied()?;
        let offset = u64::from(access.mmio_offset);
        if self.guest_window.is_some() || access.mmio_bytes == 0
            || (bar.physical_address | offset | access.mmio_bytes) & 0xfff != 0
            || offset.checked_add(access.mmio_bytes)? > limit.min(bar.length)
        {
            return None;
        }

        bar.physical_address = bar.physical_address.checked_add(offset)?;
        bar.length = access.mmio_bytes;
        bar.host_page_range()?;
        self.guest_window = Some(bar);
        Some(())
    }

    fn matches_regions(&self, policy: &crate::effect::device_window::Window, approved: ApprovedWindow) -> bool {
        let Some(regions) = &policy.regions else {
            return self.mapping.is_none() && self.matches_window(policy.access(), approved);
        };
        let Some(saved) = &self.mapping else { return false };
        let Some(mut expected) = self.measure_regions(regions, policy.access(), approved) else { return false };
        let start = self.bars[0].guest_address;
        let Some(end) = start.checked_add(crate::manifest::DEVICE_WINDOW_BYTES) else { return false };
        expected.place(start, end).is_some() && expected == *saved && self.guest_window.is_none()
    }

    fn matches_window(&self, access: crate::effect::isolated::Access, approved: ApprovedWindow) -> bool {
        let mut candidate = *self;
        candidate.guest_window = None;
        if candidate.restrict_interrupt_window(access, approved.entries, approved.table, approved.pending).is_none() {
            return false;
        }

        // 挿入時にゲスト側 BAR の先頭を移すため、窓のオフセットも復元する。
        let Some(mut window) = candidate.guest_window else {
            return false;
        };
        let Some(address) = window.guest_address.checked_add(u64::from(access.mmio_offset)) else {
            return false;
        };
        window.guest_address = address;
        self.guest_window == Some(window)
    }

    fn check_quarantine(&self, read: impl Fn(u8) -> u16) -> Result<(), PciError> {
        if self.original_command & COMMAND_BUS_MASTER != 0 {
            return Err(PciError::Probe(4, "Bus master active before probe"));
        }
        if read(4) & COMMAND_BUS_MASTER != 0 {
            return Err(PciError::Probe(4, "Bus master still active"));
        }

        // 従来の PCI には PCIe Device Status がない。
        let cap = self.pcie_capability;
        if cap == 0 {
            return Ok(());
        }
        if cap > 0xf4 {
            return Err(PciError::Probe(cap, "PCIe status out of range"));
        }
        let status = read(cap + 10);
        if status == u16::MAX {
            return Err(PciError::Probe(cap + 10, "PCIe status unreadable"));
        }
        if status & PCIE_TRANSACTIONS_PENDING != 0 {
            return Err(PciError::TransactionsPending(cap + 10));
        }
        Ok(())
    }

    // Only the initial hardware probe may wait for transfers to drain.
    // Activation and renewal keep their immediate rejection semantics.
    fn await_quarantine(&self, read: impl Fn(u8) -> u16, wait: u64, now: impl Fn() -> u64)
        -> Result<(), PciError>
    {
        let start = now();
        loop {
            match self.check_quarantine(&read) {
                Err(PciError::TransactionsPending(_)) if now().wrapping_sub(start) < wait => spin_loop(),
                result => return result,
            }
        }
    }

    // 全 VM を停止し、PCI 設定空間を排他している間に呼ぶ。
    unsafe fn check_activation(&self, configured: bool) -> Result<(), PciError> {
        let (bus, device, function) = requester_parts(self.requester)?;
        let identity = unsafe { read_u32(bus, device, function, 0) };
        let config = |offset| unsafe { config_read(self.requester, offset).ok() };
        if identity != self.identity || !self.configuration_intact(config) {
            return Err(PciError::QuarantineLost);
        }

        let read = |offset| unsafe { read_u16(bus, device, function, offset) };
        let command = read(4);
        #[cfg(feature = "ea-pci-start-test")]
        let command = if configured && self.requester == crate::effect::data::REQUESTER {
            // 試験では観測値だけを変え、実際の機器には書き込まない。
            SIMULATED_BUS_MASTER.store(true, Ordering::Release);
            command | COMMAND_BUS_MASTER
        } else {
            command
        };

        self.check_quarantine(|offset| if offset == 4 { command } else { read(offset) })
            .map_err(|_| PciError::QuarantineLost)?;
        if configured && command != self.activation_command() {
            return Err(PciError::QuarantineLost);
        }
        Ok(())
    }

    fn activation_command(&self) -> u16 {
        without_bus_master(self.original_command | COMMAND_MEMORY | COMMAND_INTERRUPT_DISABLE)
    }

    fn matches_registers(
        &self,
        approved: ApprovedWindow,
        active: bool,
        read: impl Fn(u16) -> Option<u32>,
    ) -> Option<()> {
        if read(0)? != self.identity || read(0x0c)? >> 16 & 0x7f != 0 {
            return None;
        }
        for (index, bar) in self.original_bars.iter().enumerate() {
            if read(0x10 + index as u16 * 4)? != *bar {
                return None;
            }
        }

        let mut command = self.original_command & !COMMAND_BUS_MASTER | COMMAND_INTERRUPT_DISABLE;
        if active {
            command |= COMMAND_MEMORY | COMMAND_BUS_MASTER;
        }
        if read(4)? as u16 != command {
            return None;
        }
        let msi = u16::from(self.msi_capability);
        if approved.entries == 0 {
            if !self.supports_window(true) { return None; }
            let control = (read(msi)? >> 16) as u16;
            return (control & MSI_ENABLE == 0 || active).then_some(());
        }
        if msi != 0 && (read(msi)? >> 16) as u16 & MSI_ENABLE != 0 {
            return None;
        }

        let cap = u16::from(self.msix_capability);
        let control = (read(cap)? >> 16) as u16;
        let flags = if active { MSIX_ENABLE } else { MSIX_FUNCTION_MASK };
        if control & (MSIX_ENABLE | MSIX_FUNCTION_MASK) != flags
            || (control & 0x7ff) + 1 != approved.entries
            || read(cap + 4)? != approved.table
            || read(cap + 8)? != approved.pending
        {
            return None;
        }
        Some(())
    }

    // xHCI のレジスタは BAR0 の先頭から始まる。割り込み管理領域を
    // 含むページは端数も含めて mBoot に残す。
    fn check_input_window(
        &self, access: crate::effect::isolated::Access, table: u32, pending: u32,
    ) -> Option<()> {
        let bytes = self.input_register_bytes(table, pending)?;
        (access.bar == 0 && access.mmio_offset == 0 && bytes != 0 && access.mmio_bytes == bytes)
            .then_some(())
    }

    fn input_register_bytes(&self, table: u32, pending: u32) -> Option<u64> {
        let bar = self.bars.get(..self.bar_count)?.iter().find(|bar| bar.index == 0)?;
        let mut limit = bar.length;
        for location in [table, pending].into_iter().filter(|_| !self.supports_window(true)) {
            if location & MSIX_TABLE_BIR == 0 {
                limit = limit.min(u64::from(location & MSIX_TABLE_OFFSET));
            }
        }

        Some(limit & !4095)
    }

    fn restrict_interrupt_window(
        &mut self, access: crate::effect::isolated::Access, entries: u16, table: u32, pending: u32,
    ) -> Option<()> {
        self.guest_window = Some(self.checked_interrupt_bar(access, entries, table, pending, false)?);
        Some(())
    }

    fn checked_interrupt_bar(
        &self, access: crate::effect::isolated::Access, entries: u16, table: u32, pending: u32, partial: bool,
    ) -> Option<PciBar> {
        // テーブルの長さと、VM に公開する割り込み本数は異なる。
        let mode = select_interrupt_mode(usize::from(entries), entries == 0)?;
        if mode.interrupt_count() != usize::from(access.interrupts) {
            return None;
        }

        // すべての検査が済むまでは公開範囲を変更しない。
        let bars = self.bars.get(..self.bar_count)?;
        if bars.iter().filter(|bar| bar.index == access.bar).count() != 1 {
            return None;
        }
        let mut candidate = *self;
        let limit = if partial { u64::MAX } else { crate::manifest::DEVICE_WINDOW_BYTES };
        candidate.restrict_registers(access, limit)?;
        let window = candidate.guest_window?;
        let end = window.physical_address.checked_add(window.length)?;
        // insert_native は非公開の BAR にもページ単位でアドレスを予約する。
        // IPM への申請前と更新時に、同じ配置が収まることを確認する。
        let mut remaining = crate::manifest::DEVICE_WINDOW_BYTES;
        for bar in bars {
            let (base, length) = bar.host_page_range()?;
            if !partial { remaining = remaining.checked_sub(length)?; }
            if bar.index == window.index {
                continue;
            }
            if base < end && window.physical_address < base.checked_add(length)? {
                return None;
            }
        }

        if entries == 0 {
            return self.supports_window(true).then_some(window);
        }

        let count = u64::from(entries);
        let mut table_range = None;
        for (location, bytes) in [(table, 16 * count), (pending, 8 * count.div_ceil(64))] {
            let index = (location & MSIX_TABLE_BIR) as u8;
            let mut matches = bars.iter().filter(|bar| bar.index == index);
            let bar = matches.next()?;
            let offset = u64::from(location & MSIX_TABLE_OFFSET);
            if matches.next().is_some() || offset.checked_add(bytes)? > bar.length {
                return None;
            }
            let start = bar.physical_address.checked_add(offset)?;
            let stop = start.checked_add(bytes)?;
            if start < end && window.physical_address < stop {
                return None;
            }
            if table_range.is_some_and(|(first, last)| start < last && first < stop) {
                return None;
            }
            table_range = Some((start, stop));
        }

        Some(window)
    }
}

/// Reads and validates a Type-0 endpoint's assigned memory BARs while all
/// decoding and bus mastering are disabled.
///
/// # Safety
/// PCI configuration mechanism 1 must be exclusively owned by mBoot, and the
/// requester must remain stopped for the duration of the probe.
pub unsafe fn probe_descriptor(requester: u16) -> Result<PciDescriptor, PciError> {
    clear_bar_probe_failure();
    let (bus, device, function) = requester_parts(requester)?;
    let identity = unsafe { read_u32(bus, device, function, 0) };
    if identity as u16 == 0xffff {
        return Err(PciError::InvalidRequester);
    }
    if unsafe { read_u8(bus, device, function, 0x0e) } & 0x7f != 0 {
        return Err(PciError::UnsupportedHeader);
    }
    let config = if cfg!(feature = "ea-protected") {
        let read = |offset| unsafe { config_read(requester, offset) };
        let config = config::Config::inspect(read)?;
        if !config.ready(|offset| read(offset).ok()) {
            return Err(PciError::DeviceNotReady);
        }
        Some(config)
    } else {
        None
    };
    let original_command = unsafe { read_u16(bus, device, function, 4) };
    unsafe {
        write_u16(
            bus,
            device,
            function,
            4,
            original_command & !(COMMAND_IO | COMMAND_MEMORY | COMMAND_BUS_MASTER),
        )
    };
    let result = (|| {
        let mut descriptor = PciDescriptor {
            requester,
            identity,
            config,
            original_command,
            ..PciDescriptor::default()
        };
        #[cfg(not(feature = "ea-protected"))]
        if unsafe { read_u16(bus, device, function, 0x0a) } == PCI_CLASS_STORAGE_RAID {
            descriptor.original_vmd_config =
                Some(unsafe { read_u16(bus, device, function, VMD_VMCONFIG) });
        }
        descriptor.msi_capability = unsafe { find_capability(requester, CAPABILITY_MSI)? };
        descriptor.msix_capability = unsafe { find_capability(requester, CAPABILITY_MSIX)? };
        descriptor.pcie_capability = unsafe { find_capability(requester, CAPABILITY_PCIE)? };
        if cfg!(feature = "ea-protected") {
            // BAR の測定前に、列挙時の停止状態と PCIe の未完了要求を確認する。
            descriptor.await_quarantine(
                |offset| unsafe { read_u16(bus, device, function, offset) },
                RESET_WAIT_TICKS.load(Ordering::Acquire), timer::now,
            )?;
        }
        unsafe { disable_interrupt(&descriptor) };
        let mut index = 0_u8;
        while usize::from(index) < MAX_BARS {
            let offset = 0x10 + index * 4;
            let low = unsafe { read_u32(bus, device, function, offset) };
            descriptor.original_bars[usize::from(index)] = low;
            if low == 0 || low == u32::MAX {
                index += 1;
                continue;
            }
            if low & 1 != 0 {
                index += 1;
                continue;
            }
            let kind = low >> 1 & 3;
            let is_64 = kind == 2;
            if kind == 1 || (is_64 && usize::from(index) + 1 >= MAX_BARS) {
                return Err(PciError::UnsupportedBar);
            }
            let high = if is_64 {
                let high = unsafe { read_u32(bus, device, function, offset + 4) };
                descriptor.original_bars[usize::from(index) + 1] = high;
                high
            } else {
                0
            };
            unsafe {
                write_u32(bus, device, function, offset, u32::MAX);
                if is_64 {
                    write_u32(bus, device, function, offset + 4, u32::MAX);
                }
            }
            let mask_low = unsafe { read_u32(bus, device, function, offset) };
            let mask_high = if is_64 {
                unsafe { read_u32(bus, device, function, offset + 4) }
            } else {
                0
            };
            unsafe {
                if is_64 {
                    write_u32(bus, device, function, offset + 4, high);
                }
                write_u32(bus, device, function, offset, low);
            }
            let address = (u64::from(high) << 32) | u64::from(low & !0xf);
            let mask = if is_64 {
                (u64::from(mask_high) << 32) | u64::from(mask_low & !0xf)
            } else {
                u64::from(mask_low & !0xf)
            };
            let Some((length, address_mask)) = memory_bar_layout(mask) else {
                record_bar_probe_failure(
                    index,
                    BAR_FAILURE_LENGTH,
                    low,
                    high,
                    mask_low,
                    mask_high,
                );
                return Err(PciError::InvalidBar);
            };
            if let Some(reason) = bar_failure_reason(address, length, address_mask) {
                record_bar_probe_failure(index, reason, low, high, mask_low, mask_high);
                return Err(PciError::InvalidBar);
            }
            descriptor.bars[descriptor.bar_count] = PciBar {
                index,
                physical_address: address,
                length,
                guest_address: 0,
            };
            descriptor.bar_count += 1;
            index += if is_64 { 2 } else { 1 };
        }
        if descriptor.bar_count == 0 {
            return Err(PciError::MissingMemoryBar);
        }
        if descriptor.msi_capability == 0 && descriptor.msix_capability == 0 {
            return Err(PciError::InterruptUnavailable);
        }
        Ok(descriptor)
    })();
    unsafe {
        write_u16(
            bus,
            device,
            function,
            4,
            original_command & !COMMAND_BUS_MASTER | COMMAND_INTERRUPT_DISABLE,
        )
    };
    if unsafe { read_u16(bus, device, function, 4) } & COMMAND_BUS_MASTER != 0 {
        return Err(PciError::RegisterWriteFailed);
    }
    result
}

/// Records one physical device MSI and acknowledges it at the local APIC.
/// Called by the common device interrupt entry installed for vectors 0x50..0x8f.
pub fn acknowledge_device_interrupt() {
    if let Some(vector) = active_device_vector() {
        record_device_interrupt(vector);
    }
    timer::acknowledge();
}

/// Records a vector supplied by VMX's exit-interruption information and EOIs
/// the physical interrupt that caused the VM exit.
pub fn acknowledge_vmexit_interrupt(vector: u8) {
    if (DEVICE_VECTOR_FIRST..=DEVICE_VECTOR_LAST).contains(&vector) {
        record_device_interrupt(vector);
    }
    timer::acknowledge();
}

fn record_device_interrupt(vector: u8) {
    PENDING_DEVICE_INTERRUPTS.fetch_or(1_u64 << (vector - DEVICE_VECTOR_FIRST), Ordering::Release);
}

pub fn take_pending_device_interrupts() -> u64 {
    // Avoid locking the cache line on exits unrelated to device I/O.
    // An IRQ arriving after a zero load remains pending for the next pass.
    if PENDING_DEVICE_INTERRUPTS.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    PENDING_DEVICE_INTERRUPTS.swap(0, Ordering::AcqRel)
}

fn active_device_vector() -> Option<u8> {
    let apic_base = unsafe { read_msr(IA32_APIC_BASE) };
    if apic_base & APIC_ENABLE == 0 {
        return None;
    }
    for register in (0..8_u32).rev() {
        let bits = if apic_base & X2APIC_ENABLE != 0 {
            (unsafe { read_msr(X2APIC_ISR_BASE + register) }) as u32
        } else {
            let base = (apic_base & 0xffff_f000) as *const u8;
            unsafe {
                base.add(APIC_ISR_BASE + register as usize * 0x10)
                    .cast::<u32>()
                    .read_volatile()
            }
        };
        for bit in (0..32_u8).rev() {
            if bits & (1_u32 << bit) != 0 {
                let vector = register as u8 * 32 + bit;
                if (DEVICE_VECTOR_FIRST..=DEVICE_VECTOR_LAST).contains(&vector) {
                    return Some(vector);
                }
            }
        }
    }
    None
}

unsafe fn local_apic_id() -> Result<u8, PciError> {
    let apic_base = unsafe { read_msr(IA32_APIC_BASE) };
    if apic_base & APIC_ENABLE == 0 {
        return Err(PciError::InterruptUnavailable);
    }
    let apic_id = if apic_base & X2APIC_ENABLE != 0 {
        u8::try_from(unsafe { read_msr(0x802) }).map_err(|_| PciError::InterruptUnavailable)?
    } else {
        (__cpuid(1).ebx >> 24) as u8
    };
    Ok(apic_id)
}

unsafe fn activate_descriptor(
    descriptor: &PciDescriptor,
    apic_id: u8,
    messages: [u8; PCI_DEVICE_INTERRUPT_COUNT],
    mode: PciInterruptMode,
    intel: bool,
    may_start_dma: impl FnOnce() -> bool,
) -> Result<(), PciError> {
    let (bus, device, function) = requester_parts(descriptor.requester)?;
    let message_address = if intel {
        // Remappable format, no subhandle. The table index is in bits 19:5.
        0xfee0_0010
    } else if cfg!(feature = "ea-protected") {
        0xfee0_0000
    } else {
        0xfee0_0000 | (u64::from(apic_id) << 12)
    };
    let memory_command = descriptor.activation_command();
    unsafe { write_u16(bus, device, function, 4, memory_command) };
    #[cfg(not(feature = "ea-protected"))]
    if let Some(original) = descriptor.original_vmd_config {
        let remapping = original & !VMD_VMCONFIG_MSI_REMAP;
        unsafe { write_u16(bus, device, function, VMD_VMCONFIG, remapping) };
        if unsafe { read_u16(bus, device, function, VMD_VMCONFIG) } != remapping {
            return Err(PciError::RegisterWriteFailed);
        }
    }
    match mode {
        PciInterruptMode::Msi => unsafe {
            enable_msi(
                descriptor,
                message_address,
                messages[PCI_DEVICE_INTERRUPT_CONFIG],
            )?;
            if cfg!(feature = "ea-protected") && !msi::Route::protected(intel).matches(
                descriptor.msi_capability, |offset| config_read(descriptor.requester, offset).ok(),
            ) {
                return Err(PciError::QuarantineLost);
            }
        },
        PciInterruptMode::MsixShared | PciInterruptMode::MsixSplit => unsafe {
            enable_msix(
                descriptor,
                message_address,
                messages,
                mode.interrupt_count(),
            )?
        },
    }
    asm_fence();
    // 設定後も停止を確認し、最後に時刻を読む。失敗時は既存の一括遮断へ戻す。
    if cfg!(feature = "ea-protected") && unsafe { descriptor.check_activation(true) }.is_err() {
        unsafe { disable_interrupt(descriptor) };
        return Err(PciError::QuarantineLost);
    }
    if !may_start_dma() {
        unsafe { disable_interrupt(descriptor) };
        return Err(PciError::InvalidState);
    }
    unsafe {
        write_u16(
            bus,
            device,
            function,
            4,
            memory_command | COMMAND_BUS_MASTER,
        )
    };
    let actual = unsafe { read_u16(bus, device, function, 4) };
    if cfg!(feature = "ea-protected") && actual != (memory_command | COMMAND_BUS_MASTER) {
        return Err(PciError::QuarantineLost);
    }
    if actual & COMMAND_BUS_MASTER == 0 {
        unsafe { disable_interrupt(descriptor) };
        return Err(PciError::RegisterWriteFailed);
    }
    Ok(())
}

unsafe fn interrupt_mode(descriptor: &PciDescriptor) -> Result<PciInterruptMode, PciError> {
    if descriptor.msix_capability != 0 {
        let (bus, device, function) = requester_parts(descriptor.requester)?;
        let control = unsafe { read_u16(bus, device, function, descriptor.msix_capability + 2) };
        return select_interrupt_mode(
            usize::from(control & 0x07ff) + 1,
            descriptor.msi_capability != 0,
        )
        .ok_or(PciError::InterruptUnavailable);
    }
    select_interrupt_mode(0, descriptor.msi_capability != 0).ok_or(PciError::InterruptUnavailable)
}

const fn select_interrupt_mode(
    msix_table_entries: usize,
    has_msi: bool,
) -> Option<PciInterruptMode> {
    if msix_table_entries >= PCI_DEVICE_INTERRUPT_COUNT {
        Some(PciInterruptMode::MsixSplit)
    } else if msix_table_entries == 1 {
        Some(PciInterruptMode::MsixShared)
    } else if has_msi {
        Some(PciInterruptMode::Msi)
    } else {
        None
    }
}

fn interrupts_stopped(command: u16, msi: Option<u16>, msix: Option<u16>) -> bool {
    command & (COMMAND_BUS_MASTER | COMMAND_INTERRUPT_DISABLE) == COMMAND_INTERRUPT_DISABLE
        && msi.is_none_or(|flags| flags & MSI_ENABLE == 0)
        && msix.is_none_or(|flags| flags & (MSIX_ENABLE | MSIX_FUNCTION_MASK) == MSIX_FUNCTION_MASK)
}

unsafe fn disable_descriptor(descriptor: &PciDescriptor) -> Result<(), PciError> {
    let (bus, device, function) = requester_parts(descriptor.requester)?;
    let command = unsafe { read_u16(bus, device, function, 4) };
    unsafe { write_u16(bus, device, function, 4, (command & !COMMAND_BUS_MASTER) | COMMAND_INTERRUPT_DISABLE) };
    let observed = unsafe { read_u16(bus, device, function, 4) };
    // 試験でも実際のバスマスターは停止し、読み戻し結果だけを変更する。
    #[cfg(feature = "ea-nvme-stop-test")]
    let observed = observed | COMMAND_BUS_MASTER;
    if observed & COMMAND_BUS_MASTER != 0 {
        return Err(PciError::RegisterWriteFailed);
    }
    unsafe { disable_interrupt(descriptor) };
    // 設定の書き込みだけでは停止を確認できない。読めない機器も拒否する。
    let control = |cap: u8| (cap != 0).then(|| unsafe { read_u16(bus, device, function, cap + 2) });
    let command = unsafe { read_u16(bus, device, function, 4) };
    if !interrupts_stopped(command, control(descriptor.msi_capability), control(descriptor.msix_capability)) {
        return Err(PciError::RegisterWriteFailed);
    }
    Ok(())
}

/// # Safety
/// Configuration access must be exclusive and DMA must already be blocked.
pub unsafe fn restore_descriptor(descriptor: &PciDescriptor) -> Result<(), PciError> {
    let (bus, device, function) = requester_parts(descriptor.requester)?;
    unsafe {
        write_u16(
            bus,
            device,
            function,
            4,
            descriptor.original_command & !COMMAND_BUS_MASTER | COMMAND_INTERRUPT_DISABLE,
        )
    };
    #[cfg(not(feature = "ea-protected"))]
    if let Some(original) = descriptor.original_vmd_config {
        unsafe { write_u16(bus, device, function, VMD_VMCONFIG, original) };
    }
    Ok(())
}

unsafe fn enable_msix(
    descriptor: &PciDescriptor,
    address: u64,
    vectors: [u8; PCI_DEVICE_INTERRUPT_COUNT],
    vector_count: usize,
) -> Result<(), PciError> {
    let (bus, device, function) = requester_parts(descriptor.requester)?;
    let capability = descriptor.msix_capability;
    let mut control = unsafe { read_u16(bus, device, function, capability + 2) };
    let table_entries = usize::from(control & 0x07ff) + 1;
    if vector_count == 0
        || vector_count > PCI_DEVICE_INTERRUPT_COUNT
        || table_entries < vector_count
    {
        return Err(PciError::InterruptUnavailable);
    }
    unsafe {
        write_u16(
            bus,
            device,
            function,
            capability + 2,
            (control | MSIX_FUNCTION_MASK) & !MSIX_ENABLE,
        )
    };
    let table = unsafe { read_u32(bus, device, function, capability + 4) };
    let bar_index = (table & MSIX_TABLE_BIR) as u8;
    let table_offset = u64::from(table & MSIX_TABLE_OFFSET);
    let bar = descriptor.bars[..descriptor.bar_count]
        .iter()
        .find(|bar| bar.index == bar_index)
        .ok_or(PciError::InvalidBar)?;
    if table_offset
        .checked_add((table_entries * 16) as u64)
        .is_none_or(|end| end > bar.length)
    {
        return Err(PciError::InvalidBar);
    }
    let table = (bar.physical_address + table_offset) as *mut u32;
    // BAR 内に収まる全エントリを、機器全体をマスクした状態で設定する。
    unsafe { program_msix(table, table_entries, address, &vectors[..vector_count]) };
    asm_fence();
    // Entries remain masked until Linux installs an IRQ handler and calls the
    // virtual irq_chip's unmask callback.
    control = (control | MSIX_ENABLE) & !MSIX_FUNCTION_MASK;
    unsafe { write_u16(bus, device, function, capability + 2, control) };
    let installed = unsafe { read_u16(bus, device, function, capability + 2) };
    if installed & (MSIX_ENABLE | MSIX_FUNCTION_MASK) != MSIX_ENABLE {
        return Err(PciError::RegisterWriteFailed);
    }
    Ok(())
}

/// # Safety
/// テーブル全体が書き込み可能で、機器は停止中かつ全割り込みをマスク済みであること。
unsafe fn program_msix(table: *mut u32, table_entries: usize, address: u64, vectors: &[u8]) {
    assert!(vectors.len() <= table_entries);
    // VM に渡さないエントリも、機器全体のマスクを解除する前に停止する。
    for index in vectors.len()..table_entries {
        unsafe { write_volatile(table.add(index * 4 + 3), MSIX_ENTRY_MASKED) };
    }
    for (index, vector) in vectors.iter().copied().enumerate() {
        let entry = unsafe { table.add(index * 4) };
        let (address, vector) = if address == 0xfee0_0010 {
            (address | (u64::from(vector) << 5), 0)
        } else {
            (address, vector)
        };
        unsafe {
            write_volatile(entry.add(3), MSIX_ENTRY_MASKED);
            write_volatile(entry, address as u32);
            write_volatile(entry.add(1), (address >> 32) as u32);
            write_volatile(entry.add(2), u32::from(vector));
        }
    }
}

unsafe fn enable_msi(descriptor: &PciDescriptor, address: u64, vector: u8) -> Result<(), PciError> {
    let (bus, device, function) = requester_parts(descriptor.requester)?;
    let capability = descriptor.msi_capability;
    if capability == 0 {
        return Err(PciError::InterruptUnavailable);
    }
    let mut control = unsafe { read_u16(bus, device, function, capability + 2) };
    control &= !(0b111 << 4 | MSI_ENABLE);
    unsafe { write_u16(bus, device, function, capability + 2, control) };
    if let Some(mask_offset) = msi_mask_offset(control) {
        unsafe { write_u32(bus, device, function, capability + mask_offset, u32::MAX) };
    }
    unsafe {
        write_u32(bus, device, function, capability + 4, address as u32);
        if control & MSI_64_BIT != 0 {
            write_u32(
                bus,
                device,
                function,
                capability + 8,
                (address >> 32) as u32,
            );
            write_u16(bus, device, function, capability + 0x0c, u16::from(vector));
        } else {
            write_u16(bus, device, function, capability + 8, u16::from(vector));
        }
        asm_fence();
        // MSI remains disabled until Linux installs an IRQ handler and calls
        // the virtual irq_chip's unmask callback.
        write_u16(bus, device, function, capability + 2, control);
    }
    let installed = unsafe { read_u16(bus, device, function, capability + 2) };
    if installed & (MSI_ENABLE | 0b111 << 4) != 0 {
        return Err(PciError::RegisterWriteFailed);
    }
    Ok(())
}

const fn msi_mask_offset(control: u16) -> Option<u8> {
    if control & MSI_PER_VECTOR_MASK == 0 {
        None
    } else if control & MSI_64_BIT != 0 {
        Some(0x10)
    } else {
        Some(0x0c)
    }
}

const fn msi_vector_mask(current: u32, masked: bool) -> u32 {
    // mBoot enables exactly one MSI message; preserve all other mask bits.
    if masked { current | 1 } else { current & !1 }
}

unsafe fn set_msi_mask(descriptor: &PciDescriptor, masked: bool) -> Result<(), PciError> {
    let (bus, device, function) = requester_parts(descriptor.requester)?;
    let capability = descriptor.msi_capability;
    if capability == 0 {
        return Err(PciError::InterruptUnavailable);
    }
    let control = unsafe { read_u16(bus, device, function, capability + 2) };
    if let Some(offset) = msi_mask_offset(control) {
        // MSI Enable alone cannot undo the per-vector mask installed by
        // enable_msi(). Clear message zero's mask before enabling delivery.
        let offset = capability + offset;
        let current = unsafe { read_u32(bus, device, function, offset) };
        let updated = msi_vector_mask(current, masked);
        unsafe { write_u32(bus, device, function, offset, updated) };
        if unsafe { read_u32(bus, device, function, offset) } & 1 != updated & 1 {
            return Err(PciError::RegisterWriteFailed);
        }
    }
    let updated = if masked {
        control & !MSI_ENABLE
    } else {
        control | MSI_ENABLE
    };
    unsafe { write_u16(bus, device, function, capability + 2, updated) };
    if unsafe { read_u16(bus, device, function, capability + 2) } & MSI_ENABLE
        != updated & MSI_ENABLE
    {
        return Err(PciError::RegisterWriteFailed);
    }
    Ok(())
}

unsafe fn set_msix_mask(
    descriptor: &PciDescriptor,
    vector_index: usize,
    masked: bool,
) -> Result<(), PciError> {
    let (bus, device, function) = requester_parts(descriptor.requester)?;
    let capability = descriptor.msix_capability;
    if capability == 0 {
        return Err(PciError::InterruptUnavailable);
    }
    let control = unsafe { read_u16(bus, device, function, capability + 2) };
    let table_entries = usize::from(control & 0x07ff) + 1;
    if vector_index >= table_entries {
        return Err(PciError::InterruptUnavailable);
    }
    let table = unsafe { read_u32(bus, device, function, capability + 4) };
    let bar_index = (table & MSIX_TABLE_BIR) as u8;
    let table_offset = u64::from(table & MSIX_TABLE_OFFSET);
    let bar = descriptor.bars[..descriptor.bar_count]
        .iter()
        .find(|bar| bar.index == bar_index)
        .ok_or(PciError::InvalidBar)?;
    let entry_offset = table_offset
        .checked_add((vector_index * 16) as u64)
        .ok_or(PciError::InvalidBar)?;
    if entry_offset.checked_add(16).is_none_or(|end| end > bar.length) {
        return Err(PciError::InvalidBar);
    }
    let vector_control = (bar.physical_address + entry_offset + 12) as *mut u32;
    unsafe { write_volatile(vector_control, u32::from(masked)) };
    asm_fence();
    if unsafe { vector_control.read_volatile() } & MSIX_ENTRY_MASKED != u32::from(masked) {
        return Err(PciError::RegisterWriteFailed);
    }
    Ok(())
}

unsafe fn disable_interrupt(descriptor: &PciDescriptor) {
    let Ok((bus, device, function)) = requester_parts(descriptor.requester) else {
        return;
    };
    if descriptor.msix_capability != 0 {
        let control = unsafe { read_u16(bus, device, function, descriptor.msix_capability + 2) };
        unsafe {
            write_u16(
                bus,
                device,
                function,
                descriptor.msix_capability + 2,
                (control | MSIX_FUNCTION_MASK) & !MSIX_ENABLE,
            )
        };
    }
    if descriptor.msi_capability != 0 {
        let control = unsafe { read_u16(bus, device, function, descriptor.msi_capability + 2) };
        unsafe {
            write_u16(
                bus,
                device,
                function,
                descriptor.msi_capability + 2,
                control & !MSI_ENABLE,
            )
        };
    }
}

fn reset_response(expected: u32, actual: u32, command: u16, status: u16) -> ResetStatus {
    if expected != actual
        || matches!(actual as u16, 0 | 1 | 0xffff)
        || command & COMMAND_BUS_MASTER != 0
        || status == u16::MAX
    {
        ResetStatus::Unverified
    } else if status & PCIE_TRANSACTIONS_PENDING != 0 {
        ResetStatus::Pending
    } else {
        ResetStatus::Responsive
    }
}

// リセット前後で同じ割り当てを参照する。位置が変わった場合は旧レジスタに触れない。
unsafe fn reset_observation(descriptor: &PciDescriptor, _before: bool) -> ResetStatus {
    let Ok((bus, device, function)) = requester_parts(descriptor.requester) else {
        return ResetStatus::Unverified;
    };
    let cap = descriptor.pcie_capability;
    if !(0x40..=0xf4).contains(&cap)
        || unsafe { find_capability(descriptor.requester, CAPABILITY_PCIE) } != Ok(cap)
    {
        return ResetStatus::Unverified;
    }

    let actual = unsafe { read_u32(bus, device, function, 0) };
    let command = unsafe { read_u16(bus, device, function, 4) };
    let status = unsafe { read_u16(bus, device, function, cap + 10) };
    #[cfg(feature = "ea-nvme-pending-test")]
    let status = if _before { status | PCIE_TRANSACTIONS_PENDING } else { status };
    reset_response(descriptor.identity, actual, command, status)
}

/// # Safety
/// 呼び出し元が機器を占有し、DMA と割り込みを遮断していること。
pub unsafe fn function_level_reset(descriptor: &PciDescriptor) -> ResetStatus {
    let cap = descriptor.pcie_capability;
    if cap == 0 {
        return ResetStatus::Unsupported;
    }
    let Ok((bus, device, function)) = requester_parts(descriptor.requester) else {
        return ResetStatus::Unverified;
    };
    let observed = unsafe { reset_observation(descriptor, true) };
    if observed != ResetStatus::Responsive {
        return observed;
    }

    let capabilities = unsafe { read_u32(bus, device, function, cap + 4) };
    if capabilities == u32::MAX {
        return ResetStatus::Unverified;
    }
    if capabilities & PCIE_DEVICE_CAP_FLR == 0 {
        return ResetStatus::Unsupported;
    }
    let wait = RESET_WAIT_TICKS.load(Ordering::Acquire);
    if wait == 0 {
        return ResetStatus::Unverified;
    }
    let control = unsafe { read_u16(bus, device, function, cap + 8) };
    if control == u16::MAX {
        return ResetStatus::Unverified;
    }
    unsafe { write_u16(bus, device, function, cap + 8, control | PCIE_DEVICE_CONTROL_FLR) };
    let start = timer::now();
    while timer::now().wrapping_sub(start) < wait {
        spin_loop();
    }

    unsafe { reset_observation(descriptor, false) }
}

static RESET_WAIT_TICKS: AtomicU64 = AtomicU64::new(0);
const SAMPLE_MS: u64 = 10;

/// CPUID で周波数が得られない場合だけ、UEFI のタイマーを使う。
/// 1 ms の換算値と、機器リセット後に待つ時間を別々に求める。
pub fn prepare_device_clock(mut stall: impl FnMut(usize)) -> u64 {
    let (lease, reset) = match timer::tsc_frequency_hz() {
        Some(hz) => (hz / 1_000, hz.div_ceil(10)),
        None => calibrate_device_clock(|| {
            let start = timer::now();
            stall((SAMPLE_MS * 1_000) as usize);
            timer::now().checked_sub(start).unwrap_or(0)
        }).unwrap_or((0, 0)),
    };
    RESET_WAIT_TICKS.store(reset, Ordering::Release);
    lease
}

// 最初の5点がばらついた場合だけ独立に再測定する。停止・逆行・桁あふれは再試行しない。
fn calibrate_device_clock(mut sample: impl FnMut() -> u64) -> Option<(u64, u64)> {
    let first = core::array::from_fn(|_| sample());
    if let Some(clock) = device_clock_samples(first) {
        return Some(clock);
    }
    if first.iter().any(|&ticks| ticks < SAMPLE_MS || ticks > u64::MAX / 100) {
        return None;
    }

    // 再測定の安定した区間を初回にも観測していることを要求する。
    let clock = device_clock_samples(core::array::from_fn(|_| sample()))?;
    let lower = clock.0.checked_mul(SAMPLE_MS)?;
    let upper = lower.checked_add(lower / 20)?;
    first.iter().any(|&ticks| (lower..=upper).contains(&ticks)).then_some(clock)
}

// ホストの割り込みで一度だけ長く待たされた値を、機器の利用期限に使わない。
// 5% 以内に収まる3点がなければ、期限の設定とリセット完了の判定を拒否する。
fn device_clock_samples(mut samples: [u64; 5]) -> Option<(u64, u64)> {
    // 校正中に停止・逆行した時計は、その後に安定しても使用しない。
    if samples.contains(&0) {
        return None;
    }
    samples.sort_unstable();
    let group = samples.windows(3).find(|s| s[2] - s[0] <= s[0] / 20)?;
    // 利用期限は切り捨て、FLR の最小待ち時間は切り上げる。
    let lease = group[0] / SAMPLE_MS;
    let reset = group[2].checked_mul(100)?.div_ceil(SAMPLE_MS);
    (lease != 0).then_some((lease, reset))
}

unsafe fn find_capability(requester: u16, wanted: u8) -> Result<u8, PciError> {
    let (bus, device, function) = requester_parts(requester)?;
    if unsafe { read_u16(bus, device, function, 6) } & STATUS_CAPABILITIES == 0 {
        return Ok(0);
    }
    let mut offset = unsafe { read_u8(bus, device, function, 0x34) } & !3;
    let mut visited = 0_u64;
    while offset >= 0x40 {
        let bit = 1_u64 << (offset / 4);
        if visited & bit != 0 {
            return Err(PciError::Probe(offset, "PCI capability loop"));
        }
        visited |= bit;
        if unsafe { read_u8(bus, device, function, offset) } == wanted {
            let required = match wanted {
                CAPABILITY_MSI => 0x14,
                CAPABILITY_MSIX => 0x08,
                CAPABILITY_PCIE => 0x0a,
                _ => 0x02,
            };
            if u16::from(offset) + required > 0x100 {
                return Err(PciError::Probe(offset, "PCI capability out of range"));
            }
            return Ok(offset);
        }
        offset = unsafe { read_u8(bus, device, function, offset + 1) } & !3;
    }
    Ok(0)
}

fn requester_parts(requester: u16) -> Result<(u8, u8, u8), PciError> {
    if requester == 0 {
        return Err(PciError::InvalidRequester);
    }
    Ok((
        (requester >> 8) as u8,
        (requester >> 3 & 0x1f) as u8,
        (requester & 7) as u8,
    ))
}

fn asm_fence() {
    unsafe { asm!("mfence", options(nostack, preserves_flags)) };
}

/// Stops PCI functions in segment zero from initiating new DMA transactions.
///
/// # Safety
/// The caller must execute at CPL0 after firmware device I/O has finished. No
/// other agent may access PCI configuration mechanism 1 concurrently.
pub unsafe fn quarantine_segment_zero() -> QuarantineReport {
    let mut report = QuarantineReport::default();
    let mut queue = [0_u8; 256];
    let mut queued = [false; 256];
    let mut head = 0;
    let mut tail = 1;
    queued[0] = true;
    while head < tail {
        let bus = queue[head];
        head += 1;
        // SAFETY: The public function contract gives this loop exclusive access
        // to PCI configuration mechanism 1.
        unsafe { quarantine_bus(bus, &mut report, &mut queue, &mut queued, &mut tail) };
    }
    report
}

unsafe fn quarantine_bus(
    bus: u8,
    report: &mut QuarantineReport,
    queue: &mut [u8; 256],
    queued: &mut [bool; 256],
    tail: &mut usize,
) {
    for device in 0_u8..32 {
        // SAFETY: quarantine_segment_zero serialized configuration-space access.
        if unsafe { read_u16(bus, device, 0, 0) } == 0xffff {
            continue;
        }
        // SAFETY: Function zero exists and configuration-space access is serialized.
        let header_type = unsafe { read_u8(bus, device, 0, 0x0e) };
        let functions = if header_type & 0x80 != 0 { 8 } else { 1 };
        for function in 0_u8..functions {
            // SAFETY: Configuration-space access remains serialized.
            if unsafe { read_u16(bus, device, function, 0) } == 0xffff {
                continue;
            }
            // SAFETY: The vendor read proved that this function exists.
            if let Some(next_bus) = unsafe { quarantine_function(bus, device, function, report) } {
                let bridge = requester_id(bus, device, function);
                if report.upstream[usize::from(next_bus)].replace(bridge).is_some() {
                    report.ambiguous_bus = true;
                }
                enqueue_bus(next_bus, queue, queued, tail);
            }
        }
    }
}

unsafe fn quarantine_function(
    bus: u8,
    device: u8,
    function: u8,
    report: &mut QuarantineReport,
) -> Option<u8> {
    report.functions = report.functions.saturating_add(1);
    // 列挙中は設定空間を排他している。再検査と同じ単位で識別情報を読む。
    let [revision, programming_interface, subclass, class] =
        unsafe { read_u32(bus, device, function, 0x08) }.to_le_bytes();

    if report.inventory_count < report.inventory.len() {
        let identity = unsafe { read_u32(bus, device, function, 0) };
        // Type 0 のサブシステム識別子はゲストへの通知とは別に保存する。
        let header = unsafe { read_u8(bus, device, function, 0x0e) };
        report.header_types[report.inventory_count] = header;
        if header & 0x7f == 0 {
            report.subsystems[report.inventory_count] = unsafe { read_u32(bus, device, function, 0x2c) };
        }
        report.inventory[report.inventory_count] = PciFunction {
            requester: requester_id(bus, device, function),
            vendor: identity as u16,
            device: (identity >> 16) as u16,
            class,
            subclass,
            programming_interface,
            revision,
        };
        report.inventory_count += 1;
    }
    let next_bus = if class == 0x06 && subclass == 0x04 {
        // 経路の再検査に使うため、一次・二次・下位バス番号を同時に記録する。
        let buses = unsafe { read_u32(bus, device, function, 0x18) } & 0x00ff_ffff;
        let secondary = (buses >> 8) as u8;
        if buses as u8 != bus || secondary <= bus || secondary > (buses >> 16) as u8 {
            report.ambiguous_bus = true;
        }
        report.bridge_buses[usize::from(secondary)] = buses;
        Some(secondary)
    } else if bus == 0 && class == 0x06 && subclass == 0x00 && function != 0 {
        Some(function)
    } else {
        None
    };
    if class == 0x03 && report.display_requester.is_none() {
        report.display_requester = Some(requester_id(bus, device, function));
    }
    // PCI bridge-class functions forward transactions for downstream requester
    // IDs; they do not originate payload DMA under the bridge function's own
    // requester ID. Intel host, ISA/LPC, and PCIe root bridges may also expose a
    // hardwired Command.BusMaster bit. Keep the forwarding path intact and
    // quarantine every discovered endpoint behind it instead.
    if !function_has_bus_master_control(class, subclass) {
        return next_bus.filter(|bus| *bus != 0);
    }
    // SAFETY: The command register exists for every PCI function.
    let command = unsafe { read_u16(bus, device, function, 4) };
    let quarantined = without_bus_master(command);
    if quarantined != command {
        // SAFETY: This writes only the command halfword and preserves all other bits.
        unsafe { write_u16(bus, device, function, 4, quarantined) };
        // SAFETY: Read-back verifies that the device accepted the quarantine.
        if unsafe { read_u16(bus, device, function, 4) } & COMMAND_BUS_MASTER == 0 {
            report.bus_masters_disabled = report.bus_masters_disabled.saturating_add(1);
        } else {
            report.bus_masters_active = report.bus_masters_active.saturating_add(1);
            if report.first_active_requester.is_none() {
                report.first_active_requester = Some(requester_id(bus, device, function));
            }
            if report.active_requester_count < report.active_requesters.len() {
                report.active_requesters[report.active_requester_count] =
                    requester_id(bus, device, function);
                report.active_requester_count += 1;
            }
        }
    }
    next_bus.filter(|bus| *bus != 0)
}

const fn function_has_bus_master_control(class: u8, _subclass: u8) -> bool {
    class != 0x06
}

const fn requester_id(bus: u8, device: u8, function: u8) -> u16 {
    ((bus as u16) << 8) | ((device as u16) << 3) | function as u16
}

const fn without_bus_master(command: u16) -> u16 {
    command & !COMMAND_BUS_MASTER
}

const fn firmware_display_command(command: u16) -> u16 {
    command | COMMAND_MEMORY | COMMAND_BUS_MASTER
}

/// Restores firmware scanout only after the IOMMU has installed the display's
/// reserved identity mappings. No caller may use this on an unprotected GPU.
///
/// # Safety
/// PCI configuration access must be serialized and the requester's IOMMU
/// context must already restrict DMA to the firmware display ranges.
pub unsafe fn resume_firmware_display(requester: u16) -> Result<(), PciError> {
    let (bus, device, function) = requester_parts(requester)?;
    if unsafe { read_u16(bus, device, function, 0) } == 0xffff
        || unsafe { read_u8(bus, device, function, 0x0b) } != 0x03
    {
        return Err(PciError::InvalidRequester);
    }
    let command = unsafe { read_u16(bus, device, function, 4) };
    let resumed = firmware_display_command(command);
    unsafe { write_u16(bus, device, function, 4, resumed) };
    if unsafe { read_u16(bus, device, function, 4) }
        & (COMMAND_MEMORY | COMMAND_BUS_MASTER)
        != (COMMAND_MEMORY | COMMAND_BUS_MASTER)
    {
        return Err(PciError::RegisterWriteFailed);
    }
    Ok(())
}

fn enqueue_bus(bus: u8, queue: &mut [u8; 256], queued: &mut [bool; 256], tail: &mut usize) {
    if !queued[bus as usize] {
        queued[bus as usize] = true;
        queue[*tail] = bus;
        *tail += 1;
    }
}

const fn config_address(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    0x8000_0000
        | ((bus as u32) << 16)
        | ((device as u32) << 11)
        | ((function as u32) << 8)
        | ((offset as u32) & 0xfc)
}

unsafe fn select(bus: u8, device: u8, function: u8, offset: u8) {
    let address = config_address(bus, device, function, offset);
    // SAFETY: The caller owns PCI configuration ports and executes at CPL0.
    unsafe {
        asm!("out dx, eax", in("dx") CONFIG_ADDRESS, in("eax") address, options(nomem, nostack));
    }
}

unsafe fn read_u8(bus: u8, device: u8, function: u8, offset: u8) -> u8 {
    // SAFETY: Forwarded from this function's serialized configuration access.
    unsafe { select(bus, device, function, offset) };
    let value: u8;
    let port = CONFIG_DATA + u16::from(offset & 3);
    // SAFETY: The selected PCI configuration byte is readable through this port.
    unsafe { asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack)) };
    value
}

unsafe fn read_u16(bus: u8, device: u8, function: u8, offset: u8) -> u16 {
    // SAFETY: Forwarded from this function's serialized configuration access.
    unsafe { select(bus, device, function, offset) };
    let value: u16;
    let port = CONFIG_DATA + u16::from(offset & 2);
    // SAFETY: The selected PCI configuration halfword is readable through this port.
    unsafe { asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack)) };
    value
}

unsafe fn read_u32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    unsafe { select(bus, device, function, offset) };
    let value: u32;
    unsafe { asm!("in eax, dx", in("dx") CONFIG_DATA, out("eax") value, options(nomem, nostack)) };
    value
}

unsafe fn write_u16(bus: u8, device: u8, function: u8, offset: u8, value: u16) {
    // SAFETY: Forwarded from this function's serialized configuration access.
    unsafe { select(bus, device, function, offset) };
    let port = CONFIG_DATA + u16::from(offset & 2);
    // SAFETY: The selected PCI command halfword is writable through this port.
    unsafe { asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack)) };
}

unsafe fn write_u32(bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    unsafe { select(bus, device, function, offset) };
    unsafe { asm!("out dx, eax", in("dx") CONFIG_DATA, in("eax") value, options(nomem, nostack)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_report_distinguishes_missing_resources_and_redacts_addresses() {
        let bar = BarProbeFailure {
            index: 2, reason: BAR_FAILURE_ADDRESS_ALIGNMENT,
            low: 123, high: 456, mask_low: 0, mask_high: 0,
        };
        for (error, expected) in [
            (PciError::InvalidBar, "BAR 2: misaligned address"),
            (PciError::MissingMemoryBar, "No usable memory BAR"),
            (PciError::InterruptUnavailable, "MSI and MSI-X unavailable"),
        ] {
            let mut report = crate::boot_log::ProbeReport::new();
            error.describe_probe(Some(bar), &mut report).unwrap();
            assert_eq!(report.text(), expected);
        }
    }

    #[test]
    fn device_clock_separates_expiry_from_reset_wait() {
        assert_eq!(
            device_clock_samples([69_339_480, 36_000_000, 35_950_000, 36_100_000, 36_200_000]),
            Some((3_595_000, 361_000_000)),
        );
        assert_eq!(device_clock_samples([1, 2, 1001, 1020, 1051]), Some((100, 10510)));
    }

    #[test]
    fn device_clock_rejects_unstable_or_unrepresentable_samples() {
        assert_eq!(device_clock_samples([0; 5]), None);
        assert_eq!(device_clock_samples([0, 1000, 1001, 1000, 1000]), None);
        assert_eq!(device_clock_samples([1; 5]), None);
        assert_eq!(device_clock_samples([10, 20, 30, 40, 50]), None);
        assert_eq!(device_clock_samples([u64::MAX; 5]), None);
    }

    #[test]
    fn device_clock_rechecks_jitter_without_accepting_a_stopped_clock() {
        let stable = [1000, 1010, 1020, 1030, 1040];
        let jitter = [1000, 1300, 1700, 2100, 2600];
        let check = |first: [u64; 5], next: [u64; 5]| {
            let mut values = first.into_iter().chain(next);
            calibrate_device_clock(|| values.next().unwrap())
        };
        assert_eq!(check(jitter, stable), Some((100, 10200)));
        assert_eq!(check(jitter, jitter), None);
        assert_eq!(check(jitter, [8000; 5]), None);
        assert_eq!(check(jitter, [0, 1000, 1000, 1000, 1000]), None);
        let mut stopped = [0, 1000, 1000, 1000, 1000].into_iter();
        assert_eq!(calibrate_device_clock(|| stopped.next().unwrap()), None);
        let mut normal = stable.into_iter();
        assert_eq!(calibrate_device_clock(|| normal.next().unwrap()), Some((100, 10200)));
    }

    #[test]
    fn configuration_address_keeps_bdf_and_aligned_offset() {
        assert_eq!(config_address(2, 3, 4, 0x0f), 0x8002_1c0c);
    }

    #[test]
    fn pci_memory_bars_use_their_native_alignment() {
        assert_eq!(bar_failure_reason(0x8000_0080, 0x80, u64::MAX), None);
        assert_eq!(
            bar_failure_reason(0x8000_0040, 0x80, u64::MAX),
            Some(BAR_FAILURE_ADDRESS_ALIGNMENT)
        );
        assert_eq!(
            bar_failure_reason(0x8000_0000, 8, u64::MAX),
            Some(BAR_FAILURE_LENGTH)
        );
    }

    #[test]
    fn finite_width_64_bit_bar_mask_decodes_the_reported_vmd_aperture() {
        let mask = 0x0000_007f_fe00_0000;
        let (length, address_mask) = memory_bar_layout(mask).unwrap();
        assert_eq!(length, 32 * 1024 * 1024);
        assert_eq!(address_mask, 0x0000_007f_ffff_ffff);
        assert_eq!(
            bar_failure_reason(0x0000_0060_0000_0000, length, address_mask),
            None
        );
    }

    #[test]
    fn subpage_bars_expose_only_the_containing_page_to_nested_translation() {
        let bar = PciBar {
            index: 0,
            physical_address: 0x8000_0180,
            length: 0x80,
            guest_address: 0x9000_0180,
        };
        assert_eq!(bar.host_page_range(), Some((0x8000_0000, 0x1000)));
        assert_eq!(bar.guest_page_range(), Some((0x9000_0000, 0x1000)));
    }

    #[test]
    fn probe_waits_only_for_outstanding_transfers() {
        use core::cell::Cell;
        let mut device = PciDescriptor::default();
        device.pcie_capability = 0x80;
        let ticks = Cell::new(0);
        let now = || { ticks.set(ticks.get() + 1); ticks.get() };
        let pending = |offset| if offset == 4 { 0 } else { PCIE_TRANSACTIONS_PENDING };
        assert_eq!(device.await_quarantine(pending, 2, now), Err(PciError::TransactionsPending(0x8a)));
        ticks.set(0);
        assert_eq!(device.await_quarantine(|off| if ticks.get() == 1 { pending(off) } else { 0 }, 2, now), Ok(()));
        ticks.set(0);
        assert_eq!(device.await_quarantine(|off| if ticks.get() == 1 { pending(off) } else { COMMAND_BUS_MASTER }, 2, now),
            Err(PciError::Probe(4, "Bus master still active")));
        assert_eq!(ticks.get(), 2);
    }

    #[test]
    fn probe_checks_quarantine_before_measuring_bars() {
        let mut device = PciDescriptor::default();
        device.check_quarantine(|offset| {
            assert_eq!(offset, 4);
            0
        }).unwrap();

        device.pcie_capability = 0xf4;
        let check = |device: &PciDescriptor, command, status| device.check_quarantine(|offset| {
            assert!(matches!(offset, 4 | 0xfe));
            if offset == 4 { command } else { status }
        });

        assert_eq!(check(&device, 0, 0), Ok(()));
        assert_eq!(check(&device, COMMAND_BUS_MASTER, 0), Err(PciError::Probe(4, "Bus master still active")));
        assert_eq!(check(&device, 0, PCIE_TRANSACTIONS_PENDING), Err(PciError::TransactionsPending(0xfe)));
        assert_eq!(check(&device, 0, u16::MAX), Err(PciError::Probe(0xfe, "PCIe status unreadable")));

        device.original_command = COMMAND_BUS_MASTER;
        assert_eq!(check(&device, 0, 0), Err(PciError::Probe(4, "Bus master active before probe")));
        device.original_command = 0;
        device.pcie_capability = 0xf8;
        assert_eq!(check(&device, 0, 0), Err(PciError::Probe(0xf8, "PCIe status out of range")));
    }

    #[test]
    fn reset_requires_a_matching_quiet_endpoint() {
        let id = 0x1042_1af4;
        assert_eq!(reset_response(id, id, 0, 0), ResetStatus::Responsive);
        for (actual, command, status) in [
            (u32::MAX, 0, 0),
            (id + 1, 0, 0),
            (id, COMMAND_BUS_MASTER, 0),
            (id, 0, u16::MAX),
            (id + 1, 0, PCIE_TRANSACTIONS_PENDING),
        ] {
            assert_eq!(reset_response(id, actual, command, status), ResetStatus::Unverified);
        }
    }

    #[test]
    fn pending_transactions_require_a_matching_disabled_endpoint() {
        let id = 0x1042_1af4;
        for status in [PCIE_TRANSACTIONS_PENDING, PCIE_TRANSACTIONS_PENDING | 1] {
            assert_eq!(reset_response(id, id, 0, status), ResetStatus::Pending);
            assert_eq!(reset_response(id, id, COMMAND_BUS_MASTER, status), ResetStatus::Unverified);
        }
    }

    #[test]
    fn quarantine_changes_only_bus_master_enable() {
        assert_eq!(without_bus_master(0xffff), 0xfffb);
        assert_eq!(without_bus_master(0x0403), 0x0403);
    }

    #[test]
    fn firmware_display_resume_enables_memory_and_dma_without_clearing_other_bits() {
        assert_eq!(firmware_display_command(0x0401), 0x0407);
        assert_eq!(firmware_display_command(0xffff), 0xffff);
    }

    #[test]
    fn requester_id_uses_the_pci_bdf_layout() {
        assert_eq!(requester_id(0x12, 0x1f, 7), 0x12ff);
    }

    #[test]
    fn bridge_functions_are_not_dma_requester_endpoints() {
        assert!(!function_has_bus_master_control(0x06, 0x00));
        assert!(!function_has_bus_master_control(0x06, 0x01));
        assert!(!function_has_bus_master_control(0x06, 0x04));
        assert!(function_has_bus_master_control(0x03, 0x00));
    }

    fn descriptor(requester: u16, bar_lengths: &[u64]) -> PciDescriptor {
        let mut descriptor = PciDescriptor {
            requester,
            ..PciDescriptor::default()
        };
        for (index, length) in bar_lengths.iter().copied().enumerate() {
            descriptor.bars[index] = PciBar {
                index: index as u8,
                physical_address: 0x8000_0000 + index as u64 * 0x10_0000,
                length,
                guest_address: 0,
            };
            descriptor.bar_count += 1;
        }
        descriptor
    }

    #[test]
    fn mixed_bars_expose_only_signed_pages_and_retire_together() {
        use crate::effect::device_window::{Window, tests::signed_regions};

        let (file, key) = signed_regions();
        let window = Window::authenticate(&file, key).unwrap();
        let approved = ApprovedWindow {
            policy: *window.policy(),
            entries: 4,
            table: 0x3000,
            pending: 0x3800,
        };
        let mut device = descriptor(0x38, &[0x8000, 0x100000, 0x1000]);
        device.bars[1].index = 2;
        device.bars[1].physical_address = 1 << 32;
        device.bars[2].index = 4;
        device.original_bars = [0x80000000, 0, 12, 1, 0x80200000, 0];

        let measure = |d: &PciDescriptor| d.measure_regions(
            window.regions.as_ref().unwrap(), window.access(), approved,
        );
        let mut bad = device;
        bad.original_bars[2] = 4;
        assert!(measure(&bad).is_none());
        bad = device;
        bad.bars[1].length = 0x2000;
        assert!(measure(&bad).is_none());
        bad = device;
        bad.bars[2].physical_address = device.bars[0].physical_address;
        assert!(measure(&bad).is_none());
        let overlap = ApprovedWindow { table: 0x1002, ..approved };
        assert!(device.measure_regions(window.regions.as_ref().unwrap(), window.access(), overlap).is_none());

        device.mapping = Some(measure(&device).unwrap());
        let mut table = AssignmentTable::new();
        assert!(table.insert_native(6, device, 0x4000, 0x2000).is_err());
        let bars = table.insert_native(6, device, 0x4000, 0x3000).unwrap();
        assert_eq!(bars.len(), 2);
        assert_eq!(bars[0].guest_address, 0x6000);
        assert_eq!(bars[1].guest_address, 0x4000);
        assert_eq!(bars[1].physical_address, 0x1_0000_1000);
        assert_eq!(bars[1].length, 0x2000);
        assert!(table.assigned_bar(6, 0x38, 4).is_none());

        let mut assigned = table.assignment(6, 0x38).unwrap().descriptor;
        assert!(assigned.matches_regions(&window, approved));
        assigned.mapping.as_mut().unwrap().bars[1].guest_address += 4096;
        assert!(!assigned.matches_regions(&window, approved));
        table.remove(6, 0x38).unwrap();
        assert!(table.assigned_bar(6, 0x38, 0).is_none());
        assert!(table.assigned_bar(6, 0x38, 2).is_none());
    }

    #[test]
    fn intel_msix_selects_each_handle_without_subhandles() {
        let mut table = [0u32; 12];
        unsafe { program_msix(table.as_mut_ptr(), 3, 0xfee0_0010, &[0, 1]) };
        assert_eq!(table, [0xfee0_0010, 0, 0, 1, 0xfee0_0030, 0, 0, 1, 0, 0, 0, 1]);
    }

    #[test]
    fn shutdown_requires_interrupt_and_bus_master_readback() {
        let off = COMMAND_INTERRUPT_DISABLE;
        assert!(interrupts_stopped(off, Some(0), Some(MSIX_FUNCTION_MASK)));
        assert!(interrupts_stopped(off, None, None));
        assert!(!interrupts_stopped(0, None, None));
        assert!(!interrupts_stopped(off | COMMAND_BUS_MASTER, None, None));
        assert!(!interrupts_stopped(off, Some(MSI_ENABLE), None));
        assert!(!interrupts_stopped(off, None, Some(0)));
        assert!(!interrupts_stopped(off, None, Some(MSIX_FUNCTION_MASK | MSIX_ENABLE)));
        assert!(!interrupts_stopped(u16::MAX, Some(u16::MAX), Some(u16::MAX)));
    }

    #[test]
    fn unassigned_msix_entries_remain_masked() {
        let mut table = [0u32; 16];
        table[8] = 0x1234;
        // 実機の代わりに通常メモリ上の 3 エントリを使い、末尾の番兵も確認する。
        unsafe { program_msix(table.as_mut_ptr(), 3, 0x1234_ffff_0000, &[40, 41]) };
        assert_eq!(&table[..4], &[0xffff0000, 0x1234, 40, 1]);
        assert_eq!(&table[4..8], &[0xffff0000, 0x1234, 41, 1]);
        assert_eq!(&table[8..12], &[0x1234, 0, 0, 1]);
        assert_eq!(&table[12..], &[0; 4]);
    }

    #[test]
    fn renewal_checks_config_without_reprobing_the_device() {
        let mut device = descriptor(0x30, &[0x8000]);
        device.identity = 0x1234_5678;
        device.original_bars = [0x8000_0004, 1, 0, 0, 0, 0];
        device.msi_capability = 0x40;
        device.msix_capability = 0x80;
        let approved = ApprovedWindow {
            policy: [0; crate::effect::isolated::OFFER_BYTES],
            entries: 4,
            table: 0x3000,
            pending: 0x4000,
        };

        let mut words = [0u32; 64];
        words[0] = device.identity;
        words[1] = u32::from(COMMAND_INTERRUPT_DISABLE);
        words[4..10].copy_from_slice(&device.original_bars);
        words[0x80 / 4] = u32::from(MSIX_FUNCTION_MASK | 3) << 16;
        words[0x84 / 4] = approved.table;
        words[0x88 / 4] = approved.pending;
        let matches = |active, config: &[u32; 64]| {
            device.matches_registers(approved, active, |offset| {
                config.get(usize::from(offset / 4)).copied()
            }).is_some()
        };
        assert!(matches(false, &words));
        assert!(!matches(true, &words));

        words[1] |= u32::from(COMMAND_MEMORY | COMMAND_BUS_MASTER);
        assert!(!matches(true, &words));
        words[0x80 / 4] = u32::from(MSIX_ENABLE | 3) << 16;
        assert!(matches(true, &words));
        assert!(!matches(false, &words));
        for (offset, change) in [
            (0, 1), (4, 4), (0x0c, 1 << 16), (0x10, 8), (0x14, 1), (0x24, 0x1000),
            (0x40, 1 << 16), (0x80, 1 << 16), (0x80, 1 << 30), (0x84, 8), (0x88, 8),
        ] {
            let mut changed = words;
            changed[offset / 4] ^= change;
            assert!(!matches(true, &changed), "offset {offset:#x}");
        }
        assert!(device.matches_registers(approved, true, |_| None).is_none());
    }

    #[test]
    fn renewal_checks_guest_offset_and_interrupt_assignment() {
        let mut device = descriptor(0x30, &[0x1000, 0x8000]);
        let access = crate::effect::isolated::Access {
            dma_bytes: 0x200000, mmio_bytes: 0x2000, bar: 1, interrupts: 2, mmio_offset: 0x1000,
        };
        let approved = ApprovedWindow {
            policy: [0; crate::effect::isolated::OFFER_BYTES],
            entries: 4,
            table: 0,
            pending: 0x800,
        };
        device.restrict_interrupt_window(access, approved.entries, approved.table, approved.pending).unwrap();
        let mut table = AssignmentTable::new();
        table.insert_native(5, device, 0x2000_0000, 0x9000).unwrap();
        let mut assigned = *table.assignment(5, 0x30).unwrap();
        assert!(assigned.descriptor.matches_window(access, approved));
        assigned.descriptor.guest_window.as_mut().unwrap().guest_address += 0x1000;
        assert!(!assigned.descriptor.matches_window(access, approved));

        assert!(assigned.matches_interrupts(4));
        assigned.active = true;
        assert!(!assigned.matches_interrupts(4));
        assigned.interrupt_count = 2;
        assigned.interrupt_mode = Some(PciInterruptMode::MsixSplit);
        assigned.guest_vectors = [0x60, 0x61];
        assert!(assigned.matches_interrupts(4));
        assert!(!assigned.matches_interrupts(1));
        assigned.guest_vectors = [0x60, 0x60];
        assert!(!assigned.matches_interrupts(4));
    }

    #[test]
    fn input_window_ends_before_the_first_interrupt_page() {
        let device = descriptor(0x38, &[0x4000, 0x2000]);
        let mut access = crate::effect::isolated::Access {
            dma_bytes: 0x200000, mmio_bytes: 0x3000, bar: 0, interrupts: 2, mmio_offset: 0,
        };
        assert!(device.check_input_window(access, 0x3000, 0x3800).is_some());
        assert!(device.check_input_window(access, 0x3800, 0x3040).is_some());
        assert!(device.check_input_window(access, 0x3000, 0x2ff8).is_none());
        assert!(device.check_input_window(access, 1, 0x801).is_none());
        access.mmio_bytes = 0x4000;
        assert!(device.check_input_window(access, 1, 0x801).is_some());
        assert!(device.check_input_window(access, 0x3000, 0x3800).is_none());
        access.mmio_bytes = 0x2000;
        assert!(device.check_input_window(access, 0x3000, 0x3800).is_none());
        access.mmio_offset = 0x1000;
        assert!(device.check_input_window(access, 0x2000, 0x3800).is_none());
    }

    #[test]
    fn window_must_exclude_both_msix_structures_and_aliases() {
        let mut device = descriptor(0x30, &[0x1000, 0x8000]);
        let access = crate::effect::isolated::Access {
            dma_bytes: 0x200000, mmio_bytes: 0x2000, bar: 1, interrupts: 2, mmio_offset: 0x1000,
        };
        let mut alias = device;
        alias.bars[0].physical_address = device.bars[1].physical_address + 4096;
        assert!(alias.restrict_interrupt_window(access, 4, 0, 0x800).is_none());
        assert!(device.restrict_interrupt_window(access, 4, 0x1001, 0x800).is_none());
        assert!(device.restrict_interrupt_window(access, 4, 0, 0x2001).is_none());
        assert!(device.restrict_interrupt_window(access, 4, 0xff8, 0x800).is_none());
        assert!(device.restrict_interrupt_window(access, 4, 0, 0x802).is_none());
        assert!(device.restrict_interrupt_window(access, 4, 0, 0x38).is_none());
        assert!(device.restrict_interrupt_window(access, 4, 0x800, 0x800).is_none());
        assert!(device.restrict_interrupt_window(access, 1, 0, 0x800).is_none());
        assert_eq!(device.guest_bars().len(), 2);
        device.restrict_interrupt_window(access, 4, 0, 0x3001).unwrap();
        assert_eq!(device.guest_bars().len(), 1);
        assert_eq!(device.guest_bars()[0].index, 1);
        assert_eq!(device.guest_bars()[0].length, 0x2000);
    }

    #[test]
    fn reservation_includes_unmapped_bar_pages() {
        let half = crate::manifest::DEVICE_WINDOW_BYTES / 2;
        let access = crate::effect::isolated::Access {
            dma_bytes: 0x200000, mmio_bytes: 0x1000, bar: 1, interrupts: 2, mmio_offset: 0,
        };
        let mut full = descriptor(0x30, &[half, half]);
        full.restrict_interrupt_window(access, 4, 0, 0x800).unwrap();
        assert_eq!(full.guest_bars().len(), 1);

        let mut excess = descriptor(0x30, &[half, half, 0x1000]);
        assert!(excess.restrict_interrupt_window(access, 4, 0, 0x800).is_none());
        assert!(excess.guest_window.is_none());
    }

    #[test]
    fn register_window_excludes_other_bars_and_partial_pages() {
        let mut device = descriptor(0x18, &[0x1000, 0x4000]);
        let mut access = crate::effect::isolated::NVME;
        access.bar = 1;
        access.mmio_offset = 1;
        assert!(device.restrict_registers(access, 0x3000).is_none());
        access.mmio_offset = 0x2000;
        assert!(device.restrict_registers(access, 0x3000).is_none());

        access.mmio_offset = 0x1000;
        device.restrict_registers(access, 0x3000).unwrap();
        assert!(device.restrict_registers(access, 0x4000).is_none());

        let mut table = AssignmentTable::new();
        let bars = table.insert_native(5, device, 0x2000_0000, 0x5000).unwrap();
        assert_eq!(bars.len(), 1);
        assert_eq!(bars[0].physical_address, 0x8010_1000);
        assert_eq!(bars[0].guest_address, 0x2000_2000);
        assert!(table.assigned_bar(5, 0x18, 0).is_none());
        assert_eq!(table.resource(5, 0x18, 0).unwrap().bar_index, 1);
        assert!(table.resource(5, 0x18, 1).is_none());
    }

    #[test]
    fn isolated_nvme_keeps_high_msix_pages_out_of_guest_memory() {
        let mut assignments = AssignmentTable::new();
        let mut device = descriptor(0x18, &[0x4000]);
        device.bars[0].physical_address = 0x3800_0000_4000;
        device.restrict_nvme().unwrap();
        assert_eq!(device.guest_bars()[0].length, 0x2000);

        let bars = assignments.insert_native(5, device, 0x2000_0000, 0x4000).unwrap();
        assert_eq!(bars[0].guest_address, 0x2000_0000);
        assert_eq!(bars[0].length, 0x2000);
        let resource = assignments.resource(5, 0x18, 0).unwrap();
        assert_eq!(resource.length, 0x2000);
        assert_eq!(assignments.assigned_bar(5, 0x18, 0).unwrap().length, 0x2000);
        assert_eq!(assignments.assignments[0].descriptor.bars[0].length, 0x4000);
        assert!(assignments.resource(1, 0x18, 0).is_none());

        device.bars[0].length = 0x8000;
        assert!(device.restrict_nvme().is_none());
    }

    #[test]
    fn native_device_windows_bound_high_bars_and_preserve_offsets() {
        let mut assignments = AssignmentTable::new();
        let mut device = descriptor(0x18, &[0x100, 0x4000]);
        device.bars[0].physical_address += 0x180;
        device.bars[1].physical_address = 0x3800_0000_4000;
        assert!(matches!(
            assignments.insert_native(2, device, 0x1000_0000, 0x4000),
            Err(PciError::DeviceWindowExhausted)
        ));
        let bars = assignments.insert_native(2, device, 0x1000_0000, 0x5000).unwrap();
        assert_eq!(bars[0].guest_address, 0x1000_0180);
        assert_eq!(bars[1].guest_address, 0x1000_1000);
        assert_eq!(bars[1].physical_address, 0x3800_0000_4000);
        assert!(assignments.insert_native(2, descriptor(0x20, &[4096]), 0x1000_0000, 4096).is_err());
    }

    #[test]
    fn device_windows_preserve_firmware_bar_addresses() {
        let mut assignments = AssignmentTable::new();
        let first = assignments
            .insert(2, descriptor(0x10, &[0x2000]), 0x1000_0000, 0x8_0000_0000)
            .unwrap()[0];
        assert_eq!(first.guest_address, 0x8000_0000);
        let second = assignments
            .insert(2, descriptor(0x18, &[0x1000]), 0x1000_0000, 0x8_0000_0000)
            .unwrap()[0];
        assert_eq!(second.guest_address, 0x8000_0000);
        let other_domain = assignments
            .insert(4, descriptor(0x20, &[0x1000]), 0x1000_0000, 0x8_0000_0000)
            .unwrap()[0];
        assert_eq!(other_domain.guest_address, 0x8000_0000);
        assignments.remove(2, 0x10).unwrap();
        let reused = assignments
            .insert(2, descriptor(0x28, &[0x2000]), 0x1000_0000, 0x8_0000_0000)
            .unwrap()[0];
        assert_eq!(reused.guest_address, 0x8000_0000);
    }

    #[test]
    fn resource_query_exposes_only_the_assigned_bar_range() {
        let mut assignments = AssignmentTable::new();
        assignments
            .insert(2, descriptor(0x10, &[0x4000]), 0x1000_0000, 0x8_0000_0000)
            .unwrap();
        let resource = assignments.resource(2, 0x10, 0).unwrap();
        assert_eq!(resource.guest_address, 0x8000_0000);
        assert_eq!(resource.length, 0x4000);
        assert_eq!(assignments.resource(3, 0x10, 0), None);
        let bar = assignments.assigned_bar(2, 0x10, 0).unwrap();
        assert_eq!(bar.physical_address, 0x8000_0000);
        assert_eq!(bar.guest_address, resource.guest_address);
        assert_eq!(assignments.assigned_bar(3, 0x10, 0), None);
        assert_eq!(assignments.assigned_bar(2, 0x18, 0), None);
        assert_eq!(assignments.assigned_bar(2, 0x10, 2), None);
    }

    #[test]
    fn bar_larger_than_device_window_is_rejected() {
        let mut assignments = AssignmentTable::new();
        assert_eq!(
            assignments.insert(2, descriptor(0x10, &[0x8_0000]), 0x1b_0000, 0x4_0000),
            Err(PciError::DeviceWindowExhausted)
        );
    }

    #[test]
    fn parked_driver_resumes_between_claim_and_activation_only_with_matching_pci_state() {
        use crate::effect::isolated::{Assignment, Phase, NVME};
        let mut table = AssignmentTable::new();
        let mut owner = Assignment::new(6, 0x38).unwrap();
        let device = PciFunction {
            requester: 0x38, vendor: 0x1b36, device: 0x10, class: 1, subclass: 8,
            ..PciFunction::default()
        };
        assert!(!table.can_resume_driver(6, &[owner]));
        assert!(owner.offer(&[device], NVME.dma_bytes).is_some());
        assert!(owner.advance(Phase::Reserved));
        assert!(table.can_resume_driver(6, &[owner]));
        assert!(owner.advance(Phase::Claimed));
        assert!(!table.can_resume_driver(6, &[owner]));

        table.insert(5, descriptor(0x30, &[0x4000]), 0x1000_0000, 0x8_0000_0000).unwrap();
        assert!(!table.can_resume_driver(6, &[owner]));
        table.insert(6, descriptor(0x38, &[0x4000]), 0x1000_0000, 0x8_0000_0000).unwrap();
        assert!(table.can_resume_driver(6, &[owner]));
        assert!(!table.can_resume_driver(5, &[owner]));
        assert!(!table.has_active_for_domain(6));
        assert!(owner.advance(Phase::Active));
        assert!(!table.can_resume_driver(6, &[owner]));
        table.assignments[1].active = true;
        assert!(table.can_resume_driver(6, &[owner]));
        assert!(owner.advance(Phase::Retired));
        assert!(!table.can_resume_driver(6, &[owner]));
    }

    #[test]
    fn pending_window_review_is_once_per_active_source_before_delivery() {
        let mut table = AssignmentTable::new();
        for (slot, requester) in [(0, 0x18), (1, 0x28), (2, 0x30), (MAX_ASSIGNMENTS - 1, 0x38)] {
            let entry = &mut table.assignments[slot];
            entry.valid = true;
            entry.active = slot != 2;
            entry.interrupt_count = if slot == 1 { 1 } else { 2 };
            entry.descriptor.requester = requester;
            entry.descriptor.approved = (slot != 0).then_some(ApprovedWindow {
                policy: [0; crate::effect::isolated::OFFER_BYTES], entries: 2, table: 0, pending: 0,
            });
        }

        // 未使用、停止中、未登録ベクター、通常のストレージ割り込みは検査対象外。
        assert!(table.check_pending_windows(0, |_| panic!()));
        assert!(table.check_pending_windows(0xfb, |_| panic!()));
        let mut seen = [0; 2];
        let mut count = 0;
        assert!(table.check_pending_windows(u64::MAX, |id| {
            seen[count] = id.requester;
            count += 1;
            true
        }));
        assert_eq!(seen, [0x28, 0x38]);
        assert!(!table.check_pending_windows(1 << 63, |id| id.requester != 0x38));
        assert!(!table.check_pending_windows(u64::MAX, |id| id.requester != 0x28));
        assert!(!table.check_pending_windows(u64::MAX, |id| id.requester != 0x38));
    }

    #[test]
    fn sparse_interrupts_skip_unused_slots_and_keep_vector_order() {
        let mut table = AssignmentTable::new();
        let last = &mut table.assignments[MAX_ASSIGNMENTS - 1];
        last.valid = true;
        last.active = true;
        last.domain_id = 5;
        last.guest_vectors = [0x42, 0x43];
        last.interrupt_count = 2;

        assert!(table.route_pending(0).next().is_none());
        assert!(table.route_pending(u64::MAX).eq([(5, 0x42), (5, 0x43)]));
        assert!(table.route_pending(1 << 63 | 1).eq([(5, 0x43)]));
    }

    #[test]
    fn pending_vectors_route_only_to_active_assignments() {
        let mut assignments = AssignmentTable::new();
        assignments
            .insert(2, descriptor(0x10, &[0x1000]), 0x1000_0000, 0x8_0000_0000)
            .unwrap();
        assert!(!assignments.has_active_for_domain(2));
        assignments.assignments[0].active = true;
        assignments.assignments[0].guest_vectors = [0x42, 0x43];
        assignments.assignments[0].interrupt_count = 2;
        assert!(assignments.has_active_for_domain(2));
        assert!(!assignments.has_active_for_domain(3));
        let mut routed = assignments.route_pending(0b11);
        assert_eq!(routed.next(), Some((2, 0x42)));
        assert_eq!(routed.next(), Some((2, 0x43)));
        assert_eq!(routed.next(), None);
        assert!(assignments.route_pending(0b100).next().is_none());
    }

    #[test]
    fn retiring_a_device_cancels_only_its_queued_interrupts() {
        let mut table = AssignmentTable::new();
        let mut apic = crate::interrupt::VirtualLocalApic::new();
        let vectors = [0x51, 0x61];
        table.insert_native(5, descriptor(0x38, &[4096]), 0x4000, 4096).unwrap();
        let source = &mut table.assignments[0];
        source.active = true;
        source.guest_vectors = vectors;
        source.interrupt_count = 2;
        assert!(!table.vectors_available(5, &[0x51]));
        assert!(table.vectors_available(6, &vectors));
        assert!(table.cancel_stopped_interrupts(5, 0x38, &mut apic).is_err());

        apic.raise(0x40).unwrap();
        apic.set_masked(0x61, true).unwrap();
        for (owner, vector) in table.route_pending(3) {
            assert_eq!(owner, 5);
            apic.raise(vector).unwrap();
        }
        assert_eq!(apic.next_pending(), Some(0x51));
        table.assignments[0].active = false;
        assert!(table.route_pending(3).next().is_none());
        assert!(table.cancel_stopped_interrupts(6, 0x38, &mut apic).is_err());
        assert!(table.remove(5, 0x38).is_err());
        table.cancel_stopped_interrupts(5, 0x38, &mut apic).unwrap();
        table.remove(5, 0x38).unwrap();
        apic.set_masked(0x61, false).unwrap();
        assert_eq!(apic.next_pending(), Some(0x40));
        assert!(table.vectors_available(5, &vectors));
    }

    #[test]
    fn mixed_routes_keep_masked_interrupts_out_of_the_next_owner() {
        let mut table = AssignmentTable::new();
        let mut old = crate::interrupt::VirtualLocalApic::new();
        let mut peer = crate::interrupt::VirtualLocalApic::new();

        table.insert_native(5, descriptor(0x30, &[4096]), 0x4000, 4096).unwrap();
        table.insert_native(6, descriptor(0x38, &[4096]), 0x4000, 4096).unwrap();
        for (slot, count) in [(0, 1), (1, 2)] {
            let route = &mut table.assignments[slot];
            route.guest_vectors = [0x51, 0x61];
            route.interrupt_count = count;
            route.active = true;
        }

        // 同じゲストベクターでも配送先は独立する。MSI の未使用ビットは転送しない。
        old.set_masked(0x51, true).unwrap();
        assert!(table.route_pending(0b1111).eq([(5, 0x51), (6, 0x51), (6, 0x61)]));
        for (owner, vector) in table.route_pending(0b1111) {
            let target = if owner == 5 { &mut old } else { &mut peer };
            target.raise(vector).unwrap();
        }
        assert_eq!(old.next_pending(), None);

        table.assignments[0].active = false;
        table.cancel_stopped_interrupts(5, 0x30, &mut old).unwrap();
        table.remove(5, 0x30).unwrap();
        table.insert_native(7, descriptor(0x30, &[4096]), 0x4000, 4096).unwrap();
        assert!(table.route_pending(0b11).next().is_none());

        old.set_masked(0x51, false).unwrap();
        assert_eq!(old.next_pending(), None);
        assert_eq!(peer.next_pending(), Some(0x61));
        peer.cancel_pending(0x61).unwrap();
        assert_eq!(peer.next_pending(), Some(0x51));

        table.assignments[0].active = true;
        table.assignments[0].interrupt_count = 1;
        table.assignments[0].guest_vectors = [0x71, 0];
        assert!(table.route_pending(0b1111).eq([(7, 0x71), (6, 0x51), (6, 0x61)]));
    }

    #[test]
    fn shared_interrupt_routes_only_the_registered_guest_vector() {
        let mut assignments = AssignmentTable::new();
        assignments
            .insert(2, descriptor(0x10, &[0x1000]), 0x1000_0000, 0x8_0000_0000)
            .unwrap();
        assignments.assignments[0].active = true;
        assignments.assignments[0].guest_vectors = [0x42, 0];
        assignments.assignments[0].interrupt_count = 1;
        let mut routed = assignments.route_pending(0b01);
        assert_eq!(routed.next(), Some((2, 0x42)));
        assert_eq!(routed.next(), None);
    }

    #[test]
    fn msi_mask_layout_requires_per_vector_mask_support() {
        assert_eq!(msi_mask_offset(0), None);
        assert_eq!(msi_mask_offset(MSI_64_BIT), None);
        assert_eq!(msi_mask_offset(MSI_PER_VECTOR_MASK), Some(0x0c));
        assert_eq!(msi_mask_offset(MSI_PER_VECTOR_MASK | MSI_64_BIT), Some(0x10));
    }

    #[test]
    fn msi_unmask_releases_only_the_assigned_message() {
        assert_eq!(msi_vector_mask(u32::MAX, false), 0xffff_fffe);
        assert_eq!(msi_vector_mask(0xffff_fffe, true), u32::MAX);
        assert_eq!(msi_vector_mask(0, false), 0);
        assert_eq!(msi_vector_mask(0, true), 1);
    }

    #[test]
    fn interrupt_mode_prefers_msix_and_falls_back_to_msi() {
        assert_eq!(
            select_interrupt_mode(2, true),
            Some(PciInterruptMode::MsixSplit)
        );
        assert_eq!(
            select_interrupt_mode(1, true),
            Some(PciInterruptMode::MsixShared)
        );
        assert_eq!(select_interrupt_mode(0, true), Some(PciInterruptMode::Msi));
        assert_eq!(select_interrupt_mode(0, false), None);
    }

    #[test]
    fn shared_and_split_guest_vectors_have_distinct_contracts() {
        assert!(valid_guest_vectors(&[0x42, 0], 1));
        assert!(!valid_guest_vectors(&[0x42, 0x43], 1));
        assert!(valid_guest_vectors(&[0x42, 0x43], 2));
        assert!(!valid_guest_vectors(&[0x42, 0x42], 2));
    }

    #[test]
    fn physical_vectors_are_disjoint_between_assignments() {
        assert_eq!(physical_vector(0, 0), 0x50);
        assert_eq!(physical_vector(0, 1), 0x51);
        assert_eq!(physical_vector(1, 0), 0x52);
        assert_eq!(physical_vector(MAX_ASSIGNMENTS - 1, 1), DEVICE_VECTOR_LAST);
    }
}
