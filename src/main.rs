#![no_std]
#![no_main]

extern crate alloc;

mod display;
#[cfg(feature = "ea-protected")]
mod ea_clock;
#[cfg(feature = "ea-protected")]
mod ea_lease;
#[cfg(feature = "ea-protected")]
mod ea_code;
#[cfg(feature = "ea-protected")]
mod ea_disk;
#[cfg(feature = "ea-protected")]
mod ea_data;
#[cfg(feature = "ea-protected")]
mod ea_display;
#[cfg(feature = "ea-protected")]
mod ea_input;
#[cfg(feature = "ea-protected")]
mod live_input;
#[cfg(feature = "ea-protected")]
mod ea_shared;
#[cfg(feature = "ea-protected")]
mod ea_exec;
#[cfg(feature = "ea-protected")]
mod ea_linux_exec;
#[cfg(feature = "ea-protected")]
mod ea_process;
#[cfg(feature = "ea-protected")]
mod ea_private;
#[cfg(feature = "ea-protected")]
use mboot::ea_mailbox;
#[cfg(feature = "ea-protected")]
mod ea_publication;
#[cfg(feature = "ea-protected")]
mod ea_stream;
mod panic;
mod serial;
mod smp;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::arch::asm;
use core::mem::size_of;
use core::ptr::{copy_nonoverlapping, write_bytes};
use mboot::arch::x86_64::{cpu, descriptor, timer};
use mboot::bundle::NetworkBundle;
use mboot::device::{DeviceError, DeviceTable};
use mboot::domain::{Domain, DomainId, DomainRole, DomainState};
#[cfg(feature = "ea-protected")]
use mboot::effect::isolated;
use mboot::effect::isolated::{Assignment, Phase};
use mboot::event::EventChannelTable;
use mboot::grant::{GrantRef, GrantTable};
use mboot::interrupt::VirtualLocalApic;
use mboot::iommu::{self, IntelTransitionStage, IommuKind};
use mboot::manifest::{
    LaunchManifest, ManifestDeviceKind, ManifestDomainRole, ManifestImageFormat,
    ManifestRestartPolicy, AUTO_REQUESTER,
};
use mboot::memory::{CodeStaging, NestedPageResources, NestedPageTable};
use mboot::pci;
use mboot::scheduler::{CooperativeScheduler, WaitState};
use mboot::{
    cpuid, image, BackendKind, GuestBootMode, GuestConfig,
    VirtualizationResources, VmExitReason,
};
use mnu_abi::hypervisor::{
    DomainBootInfo, DomainCrashInfo, HypercallNumber, PciDeviceInfo, PciDeviceResource, ShutdownReason,
    DOMAIN_CAPABILITY_DEVICE_CLAIM, DOMAIN_CAPABILITY_DEVICE_QUERY, DOMAIN_CRASH_STATUS_CRASHED,
    DOMAIN_CRASH_STATUS_RESTARTED, DOMAIN_MANAGEMENT_VECTOR, DOMAIN_ROLE_APPLICATION,
    DOMAIN_ROLE_HARDWARE, DOMAIN_ROLE_IPM, DOMAIN_ROLE_SYSTEM, EVENT_CHANNEL_NO_EVENT, EVENT_CHANNEL_VECTOR,
    GRANT_FLAG_WRITABLE, GRANT_RANGE_FLAGS_MASK, GRANT_RANGE_PAGE_COUNT_SHIFT,
    HYPERCALL_INVALID_ARGUMENT, HYPERCALL_SUCCESS, HYPERCALL_UNSUPPORTED,
    HYPERVISOR_BACKEND_AMD_SVM, HYPERVISOR_BACKEND_INTEL_VMX,
};
use sha2::{Digest, Sha256};
use smp::{PinnedVirtualization as Virtualization, ResumeKind};
use uefi::fs::Error as FsError;
use uefi::prelude::*;
#[cfg(feature = "uefi-net")]
use uefi::proto::loaded_image::LoadedImage;
#[cfg(feature = "uefi-net")]
use uefi::proto::network::pxe::{BaseCode, DhcpV4Packet, Mode};
#[cfg(feature = "uefi-net")]
use uefi::proto::network::IpAddress;
use uefi::proto::rng::Rng;
#[cfg(feature = "uefi-net")]
use uefi::table::boot::ScopedProtocol;
use uefi::table::boot::{AllocateType, BootServices, MemoryType};
use uefi::table::cfg::{ACPI_GUID, ACPI2_GUID};
#[cfg(feature = "uefi-net")]
use uefi::CStr8;
use uefi::CString16;

const MAX_MEMORY_REGIONS: usize = 256;
const MAX_GUEST_MEMORY_PAGES: usize = 131_072;
const MIN_GRANT_WINDOW_PAGES: usize = 64;
const MAX_GRANT_WINDOW_PAGES: usize = 8192;
const DEVICE_WINDOW_BYTES: u64 = mboot::manifest::DEVICE_WINDOW_BYTES;
const DEVICE_WINDOW_PAGES: usize = (DEVICE_WINDOW_BYTES / 4096) as usize;
const DOMAIN_STACK_BYTES: u64 = 1024 * 1024;
const DEVICE_WINDOW_START: u64 = 0x1000_0000;
const DEVICE_WINDOW_LIMIT: u64 = mnu_abi::hypervisor::DOMAIN_DEVICE_ADDRESS_LIMIT;
const SPARSE_LEVEL2_PAGES: usize = 512;
const SPARSE_LEVEL3_PAGES: usize = 2;
const SPARSE_LEVEL1_PAGES: usize = 256;
const DOMAIN_BOOT_INFO_GPA: u64 = 0x3000;
const MAX_CONSOLE_WRITE: u64 = 4096;
const LAUNCH_MANIFEST_PATH: &str = "\\EFI\\MBOOT\\LAUNCH.MF";
#[cfg(feature = "uefi-net")]
const NETWORK_BUNDLE_NAME: &[u8] = b"mboot.bundle";
#[cfg(feature = "uefi-net")]
const MAX_NETWORK_BUNDLE_SIZE: usize = 256 * 1024 * 1024;

include!(concat!(env!("OUT_DIR"), "/launch_manifest_digest.rs"));

// 通常のリリースではゲストの出力を公開しない。起動試験は障害と再起動の順序を検査する。
const SERIAL_DIAGNOSTICS: bool = cfg!(debug_assertions)
    || cfg!(all(feature = "qemu-bootstrap-test", not(feature = "ea-protected")));

macro_rules! log {
    ($($arg:tt)*) => {{
        crate::display::loading_tick();
        if crate::SERIAL_DIAGNOSTICS {
            crate::serial::print(format_args!("[mBoot] {}\n", format_args!($($arg)*)))
        }
    }};
}

#[cfg(not(feature = "ea-protected"))]
mod firmware_display;
mod pci_inventory;
mod pci_shutdown;
use pci_shutdown::release_pci_device;

#[derive(Clone, Copy)]
struct MemoryRegion {
    start: u64,
    len: u64,
    usable: bool,
    mmio: bool,
}

impl MemoryRegion {
    const EMPTY: Self = Self {
        start: 0,
        len: 0,
        usable: false,
        mmio: false,
    };
}

struct BootMemoryMap {
    regions: [MemoryRegion; MAX_MEMORY_REGIONS],
    len: usize,
    overflowed: bool,
}

// Only mBoot holds these verified source bytes. Each vCPU receives an
// independent copy in its own nested translation and DMA domain.
struct BootImages {
    #[cfg(feature = "ea-protected")]
    image_digest: [u8; 32],
    image: Vec<u8>,
    initramfs: Option<Vec<u8>>,
}

struct PreparedDomain {
    stage_table: u64,
    #[cfg(feature = "ea-protected")]
    code_reservation: Option<ea_code::Reservation>,
    #[cfg(not(feature = "ea-protected"))]
    firmware: Option<alloc::boxed::Box<firmware_display::Handoff>>,
    id: u32,
    role: DomainRole,
    capabilities: u64,
    restart_policy: ManifestRestartPolicy,
    max_restarts: u8,
    images: Arc<BootImages>,
    image_format: ManifestImageFormat,
    command_line: String,
    nested_pages: NestedPageResources,
    vcpu_control_page: u64,
    msr_permission_map: u64,
    msr_state_page: u64,
    entropy_root: [u8; 32],
}


struct RuntimeDomain {
    #[cfg(feature = "ea-protected")]
    boot_ram: core::ops::Range<u64>,
    excluded: mboot::memory::CodeRanges,
    staging: Option<CodeStaging>,
    #[cfg(feature = "ea-protected")]
    change: Option<ea_code::Change>,
    #[cfg(feature = "ea-protected")]
    clock: Option<ea_clock::Clock>,
    #[cfg(feature = "ea-protected")]
    stream: ea_stream::Binding,
    #[cfg(not(feature = "ea-protected"))]
    firmware: Option<alloc::boxed::Box<firmware_display::Handoff>>,
    domain: Domain<NestedPageTable>,
    virtualization: Virtualization,
    guest: GuestConfig,
    started: bool,
    pending_result: u64,
    yield_count: u64,
    preemption_count: u64,
    ready: bool,
    waiting: WaitState,
    resume_kind: ResumeKind,
    event_irq_enabled: bool,
    interrupts: VirtualLocalApic,
    restart_policy: ManifestRestartPolicy,
    max_restarts: u8,
    restart_count: u32,
    crash_info: Option<DomainCrashInfo>,
    images: Arc<BootImages>,
    image_format: ManifestImageFormat,
    command_line: String,
    entropy_root: [u8; 32],
    boot_log: mboot::boot_log::BootLog,
}

// 専用 VM ごとに有効化から返却要求または停止判定までを測る。
// 出力は DMA 解除後だけに行い、認可には使わない。
#[cfg(feature = "ea-protected")]
#[derive(Default)]
struct DriverExits {
    start: Option<u64>,
    total: u64,
    preemptions: u64,
    halts: u64,
    calls: u64,
    eoi: u64,
    msr: u64,
    ports: u64,
}

#[cfg(feature = "ea-protected")]
impl DriverExits {
    fn record(&mut self, reason: VmExitReason, call: u64, msr: u32) {
        self.total += 1;
        match reason {
            VmExitReason::Preempted => self.preemptions += 1,
            VmExitReason::Halt => self.halts += 1,
            VmExitReason::Hypercall => {
                self.calls += 1;
                if call == HypercallNumber::IrqEoi as u64 {
                    self.eoi += 1;
                }
            }
            VmExitReason::MsrRead | VmExitReason::MsrWrite => {
                self.msr += 1;
                if reason == VmExitReason::MsrWrite && msr == mboot::interrupt::X2APIC_EOI {
                    self.eoi += 1;
                }
            }
            VmExitReason::PortIo => self.ports += 1,
            _ => {}
        }
    }

    fn report(&mut self, owner: u32, end: u64) {
        let Some(start) = self.start.take() else { return; };

        serial::print(format_args!(
            "[mBoot] isolated NVMe exits={} preempt={} halt={} calls={} msr={} port={} eoi={} driver={} ticks={}\n",
            self.total, self.preemptions, self.halts, self.calls, self.msr, self.ports,
            self.eoi, owner, end.wrapping_sub(start)
        ));
    }
}

fn prepare_entry(
    runtime: &mut RuntimeDomain,
    #[cfg(feature = "ea-protected")] publication: &ea_publication::Publication,
) -> smp::Entry {
    if runtime.domain.state() != DomainState::Running {
        halt_with_error("Inactive Domain entry", mboot::Error::InvalidState);
    }
    let now = timer::now();
    #[cfg(feature = "ea-protected")]
    if let Some(clock) = runtime.clock.as_mut() {
        clock.refresh(now);
    }
    if runtime.interrupts.update_timer(now).is_err() {
        halt_with_error("Virtual APIC timer", mboot::Error::InvalidState)
    }
    if !matches!(runtime.resume_kind, ResumeKind::GeneralProtection) {
        if let Some(vector) = runtime.interrupts.next_pending() {
            let can_inject = match unsafe { runtime.virtualization.can_inject_interrupt() } {
                Ok(can_inject) => can_inject,
                Err(error) => halt_with_error("Event IRQ readiness", error),
            };
            if can_inject {
                if let Err(error) =
                    unsafe { runtime.virtualization.set_interrupt_window(false) }
                {
                    halt_with_error("Interrupt window disable", error)
                }
                if let Err(error) = unsafe { runtime.virtualization.inject_interrupt(vector) } {
                    halt_with_error("Event IRQ injection", error)
                }
                if runtime.interrupts.accept(vector).is_err() {
                    halt_with_error("Virtual APIC accept", mboot::Error::InvalidState)
                }
            } else if let Err(error) =
                unsafe { runtime.virtualization.set_interrupt_window(true) }
            {
                halt_with_error("Interrupt window enable", error)
            }
        }
    }
    let start = if runtime.started {
        None
    } else {
        runtime.started = true;
        if runtime.image_format == ManifestImageFormat::LinuxPvh {
            if runtime.domain.role() == DomainRole::Application {
                serial::print(format_args!("[mBoot] starting application Linux\n"));
            } else {
                serial::print(format_args!("[mBoot] starting mDriver Linux\n"));
            }
        }
        Some(runtime.guest)
    };
    smp::Entry {
        start,
        resume: runtime.resume_kind,
        result: runtime.pending_result,
        #[cfg(feature = "ea-protected")]
        flush_ticket: publication.flush_ticket(runtime.virtualization.owner()),
    }
}

impl BootMemoryMap {
    const fn new() -> Self {
        Self {
            regions: [MemoryRegion::EMPTY; MAX_MEMORY_REGIONS],
            len: 0,
            overflowed: false,
        }
    }

    fn push(&mut self, region: MemoryRegion) {
        if self.len < self.regions.len() {
            self.regions[self.len] = region;
            self.len += 1;
        } else {
            self.overflowed = true;
        }
    }

    fn usable_bytes(&self) -> u64 {
        self.regions[..self.len]
            .iter()
            .filter(|region| region.usable)
            .map(|region| region.len)
            .sum()
    }

    fn lowest_address(&self) -> u64 {
        self.regions[..self.len]
            .iter()
            .map(|region| region.start)
            .min()
            .unwrap_or(0)
    }

    fn allows_device_mmio(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        !self.overflowed
            && start != 0
            && len != 0
            && start & 0xfff == 0
            && len & 0xfff == 0
            && self.regions[..self.len].iter().all(|region| {
                let region_end = region.start.saturating_add(region.len);
                end <= region.start || start >= region_end || region.mmio
            })
    }

    #[cfg(not(feature = "ea-protected"))]
    fn contains_firmware_memory(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if self.overflowed || start == 0 || len == 0 {
            return false;
        }
        let mut cursor = start;
        while cursor < end {
            let mut covered_until = cursor;
            for region in &self.regions[..self.len] {
                let region_end = region.start.saturating_add(region.len);
                if !region.usable
                    && !region.mmio
                    && cursor >= region.start
                    && cursor < region_end
                {
                    covered_until = covered_until.max(region_end.min(end));
                }
            }
            if covered_until == cursor {
                return false;
            }
            cursor = covered_until;
        }
        true
    }
}

#[entry]
unsafe fn main(image_handle: Handle, mut system_table: SystemTable<Boot>) -> Status {
    serial::init();
    log!("starting independent hypervisor");
    if let Err(error) = uefi::helpers::init(&mut system_table) {
        log!("UEFI helper initialization failed: {:?}", error.status());
        return error.status();
    }
    // A live image may wait for network storage or an operator indefinitely.
    // This is the firmware boot timer only, before IPM takes ownership.
    if LIVE_DATA.is_some() {
        if let Err(e) = system_table.boot_services().set_watchdog_timer(0, 0x1_0000, None) {
            serial::print(format_args!("[mBoot] firmware watchdog: {:?}\n", e.status()));
        }
    }
    let mut firmware = Some(system_table);
    let mut stage = "Checking firmware";
    let status = unsafe { boot(image_handle, &mut firmware, &mut stage) };
    let Some(mut table) = firmware else {
        halt_with_error("Unexpected return after firmware exit", mboot::Error::InvalidState)
    };
    serial::print(format_args!("[mBoot] {stage}: {status:?}\n"));
    if LIVE_DATA.is_some() && status.is_error() && status != Status::ABORTED
        && display::framebuffer_info().is_some()
    {
        use uefi::proto::console::text::{Key, ScanCode};
        display::boot_failure(stage, status);
        if table.stdin().reset(false).is_ok() {
            while let Some(event) = table.stdin().wait_for_key_event() {
                if table.boot_services().wait_for_event(&mut [event]).is_err() {
                    break;
                }
                match table.stdin().read_key() {
                    Ok(Some(Key::Special(ScanCode::ESCAPE))) | Err(_) => break,
                    _ => {}
                }
            }
        }
    }
    status
}

unsafe fn boot(image_handle: Handle, firmware: &mut Option<SystemTable<Boot>>,
    stage: &mut &'static str) -> Status {
    let system_table = firmware.as_ref().expect("boot services active");
    let secure_boot_disabled = {
        use uefi::table::runtime::{VariableAttributes, VariableVendor};
        let global = VariableVendor(uefi::guid!("8be4df61-93ca-11d2-aa0d-00e098032b8c"));
        let required = VariableAttributes::BOOTSERVICE_ACCESS | VariableAttributes::RUNTIME_ACCESS;
        let read = |name| {
            let mut buf = [0u8; 1];
            let (value, attrs) = system_table.runtime_services().get_variable(name, &global, &mut buf).ok()?;
            match value {
                [v @ 0..=1] if attrs.contains(required) => Some(*v),
                _ => None,
            }
        };
        match (read(uefi::cstr16!("SecureBoot")), read(uefi::cstr16!("SetupMode"))) {
            (Some(1), Some(0)) => {
                serial::print(format_args!("[mBoot] UEFI SecureBoot=1 SetupMode=0\n"));
                false
            }
            (Some(0), Some(mode)) if !cfg!(feature = "require-secure-boot") => {
                serial::print(format_args!("[mBoot] UEFI SecureBoot=0 SetupMode={mode} (warning)\n"));
                true
            }
            _ => {
                serial::print(format_args!("[mBoot] invalid UEFI Secure Boot state\n"));
                return Status::SECURITY_VIOLATION;
            }
        }
    };
    // 画面などのプロトコルを排他取得する前に、起動時の所有者を記録する。
    let mut inventory = (SERIAL_DIAGNOSTICS || !TRANSFER_SIGNATURE.is_empty())
        .then(|| pci_inventory::collect(system_table.boot_services(), image_handle));

    let has_display = display::initialize(system_table.boot_services());
    if has_display {
        display::show_loading(secure_boot_disabled);
    }
    let mut loading_animation = has_display
        .then(|| display::start_loading_animation(system_table.boot_services()))
        .flatten();
    log!("boot display available={}", has_display);

    let rsdp_address = system_table
        .config_table()
        .iter()
        .find(|entry| entry.guid == ACPI2_GUID)
        .or_else(|| {
            system_table
                .config_table()
                .iter()
                .find(|entry| entry.guid == ACPI_GUID)
        })
        .map(|entry| entry.address as usize as u64);

    let features = cpu::detect();
    let vendor = core::str::from_utf8(&features.vendor).unwrap_or("unknown");
    let Some(backend) = features.backend else {
        log!("CPU {} has neither VMX nor SVM", vendor);
        display::failure(1);
        return Status::UNSUPPORTED;
    };
    display::backend(backend == BackendKind::IntelVmx);
    serial::print(format_args!("[mBoot] virtualization: {:?}\n", backend));
    log!(
        "CPU {} backend={:?} nested-paging={:?} asids={}",
        vendor,
        backend,
        features.nested_paging,
        features.address_space_ids
    );

    #[cfg(feature = "ea-protected")]
    let mut live_keyboard = (LIVE_DATA.is_some() && rsdp_address.is_some_and(|rsdp| unsafe {
        iommu::has_i8042(rsdp)
    })).then(live_input::Controller::default);
    let mut iommu_topology = match rsdp_address {
        // SAFETY: UEFI supplied this ACPI 2.0 RSDP pointer and Boot Services are
        // still active, so the firmware tables remain identity-mapped here.
        Some(address) => match unsafe {
            iommu::discover_with_ivhd(address, |unit, first, last| {
                if let Some(devices) = inventory.as_mut() {
                    devices.record_ivhd(unit, first, last);
                }
            })
        } {
            Ok(topology) => topology,
            Err(error) => {
                serial::print(format_args!(
                    "[mBoot] invalid ACPI IOMMU description: {:?}\n",
                    error
                ));
                display::failure(15);
                return Status::SECURITY_VIOLATION;
            }
        },
        None => None,
    };
    if let Some(devices) = inventory.as_ref().filter(|_| SERIAL_DIAGNOSTICS) {
        devices.report(iommu_topology.as_ref());
    }
    if let Some(topology) = iommu_topology {
        let expected = match backend {
            BackendKind::IntelVmx => IommuKind::IntelVtd,
            BackendKind::AmdSvm => IommuKind::AmdVi,
        };
        if topology.kind() != expected {
            log!(
                "IOMMU description {:?} does not match CPU backend {:?}",
                topology.kind(),
                backend
            );
            display::failure(16);
            return Status::SECURITY_VIOLATION;
        }
        log!(
            "IOMMU description {:?}: {} remapping unit(s), {} reserved mapping(s)",
            topology.kind(),
            topology.unit_count(),
            topology.reserved_mappings().len()
        );
        for unit in topology.units() {
            log!(
                "IOMMU unit: segment={} registers={:#x} include-all={}",
                unit.segment,
                unit.register_base,
                unit.include_all
            );
        }
    } else {
        log!("IOMMU description unavailable; device assignment remains disabled");
    }

    *stage = "Checking boot components";
    let boot_services = system_table.boot_services();
    let Some(boot_entropy) = collect_boot_entropy(boot_services) else {
        serial::print(format_args!(
            "[mBoot] no secure boot entropy source is available\n"
        ));
        display::failure(61);
        return Status::SECURITY_VIOLATION;
    };
    log!("secure boot entropy collected");
    #[cfg(feature = "uefi-net")]
    let network_bundle = match load_network_bundle(boot_services, image_handle) {
        Ok(bytes) => {
            log!("downloaded network bundle: {} bytes", bytes.len());
            Some(bytes)
        }
        Err(status) => {
            log!("failed to download network bundle: {:?}", status);
            display::failure(60);
            return status;
        }
    };
    #[cfg(not(feature = "uefi-net"))]
    let network_bundle: Option<Vec<u8>> = None;

    let manifest_bytes = match load_file(
        boot_services,
        image_handle,
        network_bundle.as_deref(),
        LAUNCH_MANIFEST_PATH,
    ) {
        Ok(bytes) => bytes,
        Err(status) => {
            log!("failed to load Launch Manifest: {:?}", status);
            display::failure(2);
            return status;
        }
    };
    let manifest = match LaunchManifest::parse(&manifest_bytes, EMBEDDED_LAUNCH_MANIFEST_SHA256) {
        Ok(manifest) => manifest,
        Err(error) => {
            serial::print(format_args!(
                "[mBoot] Launch Manifest verification failed: {:?}\n",
                error
            ));
            display::failure(3);
            return Status::SECURITY_VIOLATION;
        }
    };
    let physical = (0..manifest.device_count()).filter_map(|index| {
        manifest.device(index).ok().filter(|device| device.physical_id.is_some())
    });
    let has_physical = physical.clone().next().is_some();
    if has_physical || manifest.signed_window() || manifest.process_create() || manifest.private_application() {
        if !cfg!(feature = "ea-protected") || mboot::effect::verify_transfer_manifest(
            TRANSFER_KEY, &manifest_bytes, TRANSFER_SIGNATURE,
        ).is_err() {
            serial::print(format_args!("[mBoot] EA transfer manifest signature rejected\n"));
            return Status::SECURITY_VIOLATION;
        }
        if has_physical {
            let (Some(devices), Some(topology)) = (inventory.as_ref(), iommu_topology.as_ref()) else {
                serial::print(format_args!("[mBoot] PCI inventory or IOMMU unavailable\n"));
                return Status::SECURITY_VIOLATION;
            };
            if let Some(reason) = topology.physical_rejection() {
                serial::print(format_args!("[mBoot] PCI assignment denied: {}\n", reason));
                return Status::SECURITY_VIOLATION;
            }
            for target in physical {
                if !devices.matches(target, topology) {
                    serial::print(format_args!(
                        "[mBoot] PCI identity or DMA scope rejected {:04x}:{:04x}\n",
                        target.segment, target.requester
                    ));
                    return Status::SECURITY_VIOLATION;
                }
            }
            serial::print(format_args!("[mBoot] signed PCI identity and DMA scope verified\n"));
        } else if manifest.process_create() {
            serial::print(format_args!("[mBoot] EA process manifest verified\n"));
        } else if manifest.memory_allocate() {
            serial::print(format_args!("[mBoot] EA allocation manifest verified\n"));
        } else {
            serial::print(format_args!("[mBoot] EA transfer manifest verified\n"));
        }
    }
    drop(inventory);
    if backend == BackendKind::AmdSvm
        && manifest.domain_count() >= features.address_space_ids as usize
    {
        log!(
            "{} Domains exceed the {} usable AMD ASID slots",
            manifest.domain_count(),
            features.address_space_ids.saturating_sub(1)
        );
        display::failure(4);
        return Status::UNSUPPORTED;
    }
    let host_control_page = match allocate_page(boot_services) {
        Ok(page) => page,
        Err(status) => {
            display::failure(11);
            return status;
        }
    };
    // All SVM guests share an immutable deny-all port bitmap. Device
    // assignment grants MMIO only, never host PCI configuration ports.
    let io_permission_map = if backend == BackendKind::AmdSvm {
        let pages = match boot_services.allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 3) {
            Ok(address) => address,
            Err(error) => return error.status(),
        };
        // SAFETY: All three contiguous pages belong to mBoot until shutdown.
        unsafe { write_bytes(pages as *mut u8, 0xff, 3 * 4096) };
        pages
    } else {
        0
    };

    // Boot Services の終了後は実行申請でメモリを確保しない。
    #[cfg(feature = "ea-protected")]
    let exec_pages = if BOOT_EXEC_PAGES.is_empty() {
        Vec::new()
    } else {
        let Ok(mut pages) = reserve_vec(mboot::effect::MAX_EXEC_PAGES) else {
            return Status::OUT_OF_RESOURCES;
        };
        pages.resize(mboot::effect::MAX_EXEC_PAGES, 0);
        pages
    };
    #[cfg(feature = "ea-protected")]
    let (linux_exec_pages, linux_exec_sorted) = if BOOT_LINUX_EXEC.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        let Ok(pages) = reserve_vec(512) else { return Status::OUT_OF_RESOURCES };
        let Ok(sorted) = reserve_vec(512) else { return Status::OUT_OF_RESOURCES };
        (pages, sorted)
    };
    let Ok(mut prepared_domains) = reserve_vec::<PreparedDomain>(manifest.domain_count()) else {
        return Status::OUT_OF_RESOURCES;
    };
    let Ok(mut runtime_domains) = reserve_vec::<RuntimeDomain>(manifest.domain_count()) else {
        return Status::OUT_OF_RESOURCES;
    };
    let Ok(mut runnable) = reserve_vec(manifest.domain_count()) else {
        return Status::OUT_OF_RESOURCES;
    };
    let Ok(ipm_index) = manifest.ipm_index(cfg!(feature = "ea-protected")) else {
        serial::print(format_args!(
            "[mBoot] IPM role does not match the boot profile\n"
        ));
        return Status::SECURITY_VIOLATION;
    };
    #[cfg(not(feature = "ea-protected"))]
    let data_disk = false;
    let query_only = ipm_index.is_some() && manifest.system_query_only();
    #[cfg(feature = "ea-protected")]
    let window_only = ipm_index.is_some() && manifest.system_window_only();
    let process = manifest.process_create();
    let linux_application = process && manifest.domain_by_id(3).is_some_and(|app|
        app.role == ManifestDomainRole::Application && app.image_format == ManifestImageFormat::LinuxPvh);
    if linux_application && (ipm_index.is_none() || manifest.device_count() != 0
        || BOOT_LINUX_EXEC.is_empty() || BOOT_EXEC_PAGES.is_empty() || LIVE_DATA.is_some())
    {
        return Status::SECURITY_VIOLATION;
    }
    let private_application = manifest.private_application();
    #[cfg(feature = "ea-protected")]
    let system_channel = query_only || window_only || process || private_application;
    let display_device = manifest.device(1).ok().filter(|device| device.is_isolated_display());
    let live_input = manifest.device(0).ok().filter(|device| device.is_isolated_input());
    if live_input.is_some() && (!cfg!(feature = "ea-protected") || LIVE_DATA.is_none()
        || BOOT_LINUX_EXEC.is_empty() || BOOT_CODE_RULE.is_empty() || BOOT_EXEC_PAGES.is_empty())
    {
        return Status::SECURITY_VIOLATION;
    }
    let input_device = live_input.or_else(|| manifest.device(2).ok().filter(|device| device.is_isolated_input()));
    let second_input = live_input.and_then(|_| manifest.device(1).ok()).filter(|d| d.is_isolated_input());
    if second_input.is_some() && backend != BackendKind::AmdSvm {
        return Status::UNSUPPORTED;
    }
    use mboot::effect::device_window::{Window, DISPLAY_PROFILE, INPUT_PROFILE};
    // Keep the same dense slot order for admission and subsequent PCI claims.
    let roles = [(DISPLAY_PROFILE, display_device), (INPUT_PROFILE, input_device), (INPUT_PROFILE, second_input)]
        .into_iter().filter_map(|(profile, device)| device.map(|d| (profile, d)));
    let window_count = roles.clone().count();
    let Ok(mut windows) = reserve_vec(window_count) else {
        return Status::OUT_OF_RESOURCES;
    };
    if window_count != 0 {
        let Some(key) = CODE_RULE_KEY else {
            return Status::SECURITY_VIOLATION;
        };
        let verified = if second_input.is_some() {
            Window::authenticate_inputs(BOOT_PCI_WINDOW, key).map(|(a, b)| windows.extend([a, b]))
        } else if live_input.is_some() && has_physical {
            Window::authenticate_input(BOOT_PCI_WINDOW, key).map(|input| windows.push(input))
        } else if live_input.is_some() {
            Window::authenticate_input(Window::input_records(BOOT_PCI_WINDOW).next().unwrap_or_default(), key)
                .map(|input| windows.push(input))
        } else if input_device.is_some() {
            Window::authenticate_pair(BOOT_PCI_WINDOW, key).map(|(output, input)| windows.extend([output, input]))
        } else {
            Window::authenticate(BOOT_PCI_WINDOW, key).map(|output| windows.push(output))
        };
        if let Err(reason) = verified {
            serial::print(format_args!("[mBoot] PCI contract rejected: {:?}\n", reason));
            return Status::SECURITY_VIOLATION;
        }

        for (policy, (profile, owner)) in windows.iter().zip(roles.clone()) {
            if policy.is_physical() != owner.physical_id.is_some()
                || !policy.matches_owner(profile, owner.domain_id, owner.requester)
                || manifest.domain_by_id(owner.domain_id).map(|d| d.memory_size) != Some(policy.access().dma_bytes)
            {
                return Status::SECURITY_VIOLATION;
            }
        }
    } else if !BOOT_PCI_WINDOW.is_empty() || input_device.is_some() {
        return Status::SECURITY_VIOLATION;
    }
    let auto_pair = second_input.is_some() && windows.first().is_some_and(Window::discovers_input);
    let mut peer_choice = None;
    let input_choice = if live_input.is_some() && (second_input.is_none() || auto_pair) && !has_physical {
        let Some(key) = CODE_RULE_KEY else { return Status::SECURITY_VIOLATION };
        // SAFETY: the temporary table is dropped here before firmware exit.
        // No other user of the firmware text input protocol is active.
        let mut console = unsafe { system_table.unsafe_clone() };
        *stage = "Checking input controllers";
        let policy = if auto_pair {
            let Some([first, _]) = Window::input_pair_records(BOOT_PCI_WINDOW) else {
                return Status::SECURITY_VIOLATION;
            };
            first
        } else { BOOT_PCI_WINDOW };
        match pci_inventory::choose_input(boot_services, image_handle, policy,
            key, console.stdin(), secure_boot_disabled, iommu_topology.as_ref(),
            auto_pair.then_some(&mut peer_choice)) {
            Ok(choice) => choice,
            Err(status) => return status,
        }
    } else {
        None
    };
    #[cfg(feature = "ea-protected")]
    let window = windows.first();
    *stage = "Preparing isolated domains";
    let mut system_domains = 0;
    let Ok(mut assignments) = reserve_vec(manifest.device_count()) else {
        return Status::OUT_OF_RESOURCES;
    };
    for index in 0..manifest.device_count() {
        let Ok(device) = manifest.device(index) else {
            return Status::SECURITY_VIOLATION;
        };
        if device.is_isolated_nvme() || device.is_isolated_display() || device.is_isolated_input() {
            let access = if device.is_isolated_input() && device.requester == AUTO_REQUESTER {
                windows.get(index).filter(|w| w.discovers_input()).and_then(Window::assignment)
            } else if device.physical_id.is_some() {
                windows.iter().find(|w| w.is_physical() && w.requester() == device.requester)
                    .and_then(Window::assignment)
            } else {
                Assignment::new(device.domain_id, device.requester)
            };
            let Some(access) = access else {
                return Status::SECURITY_VIOLATION;
            };
            assignments.push(access);
        }
    }
    let direct_pci = !assignments.is_empty();
    // 通常の直接割り当てには機器ごとに署名済みの資源窓が必要。
    if direct_pci && ipm_index.is_none()
        || (!cfg!(feature = "qemu-nvme-test") && assignments.len() != windows.len())
    {
        return Status::SECURITY_VIOLATION;
    }
    #[cfg(feature = "ea-protected")]
    let data_disk = manifest.device_count() == 1 + windows.len() && manifest.device(0).is_ok_and(|d| {
        d.is_writable() && d.domain_id == 2 && d.segment == 0 && d.requester == 0x18
            && d.kind == ManifestDeviceKind::Block && d.is_required()
    });
    #[cfg(feature = "ea-protected")]
    let data_metadata = if BOOT_DATA_POLICY.is_empty() {
        mboot::effect::data::Metadata::default()
    } else {
        if !data_disk || cfg!(feature = "ea-data-file-test") {
            return Status::SECURITY_VIOLATION;
        }
        let Some(policy) = CODE_RULE_KEY.and_then(|key| {
            mboot::effect::data::Metadata::authenticate(BOOT_DATA_POLICY, key)
        }) else {
            serial::print(format_args!("[mBoot] Data metadata policy rejected\n"));
            return Status::SECURITY_VIOLATION;
        };
        policy
    };
    #[cfg(not(feature = "ea-protected"))]
    let block_adapter = false;
    #[cfg(feature = "ea-protected")]
    let block_adapter = match manifest.device_count() {
        _ if data_disk => false,
        0 => false,
        count if count == assignments.len() => false,
        1 if manifest.device(0).is_ok_and(|device| {
            device.domain_id == 2
                && device.segment == 0
                && device.requester == 0x18
                && device.kind == ManifestDeviceKind::Block
                && device.is_required()
                && device.is_ephemeral()
        }) => true,
        _ => return Status::SECURITY_VIOLATION,
    };
    for index in 0..manifest.domain_count() {
        let config = match manifest.domain(index) {
            Ok(config) => config,
            Err(error) => {
                log!("invalid Domain entry {}: {:?}", index, error);
                display::failure(5);
                return Status::LOAD_ERROR;
            }
        };
        let role = match config.role {
            ManifestDomainRole::System => {
                system_domains += 1;
                DomainRole::System
            }
            ManifestDomainRole::Hardware => DomainRole::Hardware,
            ManifestDomainRole::Application => DomainRole::Application,
            ManifestDomainRole::Ipm => DomainRole::Ipm,
            ManifestDomainRole::Driver if ipm_index.is_some() => DomainRole::Driver,
            ManifestDomainRole::Driver => return Status::SECURITY_VIOLATION,
        };
        let guest_pages = (config.memory_size / 4096) as usize;
        #[cfg(feature = "ea-protected")]
        if (config.image_format == ManifestImageFormat::LinuxPvh) != (role == DomainRole::Driver
            || (linux_application && role == DomainRole::Application && config.id == 3))
            || (role == DomainRole::Driver) != ((block_adapter && config.id == 5)
                || assignments.iter().any(|access| access.owner() == config.id))
            || (role == DomainRole::Driver
                && (!config.is_required()
                    || !config.image_path.starts_with("\\EFI\\MBOOT\\")
                    || !config.image_path.ends_with(".ELF")
                    || !config.initramfs_path.is_some_and(|path| {
                        path.starts_with("\\EFI\\MBOOT\\") && path.ends_with(".CPIO")
                    })))
            || (role == DomainRole::System && config.initramfs_path.is_some()
                && (config.id != 1
                    || manifest.domain_count() != if block_adapter { 4 } else { 2 + assignments.len() + usize::from(data_disk) + usize::from(process || private_application) }
                    || manifest.event_channel_count() != if manifest.separate_application_channels() { 5 }
                        else if block_adapter || manifest.application_channel() { 3 } else { usize::from(system_channel) }))
            || config.restart_policy != ManifestRestartPolicy::Never
            || (role == DomainRole::Hardware) != ((block_adapter || data_disk) && config.id == 2)
            || (role == DomainRole::Hardware
                && (config.image_path != "\\EFI\\MBOOT\\BLOCK.ELF"
                    || !config.is_required()
                    || config.capabilities
                        != (DOMAIN_CAPABILITY_DEVICE_QUERY | DOMAIN_CAPABILITY_DEVICE_CLAIM)))
            || config.memory_size < 40 * 1024 * 1024
            || (config.id == ea_publication::IPM_DOMAIN) != (role == DomainRole::Ipm)
            || (config.id == ea_publication::IPM_DOMAIN
                && config.image_path != "\\EFI\\MBOOT\\IPM.ELF")
        {
            log!("invalid protected guest image, device authority or restart policy");
            return Status::UNSUPPORTED;
        }
        if (!config.auto_starts() && !(process && role == DomainRole::Application))
            || config.vcpu_count != 1
            || !(MIN_GRANT_WINDOW_PAGES + DEVICE_WINDOW_PAGES + 16..=MAX_GUEST_MEMORY_PAGES)
                .contains(&guest_pages)
        {
            log!("unsupported configuration for Domain {}", config.id);
            display::failure(6);
            return Status::UNSUPPORTED;
        }
        let shared = if direct_pci && role == DomainRole::Driver {
            (0..prepared_domains.len()).find(|&source| {
                manifest.domain(source).is_ok_and(|first| config.same_driver_images(&first))
            })
        } else {
            None
        };
        let images = if let Some(source) = shared {
            Arc::clone(&prepared_domains[source].images)
        } else {
            let images = match load_domain_images(
                boot_services, image_handle, network_bundle.as_deref(), &config, role,
            ) {
                Ok(images) => images,
                Err(status) => return status,
            };
            Arc::new(images)
        };

        let vcpu_control_page = match allocate_page(boot_services) {
            Ok(page) => page,
            Err(status) => {
                display::failure(12);
                return status;
            }
        };
        let msr_permission_map =
            match allocate_msr_permission_map(boot_services, backend, config.image_format) {
                Ok(map) => map,
                Err(status) => {
                    display::failure(14);
                    return status;
                }
            };
        let msr_state_page = match allocate_page(boot_services) {
            Ok(page) => page,
            Err(status) => {
                display::failure(14);
                return status;
            }
        };
        let private_driver =
            direct_pci && role == DomainRole::Driver && (backend == BackendKind::AmdSvm || live_input.is_some());
        let aperture = DEVICE_WINDOW_BYTES;
        #[cfg(feature = "ea-protected")]
        let aperture = if window.is_some() && private_driver { ea_display::APERTURE } else { aperture };
        let protected_linux = ipm_index.is_some()
            && config.image_format == ManifestImageFormat::LinuxPvh;
        let nested_pages = match allocate_nested_pages(
            boot_services, guest_pages, private_driver, protected_linux, aperture,
        ) {
            Ok(pages) => pages,
            Err(status) => {
                display::failure(13);
                return status;
            }
        };
        let stage_table = if private_driver && nested_pages.level1_pages == 0 {
            match allocate_page(boot_services) {
                Ok(page) => page,
                Err(status) => return status,
            }
        } else {
            0
        };
        #[cfg(feature = "ea-protected")]
        let system_code = role == DomainRole::System && window.is_none() && DRIVER_STAGE_SIZE == CodeStaging::SIZE
            && config.initramfs_path.is_some()
            && ipm_index.is_some() && !block_adapter && (!direct_pci || data_disk) && backend == BackendKind::AmdSvm;
        #[cfg(feature = "ea-protected")]
        let mut code_reservation = if protected_linux || system_code {
            match ea_code::reserve(config.id, &images, backend, config.memory_size) {
                Ok(value) => value,
                Err(status) => return status,
            }
        } else {
            None
        };
        #[cfg(feature = "ea-protected")]
        if protected_linux && !BOOT_CODE_RULE.is_empty() && code_reservation.is_none() {
            // 他 VM 向けの署名規則を、Linux ドライバの許可として扱わない。
            return Status::SECURITY_VIOLATION;
        }
        #[cfg(feature = "ea-protected")]
        if let Some(reservation) = code_reservation.as_mut().filter(|_| stage_table != 0) {
            // 各ページが別の 2 MiB 領域に属する場合にも途中で拡張しない。
            if reservation.tables.try_reserve_exact(reservation.pages.len()).is_err() {
                return Status::OUT_OF_RESOURCES;
            }
            let mut previous = None;
            for &page in &reservation.pages {
                if previous == Some(page >> 21) {
                    continue;
                }
                match allocate_page(boot_services) {
                    Ok(table) => reservation.tables.push(table),
                    Err(status) => return status,
                }
                previous = Some(page >> 21);
            }
        }
        prepared_domains.push(PreparedDomain {
            #[cfg(feature = "ea-protected")]
            code_reservation,
            stage_table,
            #[cfg(not(feature = "ea-protected"))]
            firmware: (ipm_index.is_none() && role == DomainRole::Hardware)
                .then(firmware_display::Handoff::allocate),
            id: config.id,
            role,
            capabilities: config.capabilities,
            restart_policy: config.restart_policy,
            max_restarts: config.max_restarts,
            images,
            image_format: config.image_format,
            command_line: String::from(config.command_line),
            nested_pages,
            vcpu_control_page,
            msr_permission_map,
            msr_state_page,
            entropy_root: boot_entropy,
        });
        runnable.push(ipm_index.is_none() || ipm_index == Some(index));
    }
    #[cfg(feature = "ea-protected")]
    let mut linux_private = [None; mboot::manifest::MAX_DOMAIN_COUNT];
    #[cfg(feature = "ea-protected")]
    if !BOOT_LINUX_EXEC.is_empty() {
        let Some(key) = CODE_RULE_KEY else { return Status::SECURITY_VIOLATION };
        if (!direct_pci && !block_adapter && !linux_application) || ipm_index.is_none() {
            return Status::SECURITY_VIOLATION;
        }
        let mut count = 0;
        for (index, driver) in prepared_domains.iter().enumerate().filter(|(_, item)| {
            item.image_format == ManifestImageFormat::LinuxPvh
        }) {
            let Some(archive) = driver.images.initramfs.as_deref() else {
                return Status::SECURITY_VIOLATION;
            };
            let file = match ea_linux_exec::signed_catalog(driver.id) {
                Ok(Some(file)) => file,
                _ => return Status::SECURITY_VIOLATION,
            };
            let catalog = match mboot::effect::verify_linux_exec_catalog(
                file, key, driver.id, driver.images.image_digest, archive,
            ) {
                Ok(catalog) => catalog,
                Err(error) => {
                    serial::print(format_args!("[mBoot] Linux executable list rejected: {:?}\n", error));
                    return Status::SECURITY_VIOLATION;
                }
            };
            let input = [input_device, second_input].into_iter().flatten()
                .any(|device| device.domain_id == driver.id);
            if catalog.logger.is_some() && (input || !direct_pci) {
                return Status::SECURITY_VIOLATION;
            }
            let pages = catalog.pages();
            if direct_pci {
                // 各 VM の RAM と DMA マップには含めず、公開前に全バイトを上書きする。
                let base = match boot_services.allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages) {
                    Ok(base) => base,
                    Err(error) => return error.status(),
                };
                let Ok(private) = (unsafe { mboot::memory::LinuxExecMemory::new(base, pages) }) else {
                    return Status::SECURITY_VIOLATION;
                };
                let Some(topology) = iommu_topology.as_mut() else {
                    return Status::SECURITY_VIOLATION;
                };
                if topology.exclude_private_ram(base, pages as u64 * 4096).is_err() {
                    return Status::SECURITY_VIOLATION;
                }
                linux_private[index] = Some(private);
            }
            count += 1;
            serial::print(format_args!(
                "[mBoot] Linux executable list verified: {} pages for {:?} {}\n",
                pages, driver.role, driver.id,
            ));
        }
        if count == 0 || (count > 1 && ea_linux_exec::catalog_count() != Some(count))
            || ea_linux_exec::catalog_count().is_some_and(|listed| listed != count) {
            return Status::SECURITY_VIOLATION;
        }
    }
    if system_domains != 1 {
        log!("Launch Manifest must contain exactly one System Domain");
        display::failure(9);
        return Status::UNSUPPORTED;
    }
    #[cfg(feature = "ea-protected")]
    let flush_pages = if ipm_index.is_some() && backend == BackendKind::AmdSvm {
        match allocate_zeroed_pages(boot_services, 2) {
            Ok(base) => base,
            Err(status) => return status,
        }
    } else {
        0
    };
    #[cfg(feature = "ea-protected")]
    if let Some(topology) = iommu_topology.as_mut() {
        if flush_pages != 0 && topology.exclude_private_ram(flush_pages, 8192).is_err() {
            return Status::SECURITY_VIOLATION;
        }
    }

    // 共有解除後に戻す私有ページも含めて DMA の対象外に固定する。
    if let (Some(_), Some(topology)) = (ipm_index, iommu_topology.as_mut()) {
        let private = prepared_domains.iter().filter(|domain| {
            matches!(domain.role, DomainRole::Ipm | DomainRole::System)
        });
        for domain in private {
            let memory = &domain.nested_pages;
            let size = memory.guest_pages as u64 * 4096;
            if topology.exclude_private_ram(memory.guest_base, size).is_err() {
                log!("DMA reservation conflicts with Domain {} RAM", domain.id);
                return Status::SECURITY_VIOLATION;
            }
        }
    }

    // 終了時の機器一覧も、ファームウェアがメモリを割り当てられる間に予約する。
    let joint_count = if direct_pci || data_disk { manifest.device_count() } else { 0 };
    let stop_slots = match pci_shutdown::Shutdown::reserve(joint_count) {
        Ok(slots) => slots,
        Err(_) => return Status::OUT_OF_RESOURCES,
    };
    let Ok(mut direct_indices) = reserve_vec(assignments.len()) else {
        return Status::OUT_OF_RESOURCES;
    };
    // 直接割り当てと併用する場合も、Data の変換表と割り込み表を別に確保する。
    let mut isolated_pages = if direct_pci && data_disk {
        iommu::IommuResources::single_amd_domain_pages(DATA_DMA_OFFSET, DATA_DMA_BYTES)
    } else {
        0
    };
    let mut nested_pages = 0;
    // VM 番号の並びに依存せず、起動時に確認した所有者から割り当てを逆引きする。
    let mut module_regions: [Option<mboot::effect::linux_module::Catalog<'_>>; mboot::manifest::MAX_DOMAIN_COUNT]
        = [const { None }; mboot::manifest::MAX_DOMAIN_COUNT];
    let mut driver_slots = [None; mboot::manifest::MAX_DOMAIN_COUNT];
    for (slot, access) in assignments.iter().enumerate() {
        let Some(index) = prepared_domains.iter().position(|domain| domain.id == access.owner()) else {
            return Status::SECURITY_VIOLATION;
        };
        let memory = &prepared_domains[index].nested_pages;
        let bytes = memory.guest_pages as u64 * 4096;
        if !mboot::manifest::valid_driver_memory(bytes)
            || manifest.domain(index).map(|domain| domain.memory_size) != Ok(bytes)
        {
            return Status::SECURITY_VIOLATION;
        }

        if driver_slots[index].replace(slot).is_some() {
            return Status::SECURITY_VIOLATION;
        }
        direct_indices.push(index);
        let driver = &prepared_domains[index];
        if BOOT_LINUX_MODULES.get(16..20) == Some(driver.id.to_le_bytes().as_slice()) {
            let Some(key) = CODE_RULE_KEY else { return Status::SECURITY_VIOLATION };
            let input = [input_device, second_input].into_iter().flatten()
                .any(|device| device.domain_id == driver.id);
            let Ok(catalog) = mboot::effect::linux_module::Catalog::verify(
                BOOT_LINUX_MODULES, key, driver.id, driver.images.image_digest, input,
            ) else {
                return Status::SECURITY_VIOLATION;
            };
            module_regions[index] = Some(catalog);
        }
        let Ok(code) = isolated_dma_exclusions(&driver.images.image, bytes, module_regions[index].as_ref()) else {
            return Status::SECURITY_VIOLATION;
        };
        if !code.fits(bytes) {
            return Status::SECURITY_VIOLATION;
        }
        #[cfg(feature = "ea-protected")]
        if let Some(reservation) = &prepared_domains[index].code_reservation {
            nested_pages += reservation.tables.len();
        }
        #[cfg(feature = "ea-protected")]
        let table_pages = iommu::IommuResources::isolated_amd_dynamic_pages(
            memory.guest_base, bytes, &code,
        );
        #[cfg(not(feature = "ea-protected"))]
        let table_pages = iommu::IommuResources::isolated_amd_pages(
            memory.guest_base, bytes, &code,
        );
        isolated_pages += table_pages;
        nested_pages += 2 + usize::from(prepared_domains[index].stage_table != 0)
            + memory.level3_pages + memory.level2_pages
            + memory.level1_pages + memory.device_level1_pages;
    }
    #[cfg(feature = "ea-protected")]
    let mut surface = if display_device.is_some() {
        let Some(topology) = iommu_topology.as_mut() else { return Status::SECURITY_VIOLATION };
        let host = match allocate_zeroed_pages(boot_services, ea_display::PAGES as usize) {
            Ok(base) => base,
            Err(status) => return status,
        };
        if topology.exclude_private_ram(host, ea_display::BYTES).is_err() {
            return Status::SECURITY_VIOLATION;
        }
        let writer = prepared_domains.iter().position(|vm| vm.role == DomainRole::System).unwrap();
        Some(ea_display::Surface::new(host, direct_indices[0], ipm_index.unwrap(), writer))
    } else {
        None
    };
    #[cfg(feature = "ea-protected")]
    let mut inputs = [None, None];
    #[cfg(feature = "ea-protected")]
    for (slot, device) in [input_device, second_input].into_iter().flatten().enumerate() {
        let Some(topology) = iommu_topology.as_mut() else { return Status::SECURITY_VIOLATION };
        let host = match allocate_zeroed_pages(boot_services, 1) {
            Ok(base) => base,
            Err(status) => return status,
        };
        if topology.exclude_private_ram(host, ea_input::BYTES).is_err() {
            return Status::SECURITY_VIOLATION;
        }
        let reader = prepared_domains.iter().position(|vm| vm.role == DomainRole::System).unwrap();
        let Some(&driver) = direct_indices.iter().find(|&&i| prepared_domains[i].id == device.domain_id) else {
            return Status::SECURITY_VIOLATION;
        };
        inputs[slot] = Some(ea_input::Channel::new(host, ipm_index.unwrap(), driver, reader, slot));
    }
    if !BOOT_LINUX_MODULES.is_empty() && module_regions.iter().flatten().count() != 1 {
        return Status::SECURITY_VIOLATION;
    }
    let isolated_table_pages = direct_pci.then_some(nested_pages);
    let intel_input = live_input.is_some() && backend == BackendKind::IntelVmx;
    let irq_region = if intel_input {
        let Some(topology) = iommu_topology.as_ref() else { return Status::SECURITY_VIOLATION; };
        if topology.kind() != IommuKind::IntelVtd || topology.dma_aliases().is_none() {
            return Status::UNSUPPORTED;
        }
        let count = topology.unit_count() * 3;
        match allocate_zeroed_pages(boot_services, count) {
            Ok(pages) => (pages, count),
            Err(status) => return status,
        }
    } else { (0, 0) };
    let iommu_resources = match iommu_topology {
        Some(topology) => match allocate_iommu_resources(boot_services, topology, isolated_pages) {
            Ok(tables) => tables,
            Err(status) => {
                log!("failed to allocate deny-all IOMMU tables: {:?}", status);
                display::failure(18);
                return status;
            }
        },
        None => Vec::new(),
    };

    let Ok(mut device_policies) = reserve_vec(manifest.device_count()) else {
        return Status::OUT_OF_RESOURCES;
    };
    for index in 0..manifest.device_count() {
        match manifest.device(index) {
            Ok(device) => device_policies.push(device),
            Err(error) => {
                log!("invalid device policy {}: {:?}", index, error);
                display::failure(5);
                return Status::LOAD_ERROR;
            }
        }
    }
    let firmware_framebuffer = display::framebuffer_info();
    #[cfg(feature = "ea-protected")]
    if live_input.is_some() {
        let Some(info) = firmware_framebuffer else { return Status::SECURITY_VIOLATION };
        for events in inputs.iter_mut().flatten() {
            if events.place_after_framebuffer(info.size).is_err() {
                return Status::SECURITY_VIOLATION;
            }
        }
    }
    let display_assignment_requested = device_policies
        .iter()
        .any(|policy| policy.kind == ManifestDeviceKind::Display);
    let firmware_framebuffer_fallback = ipm_index.is_none() && firmware_framebuffer.is_some()
        && (iommu_topology.is_none() || !display_assignment_requested);
    if !device_policies.is_empty() && iommu_topology.is_none() {
        let automatic_fallback_is_safe = firmware_framebuffer_fallback
            && device_policies.iter().all(|policy| {
                policy.requester == AUTO_REQUESTER
                    && (!policy.is_required() || policy.kind == ManifestDeviceKind::Display)
            });
        if automatic_fallback_is_safe {
            log!(
                "IOMMU unavailable; disabling {} automatic PCI assignment policy entry(s) and retaining the firmware framebuffer",
                device_policies.len()
            );
            device_policies.clear();
        } else {
            log!("device assignment requires an ACPI IOMMU description");
            display::failure(17);
            return Status::UNSUPPORTED;
        }
    }

    let host_cpus = match smp::HostCpus::prepare(boot_services) {
        Ok(cpus) => cpus,
        Err(status) => return status,
    };
    let host_tables = alloc::boxed::Box::leak(alloc::boxed::Box::new(descriptor::HostTables::new()));
    #[cfg(feature = "ea-protected")]
    let clock_page = match allocate_optional_zeroed_pages(boot_services, usize::from(ipm_index.is_some())) {
        Ok(page) => page,
        Err(status) => return status,
    };
    #[cfg(feature = "ea-protected")]
    if ipm_index.is_some() {
        let shared = [
            (clock_page, 1),
            irq_region,
            (flush_pages, if flush_pages == 0 { 0 } else { 2 }),
            surface.as_ref().map_or((0, 0), |s| (s.region.host, ea_display::PAGES as usize)),
            inputs[0].as_ref().map_or((0, 0), |i| (i.region.host, 1)),
            inputs[1].as_ref().map_or((0, 0), |i| (i.region.host, 1)),
        ];
        if let Err(status) = check_boot_pages(
            &prepared_domains, &shared, &linux_private, iommu_topology.as_ref(), &iommu_resources,
        ) {
            log!("EA boot page reservation failed: {:?}", status);
            return status;
        }
    }
    #[cfg(feature = "ea-protected")]
    let mut system_disk = match {
        *stage = "Reading boot volumes";
        ea_disk::load(boot_services, image_handle)
    } {
        Ok(Some(_)) if ipm_index.is_none() => return Status::SECURITY_VIOLATION,
        Ok(image) => image,
        Err(status) => {
            display::stage("Boot volume read failed");
            serial::print(format_args!("[mBoot] System snapshot read failed {:?}\n", status));
            return status;
        }
    };
    #[cfg(feature = "ea-protected")]
    {
        *stage = "Checking volume policy";
        let expected = system_disk.as_ref().and_then(|disk| disk.layout.adapter);
        let adapter = prepared_domains.iter().find(|domain| domain.id == 2);
        if data_disk != expected.is_some() || (data_disk && (
            adapter.map(|vm| vm.images.image_digest) != expected || query_only
            || (!BOOT_CODE_RULE.is_empty() && (window.is_none() || BOOT_LINUX_EXEC.is_empty()))
            || manifest.event_channel_count() != 0
            || manifest.domain_count() != 3 + assignments.len() || ipm_index.is_none()
            || !prepared_domains.iter().any(|vm| vm.id == 1 && vm.role == DomainRole::System
                && vm.images.initramfs.is_some())
        )) {
            return Status::SECURITY_VIOLATION;
        }
    }
    #[cfg(feature = "ea-protected")]
    let has_data_volume = data_disk || LIVE_DATA.is_some();
    #[cfg(not(feature = "ea-protected"))]
    let has_data_volume = data_disk;
    let device_ticks_per_ms = if device_policies.is_empty() && !has_data_volume {
        0
    } else {
        pci::prepare_device_clock(|us| boot_services.stall(us))
    };

    // 隔離完了の確認期限を設定できない状態では、機器の利用を開始しない。
    if !device_policies.is_empty() && device_ticks_per_ms == 0 {
        log!("device clock calibration failed before assignment");
        return Status::UNSUPPORTED;
    }

    // Data の日時用。QEMU は RTC を UTC で起動する。権限の期限には使わない。
    let realtime = (has_data_volume && device_ticks_per_ms != 0).then(|| {
        let time = system_table.runtime_services().get_time().ok()?;
        time.is_valid().ok()?;
        if time.time_zone().unwrap_or(0) != 0 {
            return None;
        }

        let seconds = mnu_time_core::unix_seconds(mnu_time_core::UtcDateTime {
            year: time.year(),
            month: time.month(),
            day: time.day(),
            hour: time.hour(),
            minute: time.minute(),
            second: time.second(),
        }).ok()?;
        Some((seconds, timer::now(), device_ticks_per_ms.checked_mul(1000)?))
    }).flatten();

    if let Some(animation) = loading_animation.take() {
        animation.stop();
    }
    drop(loading_animation);
    display::stage("Leaving firmware");
    // SAFETY: All required firmware allocations are complete and no boot service
    // is used after this call.
    let (_runtime, firmware_map) =
        unsafe { firmware.take().expect("boot services active").exit_boot_services(MemoryType::LOADER_DATA) };
    display::stage("Isolating devices");
    let mut memory_map = BootMemoryMap::new();
    for descriptor in firmware_map.entries() {
        memory_map.push(MemoryRegion {
            start: descriptor.phys_start,
            len: descriptor.page_count * 4096,
            usable: descriptor.ty == MemoryType::CONVENTIONAL,
            mmio: descriptor.ty == MemoryType::MMIO,
        });
    }

    // SAFETY: UEFI entered at CPL0; boot services are gone and mBoot now owns
    // interrupt and descriptor-table policy.
    unsafe {
        asm!("cli", options(nomem, nostack));
        descriptor::install(host_tables);
    }
    // SAFETY: Firmware I/O has ended, interrupts are disabled, and mBoot is the
    // sole PCI configuration-space owner from this point onward.
    serial::print(format_args!("[mBoot] boot services exited; PCI isolation\n"));
    let quarantine = unsafe { pci::quarantine_segment_zero() };
    log!(
        "PCI DMA quarantine: {} function(s), {} bus master(s) disabled, {} still active",
        quarantine.functions,
        quarantine.bus_masters_disabled,
        quarantine.bus_masters_active
    );
    if let Some(requester) = quarantine.first_active_requester {
        log!(
            "PCI DMA quarantine could not disable {:02x}:{:02x}.{}",
            requester >> 8,
            requester >> 3 & 0x1f,
            requester & 7
        );
    }

    let mut input_msi = [[None, None], [None, None]];
    // Select once after firmware exit. The chosen signed record passes
    // through the same isolation, ownership, BAR and renewal checks.
    for (slot, owner) in [live_input, second_input].into_iter().flatten().enumerate() {
        if owner.physical_id.is_some() || (second_input.is_some() && !auto_pair) { continue; }
        let policy = if auto_pair {
            Window::input_pair_records(BOOT_PCI_WINDOW)
                .unwrap_or_else(|| halt_with_error("USB profiles", mboot::Error::InvalidManifest))[slot]
        } else { BOOT_PCI_WINDOW };
        let choice = [input_choice, peer_choice][slot];
        if auto_pair && (choice.is_none() || input_choice.map(|p| p.0) == peer_choice.map(|p| p.0)) {
            halt_with_error("USB controller identity", mboot::Error::DeviceQuarantineFailed);
        }
        use mboot::effect::device_window::InputSelectionError;
        let (selected, alternatives) = CODE_RULE_KEY.ok_or(InputSelectionError::Invalid)
            .and_then(|key| Window::input_profiles(policy, key, quarantine.inventory(), choice))
            .unwrap_or_else(|failure| {
                let stage = match failure {
                    InputSelectionError::Invalid => "Invalid signed USB policy",
                    InputSelectionError::NoMatch => "No matching signed USB controller",
                    InputSelectionError::Ambiguous(_, _) => "Multiple signed USB controllers",
                };
                serial::print(format_args!("[mBoot] stopped at {stage}: {failure:?}\n"));
                let error = mboot::Error::DeviceQuarantineFailed;
                display::halt_failure(halt_error_code(stage, error), stage, error);
                if let InputSelectionError::Ambiguous(first, second) = failure {
                    display::usb_candidates(first, second);
                }
                halt()
            });
        let requester = selected.requester();
        assignments[slot] = selected.assignment().filter(|a| a.owner() == owner.domain_id)
            .unwrap_or_else(|| halt_with_error("USB requester", mboot::Error::DeviceQuarantineFailed));
        device_policies[slot].requester = requester;
        windows[slot] = selected;
        input_msi[slot] = alternatives;
        serial::print(format_args!("[mBoot] selected signed input requester {:04x}\n", requester));
    }
    // UEFI の終了後も署名済みの位置と識別情報の一致を必須にする。
    for target in device_policies.iter().filter(|d| d.physical_id.is_some()) {
        let matches = quarantine.inventory().iter().filter(|f| {
            let id = u32::from(f.vendor) | (u32::from(f.device) << 16);
            let class = u32::from_be_bytes([0, f.class, f.subclass, f.programming_interface]);
            target.matches_physical(0, f.requester, id, class)
        }).count();
        if matches != 1 {
            halt_with_error("PCI identity changed", mboot::Error::DeviceQuarantineFailed);
        }
    }
    if direct_pci && !iommu_topology.as_ref().is_some_and(|topology| {
        intel_input || (topology.unit_count() == 1 && topology.kind() == IommuKind::AmdVi)
    }) {
        halt_with_error("Unsupported isolated PCI topology", mboot::Error::DeviceQuarantineFailed)
    }

    #[cfg(feature = "qemu-nvme-test")]
    if windows.is_empty() && assignments.iter().any(|access| {
        !unsafe { pci::qemu_nvme::matches_layout(access.requester()) }
    }) {
        halt_with_error("Unsupported isolated PCI endpoint", mboot::Error::DeviceQuarantineFailed)
    }

    if let Some(topology) = iommu_topology
        .as_ref()
        .filter(|t| ipm_index.is_some() && (t.kind() == IommuKind::AmdVi || intel_input))
    {
        let groups = topology
            .dma_aliases()
            .and_then(|aliases| quarantine.requester_groups(aliases));
        if let Some(groups) = groups.as_ref() {
            serial::print(format_args!(
                "[mBoot] {} PCI requester groups: {}\n", if intel_input { "Intel" } else { "AMD" },
                groups.count()
            ));
        } else {
            log!("PCI requester groups unavailable");
        }

        for policy in &device_policies {
            if !groups.as_ref().is_some_and(|g| g.single_requester(policy.requester)) {
                let id = policy.requester;
                let peer = groups.as_ref().and_then(|g| g.members(id))
                    .and_then(|mut members| members.find(|&other| other != id));
                let reason = if topology.dma_aliases().is_none() {
                    topology.physical_rejection().unwrap_or("Incomplete DMA topology")
                } else if groups.is_none() {
                    "PCI inventory or upstream bridge incomplete"
                } else if peer.is_some() {
                    "Shared PCI isolation group"
                } else {
                    "DMA alias or missing PCI requester"
                };
                serial::print(format_args!("[mBoot] stopped at {reason}: {id:04x} peer={peer:?}\n"));
                display::pci_isolation_failure(reason, id, peer);
                halt()
            }
        }
    }

    if quarantine.bus_masters_active != 0 {
        // Firmware reservations are not IPM permits. No bus master may
        // survive quarantine before a protected adapter is authorized.
        let every_active_requester_is_reserved = ipm_index.is_none()
            && quarantine.recorded_every_active_requester()
            && iommu_topology.is_some_and(|topology| {
                quarantine.active_requesters().iter().all(|requester| {
                    topology
                        .reserved_mappings()
                        .iter()
                        .any(|mapping| mapping.segment == 0 && mapping.requester == *requester)
                })
            });
        if !every_active_requester_is_reserved {
            if let Some(requester) = quarantine.first_active_requester {
                display::pci_dma_failure(requester);
                log!(
                    "PCI DMA quarantine initialization failed: {:?}",
                    mboot::Error::DeviceQuarantineFailed
                );
                halt()
            }
            halt_with_error("PCI DMA quarantine", mboot::Error::DeviceQuarantineFailed)
        }
        for requester in quarantine.active_requesters() {
            log!(
                "PCI {:02x}:{:02x}.{} remains active only for its reserved DMA mapping",
                requester >> 8,
                requester >> 3 & 0x1f,
                requester & 7
            );
        }
    }
    if ipm_index.is_some() {
        #[cfg(feature = "ea-protected")]
        if let Some(image) = &system_disk {
            if !image.verify() {
                halt_with_error("System snapshot digest", mboot::Error::InvalidImage);
            }
            serial::print(format_args!(
                "[mBoot] System snapshot verified at LBA {} sectors {}\n",
                image.layout.first, image.layout.sectors
            ));
        }
        #[cfg(feature = "ea-protected")]
        if live_input.is_some() {
            // 全 BlockIO 参照の解放、UEFI 終了、DMA 停止、両領域の検証後に限る。
            let media = system_disk.as_ref().and_then(ea_disk::Image::media)
                .unwrap_or_else(|| halt_with_error("missing boot media", mboot::Error::DeviceQuarantineFailed));
            match media {
                ea_disk::BootMedia::Http => serial::print(format_args!(
                    "[mBoot] HTTP SAN handoff System+Data verified; firmware released\n"
                )),
                ea_disk::BootMedia::Usb(media) => {
                    let input = windows.iter().find(|w| w.requester() == media.controller).unwrap_or(&windows[0]).requester();
                    if !quarantine.inventory().iter().any(|f| {
                        f.requester == media.controller && (f.class, f.subclass) == (0x0c, 3)
                            && (u32::from(f.vendor) | (u32::from(f.device) << 16)) == media.identity
                    }) {
                        halt_with_error("USB media controller changed", mboot::Error::DeviceQuarantineFailed);
                    }
                    let mode = if input == media.controller { "shared" } else { "dedicated" };
                    serial::print(format_args!(
                        "[mBoot] USB handoff {mode} media={:04x} root-port={} input={input:04x} System+Data verified; firmware released\n",
                        media.controller, media.port
                    ));
                }
            }
        }
        serial::print(format_args!("[mBoot] PCI bus masters disabled before protected dispatch\n"));
    }
    #[cfg(feature = "ea-protected")]
    let deferred_display: Option<u16> = None;

    // VT-d can retain only the firmware-declared GOP and stolen-memory ranges
    // while scanout remains active. AMD-Vi does not use that temporary Intel
    // context: quarantine its display until the Hardware Domain owns it.
    #[cfg(not(feature = "ea-protected"))]
    let deferred_display = quarantine.display_requester.filter(|requester| {
        ipm_index.is_none()
            && !quarantine.active_requesters().contains(requester)
            && iommu_topology.is_some_and(|topology| {
                topology.kind() == IommuKind::IntelVtd
                    && topology.covers_requester(0, *requester)
            })
    });
    #[cfg(not(feature = "ea-protected"))]
    if let Some(requester) = deferred_display {
        log!(
            "PCI display {:02x}:{:02x}.{} keeps its firmware VT-d unit until the Hardware Domain takes ownership",
            requester >> 8,
            requester >> 3 & 0x1f,
            requester & 7
        );
        if let (Some(topology), Some(framebuffer)) =
            (iommu_topology.as_mut(), firmware_framebuffer)
        {
            let base = framebuffer.address & !0xfff;
            let Some(limit) = framebuffer
                .address
                .checked_add(framebuffer.size)
                .and_then(|end| end.checked_add(0xfff))
                .map(|end| (end & !0xfff).saturating_sub(1))
            else {
                halt_with_error("GOP framebuffer DMA range", mboot::Error::InvalidPage)
            };
            if topology
                .reserve_identity_range(0, requester, base, limit)
                .is_err()
            {
                halt_with_error("GOP framebuffer DMA range", mboot::Error::InvalidPage)
            }
            log!(
                "PCI display {:04x} retains GOP framebuffer DMA range {:#x}..={:#x}",
                requester,
                base,
                limit
            );
        }
        firmware_display::reserve_scanout(iommu_topology.as_mut(), requester);
    }
    #[cfg(feature = "ea-protected")]
    let mut measured = [[0u8; mboot::effect::device_window::MAX_OBSERVATION]; 2];
    #[cfg(feature = "ea-protected")]
    for (slot, policy) in windows.iter_mut().enumerate() {
        let groups = iommu_topology.as_ref().and_then(|topology| topology.dma_aliases())
            .and_then(|aliases| quarantine.requester_groups(aliases))
            .unwrap_or_else(|| halt_with_error("PCI isolation group", mboot::Error::DeviceQuarantineFailed));
        // 列挙後に別の機能が現れたスロットは、BAR の測定前に拒否する。
        if !unsafe { quarantine.isolated_slot_unchanged(policy.requester()) } {
            halt_with_error("PCI window slot", mboot::Error::DeviceQuarantineFailed);
        }
        if policy.policy()[1] == INPUT_PROFILE && !quarantine.inventory().iter().any(|device| {
            device.requester == policy.requester() &&
                (device.class, device.subclass, device.programming_interface) == (0x0c, 3, 0x30)
        }) {
            halt_with_error("Expected an isolated xHCI controller", mboot::Error::DeviceQuarantineFailed);
        }
        // DMA 停止後に実機の BAR と割り込み配置を測定する。申請時にも再検査する。
        let mut descriptor = unsafe { pci::probe_descriptor(policy.requester()) }
            .unwrap_or_else(|error| {
                serial::print(format_args!("[mBoot] PCI {:04x} probe rejected: {:?}\n", policy.requester(), error));
                display::pci_probe_failure(policy.requester(), error);
                report_halt("PCI resource probe");
                halt()
            });
        let bytes = prepared_domains[direct_indices[slot]].nested_pages.guest_pages as u64 * 4096;
        if policy.policy()[1] == INPUT_PROFILE && input_msi[slot].iter().any(Option::is_some) {
            if let Some(size) = descriptor.msi_only_bar0() {
                if let Some(candidate) = input_msi[slot].iter_mut().find(|item| {
                    item.as_ref().is_some_and(|w| w.discovers_input() || w.access().mmio_bytes == size)
                }).and_then(Option::take) {
                    *policy = candidate;
                } else if !policy.single_msi() {
                    display::pci_window_failure(policy.requester(), pci::WindowError::MsiBarSize(size));
                    report_halt("Unsigned MSI BAR size");
                    halt()
                }
            }
        }
        if policy.discovers_input() {
            if let Err(reason) = unsafe { descriptor.measure_input(policy) } {
                display::pci_window_failure(policy.requester(), reason);
                report_halt("USB resource measurement");
                halt()
            }
        }
        let observed = unsafe { descriptor.inspect_window(policy, bytes) }
            .unwrap_or_else(|reason| {
                serial::print(format_args!(
                    "[mBoot] PCI {:04x} window rejected: {:?}\n", policy.requester(), reason
                ));
                display::pci_window_failure(policy.requester(), reason);
                report_halt("PCI resource window");
                halt()
            });
        if policy.single_msi() {
            serial::print(format_args!("[mBoot] PCI {:04x} bytes={} single MSI reserved\n",
                descriptor.requester, observed.mmio_bytes));
        } else if descriptor.region_digest().is_some() {
            serial::print(format_args!("[mBoot] PCI {:04x} regions={} bytes={} interrupts={} MSI-X reserved\n",
                descriptor.requester, observed.bar, observed.mmio_bytes, observed.interrupts));
        } else if policy.policy()[1] == INPUT_PROFILE {
            serial::print(format_args!("[mBoot] xHCI {:04x} BAR{} offset={} bytes={} interrupts={} MSI-X reserved\n",
                descriptor.requester, observed.bar, observed.mmio_offset, observed.mmio_bytes, observed.interrupts));
        }
        let frame = assignments[slot].offer_window(policy, &groups, observed)
            .unwrap_or_else(|| halt_with_error("PCI contract", mboot::Error::DeviceQuarantineFailed));
        measured[slot][..isolated::OFFER_BYTES].copy_from_slice(&frame);
        if let Some(digest) = descriptor.region_digest() {
            measured[slot][isolated::OFFER_BYTES..].copy_from_slice(&digest);
        }
    }
    let window = windows.first();
    let mut devices =
        match DeviceTable::from_pci(quarantine.inventory(), deferred_display, &device_policies) {
            Ok(devices) => devices,
            Err(DeviceError::DeviceUnavailable) => {
                log!("PCI ownership policy failed: required device unavailable");
                let mut storage = quarantine
                    .inventory()
                    .iter()
                    .copied()
                    .filter(|function| function.class == 0x01);
                display::storage_candidates(
                    storage.next().map(pci_identity),
                    storage.next().map(pci_identity),
                );
                halt()
            }
            Err(DeviceError::AmbiguousDevice(first, second)) => {
                log!("PCI ownership policy failed: automatic device selection is ambiguous");
                display::nvme_candidates(
                    (first.requester, first.vendor, first.device),
                    (second.requester, second.vendor, second.device),
                );
                halt()
            }
            Err(error) => {
                log!("PCI ownership policy failed: {:?}", error);
                halt_with_error("PCI ownership policy", mboot::Error::InvalidManifest)
            }
        };
    let mut pci_shutdown = pci_shutdown::Shutdown::bind(stop_slots, &devices, &prepared_domains);
    let mut pci_assignments = pci::AssignmentTable::new();
    log!("PCI ownership table: {} device(s)", devices.len());
    if intel_input {
        let requester = device_policies[0].requester;
        let index = iommu_topology.as_mut().and_then(|t| t.select_intel_input(requester).ok())
            .unwrap_or_else(|| halt_with_error("VT-d input scope or RMRR", mboot::Error::DeviceQuarantineFailed));
        serial::print(format_args!("[mBoot] VT-d input requester {:04x} on unit {}\n", requester, index));
    }
    display::stage("Starting IOMMU");
    let mut dma_remapper = if let Some(topology) = iommu_topology {
        // SAFETY: Tables were allocated and zeroed before ExitBootServices, PCI
        // bus mastering is disabled, and mBoot now exclusively owns IOMMU MMIO.
        let mut remapper = match unsafe {
            iommu::DmaRemapper::initialize(topology, &iommu_resources, deferred_display)
        } {
            Ok(remapper) => remapper,
            Err(error) => {
                log!("IOMMU protection initialization failed: {:?}", error);
                display::iommu_initialization_failure(iommu_error_label(error));
                halt()
            }
        };
        if intel_input {
            // All bus masters are stopped and the per-unit pages were checked
            // against the domain allocations before exiting firmware.
            if unsafe { remapper.prepare_intel_interrupts(irq_region.0) }.is_err() {
                halt_with_error("VT-d interrupt isolation", mboot::Error::DeviceQuarantineFailed);
            }
            serial::print(format_args!("[mBoot] VT-d interrupt remapping ready\n"));
        }
        if let Some(requester) = deferred_display {
            // The remapper now limits the firmware GPU to its GOP and stolen
            // memory identity ranges. Resume scanout only after that boundary
            // exists; doing this before IOMMU enable would reopen unrestricted
            // DMA from the display controller.
            if unsafe { pci::resume_firmware_display(requester) }.is_err() {
                log!("firmware display scanout could not be resumed");
                halt_with_error("PCI DMA quarantine", mboot::Error::DeviceQuarantineFailed)
            }
            log!(
                "PCI display {:02x}:{:02x}.{} firmware scanout resumed behind IOMMU",
                requester >> 8,
                requester >> 3 & 0x1f,
                requester & 7
            );
        }
        log!(
            "IOMMU DMA protection enabled: {:?} {}",
            topology.kind(),
            if deferred_display.is_some() {
                "non-display protected; firmware display deferred"
            } else if intel_input || topology.reserved_mappings().is_empty() {
                "deny-all"
            } else {
                "firmware-reserved-only"
            }
        );
        serial::print(format_args!("[mBoot] DMA remapping: {:?}\n", topology.kind()));
        if let Some(pages) = isolated_table_pages {
            serial::print(format_args!(
                "[mBoot] isolated DMA and IRQ table pages: {}; nested paging pages: {}\n",
                iommu_resources[0].domain_table_pages, pages
            ));
        }
        Some(remapper)
    } else {
        None
    };
    display::stage("Starting processors");
    // SAFETY: Firmware teardown and DMA quarantine are complete. AP resources
    // remain reserved and each AP enters its own descriptor tables and stack.
    match unsafe { host_cpus.start() } {
        Ok(count) => log!("host CPUs online: {} (APs parked)", count),
        Err(_) => halt_with_error("host AP startup", mboot::Error::InvalidState),
    }
    display::stage("Starting mochiOS");
    let preemption_timer = unsafe { timer::initialize() };
    if (private_application || linux_application) && (!preemption_timer || dma_remapper.is_none()
        || deferred_display.is_some() || !iommu_topology.is_some_and(|t| t.reserved_mappings().is_empty()))
    {
        halt_with_error("Private Application DMA or timer", mboot::Error::InvalidState);
    }
    if direct_pci && !preemption_timer {
        halt_with_error("Isolated device timer", mboot::Error::InvalidState);
    }
    log!(
        "vCPU preemption timer {}",
        if preemption_timer {
            "enabled"
        } else {
            "unavailable"
        }
    );
    log!(
        "owned memory map: regions={} usable={} MiB lowest={:#x}",
        memory_map.len,
        memory_map.usable_bytes() / (1024 * 1024),
        memory_map.lowest_address()
    );

    for (index, prepared) in prepared_domains.drain(..).enumerate() {
        #[cfg(feature = "ea-protected")]
        let mut prepared = prepared;
        #[cfg(feature = "ea-protected")]
        if (system_channel && prepared.role == DomainRole::System)
            || (manifest.application_channel() && prepared.role == DomainRole::Application)
        {
            // 移転時は通信ページから固定領域の末尾までを空ける。
            let last_page = if window_only || manifest.application_share() {
                ea_publication::MAPPING_PAGE + ea_publication::MAPPING_WINDOW - 4096
            } else {
                ea_mailbox::PAGE
            };
            if let Err(error) = image::check_system_mailbox(&prepared.images.image, last_page) {
                halt_with_error("System mailbox overlaps image", error);
            }
        }
        #[cfg(not(feature = "ea-protected"))]
        let code = None;
        #[cfg(feature = "ea-protected")]
        // 固定イメージだけを対象にする。動的にコードを配置する OS は別の契約を要する。
        let code = if ipm_index.is_some() && prepared.image_format == ManifestImageFormat::NativeElf
            && (prepared.role == DomainRole::Ipm || prepared.role == DomainRole::Application
                || (prepared.role == DomainRole::System
                    && (prepared.images.initramfs.is_none() || !BOOT_EXEC_PAGES.is_empty())))
        {
            match image::native_code(&prepared.images.image) {
                Ok(code) if prepared.role == DomainRole::Ipm && image::ipm_code_allowed(code) => Some(code),
                Ok(code) if code.start() + code.length() <= ea_mailbox::PAGE
                    || (prepared.role == DomainRole::Application && (manifest.application_channel() || private_application)
                        && code.start() >= ea_mailbox::PAGE + 4096)
                    || (prepared.role == DomainRole::System && prepared.images.initramfs.is_some()
                        && (!system_channel || code.start() >= ea_mailbox::PAGE + 4096)) => Some(code),
                Ok(_) => halt_with_error("EA code overlaps mailbox", mboot::Error::InvalidPage),
                Err(error) => halt_with_error("EA executable range", error),
            }
        } else {
            None
        };
        // SAFETY: Every page was allocated from UEFI for exclusive mBoot use and
        // remains identity-mapped.
        let linux_code = if ipm_index.is_some() && prepared.image_format == ManifestImageFormat::LinuxPvh
        {
            image::linux_executable_ranges(&prepared.images.image)
                .unwrap_or_else(|error| halt_with_error("Linux executable pages", error))
        } else {
            mboot::memory::CodeRanges::default()
        };
        let initialized = if linux_code.is_empty() {
            unsafe { NestedPageTable::initialize_with_code(backend, prepared.nested_pages, code) }
        } else {
            unsafe { NestedPageTable::initialize_with_linux_code(backend, prepared.nested_pages, linux_code) }
        };
        let mut nested = match initialized {
            Ok(table) => table,
            Err(error) => halt_with_error("nested page table", error),
        };
        // SAFETY: This stopped Domain exclusively owns its guest pages.
        #[cfg(feature = "ea-protected")]
        let mediated_code = block_adapter && prepared.role == DomainRole::Driver
            && prepared.code_reservation.is_some();
        #[cfg(not(feature = "ea-protected"))]
        let mediated_code = false;
        let staging = if direct_indices.contains(&index) || mediated_code {
            let stage_start = driver_stage_start(nested.guest_memory_size());
            if device_window_start(&nested) != stage_start + DRIVER_STAGE_SIZE {
                halt_with_error("driver staging layout", mboot::Error::InvalidPage);
            }
            let window = if DRIVER_STAGE_SIZE == CodeStaging::LIST_SIZE {
                #[cfg(not(feature = "ea-protected"))]
                let file = BOOT_CODE_RULE;
                #[cfg(feature = "ea-protected")]
                let file = prepared.code_reservation.as_ref()
                    .map(|reservation| reservation.file())
                    .unwrap_or(BOOT_CODE_RULE);
                let saved = file.starts_with(b"mBoot-CodeList-3");
                unsafe {
                    CodeStaging::install_list(
                        &mut nested, stage_start, prepared.stage_table, file.len() - 64, saved,
                    )
                }
            } else {
                unsafe { CodeStaging::install(&mut nested, stage_start, prepared.stage_table) }
            };
            match window {
                Ok(stage) => Some(stage),
                Err(error) => halt_with_error("driver staging NPT", error),
            }
        } else {
            None
        };
        let mut driver_limit = driver_stage_start(nested.guest_memory_size());
        if let Some(catalog) = &module_regions[index] {
            let start = catalog.below_staging(driver_limit)
                .unwrap_or_else(|_| halt_with_error("Linux module layout", mboot::Error::InvalidImage));
            let range = mboot::memory::EffectGuestRange::new(start, driver_limit - start)
                .unwrap_or_else(|error| halt_with_error("Linux module range", error));
            // Linux のロード前に全ページを外す。DMA と PVH の上限も同じ位置に下げる。
            unsafe { nested.reserve_linux_modules(catalog, range) }
                .unwrap_or_else(|error| halt_with_error("Linux module reservation", error));
            driver_limit = start;
            serial::print(format_args!(
                "[mBoot] Driver {} module reservation GPA={:#x} bytes={}\n",
                prepared.id, start, range.length(),
            ));
        }
        let guest_cr3 = if prepared.image_format == ManifestImageFormat::NativeElf {
            match unsafe { nested.initialize_guest_page_tables() } {
                Ok(root) => root,
                Err(error) => halt_with_error("guest page tables", error),
            }
        } else {
            0
        };
        let domain_framebuffer = if firmware_framebuffer_fallback
            && prepared.role == DomainRole::System
            && prepared.image_format == ManifestImageFormat::NativeElf
        {
            let framebuffer = firmware_framebuffer.expect("fallback requires a framebuffer");
            let host_page = framebuffer.address & !0xfff;
            let offset = framebuffer.address - host_page;
            let Some(mapped_len) = framebuffer
                .size
                .checked_add(offset)
                .and_then(|length| length.checked_add(0xfff))
                .map(|length| length & !0xfff)
            else {
                halt_with_error("firmware framebuffer", mboot::Error::InvalidPage)
            };
            let guest_page = align_up_4k(nested.guest_memory_size().max(DEVICE_WINDOW_START));
            let Some(guest_address) = guest_page.checked_add(offset) else {
                halt_with_error("firmware framebuffer", mboot::Error::InvalidPage)
            };
            // SAFETY: GOP supplied the physical framebuffer range. The System
            // Domain is stopped, and no PCI function is assigned in fallback mode.
            if unsafe { nested.map_device_range(guest_page, host_page, mapped_len) }
                .and_then(|()| unsafe {
                    nested.map_guest_identity_device_range(guest_page, mapped_len)
                })
                .is_err()
            {
                halt_with_error("firmware framebuffer", mboot::Error::InvalidPage)
            }
            log!(
                "firmware framebuffer mapped into System Domain: guest={:#x} host={:#x} size={} {}x{} stride={}",
                guest_address,
                framebuffer.address,
                framebuffer.size,
                framebuffer.width,
                framebuffer.height,
                framebuffer.stride
            );
            Some((guest_address, framebuffer))
        } else {
            None
        };
        // SAFETY: The Domain is stopped and its RAM is exclusively owned by mBoot.
        let guest_image = match unsafe {
            match prepared.image_format {
                ManifestImageFormat::NativeElf => image::load_elf(&prepared.images.image, &nested),
                ManifestImageFormat::LinuxPvh => image::load_linux_pvh(
                    &prepared.images.image,
                    prepared.images.initramfs.as_deref(),
                    &prepared.command_line,
                    0,
                    if prepared.role == DomainRole::Application {
                        domain_stack_bottom(&nested)
                    } else if staging.is_some() {
                        driver_limit
                    } else {
                        device_window_start(&nested)
                    },
                    &nested,
                ),
            }
        } {
            Ok(image) => image,
            Err(error) => halt_with_error("Domain image", error),
        };
        let (boot_module_start, boot_module_size) =
            if prepared.image_format == ManifestImageFormat::NativeElf {
                match prepared.images.initramfs.as_deref() {
                    Some(module) => match unsafe {
                        image::load_boot_module(
                            module,
                            guest_image.loaded_end(),
                            domain_stack_bottom(&nested),
                            &nested,
                        )
                    } {
                        Ok(module) => module,
                        Err(error) => halt_with_error("Domain boot module", error),
                    },
                    None => (0, 0),
                }
            } else {
                (0, 0)
            };
        #[cfg(feature = "ea-protected")]
        let (staging, change) = if prepared.code_reservation.is_some() {
            // 全イメージの配置後、最初の入場前に候補と対象を固定する。
            unsafe { ea_code::bind(&mut prepared, &mut nested, staging, guest_image.loaded_end(), boot_module_start) }
                .unwrap_or_else(|error| halt_with_error("code reservation", error))
        } else {
            (staging, None)
        };
        #[cfg(feature = "ea-protected")]
        let clock = if ipm_index == Some(index) {
            // IPM のイメージ配置後、時計や通信窓の共有を開始する前に両段の変換表を照合する。
            if let Err(error) = unsafe { nested.verify_boot_identity() } {
                halt_with_error("IPM boot mappings", error);
            }
            match unsafe {
                ea_clock::Clock::install(&nested, guest_image.loaded_end(), clock_page, &prepared.entropy_root)
            } {
                Ok(clock) => clock,
                Err(error) => halt_with_error("EA clock page", error),
            }
        } else {
            None
        };
        #[cfg(not(feature = "ea-protected"))]
        let mut firmware = prepared.firmware;
        #[cfg(not(feature = "ea-protected"))]
        if let (Some(handoff), Some(requester)) = (&mut firmware, deferred_display) {
            handoff.prepare(&nested, &memory_map, requester);
        }

        // SAFETY: Control pages are exclusive; each backend runs on its owner CPU,
        // interrupts are disabled, and this code runs at CPL0.
        let virtualization = if let Some(result) = unsafe { host_cpus.create_vcpu(index, prepared.vcpu_control_page) } {
            match result {
                Ok(virtualization) => virtualization,
                Err(error) => halt_with_error("AP vCPU creation", error),
            }
        } else if index == 0 {
            // SAFETY: The preconditions above apply to the BSP's first vCPU.
            match unsafe {
                Virtualization::enable(VirtualizationResources {
                    host_control_page,
                    vcpu_control_page: prepared.vcpu_control_page,
                })
            } {
                Ok(virtualization) => virtualization,
                Err(error) => halt_with_error("virtualization", error),
            }
        } else {
            // SAFETY: The first backend is active on this BSP and the new control
            // page and address-space identifier are exclusive to this vCPU.
            match unsafe {
                runtime_domains[0]
                    .virtualization
                    .create_vcpu(prepared.vcpu_control_page, index as u32 + 1)
            } {
                Ok(virtualization) => virtualization,
                Err(error) => halt_with_error("vCPU creation", error),
            }
        };
        let mut domain = Domain::new(
            DomainId::new(prepared.id),
            prepared.role,
            prepared.capabilities,
            virtualization.kind(),
            nested,
        );
        let deferred_application = process && prepared.role == DomainRole::Application;
        if !deferred_application {
            domain.mark_ready().unwrap_or_else(|error| halt_with_error("Domain", error));
        }
        let backend_id = match domain.backend() {
            BackendKind::IntelVmx => HYPERVISOR_BACKEND_INTEL_VMX,
            BackendKind::AmdSvm => HYPERVISOR_BACKEND_AMD_SVM,
        };
        let external_device_window_start = external_device_window_start(domain.nested_pages());
        let mut boot_info = DomainBootInfo::new(
            domain.id().get(),
            0,
            backend_id,
            abi_domain_role(domain.role()),
            domain.nested_pages().guest_memory_size(),
            boot_module_start,
            boot_module_size,
            grant_window_start(domain.nested_pages()),
            grant_window_size(domain.nested_pages()),
            external_device_window_start,
            DEVICE_WINDOW_LIMIT - external_device_window_start,
            0,
            domain.capabilities(),
        )
        .with_entropy_seed(derive_domain_entropy(
            &prepared.entropy_root,
            prepared.id,
            0,
        ));
        if realtime.is_some() && domain.id().get() == 1 && domain.role() == DomainRole::System {
            boot_info.feature_flags |= mnu_abi::hypervisor::DOMAIN_FEATURE_REALTIME;
        }
        #[cfg(feature = "ea-protected")]
        let domain_framebuffer = match surface.as_ref() {
            Some(pixels) if domain.role() == DomainRole::System =>
                Some((external_device_window_start, pixels.info(external_device_window_start))),
            _ => domain_framebuffer,
        };
        // Only advertise geometry. This address is an unmapped device-window
        // offset, never the host scanout. The native kernel uses Present.
        #[cfg(feature = "ea-protected")]
        let domain_framebuffer = if LIVE_DATA.is_some() && domain.role() == DomainRole::System {
            firmware_framebuffer.map(|info| (external_device_window_start, info))
        } else { domain_framebuffer };
        if let Some((guest_address, framebuffer)) = domain_framebuffer {
            boot_info = boot_info.with_framebuffer(
                guest_address,
                framebuffer.size,
                framebuffer.width,
                framebuffer.height,
                framebuffer.stride,
                framebuffer.format,
            );
        }
        let Some(boot_info_host) = domain
            .nested_pages()
            .guest_host_address(DOMAIN_BOOT_INFO_GPA, size_of::<DomainBootInfo>() as u64)
        else {
            halt_with_error("Domain boot info", mboot::Error::InvalidPage)
        };
        // SAFETY: The destination is aligned, in bounds, and the Domain is stopped.
        unsafe {
            copy_nonoverlapping(
                &boot_info as *const DomainBootInfo,
                boot_info_host as *mut DomainBootInfo,
                1,
            )
        };
        if !deferred_application {
            domain.start().unwrap_or_else(|error| halt_with_error("Domain start", error));
        }
        log!(
            "Domain {} ready: role={:?} capabilities={:#x} backend={:?} nested-root={:#x} guest-memory={:#x}+{} KiB",
            domain.id().get(),
            domain.role(),
            domain.capabilities(),
            domain.backend(),
            domain.nested_pages().hardware_root(),
            domain.nested_pages().guest_base(),
            domain.nested_pages().guest_memory_size() / 1024
        );
        let excluded = if direct_indices.contains(&index) {
            isolated_dma_exclusions(
                &prepared.images.image, domain.nested_pages().guest_memory_size(), module_regions[index].as_ref(),
            )
                .unwrap_or_else(|error| halt_with_error("driver exclusions", error))
        } else {
            mboot::memory::CodeRanges::default()
        };
        runtime_domains.push(RuntimeDomain {
            #[cfg(feature = "ea-protected")]
            boot_ram: align_up_4k(guest_image.loaded_end())..change.as_ref().map_or(boot_module_start, |c| c.stage()),
            excluded,
            #[cfg(feature = "ea-protected")]
            clock,
            #[cfg(feature = "ea-protected")]
            stream: ea_stream::Binding::Unbound,
            guest: GuestConfig {
                boot_mode: match prepared.image_format {
                    ManifestImageFormat::NativeElf => GuestBootMode::Long64,
                    ManifestImageFormat::LinuxPvh => GuestBootMode::LinuxPvh32,
                },
                nested_root: domain.nested_pages().hardware_root(),
                page_table_root: guest_cr3,
                entry: guest_image.entry(),
                stack: domain_stack_pointer(domain.nested_pages()),
                boot_info: if prepared.image_format == ManifestImageFormat::NativeElf {
                    DOMAIN_BOOT_INFO_GPA
                } else {
                    guest_image.boot_info()
                },
                io_permission_map,
                msr_permission_map: prepared.msr_permission_map,
                msr_state_page: prepared.msr_state_page,
            },
            domain,
            virtualization,
            started: false,
            pending_result: HYPERCALL_SUCCESS,
            yield_count: 0,
            preemption_count: 0,
            ready: false,
            waiting: WaitState::Running,
            resume_kind: ResumeKind::Hypercall,
            event_irq_enabled: false,
            interrupts: if prepared.image_format == ManifestImageFormat::LinuxPvh {
                VirtualLocalApic::new_x2apic()
            } else {
                VirtualLocalApic::new()
            },
            restart_policy: prepared.restart_policy,
            max_restarts: prepared.max_restarts,
            restart_count: 0,
            crash_info: None,
            staging,
            #[cfg(feature = "ea-protected")]
            change,
            images: prepared.images,
            image_format: prepared.image_format,
            command_line: prepared.command_line,
            entropy_root: prepared.entropy_root,
            #[cfg(not(feature = "ea-protected"))]
            firmware,
            boot_log: mboot::boot_log::BootLog::new(),
        });
    }

    #[cfg(feature = "ea-protected")]
    if let Some(pixels) = &surface {
        if let Err(error) = pixels.region.prepare(&mut runtime_domains) {
            halt_with_error("Display inspection window", error);
        }
    }
    #[cfg(feature = "ea-protected")]
    for channel in inputs.iter().flatten() {
        if let Err(error) = channel.region.prepare(&mut runtime_domains) {
            halt_with_error("Input inspection window", error);
        }
    }
    #[cfg(feature = "ea-protected")]
    let mut input_offered = false;
    #[cfg(feature = "ea-protected")]
    let mut plan_buffer = [[0u8; 24]; 2];
    #[cfg(feature = "ea-protected")]
    let plans = {
        let regions = surface.iter().map(|s| &s.region).chain(inputs.iter().flatten().map(|c| &c.region));
        for (plan, region) in plan_buffer.iter_mut().zip(regions) {
            *plan = region.plan(&runtime_domains);
        }
        &plan_buffer[..windows.len()]
    };
    #[cfg(feature = "ea-protected")]
    let mut deadline: Option<isolated::Deadline> = None;
    #[cfg(feature = "ea-protected")]
    let mut lease: Option<mboot::effect::lease::Lease> = None;
    #[cfg(feature = "ea-protected")]
    let mut review_time = ea_lease::ReviewTime::default();
    #[cfg(feature = "ea-protected")]
    let mut renewals = ea_lease::Renewals::default();
    #[cfg(feature = "ea-window-idle-test")]
    let mut deferred = [false; mboot::manifest::MAX_DOMAIN_COUNT];
    #[cfg(feature = "ea-window-idle-test")]
    let mut idle_wakes = 0u64;
    #[cfg(feature = "ea-protected")]
    let review_period = ipm_index.filter(|_| window.is_some()).map(|index| {
        // 全ゲストの初回入場前。IPM の所有 CPU の割り込み周期だけを調整する。
        unsafe { runtime_domains[index].virtualization.review_period(device_ticks_per_ms) }
            .unwrap_or_else(|error| halt_with_error("IPM review timer", error))
    });
    #[cfg(feature = "ea-protected")]
    let mut driver_exits: [DriverExits; mboot::manifest::MAX_DOMAIN_COUNT] =
        core::array::from_fn(|_| DriverExits::default());
    #[cfg(feature = "ea-protected")]
    let mut pending_quarantine: Option<isolated::PendingQuarantine> = None;
    #[cfg(feature = "ea-protected")]
    let mut data_failure: Option<&str> = None;
    let mut event_channels = EventChannelTable::new();
    #[cfg(feature = "ea-protected")]
    let mut mailboxes = DomainMailboxes {
        control: ea_mailbox::Mailbox::new(),
        block: ea_mailbox::Mailbox::new(),
    };
    #[cfg(feature = "ea-protected")]
    let mut block_access = block_adapter.then_some(mboot::effect::BlockAccess::Pending);
    #[cfg(feature = "ea-protected")]
    let adapter_index = runtime_domains.iter().position(|item| item.domain.role() == DomainRole::Hardware);
    #[cfg(feature = "ea-protected")]
    let control_epoch = ea_publication::Publication::boot_epoch(&runtime_domains[0].entropy_root);
    #[cfg(feature = "ea-protected")]
    let mut data = data_disk.then(|| {
        let system = runtime_domains.iter().position(|vm| vm.domain.id().get() == 1).unwrap();
        let monitor = ipm_index.unwrap();
        ea_data::Volume::new(system, adapter_index.unwrap(), monitor, control_epoch, data_metadata)
    });
    #[cfg(feature = "ea-protected")]
    let mut ea_publication = ea_publication::Publication::new(
        &runtime_domains[0].entropy_root,
        manifest.recovery_channel().unwrap_or(false),
        manifest.mapping_limit(),
        manifest.memory_transfer(),
        manifest.memory_allocate(),
    );
    #[cfg(feature = "ea-protected")]
    if manifest.memory_allocate() {
        let Some(index) = ipm_index else { halt_with_error("IPM domain missing", mboot::Error::InvalidState) };
        let Some(backing) = mapping_backing(&runtime_domains, index) else { halt_with_error("IPM allocation window", mboot::Error::InvalidState) };
        ea_publication.reserve_window(backing);
    }
    let mut grants = GrantTable::new();
    for index in 0..manifest.event_channel_count() {
        let channel = match manifest.event_channel(index) {
            Ok(channel) => channel,
            Err(error) => halt_with_error("Event Channel manifest", error),
        };
        if event_channels
            .connect(
                DomainId::new(channel.domain_a),
                channel.port_a,
                DomainId::new(channel.domain_b),
                channel.port_b,
            )
            .is_err()
        {
            halt_with_error("Event Channel manifest", mboot::Error::InvalidManifest)
        }
        log!(
            "Event Channel connected: {}:{} <-> {}:{}",
            channel.domain_a,
            channel.port_a,
            channel.domain_b,
            channel.port_b
        );
    }

    #[cfg(feature = "ea-protected")]
    if ipm_index.is_some() {
        let connected = |id, port| event_channels.peer(id, port) == Some((DomainId::new(4), port));
        let system = DomainId::new(1);
        let ports = ea_mailbox::SystemPorts {
            memory: connected(system, ea_mailbox::MEMORY_PORT),
            operations: connected(system, ea_mailbox::OPERATIONS_PORT),
            process: connected(system, ea_mailbox::PROCESS_PORT),
            separate_share: manifest.separate_application_channels(),
        };
        #[cfg(any(feature = "ea-system-query-test", feature = "ea-system-effect-test"))]
        serial::print(format_args!("[mBoot] System test epoch {}\n", control_epoch));

        let app = ea_mailbox::APPLICATION;
        let clients = [
            (system, DomainRole::System, ports.memory || ports.operations || ports.process),
            (app.domain, DomainRole::Application, connected(app.domain, app.port)),
        ];
        for (id, role, active) in clients {
            if !active {
                continue;
            }
            let Some(vm) = runtime_domains.iter().find(|vm| vm.domain.id() == id && vm.domain.role() == role) else {
                halt_with_error("Mailbox domain missing", mboot::Error::InvalidState);
            };
            let memory = vm.domain.nested_pages();
            let Some(page) = memory.guest_host_address(ea_mailbox::PAGE, ea_mailbox::PREFIX as u64) else {
                halt_with_error("Mailbox page unavailable", mboot::Error::InvalidState);
            };
            let session = match role {
                DomainRole::System => mailboxes.control.bind_system(ports, control_epoch),
                DomainRole::Application => mailboxes.control.bind_application(control_epoch),
                _ => halt_with_error("Invalid mailbox role", mboot::Error::InvalidState),
            };
            let Some(session) = session else {
                halt_with_error("Mailbox session unavailable", mboot::Error::InvalidState);
            };
            // 各 VM の初回実行前に、実行領域と重ならない専用通信ページへ書き込む。
            unsafe { (page as *mut [u8; ea_mailbox::PREFIX]).write(session) };
        }
    }
    #[cfg(feature = "ea-protected")]
    if block_adapter && !mboot::effect::BlockAccess::channels_connected(&event_channels) {
        halt_with_error("Protected block channels", mboot::Error::InvalidManifest)
    }

    #[cfg(feature = "ea-protected")]
    if !BOOT_CODE_RULE.is_empty() && !runtime_domains.iter().any(|item| item.change.is_some()) {
        halt_with_error("unbound code rule", mboot::Error::InvalidState);
    }

    #[cfg(feature = "ea-protected")]
    let invalidation = mapping_invalidation(&runtime_domains);
    #[cfg(feature = "ea-protected")]
    let system_change = runtime_domains.iter().any(|item| {
        item.domain.role() == DomainRole::System && item.change.is_some()
    });
    #[cfg(not(feature = "ea-protected"))]
    let system_change = false;
    #[cfg(feature = "ea-protected")]
    // Admission must not invoke the firmware allocator after ExitBootServices.
    let mut exec = ea_exec::Admission::new(
        &runtime_domains, system_change, system_channel, process, private_application, &direct_indices,
        inputs.iter().flatten().count(), data_disk,
        block_adapter && system_disk.is_some(), exec_pages.leak(), control_epoch,
    )
        .unwrap_or_else(|error| halt_with_error("System executable list", error));
    #[cfg(feature = "ea-protected")]
    let mut linux_exec = ea_linux_exec::Admission::new(
        &runtime_domains, linux_exec_pages, linux_exec_sorted, linux_private, control_epoch,
    )
    .unwrap_or_else(|error| halt_with_error("Linux executable list", error));
    #[cfg(feature = "ea-protected")]
    let mut application = if process {
        Some(ea_process::Template::reserve(&runtime_domains, control_epoch, manifest)
            .unwrap_or_else(|| halt_with_error("Application template", mboot::Error::InvalidImage)))
    } else {
        None
    };
    let mut scheduler = CooperativeScheduler::new();
    #[cfg(feature = "ea-protected")]
    let mut code_turn = ea_code::Turn::default();
    let mut owners = [None; mboot::manifest::MAX_DOMAIN_COUNT];
    for (slot, runtime) in owners.iter_mut().zip(&runtime_domains) {
        *slot = runtime.virtualization.owner();
    }
    #[cfg(feature = "ea-protected")]
    let mut private = private_application.then(|| {
        for vm in &runtime_domains {
            // SAFETY: no Domain has entered, all RAM and page tables are exclusively owned.
            let memory = vm.domain.nested_pages();
            let clock = (vm.domain.role() == DomainRole::Ipm && vm.clock.is_some()).then_some(clock_page);
            unsafe { memory.verify_ram_ownership(clock) }
                .unwrap_or_else(|error| halt_with_error("Private Application ownership", error));
        }
        serial::print(format_args!("[mBoot] Private Application RAM ownership verified\n"));
        if ea_clock::boundary().is_none() {
            halt_with_error("Private Application clock unavailable", mboot::Error::InvalidState);
        }
        if !exec.supports_applications() {
            halt_with_error("Private Application executable catalog", mboot::Error::InvalidImage);
        }
        ea_private::Connection::new(&runtime_domains, control_epoch.get(), flush_pages)
            .unwrap_or_else(|| halt_with_error("Private Application", mboot::Error::InvalidState))
    });
    let mut completed = None;
    let frequency = timer::tsc_frequency_hz();
    // CPUID に周波数がない場合も、機器用に較正した1 ms の残り時間だけを使う。
    let slice_ticks = frequency.map_or(device_ticks_per_ms, |hz| hz / 1_000);
    let guest_tsc_khz = cpuid::guest_tsc_khz(frequency, device_ticks_per_ms);
    if direct_pci && window.is_none() {
        serial::print(format_args!("[mBoot] isolated NVMe TSC kHz={}\n", guest_tsc_khz));
    }

    #[cfg(feature = "ea-protected")]
    let mut inspect_at = 0;
    #[cfg(feature = "ea-protected")]
    let mut data_fault = false;
    #[cfg(feature = "ea-protected")]
    let mut data_changed = false;
    #[cfg(feature = "ea-protected")]
    let mut activation_failed = false;
    // VM の実行を止めた境界でのみ呼ぶ。ゲストの申告から検査先を選ばない。
    #[cfg(feature = "ea-protected")]
    let data_slot_matches = || unsafe {
        quarantine.isolated_slot_unchanged(mboot::effect::data::REQUESTER)
    };
    loop {
        #[cfg(feature = "ea-protected")]
        let monitor_running = ipm_index.is_some_and(|ipm| {
            runtime_domains[ipm].domain.state() == DomainState::Running
        });
        #[cfg(feature = "ea-protected")]
        if let Some(link) = &mut private {
            link.poll(&mut runtime_domains, &mut runnable, monitor_running);
        }
        #[cfg(feature = "ea-protected")]
        if let (Some(template), Some(ipm)) = (&mut application, ipm_index) {
            template.observe_exit(&mut runtime_domains, &mut runnable, ipm, &mut mailboxes);
        }
        #[cfg(feature = "ea-protected")]
        let window_time = if lease.is_some() || deadline.is_some() { timer::now() } else { 0 };
        #[cfg(feature = "ea-protected")]
        let expired = isolated::access_expired(&assignments, lease.as_mut(), deadline.as_mut(), window_time);
        #[cfg(feature = "ea-protected")]
        let stop = assignments.iter().zip(&direct_indices).find_map(|(access, &driver)| {
            access.stop_reason(runtime_domains[driver].domain.state(), expired)
                .map(|reason| (reason, access.owner()))
        });
        #[cfg(feature = "ea-protected")]
        let iommu_fault = pending_quarantine.is_none() && (data_fault ||
            device_ticks_per_ms != 0 && dma_remapper.as_ref().is_some_and(|dma| {
                // 毎回は先頭の記録だけを見る。レジスタは最初の実行前と定期検査時に読む。
                let now = if window_time != 0 { window_time } else { timer::now() };
                let inspect = now >= inspect_at;
                if inspect {
                    inspect_at = now.saturating_add(device_ticks_per_ms.saturating_mul(1000));
                    if data.as_ref().is_some_and(|volume| volume.accepted) {
                        data_changed |= !data_slot_matches();
                    }
                }
                unsafe { dma.device_fault(inspect) }
            }));
        #[cfg(feature = "ea-protected")]
        // 撤回後に動作できるのは隔離を記録する IPM だけ。
        let lost_quarantine = activation_failed && pending_quarantine.is_none();
        #[cfg(feature = "ea-protected")]
        let interrupted = lost_quarantine || iommu_fault || (data_disk && (pending_quarantine.is_none() || !monitor_running)
            && (data_failure.is_some() || data_changed || runtime_domains.iter().any(|vm| vm.domain.state() != DomainState::Running)))
            || stop.is_some() || (direct_pci && !monitor_running)
            || block_access.is_some_and(|access| {
                runtime_domains.iter().any(|runtime| {
                    access.interrupted_by(runtime.domain.id().get(), runtime.domain.state())
                })
            });
        #[cfg(feature = "ea-protected")]
        if let Some(template) = &mut application {
            template.stop_invalid_share(&mut runtime_domains, flush_pages, interrupted || !monitor_running);
        }
        #[cfg(feature = "ea-protected")]
        let issue_stop = interrupted.then(timer::now);
        #[cfg(feature = "ea-protected")]
        if interrupted || !monitor_running {
            ea_publication.close();
        }
        #[cfg(feature = "ea-protected")]
        if !monitor_running {
            if let Some(ticket) = mailboxes.control.withdraw_pending() {
                serial::print(format_args!("[mBoot] IPM unavailable; unread disclosure {} withdrawn\n", ticket));
            }
        }
        #[cfg(feature = "ea-protected")]
        if ea_publication.revoke_mappings(&invalidation, |backing, range| {
            revoke_ea_mapping(&mut runtime_domains, backing, range)
        }) {
            if let ea_publication::Invalidation::OnEntry(cpu) = invalidation {
                // IPM と所有 CPU が異なると、応答待ちの対象を次に実行できない。
                if !monitor_running || ipm_index.is_some_and(|ipm| owners[ipm] != cpu) {
                    drain_mapping_flush(&mut ea_publication, &mut runtime_domains, flush_pages);
                }
            }
            if !monitor_running {
                if !ea_publication.stopped() {
                    halt_with_error("EA mapping stop incomplete", mboot::Error::InvalidState);
                }
                serial::print(format_args!("[mBoot] IPM unavailable; gate closed and mapping revoked\n"));
            }
        }
        #[cfg(feature = "ea-protected")]
        if interrupted {
            // DMA を止めたら、機器のリセットやログ出力より先に両端の共有を外す。
            let regions = [
                inputs[0].take().map(|c| c.region),
                surface.take().map(|s| s.region).or_else(|| inputs[1].take().map(|c| c.region)),
            ];
            let (cutoff, revoked) = pci_shutdown.stop_with(
                issue_stop.unwrap_or_else(timer::now),
                &mut runtime_domains,
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
                |domains| ea_shared::revoke(regions, domains, flush_pages)
                    .unwrap_or_else(|error| halt_with_error("shared mapping revocation", error)),
            );

            let detached = cutoff.map(|sample| sample.detached);
            if let Some(sample) = cutoff {
                ea_lease::report_cutoff(device_ticks_per_ms, sample, revoked);
            }

            // 通信相手の診断は共有解除後、後続の後片付けで状態が変わる前に出力する。
            #[cfg(feature = "ea-pci-start-test")]
            if pci::SIMULATED_BUS_MASTER.load(core::sync::atomic::Ordering::Acquire) {
                serial::print(format_args!("[mBoot] simulated Data bus master before DMA start\n"));
            }
            if iommu_fault {
                serial::print(format_args!("[mBoot] AMD-Vi event or monitoring failure; devices stopped\n"));
            }
            if data_changed {
                serial::print(format_args!("[mBoot] Data PCI slot changed or unreadable; devices stopped\n"));
            }
            if let Some(reason) = data_failure {
                serial::print(format_args!("[mBoot] {}\n", reason));
            }
            for peer in runtime_domains.iter().filter(|vm| vm.domain.state() != DomainState::Running) {
                serial::print(format_args!("[mBoot] protected peer {} {:?}\n", peer.domain.id().get(), peer.domain.state()));
            }

            for adapter in adapter_index.into_iter().chain(direct_indices.iter().copied()) {
                if runtime_domains[adapter].domain.state() != DomainState::Running {
                    continue;
                }
                cleanup_domain_resources(
                    adapter,
                    &mut runtime_domains,
                    &mut runnable,
                    &mut grants,
                    &mut event_channels,
                    #[cfg(feature = "ea-protected")]
                    &mut mailboxes,
                    &mut devices,
                    &mut pci_assignments,
                    &mut dma_remapper,
                    &mut pci_shutdown,
                );
            }
            runnable.fill(false);
            // System や Data の停止でも、予約済みの全機器を IPM に記録させる。
            let quarantine = match stop {
                _ if lost_quarantine => Some(("protected", isolated::StopReason::ActivationFailed)),
                _ if iommu_fault && (data.as_ref().is_some_and(|volume| volume.accepted)
                    || assignments.iter().any(|a| a.phase() == Phase::Active)) => {
                    Some(("protected", isolated::StopReason::IommuFault))
                }
                _ if data_changed && data.as_ref().is_some_and(|volume| volume.accepted) => {
                    Some(("protected", isolated::StopReason::DataDeviceChanged))
                }
                Some((reason, _)) if window.is_none() => Some(("isolated NVMe", reason)),
                Some((reason, owner)) if display_device.is_some_and(|d| d.domain_id == owner) => Some(("display", reason)),
                Some((reason, _)) => Some(("input", reason)),
                None if data.as_ref().is_some_and(|volume| volume.accepted) => {
                    Some(("protected", isolated::StopReason::PeerStopped))
                }
                None => None,
            };
            if let Some((device, reason)) = quarantine.filter(|_| monitor_running) {
                serial::print(format_args!("[mBoot] {} {}; DMA revoked\n", device, reason.label()));
                // 解除済みの時点からリセットと後処理の時間も隔離確認の待ち時間に含める。
                let mut wait = isolated::PendingQuarantine::new(reason, revoked, device_ticks_per_ms)
                    .unwrap_or_else(|| halt_with_error("Quarantine clock unavailable", mboot::Error::InvalidState));
                record_stop_causes(&mut wait, &assignments, &direct_indices, &runtime_domains,
                                   expired, data_changed, iommu_fault);
                pending_quarantine = Some(wait);
                // 解除処理中に期限を越えても、停止を決めた時点の原因を記録する。
                if let Some(limit) = lease.take() {
                    ea_lease::report_stop(limit, detached, revoked);
                    if let Some(period) = review_period {
                        review_time.report(period);
                    }
                }
                deadline = None;
                for &driver in &direct_indices {
                    driver_exits[driver].report(runtime_domains[driver].domain.id().get(), window_time);
                }
                if let Some(volume) = data.as_mut() {
                    volume.quarantine();
                }
                // 解除前に保留した退出は処理せず、隔離を記録する IPM だけを実行する。
                completed = None;
                for access in &mut assignments {
                    if access.phase() != Phase::Retired && !access.advance(Phase::Retired) {
                        halt_with_error("Unexpected device state", mboot::Error::InvalidState);
                    }
                }
                // 実行照合の応答を機器の通番で上書きしない。DMA は既に停止済み。
                if let Some(ipm) = ipm_index.filter(|_| exec.revoke()) {
                    runnable[ipm] = true;
                } else {
                    notify_revocation(&assignments, ipm_index, &mut runtime_domains, &mut runnable);
                }
                continue;
            }
            halt_with_error("Protected device peer unavailable", mboot::Error::InvalidState)
        }
        if let Some(ipm) = ipm_index {
            let monitor = &runtime_domains[ipm];
            if monitor.domain.state() != DomainState::Running {
                if !monitor.ready || runtime_domains.iter().any(|item| {
                    item.domain.state() == DomainState::Running
                }) {
                    halt_with_error("IPM unavailable; protected dispatch stopped", mboot::Error::InvalidState);
                }
                break;
            }
        }
        // 遮断が必要な場合は画面更新を待たず、先に機器と共有を停止する。
        display::loading_tick();
        let pending_devices = pci::take_pending_device_interrupts();
        #[cfg(feature = "ea-protected")]
        if let Some(limit) = lease.as_mut().filter(|_| pending_devices != 0) {
            // 両 CPU の退出後に確認する。割り込みの配送より先にグループ全体を遮断する。
            if !unsafe { pci_assignments.pending_windows_intact(pending_devices, &quarantine) } {
                limit.reject_device(timer::now());
                continue;
            }
        }
        for (domain_id, vector) in pci_assignments.route_pending(pending_devices) {
            let Some(target) = runtime_domains
                .iter()
                .position(|runtime| runtime.domain.id().get() == domain_id)
            else {
                halt_with_error("PCI IRQ routing", mboot::Error::InvalidState)
            };
            if runtime_domains[target].interrupts.raise(vector).is_err() {
                halt_with_error("PCI IRQ routing", mboot::Error::InvalidState)
            }
            if runtime_domains[target].waiting.wake_for_interrupt() {
                runnable[target] = true;
            }
        }
        // 照合中は IPM だけを実行し、ほかの処理による制御ページの上書きを防ぐ。
        #[cfg(feature = "ea-protected")]
        let review = if let (Some(limit), Some(ipm)) = (lease.as_mut(), ipm_index) {
            let available = completed.is_none() && !runnable[ipm];
            if let Some(ticket) = available.then(|| limit.begin(window_time)).flatten() {
                renewals.begin(timer::now());
                let sent = ea_lease::request(
                    &runtime_domains, ipm, surface.as_ref(), &inputs, dma_remapper.as_ref(),
                    &pci_assignments, &quarantine,
                    &assignments, &windows, &measured, ticket, limit.boot_epoch(),
                );
                if sent.is_none() {
                    limit.reject_device(timer::now());
                    continue;
                }
                review_time = ea_lease::ReviewTime::default();
                runtime_domains[ipm].pending_result = ea_lease::REVIEW;
                runnable[ipm] = true;
            }
            limit.checking().then_some(ipm)
        } else {
            None
        };
        #[cfg(not(feature = "ea-protected"))]
        let review: Option<usize> = None;
        // PCI と共有ページの照合中に期限に達した場合は、VM に戻る前に停止する。
        let dispatch_time = timer::now();
        #[cfg(feature = "ea-protected")]
        if isolated::access_expired(&assignments, lease.as_mut(), deadline.as_mut(), dispatch_time) {
            continue;
        }
        #[cfg(feature = "ea-protected")]
        check_quarantine_deadline(&mut pending_quarantine, dispatch_time);
        // 表示・入力の起動中は System と Linux が同じ IPM の制御ページを使う。
        // 審査の応答まで申請元を再入場させず、期限の確認は毎回行う。
        #[cfg(feature = "ea-protected")]
        let exclusive = review.or_else(|| ipm_index.filter(|&ipm| {
            window.is_some() && runnable[ipm] && runtime_domains[ipm].ready
                && pending_quarantine.is_none()
        }));
        #[cfg(not(feature = "ea-protected"))]
        let exclusive = review;
        let queued = completed.take();
        let Some(index) = queued.as_ref().map(|(index, _)| *index).or(exclusive)
            .or_else(|| scheduler.next_in_slice(&runnable, dispatch_time, slice_ticks)) else {
            #[cfg(feature = "ea-protected")]
            if pending_quarantine.is_some() {
                halt_with_error("IPM quarantine unconfirmed", mboot::Error::InvalidState);
            }

            #[cfg(feature = "ea-protected")]
            let wake_at = isolated::idle_wakeup(
                &assignments, lease.as_ref(), deadline, dispatch_time,
                data.as_ref().filter(|volume| volume.accepted).map(|_| inspect_at),
            );
            #[cfg(not(feature = "ea-protected"))]
            let wake_at = None;
            if wake_at.is_none() && !pci_assignments.has_active() {
                #[cfg(feature = "ea-protected")]
                if let Some(link) = &mut private {
                    link.abort();
                    link.poll(&mut runtime_domains, &mut runnable, monitor_running);
                    if runnable.iter().any(|active| *active) {
                        continue;
                    }
                }
                break;
            }
            if wake_at.is_some_and(|at| !timer::prepare_idle(dispatch_time, at)) {
                continue;
            }

            // mBoot の割り込み表とタイマーは初期化済み。待機中だけ割り込みを許可する。
            unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)) };
            #[cfg(feature = "ea-window-idle-test")]
            if !pci_assignments.has_active() && wake_at.is_some() {
                idle_wakes += 1;
            }
            continue;
        };
        // No management operation runs until both CPUs have returned. Always
        // consume the second exit before selecting another pair, even if the
        // first exit changes a peer's runnable state.
        let vm_exit = if let Some((_, exit)) = queued {
            exit
        } else {
            #[cfg(feature = "ea-protected")]
            if let Some((backing, ranges)) = ea_publication.active_window() {
                let tables = ipm_index.and_then(|ipm| mapping_tables(&runtime_domains, ipm));
                let Some((source, target)) = tables else {
                    halt_with_error("EA mapping domains changed", mboot::Error::InvalidState);
                };
                // 並列実行でも両 CPU の退出処理が終わり、次の入場までテーブルは不変。
                if let Err(error) = unsafe { backing.verify_live(source, target, ranges) } {
                    halt_with_error("EA live mapping mismatch", error);
                }
            }
            let entry = prepare_entry(
                &mut runtime_domains[index],
                #[cfg(feature = "ea-protected")]
                &ea_publication,
            );
            let peer = mboot::scheduler::parallel_peer(&runnable, &owners[..runnable.len()], index)
                .filter(|_| exclusive.is_none() && !private_application)
                // IPM の停止確認時に、アプリの未処理の退出を残さない。
                .filter(|&peer| !process || !(ipm_index == Some(index) || ipm_index == Some(peer))
                    || (runtime_domains[index].domain.role() != DomainRole::Application
                        && runtime_domains[peer].domain.role() != DomainRole::Application))
                .map(|peer| {
                    let other = prepare_entry(
                        &mut runtime_domains[peer],
                        #[cfg(feature = "ea-protected")]
                        &ea_publication,
                    );
                    (peer, other)
                });

            // 共有の照合や入場準備で期限を越えた場合は、どちらの CPU も起動しない。
            #[cfg(feature = "ea-protected")]
            if (lease.is_some() || deadline.is_some())
                && isolated::access_expired(&assignments, lease.as_mut(), deadline.as_mut(), timer::now())
            {
                continue;
            }

            if let Some((peer, other_entry)) = peer {
                let (runtime, other) = if index < peer {
                    let (left, right) = runtime_domains.split_at_mut(peer);
                    (&mut left[index], &mut right[0])
                } else {
                    let (left, right) = runtime_domains.split_at_mut(index);
                    (&mut right[0], &mut left[peer])
                };
                // SAFETY: Both vCPUs are stopped and exclusively borrowed. Their
                // mappings, device assignments and shared tables stay unchanged
                // until enter_pair has joined both physical CPUs.
                let (first, second) = match unsafe {
                    runtime.virtualization.enter_pair(entry, &mut other.virtualization, other_entry)
                } {
                    Ok(exits) => exits,
                    Err(error) => halt_with_error("parallel vCPU dispatch", error),
                };
                completed = Some((peer, second));
                first
            } else {
                // SAFETY: The selected vCPU is stopped and owns its guest state.
                unsafe { runtime_domains[index].virtualization.enter(entry) }
            }
        };
        #[cfg(feature = "ea-protected")]
        if review == Some(index) {
            review_time.record(dispatch_time, timer::now());
        }
        #[cfg(feature = "ea-protected")]
        if let Ok(smp::GuestExit { flush_ticket: Some(ticket), .. }) = &vm_exit {
            confirm_mapping_flush(&mut ea_publication, &runtime_domains, index, *ticket);
        }
        // 解除後に IPM が応答しなくても再割り当てしない。期限後の応答は完了と扱わない。
        #[cfg(feature = "ea-protected")]
        if pending_quarantine.is_some() {
            check_quarantine_deadline(&mut pending_quarantine, timer::now());
        }
        #[cfg(feature = "ea-protected")]
        let linux_code_ready = if ipm_index == Some(index)
            && matches!(&vm_exit, Ok(exit) if exit.exit.hypercall_number == HypercallNumber::Ready as u64)
        {
            runtime_domains.iter().all(|item| {
                let memory = item.domain.nested_pages();
                memory.linux_code_pages() == 0
                    || unsafe { memory.verify_published_linux_code() }.is_ok()
            })
        } else {
            true
        };
        let runtime = &mut runtime_domains[index];
        #[cfg(feature = "ea-protected")]
        if let Some(link) = private.as_mut().filter(|link| link.is_guest(index)) {
            // Do not forward private fault addresses or register state to crash reporting.
            if !matches!(&vm_exit, Ok(exit) if matches!(exit.exit.reason,
                VmExitReason::Hypercall | VmExitReason::Preempted | VmExitReason::Cpuid)) {
                link.abort();
                continue;
            }
        }
        let smp::GuestExit { exit: vm_exit, kernel_hypercall, .. } = match vm_exit {
            Ok(exit) => exit,
            Err(mboot::Error::UnexpectedVmExit(raw_reason)) => {
                let instruction_pointer = unsafe {
                    runtime_domains[index]
                        .virtualization
                        .guest_instruction_pointer()
                }
                .unwrap_or(0);
                let (cr0, cr3) = unsafe {
                    runtime_domains[index]
                        .virtualization
                        .guest_paging_state()
                }
                .unwrap_or((0, 0));
                let paging_state = (cr0 << 32) | (cr3 & u64::from(u32::MAX));
                isolate_crashed_domain(
                    index,
                    &mut runtime_domains,
                    &mut runnable,
                    &mut grants,
                    &mut event_channels,
                    #[cfg(feature = "ea-protected")]
                    &mut mailboxes,
                    &mut devices,
                    &mut pci_assignments,
                    &mut dma_remapper,
                    &mut pci_shutdown,
                    manifest,
                    raw_reason,
                    instruction_pointer,
                    paging_state,
                );
                continue;
            }
            Err(error) => halt_with_error("vCPU entry", error),
        };
        #[cfg(feature = "ea-protected")]
        exec.observe(index, runtime, vm_exit.reason);
        let slot = driver_slots[index];
        #[cfg(feature = "ea-protected")]
        if window.is_none() && slot.and_then(|i| assignments.get(i)).is_some_and(|access| access.phase() == Phase::Active) {
            driver_exits[index].record(vm_exit.reason, vm_exit.hypercall_number, vm_exit.msr);
        }

        if matches!(
            vm_exit.reason,
            VmExitReason::InterruptWindow
                | VmExitReason::MsrRead
                | VmExitReason::MsrWrite
                | VmExitReason::Cpuid
                | VmExitReason::ControlRegisterWrite
        ) {
            scheduler.resume_after_emulation(index);
        }
        if vm_exit.reason == VmExitReason::Preempted {
            // VMX acknowledges the interrupt during VM exit and reports its
            // vector here. SVM dispatches the pending interrupt through the
            // host IDT before returning from its backend.
            if vm_exit.fault_info & (1 << 31) != 0 {
                pci::acknowledge_vmexit_interrupt(vm_exit.fault_info as u8);
            }
            runtime.preemption_count += 1;
            if runtime.preemption_count <= 3 {
                log!(
                    "Domain {} preempted: count={}",
                    runtime.domain.id().get(),
                    runtime.preemption_count
                );
            }
            runtime.resume_kind = ResumeKind::WithoutAdvance;
            continue;
        }
        if matches!(vm_exit.reason, VmExitReason::InterruptWindow | VmExitReason::PortIo) {
            runtime.resume_kind = ResumeKind::WithoutAdvance;
            continue;
        }
        if vm_exit.reason == VmExitReason::Halt {
            runtime.resume_kind = ResumeKind::Halted;
            continue;
        }
        if vm_exit.reason == VmExitReason::MsrRead {
            if runtime.interrupts.update_timer(timer::now()).is_err() {
                halt_with_error("Virtual APIC timer", mboot::Error::InvalidState)
            }
            let value = runtime
                .interrupts
                .read_msr(vm_exit.msr)
                .ok()
                .or_else(|| unsafe {
                    runtime
                        .virtualization
                        .read_guest_msr(vm_exit.msr)
                        .ok()
                });
            runtime.resume_kind =
                value.map_or(ResumeKind::GeneralProtection, ResumeKind::MsrRead);
            continue;
        }
        if vm_exit.reason == VmExitReason::MsrWrite {
            if runtime.interrupts.update_timer(timer::now()).is_err() {
                halt_with_error("Virtual APIC timer", mboot::Error::InvalidState)
            }
            let written = runtime
                .interrupts
                .write_msr(vm_exit.msr, vm_exit.msr_value)
                .is_ok()
                || unsafe {
                    runtime
                        .virtualization
                        .write_guest_msr(vm_exit.msr, vm_exit.msr_value)
                        .is_ok()
                };
            runtime.resume_kind = if written {
                ResumeKind::MsrWrite
            } else {
                ResumeKind::GeneralProtection
            };
            continue;
        }
        if vm_exit.reason == VmExitReason::Cpuid {
            let result = cpuid::query(
                vm_exit.cpuid_leaf,
                vm_exit.cpuid_subleaf,
                0,
                1,
                guest_tsc_khz,
                match runtime.domain.backend() {
                    BackendKind::IntelVmx => HYPERVISOR_BACKEND_INTEL_VMX,
                    BackendKind::AmdSvm => HYPERVISOR_BACKEND_AMD_SVM,
                },
                grant_window_start(runtime.domain.nested_pages()),
                grant_window_size(runtime.domain.nested_pages()),
            );
            #[cfg(feature = "ea-protected")]
            let result = if vm_exit.cpuid_leaf == 1 && private.as_ref().is_some_and(|link| link.is_guest(index)) {
                // Expose RDRAND only when supported, and only to this measured guest.
                let mut guest = result;
                guest.ecx |= core::arch::x86_64::__cpuid(1).ecx & (1 << 30);
                guest
            } else {
                result
            };
            runtime.resume_kind = ResumeKind::Cpuid(result);
            continue;
        }
        if vm_exit.reason == VmExitReason::ControlRegisterWrite {
            runtime.resume_kind = ResumeKind::ControlRegisterWrite {
                register: (vm_exit.fault_info & 0xf) as u8,
                value: vm_exit.fault_address,
            };
            continue;
        }
        if vm_exit.reason == VmExitReason::NestedPageFault {
            let rip = unsafe { runtime_domains[index].virtualization.guest_instruction_pointer() }
                .unwrap_or(0);
            serial::print(format_args!(
                "[mBoot] NPF Domain {} rip={:#x} gpa={:#x} info={:#x}\n",
                runtime_domains[index].domain.id().get(), rip,
                vm_exit.fault_address, vm_exit.fault_info,
            ));
            isolate_crashed_domain(
                index,
                &mut runtime_domains,
                &mut runnable,
                &mut grants,
                &mut event_channels,
                #[cfg(feature = "ea-protected")]
                &mut mailboxes,
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
                &mut pci_shutdown,
                manifest,
                vm_exit.raw_reason,
                vm_exit.fault_address,
                vm_exit.fault_info,
            );
            continue;
        }
        if vm_exit.reason != VmExitReason::Hypercall {
            let instruction_pointer = unsafe {
                runtime_domains[index]
                    .virtualization
                    .guest_instruction_pointer()
            }
            .unwrap_or(0);
            isolate_crashed_domain(
                index,
                &mut runtime_domains,
                &mut runnable,
                &mut grants,
                &mut event_channels,
                #[cfg(feature = "ea-protected")]
                &mut mailboxes,
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
                &mut pci_shutdown,
                manifest,
                vm_exit.raw_reason,
                instruction_pointer,
                0,
            );
            continue;
        }
        runtime.resume_kind = ResumeKind::Hypercall;
        // アプリの申請は署名設定で有効な IPM 専用ポートに限る。
        #[cfg(feature = "ea-protected")]
        if application.as_ref().is_some_and(|app| app.index() == index)
            && !(runtime.image_format == ManifestImageFormat::LinuxPvh
                && ea_linux_exec::program_call(vm_exit.hypercall_number))
            && !ea_process::guest_call(vm_exit, manifest.application_channel(), manifest.separate_application_channels())
        {
            runtime.pending_result = HYPERCALL_UNSUPPORTED;
            continue;
        }
        // Hypercalls carry Domain authority and are reserved for its kernel.
        // Reject user instructions without stopping the Domain or dispatching
        // any operation. Resume advances only the rejected instruction.
        if !kernel_hypercall {
            runtime.pending_result = HYPERCALL_UNSUPPORTED;
            continue;
        }
        // 実行中に期限を越えた要求は、機器の有効化や書き込みの前に破棄する。
        // IPM 自身の応答は専用の判定処理で確認し、隔離通知との順序を保つ。
        #[cfg(feature = "ea-protected")]
        if ipm_index != Some(index) && (lease.is_some() || deadline.is_some())
            && isolated::access_expired(&assignments, lease.as_mut(), deadline.as_mut(), timer::now())
        {
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if let Some(link) = private.as_mut().filter(|link| link.handles(index, vm_exit.hypercall_number)) {
            link.dispatch(&mut runtime_domains, &mut runnable, index, vm_exit, exec.published_for(index));
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::FirmwareRealtimeSeconds as u64 {
            runtime.pending_result = match realtime {
                Some((seconds, start, hz))
                    if runtime.domain.id().get() == 1 && runtime.domain.role() == DomainRole::System
                        && (vm_exit.arg0 | vm_exit.arg1 | vm_exit.arg2) == 0 =>
                {
                    timer::now().checked_sub(start)
                        .and_then(|elapsed| seconds.checked_add(elapsed / hz))
                        .unwrap_or(HYPERCALL_INVALID_ARGUMENT)
                }
                _ => HYPERCALL_UNSUPPORTED,
            };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_disk::EXCHANGE
            && (LIVE_DATA.is_some() || !ea_data::is_request(vm_exit))
        {
            runtime.pending_result = match &mut system_disk {
                Some(image) if exec.published_for(index) => {
                    image.dispatch(runtime, vm_exit, data_metadata.system_sectors())
                        .unwrap_or(HYPERCALL_INVALID_ARGUMENT)
                }
                Some(_) => HYPERCALL_INVALID_ARGUMENT,
                None => HYPERCALL_UNSUPPORTED,
            };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_lease::DECIDE {
            if ipm_index != Some(index) {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }
            if pending_quarantine.is_some() {
                notify_revocation(&assignments, ipm_index, &mut runtime_domains, &mut runnable);
                continue;
            }
            let Some(limit) = lease.as_mut().filter(|limit| limit.checking()) else {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            };
            runnable[index] = false;
            let (serial, epoch) = (vm_exit.arg0, vm_exit.arg2);
            #[cfg(feature = "ea-window-replay-test")]
            let epoch = ea_lease::replay_epoch(limit, serial, vm_exit.arg1, epoch);
            if vm_exit.arg1 != 1 || !limit.awaiting(epoch, serial) {
                limit.decide(timer::now(), epoch, serial, false);
                continue;
            }

            // IPM の許可後も、mBoot が共有先と機器を再確認するまで延長しない。
            if ea_lease::checked_plans(&runtime_domains, surface.as_ref(), &inputs, &windows).is_none()
                || !ea_lease::devices_match(
                    &runtime_domains, dma_remapper.as_ref(), &pci_assignments, &quarantine, &assignments, &windows,
                )
            {
                limit.reject_device(timer::now());
                continue;
            }
            let decision = timer::now();
            if !limit.decide(decision, epoch, serial, true) {
                continue;
            }
            renewals.accepted(decision, &review_time);
            if serial == 1 {
                serial::print(format_args!("[mBoot] IPM renewed device lease\n"));
                #[cfg(feature = "ea-window-idle-test")]
                {
                    serial::print(format_args!("[mBoot] idle wakes before first review: {}\n", idle_wakes));
                    let count = runnable.len();
                    runnable.copy_from_slice(&deferred[..count]);
                }
            }
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_input::APPROVE {
            let published = surface.as_ref().map_or(input_offered, |pixels| pixels.region.published());
            let Some(channel) = inputs.get_mut(vm_exit.arg2 as usize).and_then(Option::as_mut)
                .filter(|_| published && ipm_index == Some(index)) else {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            };
            if let Err(error) = channel.approve(&mut runtime_domains, &runnable, index, vm_exit) {
                halt_with_error("Input approval", error);
            }
            serial::print(format_args!("[mBoot] IPM approved input: System RO, Driver RW, DMA excluded\n"));
            runtime_domains[index].pending_result = HYPERCALL_SUCCESS;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == 0x4541_0172 && LIVE_DATA.is_some() {
            runtime.pending_result = match live_keyboard.as_mut() {
                Some(controller) if exec.console_for(index) && runtime.ready
                    && vm_exit.arg0 | vm_exit.arg1 | vm_exit.arg2 == 0 => controller.poll(),
                _ => HYPERCALL_UNSUPPORTED,
            };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if (vm_exit.hypercall_number == ea_input::DESCRIBE && inputs[0].is_some())
            || vm_exit.hypercall_number == ea_display::DESCRIBE
            || (vm_exit.hypercall_number == HypercallNumber::FirmwareFramebufferPresent as u64 && surface.is_some())
        {
            let access = slot.and_then(|i| assignments.get(i)).copied();
            if !isolated::shared_endpoint_ready(
                runtime.domain.role(), runtime.domain.id().get(), runtime.restart_count, runtime.ready, access,
            ) {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_input::DESCRIBE {
            let channel = inputs.iter_mut().flatten().find(|channel| channel.accepts(index, vm_exit.arg0));
            runtime.pending_result = channel.and_then(|c| c.describe(index, runtime, vm_exit))
                .unwrap_or(if inputs[0].is_some() { HYPERCALL_INVALID_ARGUMENT } else { HYPERCALL_UNSUPPORTED });
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_display::APPROVE {
            let offered = data.as_ref().is_some_and(|volume| volume.offered);
            let Some(pixels) = surface.as_mut().filter(|_| offered && ipm_index == Some(index)) else {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            };
            if let Err(error) = pixels.approve(&mut runtime_domains, &runnable, index, vm_exit) {
                halt_with_error("Display approval", error);
            }
            serial::print(format_args!("[mBoot] IPM approved display surface: System RW, Driver RO, DMA excluded\n"));
            runtime_domains[index].pending_result = HYPERCALL_SUCCESS;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == HypercallNumber::FirmwareFramebufferPresent as u64 && LIVE_DATA.is_some() {
            runtime.pending_result = match firmware_framebuffer {
                Some(info) if exec.console_for(index) && runtime.ready
                    && display::present_private(info, runtime.domain.nested_pages(), vm_exit) => {
                    scheduler.resume_after_emulation(index);
                    HYPERCALL_SUCCESS
                }
                _ => HYPERCALL_INVALID_ARGUMENT,
            };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == HypercallNumber::FirmwareFramebufferPresent as u64 && surface.is_some() {
            // 画面の分割転送は残りの持ち時間で続ける。持ち時間の延長はしない。
            runtime.pending_result = match surface.as_mut().and_then(|pixels| pixels.present(index, runtime, vm_exit)) {
                Some(result) => {
                    scheduler.resume_after_emulation(index);
                    result
                }
                None => HYPERCALL_INVALID_ARGUMENT,
            };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_display::DESCRIBE {
            runtime.pending_result = match surface.as_mut().and_then(|pixels| pixels.describe(index, runtime, vm_exit)) {
                Some(result) => {
                    scheduler.resume_after_emulation(index);
                    result
                }
                None => HYPERCALL_INVALID_ARGUMENT,
            };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if ea_data::handles(vm_exit.hypercall_number) || ea_data::is_request(vm_exit) {
            // 撤回中は進行中の承認を破棄し、停止済みの Data VM を再開しない。
            if pending_quarantine.is_some() {
                notify_revocation(&assignments, ipm_index, &mut runtime_domains, &mut runnable);
                continue;
            }
            let Some(volume) = data.as_mut() else {
                runtime.pending_result = HYPERCALL_UNSUPPORTED;
                continue;
            };
            #[cfg(feature = "ea-data-slot-test")]
            if let Some(request) = volume.approved_report(index, vm_exit) {
                if direct_indices.len() == 2 && direct_indices.iter().all(|&i| runtime_domains[i].ready) {
                    serial::print(format_args!(
                        "[mBoot] simulated Data PCI read failure before Data delivery serial={} operation={}\n",
                        request.serial, request.operation
                    ));
                    quarantine.simulate_data_read_failure();
                    inspect_at = 0;
                }
            }
            #[cfg(feature = "ea-window-event-test")]
            if let Some(request) = volume.approved_report(index, vm_exit) {
                if direct_indices.len() == 2 && direct_indices.iter().all(|&i| runtime_domains[i].ready)
                    && dma_remapper.as_ref().is_some_and(|dma| dma.simulate_event())
                {
                    serial::print(format_args!(
                        "[mBoot] simulated AMD-Vi event before Data delivery serial={} operation={}\n",
                        request.serial, request.operation
                    ));
                }
            }

            // VM の実行中に届いた異常と期限到達を、発行・報告・System への転送の前に確認する。
            // ゲストの実行中に定期検査の時刻を過ぎた場合は、転送前にスロットも照合する。
            let now = timer::now();
            if now >= inspect_at && !data_slot_matches() {
                data_changed = true;
                continue;
            }
            data_fault = dma_remapper.as_ref().is_none_or(|dma| unsafe { dma.device_fault(false) });
            if data_fault || isolated::access_expired(&assignments, lease.as_mut(), deadline.as_mut(), timer::now()) {
                continue;
            }
            let allowed = exec.published_for(volume.system);
            let outcome = allowed.then(|| volume.dispatch(
                &mut runtime_domains, &mut runnable, index, vm_exit,
            )).flatten();
            data_failure = match outcome {
                Some(ea_data::Outcome::MetadataRejected) => Some("IPM rejected Data metadata"),
                Some(ea_data::Outcome::ContentRejected) => Some("IPM rejected Data file contents"),
                Some(ea_data::Outcome::CompletionDenied) => Some("IPM rejected Data completion"),
                Some(ea_data::Outcome::InvalidReport) => Some("Data report identity mismatch"),
                Some(ea_data::Outcome::InvalidDecision) => Some("Data decision identity mismatch"),
                Some(ea_data::Outcome::TransferFailed) => Some("Data transfer validation failed"),
                _ => None,
            };
            if data_failure.is_some() {
                continue;
            }
            if let Some(ea_data::Outcome::Monitor(number)) = outcome {
                runtime_domains[index].pending_result = number;
                continue;
            }
            let dispatched = outcome.is_some();
            if !dispatched && index != volume.system {
                isolate_crashed_domain(
                    index, &mut runtime_domains, &mut runnable, &mut grants, &mut event_channels,
                    #[cfg(feature = "ea-protected")]
                    &mut mailboxes,
                    &mut devices, &mut pci_assignments, &mut dma_remapper, &mut pci_shutdown, manifest,
                    vm_exit.raw_reason, 0, 0,
                );
            }
            runtime_domains[index].pending_result = if dispatched { 0 } else { HYPERCALL_INVALID_ARGUMENT };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if ea_linux_exec::handles(vm_exit.hypercall_number) {
            let result = linux_exec.as_mut().and_then(|admission| admission.dispatch(
                &mut runtime_domains, &mut runnable, index, ipm_index, flush_pages,
                &pci_assignments, dma_remapper.as_mut(), &assignments,
                pending_quarantine.is_none(), block_access == Some(mboot::effect::BlockAccess::Done), vm_exit,
            ));
            runtime_domains[index].pending_result = result.unwrap_or(HYPERCALL_INVALID_ARGUMENT);
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if ea_exec::handles(vm_exit.hypercall_number) {
            if pending_quarantine.as_ref().is_some_and(|wait| wait.stop_reason.is_some())
                && ipm_index == Some(index) && exec.cancel_at_decision(vm_exit)
            {
                notify_revocation(&assignments, ipm_index, &mut runtime_domains, &mut runnable);
                continue;
            }
            let result = exec.dispatch(
                &mut runtime_domains, &mut runnable, index, ipm_index, flush_pages, &direct_indices, vm_exit,
            );
            runtime_domains[index].pending_result = result.unwrap_or(HYPERCALL_INVALID_ARGUMENT);
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if ea_code::handles(vm_exit.hypercall_number) {
            let result = ea_code::dispatch(
                &mut runtime_domains, &mut runnable, index, ipm_index, &assignments, &pci_assignments, system_channel,
                block_access == Some(mboot::effect::BlockAccess::Closed), &mut code_turn, control_epoch, vm_exit,
            );
            runtime_domains[index].pending_result = result.unwrap_or(HYPERCALL_INVALID_ARGUMENT);
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if ipm_index.is_some() && vm_exit.hypercall_number == ea_stream::BIND {
            let result = ea_stream::bind(&mut runtime_domains, &event_channels, index, vm_exit);
            runtime_domains[index].pending_result = result;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if matches!(vm_exit.hypercall_number, ea_mailbox::WAIT | ea_mailbox::SEND_WAIT) {
            let send = vm_exit.hypercall_number == ea_mailbox::SEND_WAIT;
            let ports = if send { vm_exit.arg2 } else { vm_exit.arg0 };
            let domain = runtime.domain.id();
            let monitor = ipm_index == Some(index) && runtime.ready;
            let client = send
                && matches!(runtime.domain.role(), DomainRole::System | DomainRole::Application)
                && vm_exit.arg0 < 63
                && ports == 1 << vm_exit.arg0;

            // IPM が本文の受け取りを指定した場合だけ待機と受信をまとめる。
            let receive = !send && monitor && vm_exit.arg1 == 1
                && (!block_adapter || runtime.stream != ea_stream::Binding::Unbound);
            if !(monitor || client)
                || ports == 0
                || ports & (1 | (1 << 63)) != 0
                || ((send || receive) && ports >> ea_mailbox::SIZE_SHIFT != 0)
                || (!send && ((!receive && vm_exit.arg1 != 0) || vm_exit.arg2 != 0))
            {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }

            // Queue and park in one serialized exit. Never sleep on a failed send.
            if send {
                let result = handle_ea_mailbox(
                    &mut mailboxes.control, &mut block_access, &mut runtime_domains,
                    &mut runnable, index, &event_channels, vm_exit,
                );
                if result != HYPERCALL_SUCCESS {
                    runtime_domains[index].pending_result = result;
                    continue;
                }
            }
            let runtime = &mut runtime_domains[index];
            // 先行する送信は上で完了させる。保留中の受信本文は次の待機までキューに残す。
            if monitor && private.as_mut().is_some_and(ea_private::Connection::take_retired) {
                runtime.pending_result = mboot::protected::RETIRED;
                continue;
            }
            if monitor && application.as_mut().is_some_and(ea_process::Template::take_exit) {
                runtime.pending_result = ea_process::APPLICATION_EXIT;
                continue;
            }
            let generation = u64::from(runtime.restart_count) + 1;
            let ready = runtime.waiting.wait_for_mailbox(ports, send || receive, |port| {
                mailboxes.control.pending_for(ea_mailbox::Endpoint { domain, port }, generation)
                    || event_channels.peer(domain, port).is_none()
            });

            // 通知先が一つなら通常の RECEIVE と同じ検査で保留中の本文も返す。
            // 複数の通知、切断、ブロック転送は従来どおり受信側が順に処理する。
            let port = ready.trailing_zeros();
            let mut result = ready;
            let stream_notice = matches!(runtime.stream, ea_stream::Binding::Connected(_, p) if p == port);
            if receive && ready.is_power_of_two() && (!block_adapter || stream_notice)
                && mailboxes.control.pending_for(ea_mailbox::Endpoint { domain, port }, generation)
            {
                let delivery = mboot::VmExit {
                    hypercall_number: ea_mailbox::RECEIVE,
                    arg0: u64::from(port),
                    arg1: 0,
                    arg2: 0,
                    ..vm_exit
                };
                let length = handle_ea_mailbox(
                    &mut mailboxes.control, &mut block_access, &mut runtime_domains,
                    &mut runnable, index, &event_channels, delivery,
                );
                if length <= ea_mailbox::LIMIT as u64 {
                    result |= length << ea_mailbox::SIZE_SHIFT;
                }
            }

            runtime_domains[index].pending_result = result;
            runnable[index] = ready != 0;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if ea_mailbox::tracked_call(vm_exit.hypercall_number)
            || matches!(vm_exit.hypercall_number, ea_mailbox::SEND | ea_mailbox::RECEIVE | ea_stream::NOTIFY)
        {
            let tracked = ea_mailbox::tracked_call(vm_exit.hypercall_number);
            // 終了通知を IPM が読む前でも、未公開の本文を新たに引き渡せない。受領票は回収可能。
            if matches!(vm_exit.hypercall_number, ea_mailbox::TRACKED_SEND | ea_mailbox::TIMED_SEND)
                && application.as_ref().is_some_and(ea_process::Template::delivery_closed)
            {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }
            if tracked && (ipm_index != Some(index) || !runtime.ready || runtime.restart_count != 0
                || vm_exit.arg2 != control_epoch.get() || block_access.is_some())
            {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }
            let before = block_access;
            let result = if block_adapter && vm_exit.arg0 == 16 {
                handle_ea_mailbox(
                    &mut mailboxes.block, &mut block_access, &mut runtime_domains,
                    &mut runnable, index, &event_channels, vm_exit,
                )
            } else {
                handle_ea_mailbox(
                    &mut mailboxes.control, &mut block_access, &mut runtime_domains,
                    &mut runnable, index, &event_channels, vm_exit,
                )
            };
            // Stop polling after handing off a message. Only a queued reply
            // can advance the adapter, even when Linux needs several slices.
            if let (Some(adapter), Some(access)) = (adapter_index, block_access) {
                if before != block_access {
                    runnable[adapter] = !access.waiting_for_reply();
                }
            }
            runtime_domains[index].pending_result = result;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::READ_CODE_IMAGE {
            let result = read_code_image(
                &runtime_domains, &module_regions, index, vm_exit.arg0, vm_exit.arg1, vm_exit.arg2,
            );
            runtime_domains[index].pending_result = result.unwrap_or(HYPERCALL_INVALID_ARGUMENT);
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::BOOT_CODE_DECIDE {
            let result = decide_linux_boot_code(
                &runtime_domains, index, vm_exit.arg0, vm_exit.arg1, vm_exit.arg2, control_epoch,
            );
            runtime_domains[index].pending_result = result.unwrap_or(HYPERCALL_INVALID_ARGUMENT);
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == HypercallNumber::Ready as u64
            && ipm_index == Some(index) && !linux_code_ready
        {
            runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::VERIFY_CODE_RULE {
            let result = if ipm_index == Some(index)
                && vm_exit.arg1 == 0 && vm_exit.arg2 == 0
            {
                ea_code::review_rule(&runtime_domains)
                    .and_then(|rule| verify_code_rule(&runtime_domains[index], vm_exit.arg0, rule))
                    .unwrap_or(HYPERCALL_INVALID_ARGUMENT)
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
            runtime_domains[index].pending_result = result;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if matches!(vm_exit.hypercall_number, ea_publication::CHECK_REVOCATION | ea_publication::DEVICE_QUARANTINED) {
            if ipm_index != Some(index) || !runtime.ready || pending_quarantine.is_none() {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }

            check_quarantine_deadline(&mut pending_quarantine, timer::now());
            let Some((group, generation, sequence)) = isolated::quarantine_receipt(
                control_epoch, vm_exit.arg0, vm_exit.arg1, vm_exit.arg2,
            ) else {
                serial::print(format_args!("[mBoot] rejected quarantine receipt before confirmation\n"));
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            };

            let receipt = (group, generation, sequence);
            let wait = pending_quarantine.as_mut().unwrap();
            if vm_exit.hypercall_number == ea_publication::CHECK_REVOCATION {
                let matches = data.as_ref().is_some_and(|v| v.confirms_quarantine(group, generation, sequence));
                runtime.pending_result = if wait.review(&assignments, receipt, matches) {
                    HYPERCALL_SUCCESS
                } else {
                    HYPERCALL_INVALID_ARGUMENT
                };
                continue;
            }
            if !wait.consume_review(receipt) {
                serial::print(format_args!("[mBoot] rejected unreviewed quarantine confirmation\n"));
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }

            let direct_pending = assignments.iter().any(|access| access.phase() == Phase::Retired);
            if direct_pending {
                if !isolated::acknowledge_next(&mut assignments, group, generation, sequence) {
                    runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                    continue;
                }
                // Data と直接割り当ての隔離を、機器が一台でも個別に記録する。
                if data.is_some() || assignments.len() > 1 {
                    serial::print(format_args!("[mBoot] IPM quarantined group {}\n", group));
                }
                // 最初の確認後にだけ異常を加え、残りの機器の確認を引き続き要求する。
                #[cfg(feature = "ea-late-event-test")]
                if assignments.iter().any(|access| access.phase() == Phase::Retired)
                    && dma_remapper.as_ref().is_some_and(|dma| dma.simulate_event())
                {
                    serial::print(format_args!("[mBoot] simulated AMD-Vi event during quarantine\n"));
                }
                if data.is_some() || assignments.iter().any(|access| access.phase() == Phase::Retired) {
                    runtime.pending_result = isolated::SEQUENCE;
                    continue;
                }
            } else if data.as_ref().is_some_and(|v| v.confirms_quarantine(group, generation, sequence)) {
                serial::print(format_args!("[mBoot] IPM quarantined Data volume\n"));
            } else {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }
            check_quarantine_deadline(&mut pending_quarantine, timer::now());
            runnable[index] = false;
            serial::print(format_args!("[mBoot] IPM confirmed device quarantine\n"));
            // 隔離を記録する間に届いた異常は、返却の成功を通知する前に検査する。
            let fault = dma_remapper.as_ref().is_none_or(|dma| unsafe { dma.device_fault(true) });
            let mut wait = pending_quarantine.take().unwrap();
            if let Some(reason) = wait.confirmed_reason(fault) {
                renewals.report(device_ticks_per_ms);
                for cause in wait.additional_reasons() {
                    serial::print(format_args!("[mBoot] additional quarantine cause: {}\n", cause.label()));
                }
                halt_with_error(reason.label(), mboot::Error::InvalidState);
            }
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::DEVICE_INVENTORY {
            runtime.pending_result = if ipm_index != Some(index) || runtime.ready
                || runtime.restart_count != 0
                || (vm_exit.arg0, vm_exit.arg1, vm_exit.arg2) != (0, 0, 0)
            {
                HYPERCALL_INVALID_ARGUMENT
            } else if let Some(volume) = data.as_mut() {
                if !data_slot_matches() {
                    data_changed = true;
                    continue;
                }
                volume.offer(runtime, quarantine.inventory(), &windows, &measured[..windows.len()], plans)
                    .unwrap_or(HYPERCALL_INVALID_ARGUMENT)
            } else if live_input.is_some() {
                let mut buffer = [0u8; 4 * mboot::effect::device_window::MAX_OBSERVATION + 48];
                let record = &mut buffer[..windows.iter().map(|w| 2 * w.span() + 24).sum::<usize>()];
                if input_offered || mboot::effect::device_window::encode_windows(
                    record, &windows, &measured[..windows.len()], plans,
                ) != Some(record.len()) {
                    HYPERCALL_INVALID_ARGUMENT
                } else if let Some(page) = ea_control_page(runtime, record.len() as u64) {
                    // Only IPM receives the signed window, measured resources and one-way plan.
                    unsafe { copy_nonoverlapping(record.as_ptr(), page as *mut u8, record.len()) };
                    input_offered = true;
                    record.len() as u64
                } else {
                    HYPERCALL_INVALID_ARGUMENT
                }
            } else if block_access.is_some() || direct_pci {
                #[cfg(feature = "qemu-nvme-test")]
                let mut frames = [0; isolated::MAX_OFFER_BYTES];
                let mediated;
                let offer = if let Some(access) = block_access.as_mut() {
                    mediated = access.offer(quarantine.inventory());
                    mediated.as_ref().map(|frame| frame.as_slice())
                } else {
                    #[cfg(feature = "qemu-nvme-test")]
                    { isolated::offer_all(&mut assignments, quarantine.inventory(), &mut frames) }
                    #[cfg(not(feature = "qemu-nvme-test"))]
                    { None }
                };
                if let Some(frame) = offer {
                    let Some(page) = ea_control_page(runtime, frame.len() as u64) else {
                        runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                        continue;
                    };
                    // SAFETY: Only the stopped IPM vCPU owns this checked page.
                    unsafe { copy_nonoverlapping(frame.as_ptr(), page as *mut u8, frame.len()) };
                    frame.len() as u64
                } else {
                    HYPERCALL_INVALID_ARGUMENT
                }
            } else {
                0
            };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if ea_process::handles(vm_exit.hypercall_number) {
            let result = application.as_mut().and_then(|template|
                template.handle(&mut runtime_domains, &mut runnable, index, flush_pages, vm_exit));
            if result == Some(0) && ea_process::terminating(vm_exit.hypercall_number) {
                mailboxes.control.disconnect(ea_mailbox::APPLICATION.domain);
            }
            runtime_domains[index].pending_result = result.unwrap_or(HYPERCALL_INVALID_ARGUMENT);
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::TRANSFER_READY {
            let caller = &runtime_domains[index];
            let approved = caller.domain.role() == DomainRole::Ipm && caller.restart_count == 0
                && ea_publication.transfer_ready(ea_owner(caller), vm_exit.arg0);
            runtime_domains[index].pending_result = u64::from(approved);
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::ALLOCATE_WINDOW {
            let caller = &runtime_domains[index];
            let mut result = HYPERCALL_INVALID_ARGUMENT;
            if caller.domain.role() == DomainRole::Ipm && caller.restart_count == 0 {
                result = initialize_reserved_window(&mut ea_publication, &runtime_domains, index, vm_exit);
            }
            runtime_domains[index].pending_result = result;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::CLEAR_MAPPING {
            runtime_domains[index].pending_result = clear_ea_mapping(
                &mut ea_publication, &runtime_domains, index, vm_exit,
            );
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::RELEASE_MAPPING {
            runtime_domains[index].pending_result = release_ea_mapping(
                &mut ea_publication, &mut runtime_domains, index, flush_pages, vm_exit,
            );
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if matches!(
            vm_exit.hypercall_number,
            ea_publication::CONTROL | ea_publication::SEAL | ea_publication::READ_VIEW
                | ea_publication::READ_VIEW_PLAN | ea_publication::MEASURE | ea_publication::LOGICAL_STOP
                | ea_publication::CHECK_LOGICAL_RESUME | ea_publication::SEAL_LOGICAL_RESUME
                | ea_publication::LOGICAL_STATUS | ea_publication::VERIFY_LOGICAL_RESUME
                | ea_publication::LOGICAL_PUBLISH
                | ea_publication::RECOVERY_CHECK | ea_publication::RECOVERY_SEAL
        ) {
            runtime_domains[index].pending_result = handle_ea_publication(
                &mut ea_publication,
                &mut runtime_domains,
                index,
                vm_exit,
            );
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::STATUS_EXCHANGE {
            runtime.pending_result = handle_ea_status_exchange(&mut ea_publication, runtime, vm_exit);
            continue;
        }
        let mut direct = slot.and_then(|i| assignments.get_mut(i));
        let binding = slot.and_then(|i| Some((windows.get(i)?, roles.clone().nth(i)?.0)));
        let direct_owner = runtime.domain.role() == DomainRole::Driver
            && direct.as_ref().is_some_and(|state| state.permits_runtime(runtime.domain.id().get(), runtime.restart_count));
        let pci_owner = runtime.domain.role() == DomainRole::Hardware || direct_owner;
        if ipm_index.is_some() {
            // Protected guests cannot use legacy grants, device operations or
            // management calls to bypass the authenticated control path.
            let call = vm_exit.hypercall_number;
            let adapter_call = pci_owner
                && [
                    HypercallNumber::DeviceQuery,
                    HypercallNumber::DeviceClaim,
                    HypercallNumber::DeviceConfigRead,
                    HypercallNumber::DeviceResourceQuery,
                    HypercallNumber::DeviceActivate,
                    HypercallNumber::DeviceRelease,
                    HypercallNumber::IrqMask,
                    HypercallNumber::IrqEoi,
                ]
                .iter()
                .any(|number| *number as u64 == call);

            if !adapter_call
                && call != HypercallNumber::ConsoleWrite as u64
                && call != HypercallNumber::Yield as u64
                && call != HypercallNumber::Shutdown as u64
                && call != HypercallNumber::Ready as u64
            {
                runtime.pending_result = HYPERCALL_UNSUPPORTED;
                continue;
            }
        }
        #[cfg(feature = "ea-protected")]
        if data_disk && adapter_index == Some(index)
            && (vm_exit.hypercall_number == HypercallNumber::DeviceClaim as u64
                || vm_exit.hypercall_number == HypercallNumber::DeviceActivate as u64)
            && !data_slot_matches()
        {
            data_changed = true;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if direct_owner && (vm_exit.hypercall_number == HypercallNumber::DeviceClaim as u64
            || vm_exit.hypercall_number == HypercallNumber::DeviceActivate as u64)
        {
            // 取得・有効化は全 VM が停止中。ゲストの指定ではなく署名済みの要求元を読む。
            let unchanged = direct.as_ref().is_some_and(|access| {
                let id = access.requester();
                iommu_topology.as_ref().and_then(|t| t.dma_aliases()).is_some_and(|aliases| {
                    unsafe { quarantine.group_unchanged(id, &[id], aliases) }
                })
            });
            if !unchanged {
                let Some(limit) = lease.as_mut() else {
                    halt_with_error("PCI window lease", mboot::Error::InvalidState);
                };
                limit.reject_device(timer::now());
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }
        }
        if vm_exit.hypercall_number == HypercallNumber::DeviceQuery as u64 {
            let domain_id = runtime_domains[index].domain.id().get();
            let authorized = direct_owner || runtime_domains[index].domain.role() == DomainRole::Hardware
                && runtime_domains[index].domain.capabilities() & DOMAIN_CAPABILITY_DEVICE_QUERY
                    != 0;
            let device_index = usize::try_from(vm_exit.arg0).ok();
            let info = device_index.and_then(|device_index| {
                if direct_owner {
                    devices.query_assigned(domain_id, device_index)
                } else {
                    devices.query(domain_id, device_index)
                }
            });
            if authorized {
                display::mdriver_query(
                    u16::try_from(vm_exit.arg0).unwrap_or(u16::MAX),
                    info.map(|info| info.requester),
                );
            }
            let owner = &runtime_domains[index];
            let destination = unsafe {
                owner.domain.nested_pages().output_address(
                    vm_exit.arg1, size_of::<PciDeviceInfo>() as u64, &owner.excluded,
                )
            };
            runtime_domains[index].pending_result =
                if authorized && vm_exit.arg2 >= size_of::<PciDeviceInfo>() as u64 {
                    match (info, destination) {
                        (Some(info), Some(destination)) => {
                            unsafe {
                                (destination as *mut PciDeviceInfo).write_unaligned(info)
                            };
                            HYPERCALL_SUCCESS
                        }
                        _ => HYPERCALL_INVALID_ARGUMENT,
                    }
                } else {
                    HYPERCALL_INVALID_ARGUMENT
                };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::DeviceClaim as u64 {
            #[cfg(feature = "ea-protected")]
            if direct_owner && !ea_code::before_claim(&runtime_domains[index]) {
                runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }
            let domain_id = runtime_domains[index].domain.id().get();
            let authorized = direct_owner || runtime_domains[index].domain.role() == DomainRole::Hardware
                && runtime_domains[index].domain.capabilities() & DOMAIN_CAPABILITY_DEVICE_CLAIM
                    != 0;
            let requester = u16::try_from(vm_exit.arg0).ok().filter(|value| *value != 0);
            if authorized {
                if let Some(requester) = requester {
                    display::mdriver_claim(requester);
                }
            }
            let claimed = authorized
                && vm_exit.arg1 == 0
                && vm_exit.arg2 == 0
                && requester.is_some_and(|requester| {
                    #[cfg(feature = "ea-protected")]
                    if let Some(access) = direct.as_mut() {
                        if !access.permits(domain_id, requester) || !access.advance(Phase::Claimed) {
                            return false;
                        }
                    } else if let Some(volume) = data.as_mut() {
                        if !volume.claim(index, requester) {
                            return false;
                        }
                    } else if !block_access.as_mut().is_some_and(|access| access.claim(domain_id, requester)) {
                        return false;
                    }
                    claim_pci_device(
                        index,
                        &mut runtime_domains,
                        &mut devices,
                        &mut pci_assignments,
                        &mut dma_remapper,
                        &memory_map,
                        requester,
                        binding,
                    )
                });
            runtime_domains[index].pending_result = if claimed {
                log!(
                    "PCI requester {:04x} mapped for DMA and claimed-disabled by Hardware Domain {}",
                    requester.unwrap_or(0),
                    domain_id
                );
                HYPERCALL_SUCCESS
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::DeviceConfigRead as u64 {
            let domain_id = runtime_domains[index].domain.id().get();
            let requester = u16::try_from(vm_exit.arg0).ok();
            let offset = u16::try_from(vm_exit.arg1).ok();
            runtime_domains[index].pending_result = match (requester, offset) {
                (Some(requester), Some(offset))
                    if pci_owner
                        && direct.as_ref().is_none_or(|access| access.permits(domain_id, requester))
                        && devices.can_read_config(domain_id, requester) =>
                {
                    #[cfg(feature = "ea-protected")]
                    {
                        unsafe { pci_assignments.config_read(domain_id, requester, offset) }
                            .map_or(HYPERCALL_INVALID_ARGUMENT, u64::from)
                    }
                    #[cfg(not(feature = "ea-protected"))]
                    if let Some(firmware) = &runtime_domains[index].firmware {
                        unsafe { firmware.read_config(requester, offset) }
                    } else {
                        HYPERCALL_INVALID_ARGUMENT
                    }
                }
                _ => HYPERCALL_INVALID_ARGUMENT,
            };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::DeviceResourceQuery as u64 {
            let domain_id = runtime_domains[index].domain.id().get();
            let requester = u16::try_from(vm_exit.arg0).ok();
            let resource_index = usize::try_from(vm_exit.arg1).ok();
            let owner = &runtime_domains[index];
            let destination = unsafe {
                owner.domain.nested_pages().output_address(
                    vm_exit.arg2, size_of::<PciDeviceResource>() as u64, &owner.excluded,
                )
            };
            let resource = requester
                .zip(resource_index)
                .and_then(|(requester, resource_index)| {
                    pci_assignments.resource(domain_id, requester, resource_index)
                });
            runtime_domains[index].pending_result = match (resource, destination) {
                (Some(resource), Some(destination))
                    if pci_owner =>
                {
                    unsafe {
                        (destination as *mut PciDeviceResource).write_unaligned(resource)
                    };
                    HYPERCALL_SUCCESS
                }
                _ => HYPERCALL_INVALID_ARGUMENT,
            };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::DeviceActivate as u64 {
            let domain_id = runtime_domains[index].domain.id().get();
            let requester = u16::try_from(vm_exit.arg0).ok();
            let config_vector = u8::try_from(vm_exit.arg1).ok();
            let queue_vector = u8::try_from(vm_exit.arg2).ok();
            let activated = requester
                .zip(config_vector.zip(queue_vector))
                .is_some_and(|(requester, (config_vector, queue_vector))| {
                    if !pci_owner
                        || devices.can_activate(domain_id, requester).is_err()
                    {
                        return false;
                    }
                    match unsafe {
                        pci_assignments.activate(
                            domain_id,
                            requester,
                            [config_vector, queue_vector],
                            dma_remapper.as_mut(),
                            || {
                                #[cfg(feature = "ea-protected")]
                                if direct_owner {
                                    return isolated::may_start_dma(lease.as_mut(), deadline.as_mut(), timer::now());
                                }
                                true
                            },
                        )
                    } {
                        Ok(activation) => {
                            if devices.activate(domain_id, requester).is_err()
                                || direct.as_mut().is_some_and(|access| !access.advance(Phase::Active))
                            {
                                halt_with_error(
                                    "PCI activation state",
                                    mboot::Error::InvalidState,
                                )
                            }
                            #[cfg(feature = "ea-protected")]
                            if direct_owner {
                                serial::print(format_args!(
                                    "[mBoot] PCI IRQ {:04x} Driver {} {:?} base={:#x}\n",
                                    requester, domain_id, activation.mode, activation.physical_vectors[0]
                                ));
                                if window.is_some() {
                                    let kind = if display_device.is_some_and(|d| d.domain_id == domain_id) { "display" } else { "input" };
                                    serial::print(format_args!("[mBoot] {} device active for Driver {}\n", kind, domain_id));
                                } else {
                                    serial::print(format_args!(
                                        "[mBoot] isolated NVMe {:04x} active for Driver {} queue IRQ {:#x}\n",
                                        requester, domain_id, activation.physical_vectors[1]
                                    ));
                                }
                                if window.is_none() {
                                    driver_exits[index].start = Some(timer::now());
                                }
                            }
                            match activation.mode {
                                pci::PciInterruptMode::MsixSplit => log!(
                                    "PCI requester {:04x} active: config IRQ {:#x} -> Domain {} vector {:#x}, queue IRQ {:#x} -> vector {:#x}",
                                    requester,
                                    activation.physical_vectors[0],
                                    domain_id,
                                    config_vector,
                                    activation.physical_vectors[1],
                                    queue_vector
                                ),
                                pci::PciInterruptMode::MsixShared => log!(
                                    "PCI requester {:04x} active: shared MSI-X IRQ {:#x} -> Domain {} vector {:#x}",
                                    requester,
                                    activation.physical_vectors[0],
                                    domain_id,
                                    config_vector
                                ),
                                pci::PciInterruptMode::Msi => log!(
                                    "PCI requester {:04x} active: MSI IRQ {:#x} -> Domain {} vector {:#x}",
                                    requester,
                                    activation.physical_vectors[0],
                                    domain_id,
                                    config_vector
                                ),
                            }
                            true
                        }
                        #[cfg(feature = "ea-protected")]
                        Err(pci::PciError::QuarantineLost) => {
                            activation_failed = true;
                            false
                        }
                        Err(_) => false,
                    }
                });
            runtime_domains[index].pending_result = if activated {
                HYPERCALL_SUCCESS
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
            continue;
        }
        // 機器を返却した後も、通常のドメイン向け Ready には戻さない。
        if slot.is_some() && vm_exit.hypercall_number == HypercallNumber::Ready as u64 {
            let args = [vm_exit.arg0, vm_exit.arg1, vm_exit.arg2];
            let Some(access) = direct.filter(|access| {
                runtime.domain.role() == DomainRole::Driver
                    && access.accepts_ready(runtime.domain.id().get(), runtime.restart_count, runtime.ready, args)
            }) else {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            };

            if window.is_some() {
                let display = display_device.is_some_and(|d| d.domain_id == runtime.domain.id().get());
                #[cfg(feature = "ea-protected")]
                {
                    let region = if display {
                        surface.as_mut().map(|s| &mut s.region)
                    } else {
                        inputs.iter_mut().flatten().find(|c| c.region.driver == index).map(|c| &mut c.region)
                    };
                    let result = region.ok_or(mboot::Error::InvalidState)
                        .and_then(|region| region.attach_driver(&mut runtime_domains, index));
                    if let Err(error) = result {
                        halt_with_error("Driver shared mapping", error);
                    }
                }
                let runtime = &mut runtime_domains[index];
                runtime.ready = true;
                runtime.pending_result = HYPERCALL_SUCCESS;
                let kind = if display { "framebuffer" } else { "input" };
                serial::print(format_args!("[mBoot] Driver {} reported {} ready\n", runtime.domain.id().get(), kind));
                continue;
            }

            #[cfg(feature = "ea-protected")]
            let ready_ticks = timer::now();
            runnable[index] = false;
            let Some(_revoked) = release_pci_device(
                index,
                &mut runtime_domains,
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
                access.requester(),
            ) else {
                halt_with_error("Isolated device revocation", mboot::Error::InvalidState);
            };
            #[cfg(feature = "ea-protected")]
            {
                if !access.advance(Phase::Retired) {
                    halt_with_error("Unexpected device retirement", mboot::Error::InvalidState);
                }
                pending_quarantine = confirm_return(
                    &assignments, _revoked, device_ticks_per_ms, ipm_index, &mut runtime_domains, &mut runnable,
                );
                driver_exits[index].report(runtime_domains[index].domain.id().get(), ready_ticks);
            }
            runtime_domains[index].ready = true;
            serial::print(format_args!("[mBoot] isolated NVMe driver ready; DMA revoked\n"));
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::DeviceRelease as u64 {
            let domain_id = runtime_domains[index].domain.id().get();
            let authorized = direct_owner || runtime_domains[index].domain.role() == DomainRole::Hardware
                && runtime_domains[index].domain.capabilities() & DOMAIN_CAPABILITY_DEVICE_CLAIM
                    != 0;
            let requester = u16::try_from(vm_exit.arg0).ok().filter(|value| *value != 0);
            let Some(requester) = requester.filter(|_| authorized && vm_exit.arg1 == 0 && vm_exit.arg2 == 0) else {
                runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            };

            #[cfg(feature = "ea-protected")]
            if window.is_some() && direct.is_some() {
                // 表示・入力の片側を終了すると、両方の共有が終了する。
                if devices.can_release(domain_id, requester).is_err() {
                    runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
                    continue;
                }
                pci_shutdown.stop(
                    &mut runtime_domains, &mut devices, &mut pci_assignments, &mut dma_remapper,
                );
                runtime_domains[index].domain.stop()
                    .unwrap_or_else(|error| halt_with_error("Display domain stop", error));
                runnable[index] = false;
                continue;
            }

            #[cfg(feature = "ea-protected")]
            let release_ticks = timer::now();
            let Some(_revoked) = release_pci_device(
                index, &mut runtime_domains, &mut devices, &mut pci_assignments, &mut dma_remapper, requester,
            ) else {
                runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            };
            #[cfg(feature = "ea-protected")]
            if let Some(access) = direct {
                if !access.advance(Phase::Retired) {
                    halt_with_error("Unexpected device release", mboot::Error::InvalidState);
                }
                runnable[index] = false;
                pending_quarantine = confirm_return(
                    &assignments, _revoked, device_ticks_per_ms, ipm_index, &mut runtime_domains, &mut runnable,
                );
                driver_exits[index].report(domain_id, release_ticks);
                serial::print(format_args!(
                    "[mBoot] isolated NVMe driver released; DMA revoked for {:04x} Driver {}\n",
                    requester, domain_id
                ));
                runtime_domains[index].pending_result = HYPERCALL_SUCCESS;
                continue;
            } else if !block_access.as_mut().is_some_and(|access| access.released()) {
                halt_with_error("Unexpected device release", mboot::Error::InvalidState);
            }
            serial::print(format_args!(
                "[mBoot] PCI requester {:04x} returned to IOMMU deny-all by Hardware Domain {}\n",
                requester, domain_id
            ));
            runtime_domains[index].pending_result = HYPERCALL_SUCCESS;
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::DomainCrashQuery as u64 {
            let requester_is_system = runtime_domains[index].domain.role() == DomainRole::System;
            let crash_info = u32::try_from(vm_exit.arg0).ok().and_then(|domain_id| {
                runtime_domains
                    .iter()
                    .find(|runtime| runtime.domain.id().get() == domain_id)
                    .and_then(|runtime| runtime.crash_info)
            });
            let owner = &runtime_domains[index];
            let destination = unsafe {
                owner.domain.nested_pages().output_address(
                    vm_exit.arg1, size_of::<DomainCrashInfo>() as u64, &owner.excluded,
                )
            };
            runtime_domains[index].pending_result =
                if requester_is_system && vm_exit.arg2 >= size_of::<DomainCrashInfo>() as u64 {
                    match (crash_info, destination) {
                        (Some(info), Some(destination)) => {
                            unsafe {
                                (destination as *mut DomainCrashInfo).write_unaligned(info)
                            };
                            HYPERCALL_SUCCESS
                        }
                        _ => HYPERCALL_INVALID_ARGUMENT,
                    }
                } else {
                    HYPERCALL_INVALID_ARGUMENT
                };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::Shutdown as u64 {
            if ipm_index == Some(index) && vm_exit.arg0 != 0 && vm_exit.arg0 <= 255 {
                serial::print(format_args!("[mBoot] IPM stopped with status {}\n", vm_exit.arg0));
            }
            #[cfg(feature = "ea-data-trace")]
            if ipm_index == Some(index) && vm_exit.arg0 == 142 && vm_exit.arg1 == 0 && vm_exit.arg2 == 0 {
                serial::print(format_args!("[mBoot] IPM refused unbound Data directory\n"));
            }
            if process && runtime.domain.role() == DomainRole::Application && runtime.started
                && vm_exit.arg0 == ShutdownReason::Completed as u64 && vm_exit.arg1 == 0 && vm_exit.arg2 == 0
            {
                serial::print(format_args!("[mBoot] Application 3 completed\n"));
            }
            // A panic report can surrender only the caller's own resources.
            // It is not evidence that the device has stopped.
            if runtime.domain.role() == DomainRole::Driver
                && vm_exit.arg0 == ShutdownReason::Panic as u64
                && vm_exit.arg1 == 0 && vm_exit.arg2 == 0
            {
                serial::print(format_args!("[mBoot] Driver {} reported panic\n", runtime.domain.id().get()));
                isolate_crashed_domain(
                    index,
                    &mut runtime_domains,
                    &mut runnable,
                    &mut grants,
                    &mut event_channels,
                    #[cfg(feature = "ea-protected")]
                    &mut mailboxes,
                    &mut devices,
                    &mut pci_assignments,
                    &mut dma_remapper,
                    &mut pci_shutdown,
                    manifest,
                    vm_exit.raw_reason,
                    0,
                    vm_exit.arg0,
                );
                continue;
            }

            cleanup_domain_resources(
                index,
                &mut runtime_domains,
                &mut runnable,
                &mut grants,
                &mut event_channels,
                #[cfg(feature = "ea-protected")]
                &mut mailboxes,
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
                &mut pci_shutdown,
            );
            let runtime = &mut runtime_domains[index];
            if let Err(error) = runtime.domain.stop() {
                halt_with_error("Domain stop", error);
            }
            runnable[index] = false;
            log!(
                "Domain {} stopped: reason={} yields={} preemptions={} raw={:#x}",
                runtime.domain.id().get(),
                vm_exit.arg0,
                runtime.yield_count,
                runtime.preemption_count,
                vm_exit.raw_reason
            );
            let should_restart = runtime.domain.role() == DomainRole::Application
                && runtime.restart_policy == ManifestRestartPolicy::Always
                && runtime.restart_count < u32::from(runtime.max_restarts);
            if should_restart {
                restart_domain(index, &mut runtime_domains, &mut runnable);
                reconnect_domain_channels(index, &runtime_domains, &mut event_channels, manifest);
            }
            continue;
        }
        if matches!(
            vm_exit.hypercall_number,
            value if value == HypercallNumber::GrantCreate as u64
                || value == HypercallNumber::GrantCreateRange as u64
        ) {
            let owner = runtime_domains[index].domain.id();
            let target = u32::try_from(vm_exit.arg1).ok().map(DomainId::new);
            let target_is_running = target.is_some_and(|target| {
                runtime_domains.iter().any(|runtime| {
                    runtime.domain.id() == target && runtime.domain.state() == DomainState::Running
                })
            });
            let source_page = vm_exit.arg0;
            let range = vm_exit.hypercall_number == HypercallNumber::GrantCreateRange as u64;
            let flags = if range {
                vm_exit.arg2 & GRANT_RANGE_FLAGS_MASK
            } else {
                vm_exit.arg2
            };
            let page_count = if range {
                u32::try_from(vm_exit.arg2 >> GRANT_RANGE_PAGE_COUNT_SHIFT).unwrap_or(0)
            } else {
                1
            };
            let writable = flags & GRANT_FLAG_WRITABLE != 0;
            let valid_flags = flags & !GRANT_FLAG_WRITABLE == 0;
            let host_page =
                if grant_window_contains_range(
                    runtime_domains[index].domain.nested_pages(),
                    source_page,
                    page_count,
                ) && !grants.target_range_is_mapped(owner, source_page, page_count)
                {
                    runtime_domains[index]
                        .domain
                        .nested_pages()
                        .owned_page_host_address(source_page)
                } else {
                    None
                };
            runtime_domains[index].pending_result = match (target, host_page) {
                (Some(target), Some(host_page)) if target_is_running && valid_flags => grants
                    .create_range(owner, target, host_page, page_count, writable)
                    .map_or(HYPERCALL_INVALID_ARGUMENT, |reference| {
                        log!(
                            "Grant {} created: {}:{:#x}+{} pages -> {} writable={}",
                            reference.get(),
                            owner.get(),
                            source_page,
                            page_count,
                            target.get(),
                            writable
                        );
                        u64::from(reference.get())
                    }),
                _ => HYPERCALL_INVALID_ARGUMENT,
            };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::GrantQuery as u64 {
            let target = runtime_domains[index].domain.id();
            runtime_domains[index].pending_result = if vm_exit.arg1 == 0 && vm_exit.arg2 == 0 {
                usize::try_from(vm_exit.arg0)
                    .ok()
                    .and_then(|ordinal| grants.query_target(target, ordinal))
                    .map_or(HYPERCALL_INVALID_ARGUMENT, |reference| {
                        u64::from(reference.get())
                    })
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::GrantMap as u64 {
            let target = runtime_domains[index].domain.id();
            let reference = u32::try_from(vm_exit.arg0).ok().and_then(GrantRef::new);
            let target_page = vm_exit.arg1;
            let mapping = if vm_exit.arg2 == 0
                && reference.is_some_and(|reference| {
                    grants
                        .mapping_page_count(target, reference)
                        .is_some_and(|page_count| {
                            grant_window_contains_range(
                                runtime_domains[index].domain.nested_pages(),
                                target_page,
                                page_count,
                            )
                        })
                })
            {
                reference.and_then(|reference| grants.map(target, reference, target_page).ok())
            } else {
                None
            };
            if let (Some(reference), Some(mapping)) = (reference, mapping) {
                let runtime = &mut runtime_domains[index];
                let nested_root = runtime.domain.nested_pages().hardware_root();
                if unsafe {
                    runtime.domain.nested_pages().map_shared_range(
                        mapping.target_page,
                        mapping.host_page,
                        mapping.page_count,
                        mapping.writable,
                    )
                }
                .is_err()
                {
                    let _ = grants.unmap(target, reference);
                    runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                    continue;
                }
                if let Err(error) = unsafe { runtime.virtualization.flush_nested(nested_root) } {
                    halt_with_error("Grant translation flush", error)
                }
                log!(
                    "Grant {} mapped: Domain {} GPA {:#x}",
                    reference.get(),
                    target.get(),
                    target_page
                );
                runtime.pending_result = HYPERCALL_SUCCESS;
            } else {
                runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
            }
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::GrantUnmap as u64 {
            let target = runtime_domains[index].domain.id();
            let reference = u32::try_from(vm_exit.arg0).ok().and_then(GrantRef::new);
            let mapping = if vm_exit.arg1 == 0 && vm_exit.arg2 == 0 {
                reference.and_then(|reference| grants.unmap(target, reference).ok())
            } else {
                None
            };
            if let (Some(reference), Some(mapping)) = (reference, mapping) {
                let runtime = &mut runtime_domains[index];
                let nested_root = runtime.domain.nested_pages().hardware_root();
                if let Err(error) = unsafe {
                    runtime
                        .domain
                        .nested_pages()
                        .restore_owned_range(mapping.target_page, mapping.page_count)
                } {
                    halt_with_error("Grant unmap", error)
                }
                if let Err(error) = unsafe { runtime.virtualization.flush_nested(nested_root) } {
                    halt_with_error("Grant translation flush", error)
                }
                log!(
                    "Grant {} unmapped from Domain {}",
                    reference.get(),
                    target.get()
                );
                runtime.pending_result = HYPERCALL_SUCCESS;
            } else {
                runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
            }
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::GrantRevoke as u64 {
            let owner = runtime_domains[index].domain.id();
            let reference = u32::try_from(vm_exit.arg0).ok().and_then(GrantRef::new);
            runtime_domains[index].pending_result = if vm_exit.arg1 == 0
                && vm_exit.arg2 == 0
                && reference.is_some_and(|reference| grants.revoke(owner, reference).is_ok())
            {
                log!("Grant revoked by Domain {}", owner.get());
                HYPERCALL_SUCCESS
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::EventSend as u64 {
            let sender = runtime_domains[index].domain.id();
            let mut delivery = if vm_exit.arg1 == 0 && vm_exit.arg2 == 0 {
                u32::try_from(vm_exit.arg0)
                    .ok()
                    .and_then(|port| event_channels.send(sender, port).ok())
            } else {
                None
            };
            let target_index = delivery.and_then(|event| {
                runtime_domains
                    .iter()
                    .position(|domain| domain.domain.id() == event.domain)
            });
            if target_index
                .is_none_or(|target| runtime_domains[target].domain.state() != DomainState::Running)
            {
                if let Some(event) = delivery {
                    let _ = event_channels.receive(event.domain);
                }
                delivery = None;
            }
            runtime_domains[index].pending_result = if delivery.is_some() {
                HYPERCALL_SUCCESS
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
            if let Some(delivery) = delivery {
                if delivery.first_delivery {
                    log!(
                        "Event Channel {}:{} -> {}:{}",
                        sender.get(),
                        vm_exit.arg0,
                        delivery.domain.get(),
                        delivery.port
                    );
                }
                if let Some(target_index) = target_index {
                    if matches!(
                        runtime_domains[target_index].waiting,
                        WaitState::EventChannel | WaitState::Interrupt
                    ) {
                        let port = event_channels
                            .receive(delivery.domain)
                            .unwrap_or(delivery.port);
                        runtime_domains[target_index].pending_result = u64::from(port);
                        runtime_domains[target_index].waiting = WaitState::Running;
                        runnable[target_index] = true;
                    } else if runtime_domains[target_index].event_irq_enabled {
                        if runtime_domains[target_index]
                            .interrupts
                            .raise(EVENT_CHANNEL_VECTOR)
                            .is_err()
                        {
                            halt_with_error("Virtual APIC raise", mboot::Error::InvalidState)
                        }
                    }
                }
            }
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::EventIrqEnable as u64 {
            let receiver = runtime_domains[index].domain.id();
            if vm_exit.arg0 != 0
                || vm_exit.arg1 != 0
                || vm_exit.arg2 != 0
                || runtime_domains[index].event_irq_enabled
            {
                runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
            } else {
                runtime_domains[index].event_irq_enabled = true;
                if event_channels.has_pending(receiver)
                    && runtime_domains[index]
                        .interrupts
                        .raise(EVENT_CHANNEL_VECTOR)
                        .is_err()
                {
                    halt_with_error("Virtual APIC raise", mboot::Error::InvalidState)
                }
                runtime_domains[index].pending_result = HYPERCALL_SUCCESS;
                log!(
                    "Domain {} enabled Event Channel IRQ vector {:#x}",
                    receiver.get(),
                    EVENT_CHANNEL_VECTOR
                );
            }
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::IrqEoi as u64 {
            let receiver = runtime_domains[index].domain.id();
            let valid = vm_exit.arg0 == 0
                && vm_exit.arg1 == 0
                && vm_exit.arg2 == 0
                && (runtime_domains[index].event_irq_enabled
                    || pci_assignments.has_active_for_domain(receiver.get()));
            let completed = if valid {
                runtime_domains[index].interrupts.eoi().ok()
            } else {
                None
            };
            runtime_domains[index].pending_result = if let Some(vector) = completed {
                if vector == EVENT_CHANNEL_VECTOR && event_channels.has_pending(receiver) {
                    if runtime_domains[index].interrupts.raise(vector).is_err() {
                        halt_with_error("Virtual APIC raise", mboot::Error::InvalidState)
                    }
                }
                HYPERCALL_SUCCESS
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::IrqMask as u64 {
            let vector = u8::try_from(vm_exit.arg0).ok();
            let masked = match vm_exit.arg1 {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            };
            runtime_domains[index].pending_result = match (vector, masked) {
                (Some(vector), Some(masked)) if vm_exit.arg2 == 0 => {
                    let domain_id = runtime_domains[index].domain.id().get();
                    let result = if masked {
                        unsafe { pci_assignments.set_interrupt_mask(domain_id, vector, true) }
                            .and_then(|()| {
                                runtime_domains[index].interrupts.set_masked(vector, true)
                                    .map_err(|_| pci::PciError::InvalidState)
                            })
                    } else {
                        runtime_domains[index].interrupts.set_masked(vector, false)
                            .map_err(|_| pci::PciError::InvalidState)
                            .and_then(|()| unsafe {
                                pci_assignments.set_interrupt_mask(domain_id, vector, false)
                            })
                    };
                    if result.is_ok() {
                        HYPERCALL_SUCCESS
                    } else {
                        HYPERCALL_INVALID_ARGUMENT
                    }
                }
                _ => HYPERCALL_INVALID_ARGUMENT,
            };
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::IrqSetTpr as u64 {
            if vm_exit.arg0 <= u64::from(u8::MAX) && vm_exit.arg1 == 0 && vm_exit.arg2 == 0 {
                runtime_domains[index]
                    .interrupts
                    .set_task_priority(vm_exit.arg0 as u8);
                runtime_domains[index].pending_result = HYPERCALL_SUCCESS;
            } else {
                runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
            }
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::EventPoll as u64 {
            let receiver = runtime_domains[index].domain.id();
            runtime_domains[index].pending_result =
                if vm_exit.arg0 == 0 && vm_exit.arg1 == 0 && vm_exit.arg2 == 0 {
                    event_channels
                        .receive(receiver)
                        .map_or(EVENT_CHANNEL_NO_EVENT, |port| u64::from(port))
                } else {
                    HYPERCALL_INVALID_ARGUMENT
                };
            // Poll is non-blocking: return its result within the remaining
            // slice instead of charging a Domain switch to every ring check.
            // Explicit Yield/EventWait still surrender the slice, and repeated
            // polls cannot renew the scheduler's fixed time budget.
            scheduler.resume_after_emulation(index);
            continue;
        }
        if vm_exit.hypercall_number == HypercallNumber::EventWait as u64 {
            if vm_exit.arg0 != 0 || vm_exit.arg1 != 0 || vm_exit.arg2 != 0 {
                runtime_domains[index].pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }
            let receiver = runtime_domains[index].domain.id();
            if let Some(port) = event_channels.receive(receiver) {
                let _ = runtime_domains[index]
                    .interrupts
                    .cancel_pending(EVENT_CHANNEL_VECTOR);
                runtime_domains[index].pending_result = u64::from(port);
            } else {
                runtime_domains[index].waiting = WaitState::EventChannel;
                runnable[index] = false;
            }
            continue;
        }
        runtime.pending_result = match vm_exit.hypercall_number {
            number if number == HypercallNumber::FirmwareFramebufferPresent as u64 => {
                let x = vm_exit.arg0 as u32;
                let y = (vm_exit.arg0 >> 32) as u32;
                let width = vm_exit.arg1 as u32;
                let height = (vm_exit.arg1 >> 32) as u32;
                let byte_len = u64::from(width)
                    .checked_mul(u64::from(height))
                    .and_then(|pixels| pixels.checked_mul(4));
                let pixels = byte_len
                    .filter(|length| {
                        *length != 0
                            && *length
                                <= mnu_abi::hypervisor::FIRMWARE_FRAMEBUFFER_MAX_TRANSFER as u64
                    })
                    .and_then(|length| {
                        runtime
                            .domain
                            .nested_pages()
                            .guest_host_address(vm_exit.arg2, length)
                            .map(|address| (address, length))
                    });
                if runtime.domain.role() != DomainRole::System
                    || !firmware_framebuffer_fallback
                    || firmware_framebuffer.is_none()
                    || pixels.is_none()
                {
                    HYPERCALL_INVALID_ARGUMENT
                } else {
                    let (address, length) = pixels.expect("validated framebuffer pixels");
                    let bytes = unsafe {
                        core::slice::from_raw_parts(address as *const u8, length as usize)
                    };
                    if display::present_firmware_frame(
                        firmware_framebuffer.expect("validated firmware framebuffer"),
                        x,
                        y,
                        width,
                        height,
                        bytes,
                    ) {
                        HYPERCALL_SUCCESS
                    } else {
                        HYPERCALL_INVALID_ARGUMENT
                    }
                }
            }
            number if number == HypercallNumber::ConsoleWrite as u64 => handle_console_write(
                runtime.domain.id(),
                runtime.domain.role(),
                runtime.image_format,
                runtime.domain.nested_pages(),
                vm_exit.arg0,
                vm_exit.arg1,
                vm_exit.arg2,
                #[cfg(not(feature = "ea-protected"))]
                runtime.firmware.as_deref().map(|handoff| (handoff, &devices, dma_remapper.as_ref())),
                &mut runtime.boot_log,
            ),
            number if number == HypercallNumber::Yield as u64 => {
                runtime.yield_count += 1;
                HYPERCALL_SUCCESS
            }
            number if number == HypercallNumber::Ready as u64 => {
                #[cfg(feature = "ea-protected")]
                if runtime.domain.role() == DomainRole::System && !ea_code::before_claim(runtime) {
                    runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                    continue;
                }
                if !matches!(
                    runtime.domain.role(),
                    DomainRole::System | DomainRole::Hardware | DomainRole::Ipm | DomainRole::Driver
                ) || runtime.ready
                    || vm_exit.arg0 != 0
                    || vm_exit.arg1 != 0
                    || vm_exit.arg2 != 0
                {
                    HYPERCALL_INVALID_ARGUMENT
                } else {
                    let has_clients = manifest.event_channel_count() != 0;
                    #[cfg(feature = "ea-protected")]
                    if runtime.domain.role() == DomainRole::Ipm {
                        if surface.as_ref().is_some_and(|pixels| !pixels.region.published())
                            || inputs.iter().flatten().any(|channel| !channel.region.published())
                            || data.as_ref().is_some_and(|volume| !volume.offered)
                            || block_access.is_some_and(|access| access != mboot::effect::BlockAccess::Offered)
                            || assignments.iter().any(|access| access.phase() != Phase::Offered)
                            || !ea_publication.activate(has_clients && !query_only && !process)
                        {
                            runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                            continue;
                        }
                        if let Some(policy) = window {
                            lease = mboot::effect::lease::Lease::new(
                                control_epoch.get(), timer::now(), device_ticks_per_ms, policy.lifetime_ms(),
                            );
                            if lease.is_none() {
                                halt_with_error("PCI window clock", mboot::Error::InvalidState);
                            }
                            if assignments.iter_mut().any(|access| !access.advance(Phase::Reserved)) {
                                halt_with_error("IPM device reservation", mboot::Error::InvalidState);
                            }
                            if live_input.is_some() {
                                serial::print(format_args!("[mBoot] IPM reserved input device\n"));
                            } else {
                                serial::print(format_args!("[mBoot] IPM reserved display device\n"));
                            }
                        } else if direct_pci {
                            deadline = isolated::Deadline::new(timer::now(), device_ticks_per_ms);
                            for access in &mut assignments {
                                if deadline.is_none() || !access.advance(Phase::Reserved) {
                                    halt_with_error("IPM assignment", mboot::Error::InvalidState);
                                }
                                serial::print(format_args!(
                                    "[mBoot] IPM reserved isolated NVMe for Driver {}\n", access.owner()
                                ));
                            }
                        }
                        if let Some(volume) = data.as_mut() {
                            volume.accepted = true;
                            if !data_slot_matches() {
                                data_changed = true;
                                continue;
                            }
                            serial::print(format_args!("[mBoot] IPM accepted dedicated Data volume\n"));
                        }
                        if let Some(access) = block_access.as_mut() {
                            if !access.accept() {
                                halt_with_error("IPM device acceptance", mboot::Error::InvalidState);
                            }
                            serial::print(format_args!("[mBoot] IPM accepted mediated PCI inventory\n"));
                        }
                    }
                    #[cfg(feature = "ea-protected")]
                    if runtime.domain.role() == DomainRole::Driver
                        && block_access != Some(mboot::effect::BlockAccess::Done)
                    {
                        runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                        continue;
                    }
                    runtime.ready = true;
                    if runtime.domain.role() == DomainRole::Ipm {
                        // Only the measured IPM could run before this point.
                        // The private Application runs only after an accepted transport submission.
                        runnable.fill(true);
                        #[cfg(feature = "ea-protected")]
                        if let Some(link) = &private {
                            link.park(&mut runnable);
                        }
                        #[cfg(feature = "ea-protected")]
                        if let Some(template) = &application {
                            runnable[template.index()] = false;
                        }
                        #[cfg(feature = "ea-protected")]
                        {
                            exec.hold_drivers(&mut runnable, &direct_indices);
                            if exec.waiting_for_initial_review() {
                                runnable[index] = false;
                            }
                        }
                        // Without any clients there is no mailbox work. Keep IPM
                        // alive and the initial gate closed without polling.
                        if !has_clients || system_change || (block_adapter && !BOOT_CODE_RULE.is_empty()) {
                            runnable[index] = false;
                        }
                        // Linux may take many slices to boot. Do not poll a device
                        // queue before IPM has delivered an authorized request.
                        #[cfg(feature = "ea-protected")]
                        if let Some(adapter) = adapter_index {
                            runnable[adapter] = false;
                        }
                        // 試験では初回の再認可まで全ゲストの起動を保留する。
                        #[cfg(feature = "ea-window-idle-test")]
                        {
                            deferred[..runnable.len()].copy_from_slice(&runnable);
                            runnable.fill(false);
                        }
                        if (has_clients && !query_only) || direct_pci || data_disk {
                            serial::print(format_args!("[mBoot] IPM ready; protected dispatch enabled\n"));
                        } else {
                            if query_only {
                                serial::print(format_args!("[mBoot] IPM query port 17 ready; memory dispatch disabled\n"));
                            }
                            serial::print(format_args!("[mBoot] IPM ready; device dispatch disabled\n"));
                        }
                    } else if runtime.domain.role() == DomainRole::Driver {
                        serial::print(format_args!("[mBoot] mDriver protected block device ready\n"));
                    } else if runtime.domain.role() == DomainRole::System {
                        serial::print(format_args!(
                            "[mBoot] mochiOS System Domain {} ready\n",
                            runtime.domain.id().get()
                        ));
                        display::mochios_ready();
                        if firmware_framebuffer_fallback {
                            display::handoff();
                            log!("firmware framebuffer ownership transferred to mochiOS");
                        }
                    } else {
                        serial::print(format_args!(
                            "[mBoot] Hardware Domain {} ready\n",
                            runtime.domain.id().get()
                        ));
                        if deferred_display.is_some() {
                            // Ready means that mDriver has registered a usable
                            // framebuffer backend.  GPU scene rendering has a
                            // separate lifecycle and must not be inferred here.
                            display::handoff();
                            log!("boot display diagnostics handed off to the Hardware Domain");
                        } else {
                            display::hardware_ready();
                        }
                    }
                    HYPERCALL_SUCCESS
                }
            }
            number if number == HypercallNumber::Wait as u64 => {
                if runtime.domain.role() == DomainRole::System && !runtime.ready {
                    HYPERCALL_INVALID_ARGUMENT
                } else {
                    runtime.waiting = WaitState::Interrupt;
                    runnable[index] = false;
                    HYPERCALL_SUCCESS
                }
            }
            _ => HYPERCALL_UNSUPPORTED,
        };
    }
    let waiting_domains = runtime_domains
        .iter()
        .filter(|domain| domain.waiting != WaitState::Running)
        .count();
    let crashed_domains = runtime_domains
        .iter()
        .filter(|domain| domain.domain.state() == DomainState::Crashed)
        .count();
    let recovered_crashes = runtime_domains
        .iter()
        .filter(|domain| {
            domain.crash_info.is_some_and(|info| {
                info.status == DOMAIN_CRASH_STATUS_RESTARTED
                    && domain.domain.state() != DomainState::Crashed
            })
        })
        .count();
    let stopped_domains = runtime_domains
        .iter()
        .filter(|domain| domain.domain.state() == DomainState::Stopped)
        .count();
    #[cfg(feature = "ea-protected")]
    if block_access.is_some_and(|access| access != mboot::effect::BlockAccess::Done) {
        halt_with_error("Incomplete block handoff", mboot::Error::InvalidState)
    }
    if waiting_domains == 0 && crashed_domains == 0 && recovered_crashes == 0 {
        serial::print(format_args!(
            "[mBoot] bootstrap complete; {} Domains entered and stopped cleanly\n",
            stopped_domains
        ));
        display::bootstrap_success();
    } else if waiting_domains == 0 && crashed_domains == 0 {
        serial::print(format_args!(
            "[mBoot] bootstrap complete; {} Domain(s) stopped cleanly; {} crash(es) recovered\n",
            stopped_domains,
            recovered_crashes
        ));
        display::isolation_success();
    } else if waiting_domains == 0 {
        log!(
            "bootstrap complete; {} Domain(s) stopped cleanly; {} crash(es) isolated",
            stopped_domains,
            crashed_domains
        );
        // `isolate_crashed_domain` already showed the failure, but another
        // Domain may have updated the framebuffer before the scheduler became
        // idle.  A crashed required Domain is not a successful isolation boot:
        // keep its diagnostic visible instead of replacing it with a green
        // `ISOLATION OK` screen.
        if let Some(crash) = runtime_domains.iter().find_map(|runtime| {
            (runtime.domain.state() == DomainState::Crashed)
                .then_some(runtime.crash_info)
                .flatten()
        }) {
            display::domain_crash(
                crash.domain_id,
                crash.raw_reason,
                crash.fault_address,
                crash.fault_info,
            );
        } else {
            display::failure(53);
        }
    } else {
        log!(
            "{} resident Domain(s) waiting; {} crash(es) isolated",
            waiting_domains,
            crashed_domains
        );
    }

    let _keep_domains_alive = runtime_domains;
    let _keep_prepared_storage = prepared_domains;
    let _keep_manifest_alive = manifest_bytes;
    halt()
}

fn pci_identity(function: pci::PciFunction) -> (u16, u16, u16, u8) {
    (
        function.requester,
        function.vendor,
        function.device,
        function.subclass,
    )
}

fn isolate_crashed_domain(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    runnable: &mut [bool],
    grants: &mut GrantTable,
    event_channels: &mut EventChannelTable,
    #[cfg(feature = "ea-protected")] mailboxes: &mut DomainMailboxes,
    devices: &mut DeviceTable,
    pci_assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
    pci_shutdown: &mut pci_shutdown::Shutdown,
    manifest: LaunchManifest<'_>,
    raw_reason: u64,
    fault_address: u64,
    fault_info: u64,
) {
    let domain_id = runtime_domains[index].domain.id();
    if runtime_domains[index].domain.role() == DomainRole::Driver {
        serial::print(format_args!(
            "[mBoot] Driver {} crashed exit={:#x} fault={:#x} info={:#x}\n",
            domain_id.get(), raw_reason, fault_address, fault_info,
        ));
    }
    if let Err(error) = runtime_domains[index].domain.mark_crashed() {
        halt_with_error("Domain crash transition", error)
    }
    runtime_domains[index].waiting = WaitState::Running;
    runnable[index] = false;
    let next_restart_count = runtime_domains[index].restart_count.saturating_add(1);
    runtime_domains[index].crash_info = Some(DomainCrashInfo::new(
        domain_id.get(),
        raw_reason,
        fault_address,
        fault_info,
        next_restart_count,
        DOMAIN_CRASH_STATUS_CRASHED,
    ));
    display::domain_crash(domain_id.get(), raw_reason, fault_address, fault_info);
    cleanup_domain_resources(
        index,
        runtime_domains,
        runnable,
        grants,
        event_channels,
        #[cfg(feature = "ea-protected")]
        mailboxes,
        devices,
        pci_assignments,
        dma_remapper,
        pci_shutdown,
    );
    log!(
        "Domain {} crashed and was isolated: exit={:#x} address={:#x} info={:#x}",
        domain_id.get(),
        raw_reason,
        fault_address,
        fault_info
    );
    #[cfg(feature = "ea-process-fault-test")]
    if !SERIAL_DIAGNOSTICS && runtime_domains[index].domain.role() == DomainRole::Application {
        serial::print(format_args!(
            "[mBoot] Domain {} crashed and was isolated: exit={:#x} address={:#x} info={:#x}\n",
            domain_id.get(), raw_reason, fault_address, fault_info
        ));
    }
    let should_restart = runtime_domains[index].domain.role() == DomainRole::Application
        && matches!(
            runtime_domains[index].restart_policy,
            ManifestRestartPolicy::OnFailure | ManifestRestartPolicy::Always
        )
        && runtime_domains[index].restart_count < u32::from(runtime_domains[index].max_restarts);
    if should_restart {
        restart_domain(index, runtime_domains, runnable);
        reconnect_domain_channels(index, runtime_domains, event_channels, manifest);
    }
    notify_system_domain(runtime_domains);
}

#[cfg(feature = "ea-protected")]
fn record_stop_causes(
    wait: &mut isolated::PendingQuarantine, assignments: &[Assignment], drivers: &[usize],
    domains: &[RuntimeDomain], expired: bool, data_changed: bool, iommu_fault: bool,
) {
    use isolated::StopReason;

    // 同じ停止対象の異常をまとめる。後処理に掛かった時間で新たな期限切れを作らない。
    if expired {
        wait.record(StopReason::Expired);
    }
    if data_changed {
        wait.record(StopReason::DataDeviceChanged);
    }
    if iommu_fault {
        wait.record(StopReason::IommuFault);
    }
    for (access, &driver) in assignments.iter().zip(drivers) {
        if let Some(cause) = access.stop_reason(domains[driver].domain.state(), false) {
            wait.record(cause);
        }
    }
}

#[cfg(feature = "ea-protected")]
fn check_quarantine_deadline(pending: &mut Option<isolated::PendingQuarantine>, now: u64) {
    if pending.as_mut().is_some_and(|stop| stop.expired(now)) {
        serial::print(format_args!("[mBoot] quarantine confirmation deadline expired\n"));
        halt_with_error("IPM quarantine unconfirmed", mboot::Error::InvalidState);
    }
}

#[cfg(feature = "ea-protected")]
fn confirm_return(
    assignments: &[Assignment],
    revoked: u64,
    ticks_per_ms: u64,
    ipm_index: Option<usize>,
    domains: &mut [RuntimeDomain],
    runnable: &mut [bool],
) -> Option<isolated::PendingQuarantine> {
    let pending = isolated::PendingQuarantine::after_return(assignments, revoked, ticks_per_ms)
        .unwrap_or_else(|error| halt_with_error("Device return confirmation", error))?;
    notify_revocation(assignments, ipm_index, domains, runnable);
    Some(pending)
}

#[cfg(feature = "ea-protected")]
fn notify_revocation(
    assignments: &[Assignment],
    ipm_index: Option<usize>,
    domains: &mut [RuntimeDomain],
    runnable: &mut [bool],
) {
    let Some(ipm) = ipm_index else {
        halt_with_error("Missing IPM", mboot::Error::InvalidState);
    };
    // Each endpoint has already lost DMA and MMIO. Wake the monitor once,
    // when all owners are stopped, even if they completed out of order.
    if assignments.iter().any(|access| access.phase() != Phase::Retired) {
        return;
    }
    if !domains[ipm].ready || domains[ipm].domain.state() != DomainState::Running {
        halt_with_error("Unexpected device revocation", mboot::Error::InvalidState);
    }

    domains[ipm].pending_result = isolated::SEQUENCE;
    runnable[ipm] = true;
}

#[cfg(feature = "ea-protected")]
struct DomainMailboxes {
    control: ea_mailbox::Mailbox<{ ea_mailbox::LIMIT }, 4>,
    block: ea_mailbox::Mailbox<512, 2>,
}

fn cleanup_domain_resources(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    _runnable: &mut [bool],
    grants: &mut GrantTable,
    event_channels: &mut EventChannelTable,
    #[cfg(feature = "ea-protected")] mailboxes: &mut DomainMailboxes,
    devices: &mut DeviceTable,
    pci_assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
    pci_shutdown: &mut pci_shutdown::Shutdown,
) {
    let domain_id = runtime_domains[index].domain.id();
    #[cfg(feature = "ea-protected")]
    {
        ea_stream::disconnect(runtime_domains, index);
        // 同じ番号の端点を再接続する前に、制御とブロック転送の両方向を閉じる。
        let old_reply = domain_id == ea_mailbox::APPLICATION.domain
            && mailboxes.control.pending(ea_mailbox::APPLICATION);
        mailboxes.block.disconnect(domain_id);
        if let Some(ticket) = mailboxes.control.disconnect(domain_id) {
            serial::print(format_args!("[mBoot] Domain {} stopped; unread disclosure {} withdrawn\n",
                domain_id.get(), ticket));
        }
        if old_reply && !mailboxes.control.pending(ea_mailbox::APPLICATION)
            && !mailboxes.control.accepts_generation(ea_mailbox::APPLICATION, 1)
            && !mailboxes.control.accepts_generation(ea_mailbox::APPLICATION, 2)
        {
            log!("Application mailbox retired with unread reply and closed boot session");
        }
    }
    // 専用 VM の障害でも、最初の機器のリセット前に同じ構成の全機器を遮断する。
    if devices.claimed_requesters(domain_id.get()).next().is_some() {
        pci_shutdown.stop(runtime_domains, devices, pci_assignments, dma_remapper);
    }
    let crashed = runtime_domains[index].domain.state() == DomainState::Crashed;
    let mut released_devices = 0;
    loop {
        let requester = {
            let mut claimed = devices.claimed_requesters(domain_id.get());
            claimed.next()
        };
        let Some(requester) = requester else {
            break;
        };
        if release_pci_device(
            index,
            runtime_domains,
            devices,
            pci_assignments,
            dma_remapper,
            requester,
        ).is_none() {
            halt_with_error("PCI device cleanup", mboot::Error::InvalidState)
        }
        released_devices += 1;
    }
    if released_devices != 0 {
        log!(
            "Domain {} returned {} PCI device(s)",
            domain_id.get(),
            released_devices
        );
    }
    let mappings = if crashed {
        grants.cleanup_crashed_domain(domain_id)
    } else {
        grants.cleanup_domain(domain_id)
    };
    for mapping in mappings.into_iter().flatten() {
        let Some(target_index) = runtime_domains
            .iter()
            .position(|runtime| runtime.domain.id() == mapping.target)
        else {
            halt_with_error("Grant cleanup", mboot::Error::InvalidState)
        };
        let target = &mut runtime_domains[target_index];
        let nested_root = target.domain.nested_pages().hardware_root();
        if let Err(error) = unsafe {
            target
                .domain
                .nested_pages()
                .restore_owned_range(mapping.target_page, mapping.page_count)
        } {
            halt_with_error("Grant cleanup", error)
        }
        if let Err(error) = unsafe { target.virtualization.flush_nested(nested_root) } {
            halt_with_error("Grant translation flush", error)
        }
        log!(
            "Grant mapping at Domain {} GPA {:#x}+{} pages cleaned up",
            mapping.target.get(),
            mapping.target_page,
            mapping.page_count
        );
    }
    let disconnected = event_channels.disconnect_domain(domain_id);
    if disconnected != 0 {
        #[cfg(feature = "ea-protected")]
        for (runtime, active) in runtime_domains.iter_mut().zip(_runnable) {
            if let WaitState::Mailbox { ports, deliver } = runtime.waiting {
                let domain = runtime.domain.id();
                let closed = runtime.waiting.wait_for_mailbox(ports, deliver, |port| {
                    event_channels.peer(domain, port).is_none()
                });
                if closed != 0 {
                    runtime.pending_result = closed;
                    *active = true;
                }
            }
        }
        log!(
            "Domain {} released {} Event Channel(s)",
            domain_id.get(),
            disconnected
        );
    }
}

fn restart_domain(index: usize, runtime_domains: &mut [RuntimeDomain], runnable: &mut [bool]) {
    let runtime = &mut runtime_domains[index];
    if let Err(error) = unsafe { runtime.virtualization.reset_vcpu() } {
        halt_with_error("vCPU reset", error)
    }
    unsafe { runtime.domain.nested_pages().clear_guest_memory() };
    let page_table_root = if runtime.image_format == ManifestImageFormat::NativeElf {
        match unsafe { runtime.domain.nested_pages().initialize_guest_page_tables() } {
            Ok(root) => root,
            Err(error) => halt_with_error("guest page table restart", error),
        }
    } else {
        0
    };
    let guest_image = match unsafe {
        match runtime.image_format {
            ManifestImageFormat::NativeElf => {
                image::load_elf(&runtime.images.image, runtime.domain.nested_pages())
            }
            ManifestImageFormat::LinuxPvh => image::load_linux_pvh(
                &runtime.images.image,
                runtime.images.initramfs.as_deref(),
                &runtime.command_line,
                0,
                if runtime.staging.is_some() {
                    driver_stage_start(runtime.domain.nested_pages().guest_memory_size())
                } else {
                    device_window_start(runtime.domain.nested_pages())
                },
                runtime.domain.nested_pages(),
            ),
        }
    } {
        Ok(image) => image,
        Err(error) => halt_with_error("Domain image restart", error),
    };
    let (boot_module_start, boot_module_size) =
        if runtime.image_format == ManifestImageFormat::NativeElf {
            match runtime.images.initramfs.as_deref() {
                Some(module) => match unsafe {
                    image::load_boot_module(
                        module,
                        guest_image.loaded_end(),
                        domain_stack_bottom(runtime.domain.nested_pages()),
                        runtime.domain.nested_pages(),
                    )
                } {
                    Ok(module) => module,
                    Err(error) => halt_with_error("Domain boot module restart", error),
                },
                None => (0, 0),
            }
        } else {
            (0, 0)
        };
    #[cfg(not(feature = "ea-protected"))]
    if let Some(firmware) = &runtime.firmware {
        firmware.restore(runtime.domain.nested_pages());
    }
    runtime.restart_count = runtime.restart_count.saturating_add(1);
    let backend = match runtime.domain.backend() {
        BackendKind::IntelVmx => HYPERVISOR_BACKEND_INTEL_VMX,
        BackendKind::AmdSvm => HYPERVISOR_BACKEND_AMD_SVM,
    };
    let external_device_window_start = external_device_window_start(runtime.domain.nested_pages());
    let boot_info = DomainBootInfo::new(
        runtime.domain.id().get(),
        0,
        backend,
        abi_domain_role(runtime.domain.role()),
        runtime.domain.nested_pages().guest_memory_size(),
        boot_module_start,
        boot_module_size,
        grant_window_start(runtime.domain.nested_pages()),
        grant_window_size(runtime.domain.nested_pages()),
        external_device_window_start,
        DEVICE_WINDOW_LIMIT - external_device_window_start,
        runtime.restart_count,
        runtime.domain.capabilities(),
    )
    .with_entropy_seed(derive_domain_entropy(
        &runtime.entropy_root,
        runtime.domain.id().get(),
        runtime.restart_count,
    ));
    let Some(boot_info_host) = runtime
        .domain
        .nested_pages()
        .guest_host_address(DOMAIN_BOOT_INFO_GPA, size_of::<DomainBootInfo>() as u64)
    else {
        halt_with_error("Domain restart boot info", mboot::Error::InvalidPage)
    };
    unsafe {
        copy_nonoverlapping(
            &boot_info as *const DomainBootInfo,
            boot_info_host as *mut DomainBootInfo,
            1,
        )
    };
    if let Err(error) = runtime.domain.prepare_restart() {
        halt_with_error("Domain restart transition", error)
    }
    if let Err(error) = runtime.domain.start() {
        halt_with_error("Domain restart", error)
    }
    runtime.guest.page_table_root = page_table_root;
    runtime.guest.entry = guest_image.entry();
    runtime.guest.stack = domain_stack_pointer(runtime.domain.nested_pages());
    runtime.guest.boot_info = if runtime.image_format == ManifestImageFormat::NativeElf {
        DOMAIN_BOOT_INFO_GPA
    } else {
        guest_image.boot_info()
    };
    runtime.started = false;
    runtime.pending_result = HYPERCALL_SUCCESS;
    runtime.yield_count = 0;
    runtime.preemption_count = 0;
    runtime.ready = false;
    runtime.waiting = WaitState::Running;
    runtime.resume_kind = ResumeKind::Hypercall;
    runtime.event_irq_enabled = false;
    runtime.interrupts = if runtime.image_format == ManifestImageFormat::LinuxPvh {
        VirtualLocalApic::new_x2apic()
    } else {
        VirtualLocalApic::new()
    };
    if let Some(info) = &mut runtime.crash_info {
        info.restart_count = runtime.restart_count;
        info.status = DOMAIN_CRASH_STATUS_RESTARTED;
    }
    runnable[index] = true;
    log!(
        "Domain {} restarted: attempt={}",
        runtime.domain.id().get(),
        runtime.restart_count
    );
}

fn reconnect_domain_channels(
    index: usize,
    runtime_domains: &[RuntimeDomain],
    event_channels: &mut EventChannelTable,
    manifest: LaunchManifest<'_>,
) {
    let domain_id = runtime_domains[index].domain.id().get();
    for channel_index in 0..manifest.event_channel_count() {
        let channel = match manifest.event_channel(channel_index) {
            Ok(channel) => channel,
            Err(error) => halt_with_error("Event Channel restart manifest", error),
        };
        if channel.domain_a != domain_id && channel.domain_b != domain_id {
            continue;
        }
        let peer = if channel.domain_a == domain_id {
            channel.domain_b
        } else {
            channel.domain_a
        };
        if !runtime_domains.iter().any(|runtime| {
            runtime.domain.id().get() == peer && runtime.domain.state() == DomainState::Running
        }) {
            continue;
        }
        if event_channels
            .connect(
                DomainId::new(channel.domain_a),
                channel.port_a,
                DomainId::new(channel.domain_b),
                channel.port_b,
            )
            .is_err()
        {
            halt_with_error("Event Channel reconnect", mboot::Error::InvalidState)
        }
        log!(
            "Event Channel reconnected: {}:{} <-> {}:{}",
            channel.domain_a,
            channel.port_a,
            channel.domain_b,
            channel.port_b
        );
    }
}

fn notify_system_domain(runtime_domains: &mut [RuntimeDomain]) {
    let Some(system) = runtime_domains.iter_mut().find(|runtime| {
        runtime.domain.role() == DomainRole::System
            && runtime.domain.state() == DomainState::Running
    }) else {
        return;
    };
    if system.interrupts.raise(DOMAIN_MANAGEMENT_VECTOR).is_err() {
        halt_with_error("Domain management notification", mboot::Error::InvalidState)
    }
}

fn handle_console_write(
    domain_id: DomainId,
    role: DomainRole,
    format: ManifestImageFormat,
    memory: &NestedPageTable,
    address: u64,
    len: u64,
    detail: u64,
    #[cfg(not(feature = "ea-protected"))]
    firmware: Option<(&firmware_display::Handoff, &DeviceTable, Option<&iommu::DmaRemapper>)>,
    boot_log: &mut mboot::boot_log::BootLog,
) -> u64 {
    if len > MAX_CONSOLE_WRITE {
        return HYPERCALL_INVALID_ARGUMENT;
    }
    let Some(host_address) = memory.guest_host_address(address, len) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    // SAFETY: `guest_host_address` checked the complete immutable guest range and
    // the vCPU is stopped for the duration of this read.
    let bytes = unsafe { core::slice::from_raw_parts(host_address as *const u8, len as usize) };
    let allow_display = matches!(role, DomainRole::System | DomainRole::Hardware);
    let allow_device_status = role == DomainRole::Hardware;
    if !SERIAL_DIAGNOSTICS {
        // Diagnostic only. A guest report never grants authority or changes its state.
        if role == DomainRole::Application && format == ManifestImageFormat::LinuxPvh
            && detail == 0 && bytes == b"mochiOS Linux application init started\n"
        {
            serial::print(format_args!("[Domain {}] mochiOS Linux application init started\n", domain_id.get()));
        }
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM application message received\n"
        {
            serial::print(format_args!("[Domain {}] IPM application message received\n", domain_id.get()));
        }
        if domain_id.get() == 4 && detail == 0 && bytes == b"IPM application delivery confirmed on stop\n" {
            serial::print(format_args!("[Domain 4] IPM application delivery confirmed on stop\n"));
        }
        if domain_id.get() == 4 && detail == 0 && bytes == b"IPM queued application message cancelled\n" {
            serial::print(format_args!("[Domain 4] IPM queued application message cancelled\n"));
        }
        #[cfg(feature = "ea-process-share-test")]
        if domain_id.get() == 1 && allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM application mapping reference verified once\n"
        {
            serial::print(format_args!("[Domain 1] IPM application mapping reference verified once\n"));
        }
        #[cfg(feature = "ea-process-share-test")]
        if domain_id.get() == 3 && detail == 0 && bytes == b"Application share limits verified\n" {
            serial::print(format_args!("[Domain 3] Application share limits verified\n"));
        }
        if domain_id.get() == 4 && detail == 0 && bytes == b"IPM application offer cancelled\n" {
            serial::print(format_args!("[Domain 4] IPM application offer cancelled\n"));
        }
        if domain_id.get() == 4 && detail == 0 && bytes == b"IPM application record retired\n" {
            serial::print(format_args!("[Domain 4] IPM application record retired\n"));
        }
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM process control committed\n"
        {
            serial::print(format_args!("[Domain {}] IPM process control committed\n", domain_id.get()));
        }
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM process limits verified\n"
        {
            serial::print(format_args!("[Domain {}] IPM process limits verified\n", domain_id.get()));
        }
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM initial thread committed\n"
        {
            serial::print(format_args!("[Domain {}] IPM initial thread committed\n", domain_id.get()));
        }
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM allocation limits verified\n"
        {
            serial::print(format_args!("[Domain {}] IPM allocation limits verified\n", domain_id.get()));
        }
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM memory allocation committed\n"
        {
            serial::print(format_args!("[Domain {}] IPM memory allocation committed\n", domain_id.get()));
        }
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM memory transfer committed\n"
        {
            serial::print(format_args!("[Domain {}] IPM memory transfer committed\n", domain_id.get()));
        }
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM query channel verified\n"
        {
            serial::print(format_args!("[Domain {}] IPM query channel verified\n", domain_id.get()));
        }
        #[cfg(any(feature = "ea-system-query-test", feature = "ea-system-effect-test"))]
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM stale references rejected\n"
        {
            serial::print(format_args!("[Domain {}] IPM stale references rejected\n", domain_id.get()));
        }
        #[cfg(any(feature = "ea-system-query-test", feature = "ea-system-effect-test"))]
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM prior System requests rejected\n"
        {
            serial::print(format_args!("[Domain {}] IPM prior System requests rejected\n", domain_id.get()));
        }
        #[cfg(feature = "ea-system-effect-test")]
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM signed effect verified\n"
        {
            serial::print(format_args!("[Domain {}] IPM signed effect verified\n", domain_id.get()));
        }
        #[cfg(feature = "ea-system-query-test")]
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM signed query verified\n"
        {
            serial::print(format_args!("[Domain {}] IPM signed query verified\n", domain_id.get()));
        }
        // ゲストの申告は固定文だけを表示する。実行認可には使用しない。
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"[BOOT] init registered\n"
        {
            serial::print(format_args!("[Domain {}] [BOOT] init registered\n", domain_id.get()));
        }
        // Preserve the System kernel's completion marker without enabling
        // arbitrary guest console output in release images.
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"[BOOT] Kernel initialization complete. Entering idle loop...\n"
        {
            serial::print(format_args!(
                "[Domain {}] [BOOT] Kernel initialization complete. Entering idle loop...\n",
                domain_id.get()
            ));
        }
        return HYPERCALL_SUCCESS;
    }
    if allow_display && allow_device_status {
        if bytes == b"BOOT TEXT END\n" && detail == 0 {
            boot_log.finish_console();
            return HYPERCALL_SUCCESS;
        }
        let text = bytes.strip_prefix(b"BOOT TEXT\n").filter(|_| detail == 0);
        if text.is_some() || boot_log.console_started() || boot_log.console_finished() {
            let streamed = text.is_some();
            let text = text.unwrap_or_else(|| bytes.strip_prefix(b"BOOT STATUS\n").unwrap_or(bytes));
            crate::serial::print(format_args!("[Domain {}] {}", domain_id.get(),
                core::str::from_utf8(text).unwrap_or("[non-UTF8 log]\n")));
            if !boot_log.console_finished() {
                boot_log.begin_console();
                boot_log.append(text);
                if !streamed && !text.ends_with(b"\n") { boot_log.append(b"\n"); }
            }
            return HYPERCALL_SUCCESS;
        }
    }
    if let Some(report) = bytes.strip_prefix(b"BOOT LOG\n")
        .filter(|_| allow_display && allow_device_status && detail == 0)
    {
        boot_log.append(report);
        if boot_log.take_failure() {
            crate::display::failure(99);
        }
        crate::serial::print(format_args!("[Domain {}] {}", domain_id.get(),
            core::str::from_utf8(report).unwrap_or("[non-UTF8 log chunk]\n")));
        return HYPERCALL_SUCCESS;
    }
    let Ok(message) = core::str::from_utf8(bytes) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    crate::serial::print(format_args!("[Domain {}] {}", domain_id.get(), message));
    if allow_display {
        if allow_device_status && detail & (1_u64 << 63) != 0 {
            let error = detail & !(1_u64 << 63);
            if (1..=u64::from(u16::MAX) + 1).contains(&error) {
                if bytes.starts_with(b"PCI PROBE REPORT\n") {
                    boot_log.mark_failure_shown();
                    crate::display::mdriver_claim_failure((error - 1) as u16, b"PCI probe failed");
                } else if bytes.starts_with(b"GPU PROBE REPORT ") || bytes.starts_with(b"GPU MMIO CHECK\n") {
                    boot_log.mark_failure_shown();
                    #[cfg(not(feature = "ea-protected"))]
                    if let Some((handoff, devices, remapper)) = firmware {
                        handoff.diagnose(domain_id.get(), memory, devices, remapper);
                    }
                    crate::display::mdriver_claim_failure((error - 1) as u16, b"GPU probe failed");
                } else if !boot_log.failure_shown() {
                    crate::display::mdriver_claim_failure((error - 1) as u16, bytes);
                }
            }
        }
    }
    HYPERCALL_SUCCESS
}

fn claim_pci_device(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    devices: &mut DeviceTable,
    assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
    memory_map: &BootMemoryMap,
    requester: u16,
    window: Option<(&mboot::effect::device_window::Window, u8)>,
) -> bool {
    let domain_id = runtime_domains[index].domain.id().get();
    if devices.can_claim(domain_id, requester).is_err() {
        display::mdriver_claim_failure(requester, b"POLICY ERROR");
        return false;
    }
    let mut descriptor = match unsafe { pci::probe_descriptor(requester) } {
        Ok(descriptor) => descriptor,
        Err(error) => {
            log!(
                "PCI requester {:04x} resource probe failed: {:?}",
                requester,
                error
            );
            let stage = match error {
                pci::PciError::InvalidRequester => b"BDF ERROR" as &[u8],
                pci::PciError::InvalidState => b"STATE ERROR",
                pci::PciError::Probe(..) | pci::PciError::CapabilitySize { .. }
                    | pci::PciError::TransactionsPending(_) => b"PCI CONFIG ERROR",
                pci::PciError::DeviceNotReady => b"POWER STATE ERROR",
                pci::PciError::UnsupportedHeader => b"HEADER ERROR",
                pci::PciError::UnsupportedBar => b"BAR TYPE ERROR",
                pci::PciError::MissingMemoryBar => b"NO MEMORY BAR",
                pci::PciError::InvalidBar => b"BAR VALUE ERROR",
                pci::PciError::DeviceWindowExhausted => b"WINDOW ERROR",
                pci::PciError::InterruptUnavailable => b"IRQ ERROR",
                pci::PciError::RegisterWriteFailed => b"PCI WRITE ERROR",
                pci::PciError::QuarantineLost => b"PCI QUARANTINE ERROR",
            };
            if error == pci::PciError::InvalidBar {
                if let Some(failure) = pci::last_bar_probe_failure() {
                    display::mdriver_bar_value_failure(requester, failure);
                } else {
                    display::mdriver_claim_failure(requester, stage);
                }
            } else {
                display::mdriver_claim_failure(requester, stage);
            }
            return false;
        }
    };
    if descriptor.bars[..descriptor.bar_count]
        .iter()
        .any(|bar| {
            bar.host_page_range()
                .is_none_or(|(start, len)| !memory_map.allows_device_mmio(start, len))
        })
    {
        log!("PCI requester {:04x} exposed an unsafe MMIO BAR", requester);
        display::mdriver_claim_failure(requester, b"MMIO ERROR");
        return false;
    }
    let window_start = external_device_window_start(runtime_domains[index].domain.nested_pages());
    let native = runtime_domains[index].image_format == ManifestImageFormat::NativeElf;
    let isolated_driver = runtime_domains[index].domain.role() == DomainRole::Driver;
    if isolated_driver {
        let valid = match window {
            Some((policy, profile)) => policy.matches_owner(profile, domain_id, requester)
                && unsafe { descriptor.restrict_window(policy, runtime_domains[index].domain.nested_pages().guest_memory_size()) }
                    == Some(policy.access()),
            #[cfg(feature = "qemu-nvme-test")]
            None => descriptor.restrict_nvme().is_some() && unsafe { pci::qemu_nvme::matches_layout(requester) },
            #[cfg(not(feature = "qemu-nvme-test"))]
            None => false,
        };
        let bytes = runtime_domains[index].domain.nested_pages().guest_memory_size();
        if !valid || bytes != window.map_or(mboot::manifest::ISOLATED_DMA_BYTES, |(w, _)| w.access().dma_bytes) {
            return false;
        }
    }
    // Linux rebuilds its virtual BARs from the resource table. Keep the
    // isolated controller inside the guest address width even with high MMIO.
    let code = runtime_domains[index].excluded;
    let bytes = runtime_domains[index].domain.nested_pages().guest_memory_size();
    if isolated_driver && !code.covers(driver_stage_start(bytes), bytes) {
        return false;
    }
    let resources = if native || isolated_driver {
        assignments.insert_native(domain_id, descriptor, window_start, DEVICE_WINDOW_BYTES)
    } else {
        assignments.insert(domain_id, descriptor, window_start, DEVICE_WINDOW_LIMIT - window_start)
    };
    let bars = match resources {
        Ok(bars) => {
            let mut copied = [pci::PciBar::default(); pci::MAX_DEVICE_BARS];
            copied[..bars.len()].copy_from_slice(bars);
            copied
        }
        Err(error) => {
            log!(
                "PCI requester {:04x} device window allocation failed: {:?}",
                requester,
                error
            );
            for bar in descriptor.bars[..descriptor.bar_count]
                .iter()
                .filter(|bar| bar.length != 0)
            {
                log!(
                    "PCI requester {:04x} BAR{} range={:#x}..{:#x}",
                    requester,
                    bar.index,
                    bar.physical_address,
                    bar.physical_address.saturating_add(bar.length)
                );
            }
            display::mdriver_claim_failure(requester, b"WINDOW ERROR");
            return false;
        }
    };
    let nested_root = runtime_domains[index].domain.nested_pages().hardware_root();
    let mut mapped_bars = [pci::PciBar::default(); pci::MAX_DEVICE_BARS];
    let mut mapped_count = 0;
    for bar in bars.iter().filter(|bar| bar.length != 0) {
        let Some((guest_start, mapped_len)) = bar.guest_page_range() else {
            if !rollback_pci_mapping(
                index,
                runtime_domains,
                assignments,
                requester,
                mapped_bars,
            ) {
                halt_with_error("PCI mapping rollback", mboot::Error::InvalidState)
            }
            display::mdriver_claim_failure(requester, b"EPT RANGE ERROR");
            return false;
        };
        let Some((host_start, _)) = bar.host_page_range() else {
            if !rollback_pci_mapping(
                index,
                runtime_domains,
                assignments,
                requester,
                mapped_bars,
            ) {
                halt_with_error("PCI mapping rollback", mboot::Error::InvalidState)
            }
            display::mdriver_claim_failure(requester, b"EPT RANGE ERROR");
            return false;
        };
        let nested = runtime_domains[index].domain.nested_pages();
        // Native guests start with a minimal page table covering RAM only.
        // Nested translation still controls every individual MMIO page.
        let mapped = unsafe {
            if native {
                nested.map_guest_identity_device_range(guest_start, mapped_len)
            } else {
                Ok(())
            }
            .and_then(|()| nested.map_device_range(guest_start, host_start, mapped_len))
        };
        if mapped.is_err() {
            if !rollback_pci_mapping(
                index,
                runtime_domains,
                assignments,
                requester,
                mapped_bars,
            ) {
                halt_with_error("PCI mapping rollback", mboot::Error::InvalidState)
            }
            display::mdriver_claim_failure(requester, b"EPT ERROR");
            return false;
        }
        mapped_bars[mapped_count] = *bar;
        mapped_count += 1;
    }
    if unsafe {
        runtime_domains[index]
            .virtualization
            .flush_nested(nested_root)
    }
    .is_err()
    {
        if !rollback_pci_mapping(index, runtime_domains, assignments, requester, bars) {
            halt_with_error("PCI mapping rollback", mboot::Error::InvalidState)
        }
        display::mdriver_claim_failure(requester, b"EPT FLUSH ERROR");
        return false;
    }
    let Some(remapper) = dma_remapper.as_mut() else {
        if !rollback_pci_mapping(index, runtime_domains, assignments, requester, bars) {
            halt_with_error("PCI mapping rollback", mboot::Error::InvalidState)
        }
        display::mdriver_claim_failure(requester, b"IOMMU ERROR");
        return false;
    };
    if devices.is_firmware_deferred(requester) {
        display::gpu_dma_transition(requester, b"GPU IOMMU");
        let takeover = unsafe {
            remapper.take_over_deferred_display(0, requester, |stage| {
                let label: &[u8] = match stage {
                    IntelTransitionStage::Tables => b"IOMMU TABLES",
                    IntelTransitionStage::Disable => b"IOMMU DISABLE",
                    IntelTransitionStage::WriteBuffer => b"IOMMU WRITE BUFFER",
                    IntelTransitionStage::Root => b"IOMMU ROOT",
                    IntelTransitionStage::Context => b"IOMMU CONTEXT",
                    IntelTransitionStage::Iotlb => b"IOMMU IOTLB",
                    IntelTransitionStage::ProtectedMemory => b"IOMMU PROTECTED",
                    IntelTransitionStage::Enable {
                        global_status,
                        fault_status,
                        root_table,
                    } => {
                        display::iommu_register_state(
                            requester,
                            global_status,
                            fault_status,
                            root_table,
                        );
                        return;
                    }
                };
                display::gpu_dma_transition(requester, label);
            })
        };
        if takeover.is_err() {
            let registers = unsafe { remapper.intel_register_snapshot(0, requester) };
            if !rollback_pci_mapping(index, runtime_domains, assignments, requester, bars) {
                halt_with_error("PCI mapping rollback", mboot::Error::InvalidState)
            }
            if let Some(registers) = registers {
                display::iommu_register_failure(
                    requester,
                    registers.global_status,
                    registers.fault_status,
                    registers.root_table,
                );
            } else {
                display::mdriver_claim_failure(requester, b"IOMMU HANDOFF ERROR");
            }
            return false;
        }
        display::gpu_dma_transition(requester, b"IOMMU DMA MAP");
    }
    let guest_base = runtime_domains[index].domain.nested_pages().guest_base();
    let guest_size = runtime_domains[index]
        .domain
        .nested_pages()
        .guest_memory_size();
    // The block adapter exposes only its six virtqueue and transfer pages at IOVA 0.
    #[cfg(feature = "ea-protected")]
    let (guest_base, guest_size) = if isolated_driver {
        // IOVA と GPA は一致するが、実行区間のリーフは作成しない。
        (guest_base, guest_size)
    } else {
        let Some(start) = guest_base.checked_add(DATA_DMA_OFFSET) else {
            return false;
        };
        if guest_size < DATA_DMA_OFFSET + DATA_DMA_BYTES {
            return false;
        }
        (start, DATA_DMA_BYTES)
    };
    if let Err(error) = unsafe { remapper.assign_excluding(0, requester, domain_id, guest_base, guest_size, &code) } {
        if let Err(cause) = remapper.check_revocation() {
            let failure = pci::revocation::Failure::Dma(requester, cause);
            pci_shutdown::failed(failure, devices, assignments, Some(remapper));
        }
        log!(
            "PCI requester {:04x} DMA mapping failed for Domain {}: {:?}",
            requester,
            domain_id,
            error
        );
        if !rollback_pci_mapping(index, runtime_domains, assignments, requester, bars) {
            halt_with_error("PCI mapping rollback", mboot::Error::InvalidState)
        }
        display::mdriver_dma_map_failure(requester, iommu_error_label(error));
        return false;
    }
    let firmware_display = devices.is_firmware_deferred(requester);
    if isolated_driver {
        serial::print(format_args!("[mBoot] Driver {} private RAM={} MiB\n", domain_id, bytes >> 20));
        serial::print(format_args!(
            "[mBoot] DMA code exclusions verified for {:04x} Driver {} including staging, device and grant windows\n",
            requester, domain_id
        ));
    } else {
        log!(
            "PCI {:04x} IOMMU mapped: domain={} IOVA=0..{:#x} -> HPA={:#x}..{:#x} (end exclusive)",
            requester,
            domain_id,
            guest_size,
            guest_base,
            guest_base + guest_size
        );
    }
    if devices.claim(domain_id, requester).is_err() {
        if let Err(cause) = unsafe { remapper.detach(0, requester, domain_id) } {
            let failure = pci::revocation::Failure::Dma(requester, cause);
            pci_shutdown::failed(failure, devices, assignments, Some(remapper));
        }
        if !rollback_pci_mapping(index, runtime_domains, assignments, requester, bars) {
            halt_with_error("PCI mapping rollback", mboot::Error::InvalidState)
        }
        display::mdriver_claim_failure(requester, b"STATE ERROR");
        return false;
    }
    if firmware_display {
        log!(
            "firmware display {:04x} DMA ownership transferred to the Hardware Domain",
            requester
        );
    }
    true
}

fn rollback_pci_mapping(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    assignments: &mut pci::AssignmentTable,
    requester: u16,
    bars: [pci::PciBar; pci::MAX_DEVICE_BARS],
) -> bool {
    let domain_id = runtime_domains[index].domain.id().get();
    let deactivated = unsafe { assignments.deactivate(domain_id, requester) }
        .and_then(|descriptor| unsafe { pci::restore_descriptor(&descriptor) })
        .is_ok();
    let restored = restore_pci_mapping(index, runtime_domains, &bars);
    let removed = assignments.remove(domain_id, requester).is_ok();
    deactivated && restored && removed
}

fn restore_pci_mapping(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    bars: &[pci::PciBar],
) -> bool {
    let nested_root = runtime_domains[index].domain.nested_pages().hardware_root();
    for bar in bars.iter().filter(|bar| bar.length != 0) {
        let Some((guest_start, mapped_len)) = bar.guest_page_range() else {
            return false;
        };
        if unsafe {
            runtime_domains[index]
                .domain
                .nested_pages()
                .unmap_device_range(guest_start, mapped_len)
        }
        .is_err()
        {
            return false;
        }
    }
    unsafe {
        runtime_domains[index]
            .virtualization
            .flush_nested(nested_root)
    }
    .is_ok()
}

fn abi_domain_role(role: DomainRole) -> u32 {
    match role {
        DomainRole::System => DOMAIN_ROLE_SYSTEM,
        DomainRole::Hardware => DOMAIN_ROLE_HARDWARE,
        DomainRole::Application => DOMAIN_ROLE_APPLICATION,
        DomainRole::Ipm => DOMAIN_ROLE_IPM,
        DomainRole::Driver => mnu_abi::hypervisor::DOMAIN_ROLE_DRIVER,
    }
}

#[cfg(feature = "ea-protected")]
fn ea_control_page(caller: &RuntimeDomain, span: u64) -> Option<u64> {
    if caller.domain.id().get() != ea_publication::IPM_DOMAIN
        || caller.domain.role() != DomainRole::Ipm
    {
        return None;
    }
    let memory = caller.domain.nested_pages();
    if ea_publication::PAGE + span > device_window_start(memory) {
        return None;
    }
    memory.guest_host_address(ea_publication::PAGE, span)
}

#[cfg(feature = "ea-protected")]
fn read_code_image(
    domains: &[RuntimeDomain],
    modules: &[Option<mboot::effect::linux_module::Catalog<'_>>],
    index: usize,
    domain: u64,
    page: u64,
    selector: u64,
) -> Option<u64> {
    let caller = &domains[index];
    let address = ea_control_page(caller, 4096)?;
    if caller.restart_count != 0 {
        return None;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, 4096) };

    // 起動前の一覧だけを渡す。これにないページは NPT 側でも実行できない。
    if selector == 3 && domain == 0 && !caller.ready {
        let position = usize::try_from(page).ok()?;
        let target = domains.iter().enumerate().filter(|(_, item)| {
            item.image_format == ManifestImageFormat::LinuxPvh
                && item.restart_count == 0 && !item.started
                && item.domain.nested_pages().linux_code_pages() != 0
        }).nth(position);
        let Some((slot, target)) = target else { return Some(0) };
        out[..8].copy_from_slice(&u64::from(target.domain.id().get()).to_le_bytes());
        out[8..16].copy_from_slice(&(target.domain.nested_pages().linux_code_ranges() as u64).to_le_bytes());
        let Some(catalog) = modules.get(slot)?.as_ref() else { return Some(16) };

        // 一覧とは別に、起動したカーネルの識別値と PVH・DMA の実際の境界を渡す。
        let size = target.domain.nested_pages().guest_memory_size();
        let start = target.boot_ram.start;
        let end = driver_stage_start(size);
        if target.domain.role() != DomainRole::Driver || !target.excluded.covers(start, size)
            || catalog.below_staging(end).ok()? != start
        {
            return None;
        }
        out[16..48].copy_from_slice(&target.images.image_digest);
        out[48..56].copy_from_slice(&start.to_le_bytes());
        out[56..64].copy_from_slice(&end.to_le_bytes());
        let length = 64 + catalog.body().len();
        out.get_mut(64..length)?.copy_from_slice(catalog.body());
        return Some(length as u64);
    }

    let target = domains.iter().find(|item| {
        u64::from(item.domain.id().get()) == domain && item.restart_count == 0
            && (matches!(item.domain.role(), DomainRole::System | DomainRole::Driver)
                || (item.domain.role() == DomainRole::Application && !item.started && !caller.ready
                    && item.image_format == ManifestImageFormat::LinuxPvh && matches!(selector, 1 | 2 | 4)))
    })?;
    if selector == 4 && !caller.ready && !target.started {
        let position = usize::try_from(page).ok()?;
        let range = target.domain.nested_pages().linux_code_range(position)?;
        out[..8].copy_from_slice(&range.start().to_le_bytes());
        out[8..16].copy_from_slice(&(range.start() + range.length()).to_le_bytes());
        return Some(16);
    }
    if selector == 2 && !caller.ready && !target.started
        && target.domain.nested_pages().contains_linux_code(page)
    {
        let host = target.domain.nested_pages().guest_host_address(page, 4096)?;
        let bytes = unsafe { core::slice::from_raw_parts(host as *const u8, 4096) };
        out.copy_from_slice(bytes);
        return Some(4096);
    }

    let original = target.change.as_ref()
        .and_then(|change| change.original(&target.images, page))
        .or_else(|| image::original_code_page(&target.images.image, page).ok())?;

    // 検証済みの ELF のみを読む。実行中のゲスト RAM からは取得しない。
    match selector {
        0 => {
            let backend = match target.domain.backend() {
                BackendKind::IntelVmx => HYPERVISOR_BACKEND_INTEL_VMX,
                BackendKind::AmdSvm => HYPERVISOR_BACKEND_AMD_SVM,
            };
            out[..32].copy_from_slice(&target.images.image_digest);
            out[32..64].copy_from_slice(&cpuid::code_profile(backend));
            Some(64)
        }
        1 => {
            out.copy_from_slice(original);
            Some(4096)
        }
        _ => None,
    }
}

#[cfg(feature = "ea-protected")]
fn decide_linux_boot_code(
    domains: &[RuntimeDomain], index: usize, domain: u64, pages: u64, epoch: u64,
    boot_epoch: core::num::NonZeroU64,
) -> Option<u64> {
    let caller = &domains[index];
    if caller.domain.role() != DomainRole::Ipm || caller.ready || caller.restart_count != 0
        || epoch != boot_epoch.get()
    {
        return None;
    }
    let target = domains.iter().find(|item| {
        u64::from(item.domain.id().get()) == domain
            && item.image_format == ManifestImageFormat::LinuxPvh
            && item.restart_count == 0 && !item.started
    })?;
    let memory = target.domain.nested_pages();
    if pages == 0 || pages != memory.linux_code_pages() as u64 {
        return None;
    }
    unsafe { memory.publish_linux_code().ok()? };
    Some(HYPERCALL_SUCCESS)
}

#[cfg(feature = "ea-protected")]
fn verify_code_rule(caller: &RuntimeDomain, size: u64, rule: &[u8]) -> Option<u64> {
    let key = CODE_RULE_KEY?;
    if size > 4096 || caller.restart_count != 0 {
        return None;
    }
    let address = ea_control_page(caller, size)?;

    // IPM の専用制御ページ。署名確認中は単一の vCPU が停止している。
    let file = unsafe { core::slice::from_raw_parts(address as *const u8, size as usize) };
    // 拡張一覧の短い応答は、起動時に固定した一覧全体の署名でのみ認証する。
    if size == 84 && mboot::effect::extended_code_list(rule) {
        let body = mboot::effect::verify_code_rule(rule, key).ok()?;
        if file[..20] != body[..20] || file[20..] != rule[body.len()..] {
            return None;
        }
        return Some(20);
    }
    let body = mboot::effect::verify_code_rule(file, key).ok()?;
    Some(body.len() as u64)
}

#[cfg(feature = "ea-protected")]
fn ea_owner(caller: &RuntimeDomain) -> mboot::effect::DomainGeneration {
    mboot::effect::DomainGeneration {
        domain: caller.domain.id(),
        generation: core::num::NonZeroU64::new(u64::from(caller.restart_count) + 1).unwrap(),
    }
}

#[cfg(feature = "ea-protected")]
fn handle_ea_publication(
    publication: &mut ea_publication::Publication,
    domains: &mut [RuntimeDomain],
    index: usize,
    exit: mboot::VmExit,
) -> u64 {
    use ea_publication::{FRAME_LIMIT, READ_VIEW, READ_VIEW_PLAN, SEAL, SEAL_LIMIT};

    let caller = &domains[index];
    if exit.arg2 != 0 && exit.hypercall_number != READ_VIEW_PLAN {
        return HYPERCALL_INVALID_ARGUMENT;
    }
    if matches!(exit.hypercall_number, ea_publication::SEAL_LOGICAL_RESUME | ea_publication::VERIFY_LOGICAL_RESUME) {
        if exit.arg0 == 0 || exit.arg0 > FRAME_LIMIT as u64 || exit.arg1 == 0 || exit.arg1 > 2048 {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let Some(guest) = ea_control_page(caller, (exit.arg0 + exit.arg1).max(64)) else {
            return HYPERCALL_INVALID_ARGUMENT;
        };
        // 停止中の IPM が占有するページ。固定または照合の成功後にだけ応答で上書きする。
        let bytes = unsafe { core::slice::from_raw_parts(guest as *const u8, (exit.arg0 + exit.arg1) as usize) };
        let (projection, state) = bytes.split_at(exit.arg0 as usize);
        let Some(candidate) = publication.logical_descriptor(
            ea_owner(caller), exit.hypercall_number, projection, state,
        ) else {
            return HYPERCALL_INVALID_ARGUMENT;
        };
        unsafe {
            copy_nonoverlapping(candidate.digest.as_ptr(), guest as *mut u8, 32);
            copy_nonoverlapping(candidate.projection_digest.as_ptr(), (guest + 32) as *mut u8, 32);
        }
        return 64;
    }
    let resume = exit.hypercall_number == ea_publication::RECOVERY_SEAL;
    let capacity = if exit.hypercall_number == SEAL || resume { SEAL_LIMIT } else { FRAME_LIMIT };
    let Some(guest) = ea_control_page(caller, capacity as u64) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    let owner = ea_owner(caller);
    if exit.hypercall_number == SEAL || resume {
        let return_digest = !resume && exit.arg1 == 32;
        if (exit.arg1 != 0 && !return_digest) || exit.arg0 == 0 || exit.arg0 > SEAL_LIMIT as u64 {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        if resume && !publication.stopped() {
            return HYPERCALL_INVALID_ARGUMENT;
        }

        // 初回と再開では全ページが私有状態。複数要求の追加時は既存の共有を維持する。
        let valid = if resume {
            check_resume_backing(publication, domains, index, ResumeStage::Seal)
        } else {
            publication.backing().is_some() || publication.check_backing(mapping_backing(domains, index), true)
        };
        if !valid {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let size = exit.arg0 as usize;
        let mut message = [0; SEAL_LIMIT];
        // SAFETY: 上で確認した停止中のIPM専用ページから、許可表だけを取り込む。
        unsafe { copy_nonoverlapping(guest as *const u8, message.as_mut_ptr(), size) };
        if resume {
            let Some(candidate) = publication.seal_successor(owner, &message[..size]) else {
                return HYPERCALL_INVALID_ARGUMENT;
            };
            // IPM の専用ページの先頭 32 バイトは上で検査済み。
            unsafe { copy_nonoverlapping(candidate.projection_digest.as_ptr(), guest as *mut u8, 32) };
            return candidate.expected_generation.get();
        }
        let Some(candidate) = publication.seal(owner, &message[..size]) else {
            return HYPERCALL_INVALID_ARGUMENT;
        };
        #[cfg(feature = "ea-reply-loss-test")]
        serial::print(format_args!("[mBoot] EA recovery: SEAL\n"));
        if return_digest {
            let digest = &candidate.projection_digest;
            // SAFETY: The checked control page still belongs to the stopped IPM.
            unsafe { copy_nonoverlapping(digest.as_ptr(), guest as *mut u8, digest.len()) };
        }
        return candidate.reference.id.get();
    }

    if exit.hypercall_number == ea_publication::MEASURE && exit.arg0 == 512 && exit.arg1 == 0 {
        use sha2::{Digest, Sha256};

        // ファイル用の一セクターだけを追加で受け付ける。通常の要求長は変えない。
        let Some(block) = ea_control_page(caller, 512) else {
            return HYPERCALL_INVALID_ARGUMENT;
        };
        let digest = Sha256::digest(unsafe { core::slice::from_raw_parts(block as *const u8, 512) });
        unsafe { copy_nonoverlapping(digest.as_ptr(), block as *mut u8, digest.len()) };
        return digest.len() as u64;
    }
    let mut message = [0; FRAME_LIMIT];
    if exit.hypercall_number == ea_publication::RECOVERY_CHECK {
        if publication.recovery_backing_lost(owner, exit.arg0, exit.arg1) {
            return 0;
        }
        let Some((epoch, digest)) = publication.recovery_evidence(owner, exit.arg0, exit.arg1) else {
            return HYPERCALL_INVALID_ARGUMENT;
        };
        #[cfg(feature = "ea-recovery-backing-test")]
        let moved = core::mem::replace(&mut publication.recovery_observed, true);
        #[cfg(feature = "ea-recovery-backing-test")]
        let current = if moved {
            inspect_recovery_move(domains, index)
        } else {
            mapping_backing(domains, index)
        };
        #[cfg(not(feature = "ea-recovery-backing-test"))]
        let current = mapping_backing(domains, index);

        // 発行世代は常に非ゼロ。実体が変わった場合は停止証拠を渡さない。
        if !publication.check_backing(current, false) {
            #[cfg(feature = "ea-recovery-backing-test")]
            if moved {
                let restored = mapping_backing(domains, index);
                if restored.is_none() || publication.check_backing(restored, false)
                    || publication.recovery_evidence(owner, exit.arg0, exit.arg1).is_some()
                {
                    halt_with_error("EA recovery backing quarantine", mboot::Error::InvalidState);
                }
                serial::print(format_args!("[mBoot] EA recovery: restored backing remains quarantined\n"));
            }
            return 0;
        }
        // 停止済み IPM の検査済み制御ページにだけ停止証拠を渡す。
        unsafe { copy_nonoverlapping(digest.as_ptr(), guest as *mut u8, digest.len()) };
        return epoch;
    }
    let reply = if matches!(exit.hypercall_number, READ_VIEW | READ_VIEW_PLAN) {
        publication.read_view(owner, exit.arg0, exit.arg1, exit.arg2, &mut message)
    } else {
        if exit.arg1 != 0 || exit.arg0 == 0 || exit.arg0 > FRAME_LIMIT as u64 {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let size = exit.arg0 as usize;
        // SAFETY: The IPM's single vCPU is stopped on the measured entry. The
        // checked page is private and the request fits in the dedicated buffer.
        unsafe { copy_nonoverlapping(guest as *const u8, message.as_mut_ptr(), size) };
        if matches!(exit.hypercall_number, ea_publication::LOGICAL_STATUS | ea_publication::LOGICAL_PUBLISH) {
            publication.logical_control(owner, exit.hypercall_number, &mut message, size)
        } else if exit.hypercall_number == ea_publication::LOGICAL_STOP {
            let Some(digest) = publication.record_logical_stop(owner, &message[..size]) else {
                return HYPERCALL_INVALID_ARGUMENT;
            };
            message[..32].copy_from_slice(&digest);
            Some(32)
        } else if exit.hypercall_number == ea_publication::CHECK_LOGICAL_RESUME {
            return if publication.check_logical_resume(owner, &message[..size]) {
                0
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
        } else if exit.hypercall_number == ea_publication::MEASURE {
            use sha2::{Digest, Sha256};

            #[cfg(feature = "ea-reply-loss-test")]
            serial::print(format_args!("[mBoot] EA recovery: MEASURE\n"));
            let digest = Sha256::digest(&message[..size]);
            message[..32].copy_from_slice(&digest);
            Some(32)
        } else {
            if publication.successor_pending() {
                check_resume_backing(publication, domains, index, ResumeStage::Publish);
            }
            let backing = publication.backing();
            let map = |range| handle_ea_mapping(domains, index, range, backing);
            publication.control(owner, &mut message, size, Some(map))
        }
    };
    let Some(length) = reply else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    // SAFETY: The same vCPU remains stopped and the response fits the checked page.
    unsafe { copy_nonoverlapping(message.as_ptr(), guest as *mut u8, length) };
    length as u64
}

#[cfg(feature = "ea-protected")]
fn handle_ea_status_exchange(
    publication: &mut ea_publication::Publication,
    caller: &RuntimeDomain,
    exit: mboot::VmExit,
) -> u64 {
    use ea_publication::{FRAME_LIMIT, STATUS_EXCHANGE, STATUS_PREFIX};

    let generation = u64::from(caller.restart_count) + 1;
    let binding = exit.arg0 == 0 && exit.arg1 == 0;
    if exit.arg2 != 0
        || (!binding && (exit.arg0 == 0 || exit.arg1 != generation))
        || exit.arg0 > FRAME_LIMIT as u64
    {
        return HYPERCALL_INVALID_ARGUMENT;
    }
    let Some(guest) = ea_control_page(caller, (FRAME_LIMIT + STATUS_PREFIX) as u64) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    let mut message = [0; FRAME_LIMIT];
    let length = if binding {
        0
    } else {
        // SAFETY: The diagnostic IPM has one vCPU, stopped at VM exit. The
        // checked page is private and the request fits within the validated span.
        unsafe { copy_nonoverlapping(guest as *const u8, message.as_mut_ptr(), exit.arg0 as usize) };
        let Some(length) = publication.exchange_status(ea_owner(caller), &mut message, exit.arg0 as usize) else {
            return HYPERCALL_INVALID_ARGUMENT;
        };
        length
    };
    let mut prefix = [0; STATUS_PREFIX];
    prefix[..8].copy_from_slice(&STATUS_EXCHANGE.to_le_bytes());
    prefix[8..].copy_from_slice(&generation.to_le_bytes());
    // SAFETY: The same vCPU is still stopped. Both writes fit the checked span
    // and the metadata comes from mBoot state, independently of guest bytes.
    unsafe {
        copy_nonoverlapping(prefix.as_ptr(), guest as *mut u8, STATUS_PREFIX);
        copy_nonoverlapping(message.as_ptr(), (guest as *mut u8).add(STATUS_PREFIX), length);
    }
    (STATUS_PREFIX + length) as u64
}

#[cfg(feature = "ea-protected")]
enum ResumeStage {
    Seal,
    Publish,
}

#[cfg(feature = "ea-protected")]
fn check_resume_backing(
    publication: &mut ea_publication::Publication,
    domains: &[RuntimeDomain],
    index: usize,
    _stage: ResumeStage,
) -> bool {
    #[cfg(any(feature = "ea-seal-backing-test", feature = "ea-publication-backing-test"))]
    if publication.backing().is_some() {
        let stage = match _stage {
            ResumeStage::Seal if cfg!(feature = "ea-seal-backing-test") => Some("seal"),
            ResumeStage::Publish if cfg!(feature = "ea-publication-backing-test") => Some("publication"),
            _ => None,
        };
        if let Some(name) = stage {
            serial::print(format_args!("[mBoot] EA recovery: moved backing before {}\n", name));
            return publication.check_backing(inspect_recovery_move(domains, index), false);
        }
    }
    publication.check_backing(mapping_backing(domains, index), false)
}

#[cfg(any(feature = "ea-recovery-backing-test", feature = "ea-publication-backing-test", feature = "ea-seal-backing-test",
          feature = "ea-process-share-test"))]
fn inspect_recovery_move(domains: &[RuntimeDomain], index: usize) -> Option<mboot::memory::MappingBacking> {
    use ea_publication::{MAPPING_PAGE, MAPPING_WINDOW};
    use mboot::memory::{EffectGuestRange, MappingBacking};

    let (source, target) = mapping_tables(domains, index).expect("recovery test tables");
    let range = EffectGuestRange::new(MAPPING_PAGE, MAPPING_WINDOW).expect("recovery test range");
    // 制御呼び出し中は両ドメインが停止しており、復元が終わるまで再入場させない。
    unsafe { MappingBacking::inspect_moved_tail(source, target, range) }
        .unwrap_or_else(|error| halt_with_error("EA recovery backing fixture", error))
}

#[cfg(feature = "ea-protected")]
fn mapping_backing(domains: &[RuntimeDomain], index: usize) -> Option<mboot::memory::MappingBacking> {
    use ea_publication::{MAPPING_PAGE, MAPPING_WINDOW};
    use mboot::memory::{EffectGuestRange, MappingBacking};

    let (left, right) = mapping_tables(domains, index)?;
    let range = EffectGuestRange::new(MAPPING_PAGE, MAPPING_WINDOW).ok()?;
    // 制御呼び出し中は両ドメインとページテーブルの更新が停止している。
    unsafe { MappingBacking::inspect(left, right, range).ok() }
}

#[cfg(feature = "ea-protected")]
fn mapping_tables(domains: &[RuntimeDomain], index: usize)
    -> Option<(&mboot::memory::NestedPageTable, &mboot::memory::NestedPageTable)>
{
    use ea_publication::{MAPPING_DOMAIN, MAPPING_PAGE, MAPPING_WINDOW};

    let source = &domains[index];
    let target = domains.iter().find(|vm| vm.domain.id().get() == MAPPING_DOMAIN)?;
    if source.restart_count != 0 || target.restart_count != 0 || target.domain.role() != DomainRole::System {
        return None;
    }

    let left = source.domain.nested_pages();
    let right = target.domain.nested_pages();
    if MAPPING_PAGE + MAPPING_WINDOW > device_window_start(left).min(device_window_start(right)) {
        return None;
    }
    Some((left, right))
}

#[cfg(feature = "ea-protected")]
fn handle_ea_mapping(
    domains: &mut [RuntimeDomain],
    caller_index: usize,
    range: mboot::memory::EffectGuestRange,
    backing: Option<mboot::memory::MappingBacking>,
) -> mboot::effect::Handoff {
    use mboot::effect::Handoff;
    use ea_publication::{IPM_DOMAIN, MAPPING_DOMAIN};

    let end = range.start() + range.length();

    let caller = &domains[caller_index].domain;
    let source = caller.nested_pages();
    if caller.id().get() != IPM_DOMAIN
        || caller.role() != DomainRole::Ipm
        || end > device_window_start(source)
    {
        return Handoff::NotIssued;
    }
    let Some(backing) = backing else {
        return Handoff::NotIssued;
    };
    let Some(index) = domains.iter().position(|runtime| {
        runtime.domain.id().get() == MAPPING_DOMAIN
            && runtime.restart_count == 0
            && runtime.domain.role() == DomainRole::System
            && runtime.domain.state() == DomainState::Running
            && runtime.started
    }) else {
        return Handoff::NotIssued;
    };
    let memory = domains[index].domain.nested_pages();
    if end > device_window_start(memory) {
        return Handoff::NotIssued;
    }
    // 全 vCPU の停止中に、実ページと読み取り専用の権限を変更前後で照合する。
    match unsafe { backing.install_readonly(source, memory, range) } {
        Ok(false) => return Handoff::NotIssued,
        Err(error) => halt_with_error("EA mapping verification", error),
        Ok(true) => {}
    }

    let target = &mut domains[index];
    let memory = target.domain.nested_pages();
    unsafe {
        if let Err(error) = target.virtualization.flush_nested(memory.hardware_root()) {
            halt_with_error("EA diagnostic mapping flush", error);
        }
    }
    Handoff::HandedOff
}

#[cfg(feature = "ea-protected")]
fn mapping_invalidation(domains: &[RuntimeDomain]) -> ea_publication::Invalidation {
    use ea_publication::{Invalidation, MAPPING_DOMAIN};

    let target = domains.iter().find(|item| item.domain.id().get() == MAPPING_DOMAIN);
    match target {
        Some(item) if item.domain.backend() == BackendKind::AmdSvm => {
            Invalidation::OnEntry(item.virtualization.owner())
        }
        _ => Invalidation::Synchronous,
    }
}

#[cfg(feature = "ea-protected")]
fn drain_mapping_flush(
    publication: &mut ea_publication::Publication,
    domains: &mut [RuntimeDomain],
    scratch: u64,
) {
    let index = domains.iter().position(|item| item.domain.id().get() == ea_publication::MAPPING_DOMAIN)
        .unwrap_or_else(|| halt_with_error("EA mapping owner", mboot::Error::InvalidState));
    let target = &mut domains[index];
    let ticket = publication.flush_ticket(target.virtualization.owner())
        .unwrap_or_else(|| halt_with_error("EA mapping flush ticket", mboot::Error::InvalidState));
    // 全 vCPU は停止中。専用の VMCB と空の NPT は機器にもゲストにも渡さない。
    if let Err(error) = unsafe { target.virtualization.drain_nested(scratch, target.guest) } {
        halt_with_error("EA mapping drain", error);
    }
    confirm_mapping_flush(publication, domains, index, ticket);
}

#[cfg(feature = "ea-protected")]
fn confirm_mapping_flush(
    publication: &mut ea_publication::Publication,
    domains: &[RuntimeDomain],
    index: usize,
    ticket: mboot::effect::FlushTicket,
) {
    let cpu = domains[index].virtualization.owner();
    let target = domains.iter().find(|item| item.domain.id().get() == ea_publication::MAPPING_DOMAIN)
        .unwrap_or_else(|| halt_with_error("EA flush target", mboot::Error::InvalidState));

    // 並行実行した両 CPU が戻った後に、元の私有ページと権限を全範囲で照合する。
    let verified = |backing: mboot::memory::MappingBacking, range| unsafe {
        backing.verify_restored(target.domain.nested_pages(), range).is_ok()
    };
    if target.virtualization.owner() != cpu || !publication.complete_flush(cpu, ticket, verified) {
        halt_with_error("EA revocation flush confirmation", mboot::Error::InvalidState);
    }
}

#[cfg(feature = "ea-protected")]
fn initialize_reserved_window(
    publication: &mut ea_publication::Publication,
    domains: &[RuntimeDomain],
    index: usize,
    exit: mboot::VmExit,
) -> u64 {
    let Some(backing) = publication.take_reserved_window(
        ea_owner(&domains[index]), exit.arg0, exit.arg1, exit.arg2, mapping_backing(domains, index),
    ) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    // 全 vCPU が停止し、起動時に確認した専用の実ページを IPM だけが保持する。
    unsafe { backing.clear_source() };
    serial::print(format_args!("[mBoot] EA reserved window initialized\n"));
    0
}

#[cfg(feature = "ea-protected")]
fn clear_ea_mapping(
    publication: &mut ea_publication::Publication,
    domains: &[RuntimeDomain],
    index: usize,
    exit: mboot::VmExit,
) -> u64 {
    let caller = &domains[index];
    if caller.domain.role() != DomainRole::Ipm || caller.restart_count != 0 {
        return HYPERCALL_INVALID_ARGUMENT;
    }
    let Some(backing) = publication.take_stopped_window(
        ea_owner(caller), exit.arg0, exit.arg1, exit.arg2, mapping_backing(domains, index),
    ) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };

    // 全 vCPU が停止中。照合済みの IPM 私有領域に限り、未共有の部分も含めて消去する。
    unsafe { backing.clear_source() };
    serial::print(format_args!("[mBoot] EA transfer window cleared\n"));
    0
}

#[cfg(feature = "ea-protected")]
fn release_ea_mapping(
    publication: &mut ea_publication::Publication,
    domains: &mut [RuntimeDomain],
    index: usize,
    scratch: u64,
    exit: mboot::VmExit,
) -> u64 {
    let caller = &domains[index];
    if caller.domain.role() != DomainRole::Ipm || caller.restart_count != 0 {
        return HYPERCALL_INVALID_ARGUMENT;
    }
    let owner = ea_owner(caller);
    let result = publication.release_mapping(owner, exit.arg0, exit.arg1, exit.arg2, |backing, range| {
        revoke_ea_mapping(domains, backing, range);
        let target = domains.iter_mut().find(|item| item.domain.id().get() == ea_publication::MAPPING_DOMAIN)
            .expect("missing mapping owner");

        // 全 vCPU の停止中に所有 CPU で無効化を完了し、元の私有ページを読み戻す。
        unsafe {
            if target.domain.backend() == BackendKind::AmdSvm {
                target.virtualization.drain_nested(scratch, target.guest)
                    .unwrap_or_else(|error| halt_with_error("EA individual mapping drain", error));
            }
            backing.verify_restored(target.domain.nested_pages(), range)
                .unwrap_or_else(|error| halt_with_error("EA individual mapping confirmation", error));
        }
        true
    });
    if result.is_some() { 0 } else { HYPERCALL_INVALID_ARGUMENT }
}

#[cfg(feature = "ea-protected")]
fn revoke_ea_mapping(
    domains: &mut [RuntimeDomain],
    backing: mboot::memory::MappingBacking,
    range: mboot::memory::EffectGuestRange,
) {
    use ea_publication::MAPPING_DOMAIN;

    let Some(source) = domains.iter()
        .find(|item| item.domain.id().get() == ea_publication::IPM_DOMAIN)
        .and_then(|item| item.domain.nested_pages().guest_host_address(range.start(), range.length()))
    else {
        halt_with_error("EA revocation source", mboot::Error::InvalidState);
    };
    let Some(target) = domains
        .iter_mut()
        .find(|runtime| runtime.domain.id().get() == MAPPING_DOMAIN)
    else {
        halt_with_error("EA diagnostic revocation target", mboot::Error::InvalidState);
    };
    let memory = target.domain.nested_pages();
    // 元の実ページを復元し、次の入場に向けて変換を無効化するまで全 vCPU を停止する。
    unsafe {
        // 旧割当の不一致を上書きして停止済みと報告してはならない。
        if let Err(error) = backing.remove_readonly(memory, range, source) {
            halt_with_error("EA revocation mapping mismatch", error);
        }
        if let Err(error) = target.virtualization.flush_nested(memory.hardware_root()) {
            halt_with_error("EA diagnostic revocation flush", error);
        }
        // AMD ではこの時点で無効化は未完了。入場後に同じ範囲を再確認する。
        if let Err(error) = backing.verify_restored(memory, range) {
            halt_with_error("EA revocation backing mismatch", error);
        }
    }
}

#[cfg(feature = "ea-protected")]
fn handle_ea_mailbox<const N: usize, const SLOTS: usize>(
    mailbox: &mut ea_mailbox::Mailbox<N, SLOTS>,
    block_access: &mut Option<mboot::effect::BlockAccess>,
    domains: &mut [RuntimeDomain],
    runnable: &mut [bool],
    index: usize,
    channels: &EventChannelTable,
    mut exit: mboot::VmExit,
) -> u64 {
    let caller = &domains[index];
    let domain = caller.domain.id();
    let Some((port, peer, peer_port)) = u32::try_from(exit.arg0)
        .ok()
        .and_then(|port| channels.peer(domain, port).map(|(peer, recipient)| (port, peer, recipient)))
    else {
        return HYPERCALL_INVALID_ARGUMENT;
    };

    if matches!(exit.hypercall_number, ea_mailbox::TAKE_RECEIPT | ea_mailbox::CANCEL_DELIVERY) {
        let endpoint = ea_mailbox::Endpoint { domain: peer, port: peer_port };
        let result = if exit.hypercall_number == ea_mailbox::CANCEL_DELIVERY {
            // 試験では受領票を消費せず、System が同じ端点に要求を出すまで応答を保留する。
            #[cfg(feature = "ea-process-receipt-test")]
            if mailbox.defer_receipt && peer.get() == 1 && peer_port == 11 {
                serial::print(format_args!("[mBoot] Application receipt deferred\n"));
                return HYPERCALL_INVALID_ARGUMENT;
            }
            mailbox.cancel_delivery(endpoint, exit.arg1).map(u64::from)
        } else {
            mailbox.take_receipt(endpoint, exit.arg1).map(|receipt| receipt as u64)
        };
        return result.unwrap_or(HYPERCALL_INVALID_ARGUMENT);
    }
    let timed = exit.hypercall_number == ea_mailbox::TIMED_SEND;
    let tracked = timed || exit.hypercall_number == ea_mailbox::TRACKED_SEND;
    if tracked {
        // 起動番号の検査後は通常の送信と同じ端点、私有ページ、空き枠の検査を通す。
        exit.hypercall_number = ea_mailbox::SEND;
        exit.arg2 = 0;
    }

    // レジスタ経由では、この起動で接続した共有ページの通知だけを受け付ける。
    let mut notice = [0u8; 16];
    let inline = exit.hypercall_number == ea_stream::NOTIFY;
    if inline {
        if N != ea_mailbox::LIMIT
            || caller.domain.role() != DomainRole::System
            || caller.stream != ea_stream::Binding::Connected(peer, port)
        {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        notice[..8].copy_from_slice(&exit.arg1.to_le_bytes());
        notice[8..].copy_from_slice(&exit.arg2.to_le_bytes());
        if port != ea_mailbox::MEMORY_PORT || !notice.starts_with(b"EAS1") {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        exit.hypercall_number = ea_mailbox::SEND;
        exit.arg1 = notice.len() as u64;
        exit.arg2 = 0;
    }

    let memory = caller.domain.nested_pages();
    // Linux owns its low memory. It supplies a private page per transaction.
    let address = match (caller.domain.role(), exit.arg2) {
        (DomainRole::Driver, address) if address >= 4096 && address & 4095 == 0 => address,
        (DomainRole::Driver, _) => return HYPERCALL_INVALID_ARGUMENT,
        (_, _) if exit.hypercall_number == ea_mailbox::SEND_WAIT => ea_mailbox::PAGE,
        (_, 0) => ea_mailbox::PAGE,
        _ => return HYPERCALL_INVALID_ARGUMENT,
    };
    let header = if timed { ea_mailbox::WINDOW_SIZE } else { ea_mailbox::PREFIX };
    let span = (header + N) as u64;
    if address.checked_add(4096).is_none_or(|end| end > device_window_start(memory)) {
        return HYPERCALL_INVALID_ARGUMENT;
    }
    let Some(page) = memory.guest_host_address(address, span) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };

    if matches!(exit.hypercall_number, ea_mailbox::SEND | ea_mailbox::SEND_WAIT) {
        if exit.arg1 == 0 || exit.arg1 > span {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let Some(target) = domains.iter().position(|item| {
            item.domain.id() == peer && item.domain.state() == DomainState::Running
        }) else {
            return HYPERCALL_INVALID_ARGUMENT;
        };
        if exit.hypercall_number == ea_mailbox::SEND_WAIT
            && !matches!(
                (caller.domain.role(), domains[target].domain.role()),
                (DomainRole::Ipm, DomainRole::System | DomainRole::Application)
                    | (DomainRole::System | DomainRole::Application, DomainRole::Ipm)
            )
        {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let sender = ea_mailbox::Endpoint { domain, port };
        let generation = u64::from(caller.restart_count) + 1;
        let recipient_generation = u64::from(domains[target].restart_count) + 1;
        let endpoint = ea_mailbox::Endpoint { domain: peer, port: peer_port };
        if !mailbox.accepts_generation(sender, generation)
            || !mailbox.accepts_generation(endpoint, recipient_generation)
        {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let frame = if timed {
            if port != ea_mailbox::OPERATIONS_PORT || peer_port != ea_mailbox::OPERATIONS_PORT {
                return HYPERCALL_INVALID_ARGUMENT;
            }
            // IPM の退出中に、検査済みの私有ページから期限と本文をまとめて読む。
            unsafe { core::slice::from_raw_parts(page as *const u8, exit.arg1 as usize) }
        } else if inline {
            notice.as_slice()
        } else {
            // SAFETY: The caller is stopped. The checked page is private RAM
            // outside the grant, device and adapter DMA windows.
            let bytes = unsafe { core::slice::from_raw_parts(page as *const u8, exit.arg1 as usize) };
            let outgoing = mailbox.outgoing(sender, bytes);
            #[cfg(any(feature = "ea-system-query-test", feature = "ea-system-effect-test"))]
            if domain.get() == 1 && port == ea_mailbox::OPERATIONS_PORT {
                // 試験時のみ、直接転送・待ち行列に分かれる前の要求全体を照合する。
                let verdict = if outgoing.is_some() { "accepted" } else { "rejected" };
                serial::print(format_args!("[mBoot] System frame {} {:x}\n", verdict, Sha256::digest(bytes)));
            }
            let Some(frame) = outgoing else {
                return HYPERCALL_INVALID_ARGUMENT;
            };
            frame
        };
        let next = if let Some(access) = *block_access {
            let Some(next) = access.on_send(domain.get(), peer.get(), port, peer_port, frame) else {
                return HYPERCALL_INVALID_ARGUMENT;
            };
            Some(next)
        } else {
            None
        };
        let notify = exit.hypercall_number == ea_mailbox::SEND
            && caller.domain.role() == DomainRole::System
            && caller.stream == ea_stream::Binding::Connected(peer, port);
        let receiver = &mut domains[target];
        let port_mask = 1u64.checked_shl(peer_port).unwrap_or(0);
        let direct = (exit.hypercall_number == ea_mailbox::SEND_WAIT || notify)
            && matches!(
                receiver.waiting,
                WaitState::Mailbox { ports, deliver: true } if ports & port_mask != 0
            );

        let mut length = 0;
        let mut result = HYPERCALL_SUCCESS;
        if tracked {
            if receiver.domain.role() != DomainRole::System || receiver.restart_count != 0 {
                return HYPERCALL_INVALID_ARGUMENT;
            }
            let ticket = if timed {
                mailbox.send_timed(domain, endpoint, frame, ea_clock::boundary())
            } else {
                mailbox.send_tracked(domain, endpoint, frame)
            };
            let Some(serial) = ticket else {
                if timed {
                    serial::print(format_args!("[mBoot] timed disclosure refused before queueing\n"));
                }
                return HYPERCALL_INVALID_ARGUMENT;
            };
            result = serial;
        } else if direct {
            // A parked receiver has no queued message on the watched port.
            // Keep the ordinary backpressure check even on direct transfers.
            if mailbox.pending(endpoint) {
                return HYPERCALL_INVALID_ARGUMENT;
            }
            let memory = receiver.domain.nested_pages();
            if ea_mailbox::PAGE + 4096 > device_window_start(memory) {
                return HYPERCALL_INVALID_ARGUMENT;
            }
            let Some(destination) = memory.guest_host_address(ea_mailbox::PAGE, span) else {
                return HYPERCALL_INVALID_ARGUMENT;
            };
            let prefix = ea_mailbox::sender_prefix(domain, generation);
            // SAFETY: Both vCPUs are stopped. Distinct roles and private pages
            // exclude aliasing, and the destination holds PREFIX + N bytes.
            unsafe { write_mailbox(destination, &prefix, frame) };
            length = frame.len() as u64;
        } else if !mailbox.send_to(domain, generation, endpoint, recipient_generation, frame) {
            return HYPERCALL_INVALID_ARGUMENT;
        }

        #[cfg(feature = "ea-process-receipt-test")]
        if port == 11 && peer_port == 11 {
            if tracked && peer.get() == 1 {
                mailbox.defer_receipt = true;
            } else if domain.get() == 1 {
                mailbox.defer_receipt = false;
            }
        }

        *block_access = next;
        let ready = receiver.waiting.wake_for_mailbox(port_mask);
        if ready != 0 {
            receiver.pending_result = ready | (length << ea_mailbox::SIZE_SHIFT);
            runnable[target] = true;
        }
        result
    } else {
        if exit.arg1 != 0 {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let generation = u64::from(caller.restart_count) + 1;
        let endpoint = ea_mailbox::Endpoint { domain, port };
        let size = mailbox.receive_at(endpoint, generation, ea_clock::boundary, |prefix, frame| {
            // 呼び出し元は退出済みで、私有ページの範囲を確認した。
            unsafe { write_mailbox(page, prefix, frame) };
        });
        let Some(size) = size else { return 0 };
        if let Some(access) = block_access {
            access.on_receive(domain.get(), port);
        }
        size as u64
    }
}

#[cfg(feature = "ea-protected")]
unsafe fn write_mailbox(page: u64, prefix: &[u8; ea_mailbox::PREFIX], frame: &[u8]) {
    // SAFETY: The caller supplies a stopped receiver's private, nonoverlapping
    // destination checked for the prefix and the entire bounded frame.
    unsafe {
        copy_nonoverlapping(prefix.as_ptr(), page as *mut u8, prefix.len());
        copy_nonoverlapping(frame.as_ptr(), (page as *mut u8).add(prefix.len()), frame.len());
    }
}

// ストレージ VM の専用キューと転送領域。
const DATA_DMA_OFFSET: u64 = 0x14_0000;
const DATA_DMA_BYTES: u64 = 6 * 4096;

// PVH の予約領域を下へ拡張する。共有窓と機器用のアドレスは変更しない。
const DRIVER_STAGE_SIZE: u64 = if BOOT_CODE_RULE.len() > 4096 {
    CodeStaging::LIST_SIZE
} else {
    CodeStaging::SIZE
};

fn driver_stage_start(bytes: u64) -> u64 {
    let reserved = (MAX_GRANT_WINDOW_PAGES + DEVICE_WINDOW_PAGES) as u64 * 4096 + DRIVER_STAGE_SIZE;
    bytes.saturating_sub(reserved)
}

fn isolated_dma_exclusions(
    kernel: &[u8], bytes: u64, modules: Option<&mboot::effect::linux_module::Catalog<'_>>,
) -> Result<mboot::memory::CodeRanges, mboot::Error> {
    // 実行ページと可変データが重なる旧 Linux イメージは、ページ単位で保護できない。
    image::linux_executable_ranges(kernel)?;
    let mut ranges = image::linux_code_ranges(kernel)?;
    // Linux に渡した通常 RAM の上端から、変更案・機器・共有窓をまとめて除外する。
    let stage = driver_stage_start(bytes);
    let start = match modules {
        Some(catalog) => catalog.below_staging(stage).map_err(|_| mboot::Error::InvalidImage)?,
        None => stage,
    };
    ranges.insert(start, bytes - start)?;
    Ok(ranges)
}

fn grant_window_start(memory: &NestedPageTable) -> u64 {
    memory.guest_memory_size() - grant_window_size(memory)
}

fn grant_window_size(memory: &NestedPageTable) -> u64 {
    let guest_pages = memory.guest_memory_size() / 4096;
    let reserved = (DEVICE_WINDOW_PAGES + 16) as u64;
    let available = guest_pages.saturating_sub(reserved);
    available
        .min(MAX_GRANT_WINDOW_PAGES as u64)
        .max(MIN_GRANT_WINDOW_PAGES as u64)
        * 4096
}

fn external_device_window_start(memory: &NestedPageTable) -> u64 {
    align_up_4k(memory.guest_memory_size().max(DEVICE_WINDOW_START))
}

fn device_window_start(memory: &NestedPageTable) -> u64 {
    grant_window_start(memory) - DEVICE_WINDOW_PAGES as u64 * 4096
}

const fn align_up_4k(value: u64) -> u64 {
    value.saturating_add(0xfff) & !0xfff
}

fn domain_stack_bottom(memory: &NestedPageTable) -> u64 {
    device_window_start(memory) - DOMAIN_STACK_BYTES
}

fn domain_stack_pointer(memory: &NestedPageTable) -> u64 {
    device_window_start(memory) - 16
}

fn grant_window_contains_range(
    memory: &NestedPageTable,
    guest_page: u64,
    page_count: u32,
) -> bool {
    guest_page & 0xfff == 0
        && page_count != 0
        && guest_page >= grant_window_start(memory)
        && u64::from(page_count)
            .checked_mul(4096)
            .and_then(|length| guest_page.checked_add(length))
            .is_some_and(|end| end <= memory.guest_memory_size())
}

// 起動用の一覧は要素を追加する前に確保し、容量超過も UEFI に返す。
fn reserve_vec<T>(count: usize) -> Result<Vec<T>, Status> {
    let mut entries = Vec::new();
    entries.try_reserve_exact(count).map_err(|_| Status::OUT_OF_RESOURCES)?;
    Ok(entries)
}

fn allocate_iommu_resources(
    boot_services: &BootServices,
    topology: iommu::IommuTopology,
    isolated_pages: usize,
) -> Result<Vec<iommu::IommuResources>, Status> {
    let (remapping_pages, domain_pages, command_pages, completion_pages) =
        iommu::IommuResources::required_pages(topology.kind());
    let domain_pages = if isolated_pages != 0 && topology.kind() == IommuKind::AmdVi {
        isolated_pages
    } else {
        domain_pages
    };
    let mut resources = reserve_vec(topology.unit_count())?;
    for _ in topology.units() {
        let remapping_table = allocate_zeroed_pages(boot_services, remapping_pages)?;
        let domain_tables = allocate_optional_zeroed_pages(boot_services, domain_pages)?;
        let command_buffer = allocate_optional_zeroed_pages(boot_services, command_pages)?;
        let completion = allocate_optional_zeroed_pages(boot_services, completion_pages)?;
        resources.push(iommu::IommuResources {
            remapping_table,
            domain_tables,
            domain_table_pages: domain_pages,
            command_buffer,
            completion,
        });
    }
    Ok(resources)
}

fn allocate_optional_zeroed_pages(
    boot_services: &BootServices,
    pages: usize,
) -> Result<u64, Status> {
    if pages == 0 {
        Ok(0)
    } else {
        allocate_zeroed_pages(boot_services, pages)
    }
}

fn allocate_zeroed_pages(boot_services: &BootServices, pages: usize) -> Result<u64, Status> {
    let address = boot_services
        .allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages)
        .map_err(|error| error.status())?;
    unsafe { write_bytes(address as *mut u8, 0, pages * 4096) };
    Ok(address)
}

fn iommu_error_label(error: iommu::Error) -> &'static [u8] {
    match error {
        iommu::Error::InvalidRsdp => b"INVALID RSDP",
        iommu::Error::InvalidTable => b"INVALID TABLE",
        iommu::Error::TooManyUnits => b"TOO MANY UNITS",
        iommu::Error::TooManyReservedMappings => b"TOO MANY RMRR",
        iommu::Error::InvalidResources => b"INVALID RESOURCES",
        iommu::Error::UnsupportedHardware => b"UNSUPPORTED MODE",
        iommu::Error::RegisterWriteFailed => b"REGISTER COMMAND",
        iommu::Error::CommandTimeout => b"COMMAND TIMEOUT",
        iommu::Error::DeviceNotCovered => b"DEVICE UNCOVERED",
        iommu::Error::ReservedDevice => b"RESERVED DEVICE",
        iommu::Error::DomainIdUnavailable => b"DOMAIN ID",
        iommu::Error::TableExhausted => b"TABLE EXHAUSTED",
    }
}

fn allocate_page(boot_services: &BootServices) -> Result<u64, Status> {
    boot_services
        .allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1)
        .map_err(|error| error.status())
}

fn collect_boot_entropy(boot_services: &BootServices) -> Option<[u8; 32]> {
    let mut material = [0u8; 64];
    let firmware_available = boot_services
        .get_handle_for_protocol::<Rng>()
        .ok()
        .and_then(|handle| boot_services.open_protocol_exclusive::<Rng>(handle).ok())
        .is_some_and(|mut rng| rng.get_rng(None, &mut material[..32]).is_ok());
    let hardware_available = cpu::fill_hardware_random(&mut material[32..]);
    if !firmware_available && !hardware_available {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"mBoot Domain entropy root v1");
    hasher.update([u8::from(firmware_available), u8::from(hardware_available)]);
    hasher.update(material);
    material.fill(0);
    Some(hasher.finalize().into())
}

fn derive_domain_entropy(root: &[u8; 32], domain_id: u32, restart_count: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"mBoot Domain entropy v1");
    hasher.update(root);
    hasher.update(domain_id.to_le_bytes());
    hasher.update(restart_count.to_le_bytes());
    hasher.finalize().into()
}

fn allocate_msr_permission_map(
    boot_services: &BootServices,
    backend: BackendKind,
    image_format: ManifestImageFormat,
) -> Result<u64, Status> {
    let address = boot_services
        .allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 2)
        .map_err(|error| error.status())?;
    // AMD's MSRPM occupies two contiguous pages. Setting every bit intercepts
    // every covered RDMSR and WRMSR until mBoot explicitly emulates it.
    unsafe { write_bytes(address as *mut u8, 0xff, 8192) };
    if matches!(
        image_format,
        ManifestImageFormat::LinuxPvh | ManifestImageFormat::NativeElf
    ) {
        for msr in [
            0x174,
            0x175,
            0x176,
            0x277,
            0xc000_0080,
            0xc000_0081,
            0xc000_0082,
            0xc000_0083,
            0xc000_0084,
            0xc000_0100,
            0xc000_0101,
            0xc000_0102,
            0xc000_0103,
        ] {
            unsafe { allow_guest_msr(address, backend, msr) };
        }
    }
    Ok(address)
}

unsafe fn allow_guest_msr(bitmap: u64, backend: BackendKind, msr: u32) {
    match backend {
        BackendKind::IntelVmx => {
            let (index, read_base, write_base) = if msr <= 0x1fff {
                (msr as usize, 0usize, 2048usize)
            } else if (0xc000_0000..=0xc000_1fff).contains(&msr) {
                ((msr - 0xc000_0000) as usize, 1024usize, 3072usize)
            } else {
                return;
            };
            let mask = !(1 << (index & 7));
            unsafe {
                let read = (bitmap as *mut u8).add(read_base + index / 8);
                read.write(read.read() & mask);
                let write = (bitmap as *mut u8).add(write_base + index / 8);
                write.write(write.read() & mask);
            }
        }
        BackendKind::AmdSvm => {
            let index = if msr <= 0x1fff {
                msr as usize
            } else if (0xc000_0000..=0xc000_1fff).contains(&msr) {
                8192 + (msr - 0xc000_0000) as usize
            } else if (0xc001_0000..=0xc001_1fff).contains(&msr) {
                16_384 + (msr - 0xc001_0000) as usize
            } else {
                return;
            };
            let bit = index * 2;
            let byte = unsafe { (bitmap as *mut u8).add(bit / 8) };
            let mask = !(0b11 << (bit & 7));
            unsafe { byte.write(byte.read() & mask) };
        }
    }
}

fn allocate_guest_ram(
    boot_services: &BootServices,
    pages: usize,
    private_driver: bool,
) -> Result<u64, Status> {
    let allocate = |count| boot_services
        .allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, count)
        .map_err(|error| error.status());
    if !private_driver {
        return allocate(pages);
    }

    // Retain the 4 KiB fallback if contiguous memory is tight. Padding
    // stays under firmware ownership and never enters the DMA aperture.
    let padding = iommu::DMA_ALIGNMENT_PAGES - 1;
    let base = match allocate(pages + padding) {
        Ok(base) => base,
        Err(Status::OUT_OF_RESOURCES) => return allocate(pages),
        Err(status) => return Err(status),
    };
    let prefix = (base / 4096).wrapping_neg() as usize & padding;
    let aligned = base + prefix as u64 * 4096;
    // SAFETY: Neither unused end of this fresh allocation has any aliases.
    unsafe {
        if prefix != 0 {
            boot_services
                .free_pages(base, prefix)
                .map_err(|error| error.status())?;
        }
        if prefix < padding {
            boot_services
                .free_pages(aligned + pages as u64 * 4096, padding - prefix)
                .map_err(|error| error.status())?;
        }
    }
    Ok(aligned)
}

// 共有予定の領域も、公開前は一つの物理割り当てとして数える。
#[cfg(feature = "ea-protected")]
fn check_boot_pages(
    domains: &[PreparedDomain],
    shared: &[(u64, usize)],
    private: &[Option<mboot::memory::LinuxExecMemory>],
    topology: Option<&iommu::IommuTopology>,
    units: &[iommu::IommuResources],
) -> Result<(), Status> {
    let mut runs = Vec::new();
    runs.try_reserve(shared.len() + private.len()).map_err(|_| Status::OUT_OF_RESOURCES)?;
    runs.extend_from_slice(shared);
    runs.extend(private.iter().flatten().map(|memory| memory.allocation()));

    for domain in domains {
        let tables = domain.code_reservation.as_ref().map_or(&[][..], |code| code.tables.as_slice());
        let nested = domain.nested_pages.allocations();
        let control = [
            (domain.vcpu_control_page, 1),
            (domain.msr_permission_map, 2),
            (domain.msr_state_page, 1),
            (domain.stage_table, usize::from(domain.stage_table != 0)),
        ];
        runs.try_reserve(nested.len() + control.len() + tables.len()).map_err(|_| Status::OUT_OF_RESOURCES)?;
        runs.extend(nested);
        runs.extend(control);
        runs.extend(tables.iter().map(|&address| (address, 1)));
    }

    if let Some(topology) = topology {
        let (remap, _, commands, completion) = iommu::IommuResources::required_pages(topology.kind());
        for unit in units {
            runs.try_reserve(4).map_err(|_| Status::OUT_OF_RESOURCES)?;
            runs.extend([
                (unit.remapping_table, remap),
                (unit.domain_tables, unit.domain_table_pages),
                (unit.command_buffer, commands),
                (unit.completion, completion),
            ]);
        }
    }
    if topology.is_some_and(|t| runs.iter().any(|&(base, pages)| {
        t.overlaps_reservation(base, (pages as u64).saturating_mul(4096))
    })) {
        return Err(Status::SECURITY_VIOLATION);
    }
    mboot::memory::validate_page_allocations(&mut runs).map_err(|_| Status::SECURITY_VIOLATION)
}

fn allocate_nested_pages(
    boot_services: &BootServices,
    guest_pages: usize,
    private_driver: bool,
    protected_linux: bool,
    aperture: u64,
) -> Result<NestedPageResources, Status> {
    // The isolated driver receives only the compact window used by insert_native.
    let (level3_pages, level2_pages, device_level1_pages) = if private_driver {
        let start = (guest_pages as u64 * 4096).max(DEVICE_WINDOW_START);
        NestedPageResources::compact_device_tables(start, aperture)
            .ok_or(Status::INVALID_PARAMETER)?
    } else {
        (
            SPARSE_LEVEL3_PAGES,
            SPARSE_LEVEL2_PAGES * SPARSE_LEVEL3_PAGES,
            SPARSE_LEVEL1_PAGES,
        )
    };

    let guest_base = allocate_guest_ram(boot_services, guest_pages, private_driver)?;
    let level1_pages =
        if private_driver && !protected_linux
            && NestedPageResources::supports_large_ram(guest_base, guest_pages) {
            0
        } else {
            guest_pages.div_ceil(512)
        };

    let allocate = |count| {
        boot_services
            .allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, count)
            .map_err(|error| error.status())
    };

    Ok(NestedPageResources {
        root: allocate_page(boot_services)?,
        level3: allocate(level3_pages)?,
        level3_pages,
        level2: allocate(level2_pages)?,
        level2_pages,
        level1: if level1_pages == 0 {
            0
        } else {
            allocate(level1_pages)?
        },
        level1_pages,
        device_level1: allocate(device_level1_pages)?,
        device_level1_pages,
        device_state: allocate_page(boot_services)?,
        guest_base,
        guest_pages,
    })
}

fn verify_ipm_modules(image: &[u8], digest: [u8; 32]) -> Result<usize, Status> {
    use mboot::effect::{BootAuthorizationError, ModuleCatalog};

    let mut scratch = Vec::new();
    let result = ModuleCatalog::verify_boot_image_with(image, digest, |len| {
        scratch.try_reserve_exact(len).ok()?;
        scratch.resize(len, 0);
        Some(scratch.as_mut_slice())
    });

    result.map_err(|error| {
        serial::print(format_args!(
            "[mBoot] EA loader error: {}\n[mBoot] IPM boot module verification failed: {:?}\n",
            error.loader_class(), error
        ));
        match error {
            BootAuthorizationError::ScratchTooSmall => Status::OUT_OF_RESOURCES,
            _ => Status::SECURITY_VIOLATION,
        }
    })
}

fn load_domain_images(
    boot_services: &BootServices,
    image_handle: Handle,
    network_bundle: Option<&[u8]>,
    config: &mboot::manifest::ManifestDomain<'_>,
    role: DomainRole,
) -> Result<BootImages, Status> {
    let image = match load_file(
        boot_services,
        image_handle,
        network_bundle,
        config.image_path,
    ) {
        Ok(image) => image,
        Err(status) => {
            log!(
                "failed to load Domain {} image {}: {:?}",
                config.id,
                config.image_path,
                status
            );
            display::failure(7);
            return Err(status);
        }
    };
    if let Err(error) = config.verify_image(&image) {
        serial::print(format_args!(
            "[mBoot] Domain {} image verification failed: {:?}\n",
            config.id, error
        ));
        display::failure(8);
        return Err(Status::SECURITY_VIOLATION);
    }
    let initramfs = match config.initramfs_path {
        Some(path) => {
            let image =
                match load_file(boot_services, image_handle, network_bundle, path) {
                    Ok(image) => image,
                    Err(status) => {
                        log!(
                            "failed to load Domain {} initramfs {}: {:?}",
                            config.id,
                            path,
                            status
                        );
                        display::failure(7);
                        return Err(status);
                    }
                };
            if role == DomainRole::Ipm {
                let count = verify_ipm_modules(&image, config.initramfs_sha256)?;
                display::loading_tick();
                serial::print(format_args!("[mBoot] IPM boot modules verified: {}\n", count));
            } else if let Err(error) = config.verify_initramfs(&image) {
                serial::print(format_args!(
                    "[mBoot] Domain {} initramfs verification failed: {:?}\n",
                    config.id, error
                ));
                display::failure(8);
                return Err(Status::SECURITY_VIOLATION);
            }
            Some(image)
        }
        None => None,
    };
    Ok(BootImages {
        #[cfg(feature = "ea-protected")]
        image_digest: config.image_sha256,
        image,
        initramfs,
    })
}

fn load_file(
    boot_services: &BootServices,
    image: Handle,
    network_bundle: Option<&[u8]>,
    path: &str,
) -> Result<Vec<u8>, Status> {
    if let Some(bytes) = network_bundle {
        let file = NetworkBundle::parse(bytes)
            .and_then(|bundle| bundle.file(path))
            .map_err(|_| Status::LOAD_ERROR)?;
        let mut image = reserve_vec(file.len())?;
        image.extend_from_slice(file);
        return Ok(image);
    }
    let filesystem = boot_services
        .get_image_file_system(image)
        .map_err(|error| error.status())?;
    let mut filesystem = uefi::fs::FileSystem::new(filesystem);
    let path = CString16::try_from(path).map_err(|_| Status::INVALID_PARAMETER)?;
    filesystem.read(path.as_ref()).map_err(|error| match error {
        FsError::Io(io) => io.uefi_error.status(),
        FsError::Path(_) | FsError::Utf8Encoding(_) => Status::LOAD_ERROR,
    })
}

#[cfg(feature = "uefi-net")]
fn load_network_bundle(
    boot_services: &BootServices,
    image_handle: Handle,
) -> Result<Vec<u8>, Status> {
    let device = {
        let loaded_image = boot_services
            .open_protocol_exclusive::<LoadedImage>(image_handle)
            .map_err(|error| error.status())?;
        loaded_image.device().ok_or(Status::UNSUPPORTED)?
    };
    let mut pxe = open_boot_pxe(boot_services, device)?;
    if !pxe.mode().started {
        pxe.start(false).map_err(|error| error.status())?;
    }
    if !pxe.mode().dhcp_ack_received {
        pxe.dhcp(true).map_err(|error| error.status())?;
    }
    if pxe.mode().using_ipv6 {
        return Err(Status::UNSUPPORTED);
    }

    let (server, boot_file) = pxe_boot_source(pxe.mode()).ok_or(Status::NOT_FOUND)?;
    let filename_bytes = sibling_tftp_path(boot_file, NETWORK_BUNDLE_NAME)?;
    let filename =
        CStr8::from_bytes_with_nul(&filename_bytes).map_err(|_| Status::INVALID_PARAMETER)?;
    let size = pxe
        .tftp_get_file_size(&server, filename)
        .map_err(|error| error.status())?;
    let size = usize::try_from(size).map_err(|_| Status::BAD_BUFFER_SIZE)?;
    if !(32..=MAX_NETWORK_BUNDLE_SIZE).contains(&size) {
        return Err(Status::BAD_BUFFER_SIZE);
    }
    let mut bytes = reserve_vec(size)?;
    bytes.resize(size, 0);
    let received = pxe
        .tftp_read_file(&server, filename, Some(&mut bytes))
        .map_err(|error| error.status())?;
    let received = usize::try_from(received).map_err(|_| Status::BAD_BUFFER_SIZE)?;
    if received > bytes.len() {
        return Err(Status::BAD_BUFFER_SIZE);
    }
    bytes.truncate(received);
    NetworkBundle::parse(&bytes).map_err(|_| Status::COMPROMISED_DATA)?;
    Ok(bytes)
}

#[cfg(feature = "uefi-net")]
fn open_boot_pxe<'a>(
    boot_services: &'a BootServices,
    boot_device: Handle,
) -> Result<ScopedProtocol<'a, BaseCode>, Status> {
    if let Ok(protocol) = boot_services.open_protocol_exclusive::<BaseCode>(boot_device) {
        return Ok(protocol);
    }

    let handles = boot_services
        .find_handles::<BaseCode>()
        .map_err(|error| error.status())?;
    let mut fallback = None;
    for handle in handles {
        let Ok(protocol) = boot_services.open_protocol_exclusive::<BaseCode>(handle) else {
            continue;
        };
        if protocol.mode().started {
            return Ok(protocol);
        }
        if fallback.is_none() {
            fallback = Some(protocol);
        }
    }
    fallback.ok_or(Status::NOT_FOUND)
}

#[cfg(feature = "uefi-net")]
fn pxe_boot_source(mode: &Mode) -> Option<(IpAddress, &[u8])> {
    let packets = [
        (mode.pxe_reply_received, &mode.pxe_reply),
        (mode.proxy_offer_received, &mode.proxy_offer),
        (mode.dhcp_ack_received, &mode.dhcp_ack),
    ];
    for (valid, packet) in packets {
        if !valid {
            continue;
        }
        let packet: &DhcpV4Packet = packet.as_ref();
        if packet.bootp_si_addr != [0; 4] {
            return Some((
                IpAddress::new_v4(packet.bootp_si_addr),
                &packet.bootp_boot_file,
            ));
        }
    }
    None
}

#[cfg(feature = "uefi-net")]
fn sibling_tftp_path(boot_file: &[u8], sibling: &[u8]) -> Result<Vec<u8>, Status> {
    let end = boot_file
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(boot_file.len());
    let boot_file = &boot_file[..end];
    if boot_file.iter().any(|byte| !byte.is_ascii() || *byte == 0) {
        return Err(Status::INVALID_PARAMETER);
    }
    let directory_end = boot_file
        .iter()
        .rposition(|byte| *byte == b'/' || *byte == b'\\')
        .map_or(0, |index| index + 1);
    let mut path = Vec::new();
    path.try_reserve_exact(directory_end + sibling.len() + 1)
        .map_err(|_| Status::OUT_OF_RESOURCES)?;
    path.extend_from_slice(&boot_file[..directory_end]);
    path.extend_from_slice(sibling);
    path.push(0);
    Ok(path)
}

fn report_halt(stage: &str) {
    serial::print(format_args!("[mBoot] stopped at {}\n", stage));
}

fn halt_with_error(stage: &str, error: mboot::Error) -> ! {
    report_halt(stage);
    log!("{} initialization failed: {:?}", stage, error);
    match error {
        mboot::Error::VmcsWriteFailed(field) => display::vmcs_failure(field),
        mboot::Error::GuestEntryFailed(instruction_error) => {
            display::vm_entry_failure(instruction_error)
        }
        _ => display::halt_failure(halt_error_code(stage, error), stage, error),
    }
    halt()
}

fn halt_error_code(stage: &str, error: mboot::Error) -> u8 {
    match stage {
        "nested page table" => 20,
        "guest page tables" => 21,
        "Domain image" => 22,
        "PCI ownership policy" => 23,
        "virtualization" => match error {
            mboot::Error::VirtualizationDisabled => 31,
            mboot::Error::NestedPagingUnavailable => 32,
            mboot::Error::InvalidPage => 33,
            mboot::Error::ControlInstructionFailed => 34,
            mboot::Error::ControlRegionTooLarge => 35,
            _ => 30,
        },
        "vCPU creation" => 36,
        "Domain" => 40,
        "Domain boot info" => 41,
        "Domain start" => 42,
        "vCPU entry" => match error {
            mboot::Error::GuestEntryFailed(_) => 51,
            mboot::Error::VmcsLoadFailed => 52,
            _ => 50,
        },
        "Domain Hypercall" => 53,
        "Domain stop" => 54,
        "Event Channel manifest" => 55,
        "Grant translation flush" => 56,
        "Grant unmap" => 57,
        "Grant cleanup" => 58,
        "PCI DMA quarantine" => 17,
        "IOMMU protection" => 19,
        _ => 10,
    }
}

fn halt() -> ! {
    loop {
        // SAFETY: `halt` is only used after interrupts have been disabled.
        unsafe { asm!("hlt", options(nomem, nostack)) };
    }
}
