#![no_std]
#![no_main]

extern crate alloc;

mod display;
#[cfg(feature = "ea-protected")]
mod ea_clock;
#[cfg(feature = "ea-protected")]
mod ea_code;
#[cfg(feature = "ea-protected")]
mod ea_mailbox;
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
use mboot::effect::isolated::{self, Assignment, Phase};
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
const DEVICE_WINDOW_PAGES: usize = 64;
const DEVICE_WINDOW_BYTES: u64 = DEVICE_WINDOW_PAGES as u64 * 4096;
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

macro_rules! log {
    ($($arg:tt)*) => {{
        crate::display::loading_tick();
        if cfg!(debug_assertions) {
            crate::serial::print(format_args!("[mBoot] {}\n", format_args!($($arg)*)))
        }
    }};
}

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
    opregion_storage: Vec<u8>,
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
    excluded: mboot::memory::CodeRanges,
    staging: Option<CodeStaging>,
    #[cfg(feature = "ea-protected")]
    change: Option<ea_code::Change>,
    #[cfg(feature = "ea-protected")]
    clock: Option<ea_clock::Clock>,
    #[cfg(feature = "ea-protected")]
    stream: ea_stream::Binding,
    opregion_storage: Vec<u8>,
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
    intel_graphics_opregion: Option<IntelGraphicsOpRegion>,
    opregion_report: mboot::boot_log::ProbeReport,
    boot_log: mboot::boot_log::BootLog,
}

// Count only the isolated Linux vCPU between device activation and Ready.
// Never log in the measured path or use these counters to authorize access.
#[cfg(feature = "ea-protected")]
#[derive(Default)]
struct DriverExits {
    start: u64,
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

    fn report(&self, end: u64) {
        serial::print(format_args!(
            "[mBoot] isolated NVMe exits={} preempt={} halt={} calls={} msr={} port={} eoi={} ticks={}\n",
            self.total, self.preemptions, self.halts, self.calls, self.msr, self.ports,
            self.eoi, end.wrapping_sub(self.start)
        ));
    }
}

fn prepare_entry(runtime: &mut RuntimeDomain) -> smp::Entry {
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
            serial::print(format_args!("[mBoot] starting mDriver Linux\n"));
        }
        Some(runtime.guest)
    };
    smp::Entry { start, resume: runtime.resume_kind, result: runtime.pending_result }
}

struct IntelGraphicsOpRegion {
    requester: u16,
    guest_address: u64,
    image_size: usize,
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
    let has_display = display::initialize(system_table.boot_services());
    if has_display {
        display::show_loading();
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

    let mut iommu_topology = match rsdp_address {
        // SAFETY: UEFI supplied this ACPI 2.0 RSDP pointer and Boot Services are
        // still active, so the firmware tables remain identity-mapped here.
        Some(address) => match unsafe { iommu::discover(address) } {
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

    let mut prepared_domains: Vec<PreparedDomain> = Vec::with_capacity(manifest.domain_count());
    let mut driver_source: Option<usize> = None;
    let mut runtime_domains: Vec<RuntimeDomain> = Vec::with_capacity(manifest.domain_count());
    let mut runnable = Vec::with_capacity(manifest.domain_count());
    let Ok(ipm_index) = manifest.ipm_index(cfg!(feature = "ea-protected")) else {
        serial::print(format_args!(
            "[mBoot] IPM role does not match the boot profile\n"
        ));
        return Status::SECURITY_VIOLATION;
    };
    let query_only = ipm_index.is_some() && manifest.system_query_only();
    let mut system_domains = 0;
    let mut assignments = Vec::with_capacity(manifest.device_count());
    for index in 0..manifest.device_count() {
        let Ok(device) = manifest.device(index) else {
            return Status::SECURITY_VIOLATION;
        };
        if device.is_isolated_nvme() {
            let Some(access) = Assignment::new(device.domain_id, device.requester) else {
                return Status::SECURITY_VIOLATION;
            };
            assignments.push(access);
        }
    }
    let isolated_nvme = !assignments.is_empty();
    if isolated_nvme && ipm_index.is_none() {
        return Status::SECURITY_VIOLATION;
    }
    #[cfg(feature = "ea-protected")]
    let block_adapter = match manifest.device_count() {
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
        if (config.image_format == ManifestImageFormat::LinuxPvh) != (role == DomainRole::Driver)
            || (role == DomainRole::Driver) != ((block_adapter && config.id == 5)
                || assignments.iter().any(|access| access.owner() == config.id))
            || (role == DomainRole::Driver
                && (!config.is_required()
                    || config.image_path != "\\EFI\\MBOOT\\MDRIVER.ELF"
                    || config.initramfs_path != Some("\\EFI\\MBOOT\\MDRIVER.CPIO")))
            || (role == DomainRole::System && config.initramfs_path.is_some()
                && (config.id != 1
                    || manifest.domain_count() != if block_adapter { 4 } else { 2 + assignments.len() }
                    || manifest.event_channel_count() != if block_adapter { 3 } else { usize::from(query_only) }))
            || config.restart_policy != ManifestRestartPolicy::Never
            || (role == DomainRole::Hardware) != (block_adapter && config.id == 2)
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
        if !config.auto_starts()
            || config.vcpu_count != 1
            || !(MIN_GRANT_WINDOW_PAGES + DEVICE_WINDOW_PAGES + 16..=MAX_GUEST_MEMORY_PAGES)
                .contains(&guest_pages)
        {
            log!("unsupported configuration for Domain {}", config.id);
            display::failure(6);
            return Status::UNSUPPORTED;
        }
        let shared = driver_source.filter(|_| isolated_nvme && role == DomainRole::Driver);
        let images = if let Some(source) = shared {
            let Ok(first) = manifest.domain(source) else {
                return Status::SECURITY_VIOLATION;
            };
            if !config.same_driver_images(&first) {
                return Status::SECURITY_VIOLATION;
            }
            Arc::clone(&prepared_domains[source].images)
        } else {
            let images = match load_domain_images(
                boot_services, image_handle, network_bundle.as_deref(), &config, role,
            ) {
                Ok(images) => images,
                Err(status) => return status,
            };
            if isolated_nvme && role == DomainRole::Driver {
                driver_source = Some(index);
            }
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
            isolated_nvme && role == DomainRole::Driver && backend == BackendKind::AmdSvm;
        let nested_pages = match allocate_nested_pages(boot_services, guest_pages, private_driver) {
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
        let mut code_reservation = if private_driver {
            match ea_code::reserve(config.id, &images.image, images.image_digest) {
                Ok(value) => value,
                Err(_) => return Status::SECURITY_VIOLATION,
            }
        } else {
            None
        };
        #[cfg(feature = "ea-protected")]
        if let Some(reservation) = code_reservation.as_mut().filter(|_| stage_table != 0) {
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
            // Boot Services still own the allocator here. Keep this capacity
            // through all post-exit success and failure paths.
            opregion_storage: if role == DomainRole::Hardware {
                Vec::with_capacity(DEVICE_WINDOW_BYTES as usize)
            } else {
                Vec::new()
            },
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
    if system_domains != 1 {
        log!("Launch Manifest must contain exactly one System Domain");
        display::failure(9);
        return Status::UNSUPPORTED;
    }
    // Prepared and runtime domain indices are identical. Allocate all storage
    // for the lease set while Boot Services are still available.
    let mut direct_indices = Vec::with_capacity(assignments.len());
    let mut isolated_pages = 0;
    let mut nested_pages = 0;
    for access in &assignments {
        let Some(index) = prepared_domains.iter().position(|domain| domain.id == access.owner()) else {
            return Status::SECURITY_VIOLATION;
        };
        let memory = &prepared_domains[index].nested_pages;
        if memory.guest_pages as u64 * 4096 != isolated::NVME.dma_bytes {
            return Status::SECURITY_VIOLATION;
        }

        direct_indices.push(index);
        let Ok(code) = isolated_dma_exclusions(&prepared_domains[index].images.image) else {
            return Status::SECURITY_VIOLATION;
        };
        if !code.fits(isolated::NVME.dma_bytes) {
            return Status::SECURITY_VIOLATION;
        }
        #[cfg(feature = "ea-protected")]
        if let Some(reservation) = &prepared_domains[index].code_reservation {
            nested_pages += reservation.tables.len();
        }
        isolated_pages += iommu::IommuResources::isolated_amd_pages(
            memory.guest_base, isolated::NVME.dma_bytes, &code,
        );
        nested_pages += 2 + usize::from(prepared_domains[index].stage_table != 0)
            + memory.level3_pages + memory.level2_pages
            + memory.level1_pages + memory.device_level1_pages;
    }
    let isolated_table_pages = isolated_nvme.then_some(nested_pages);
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

    let mut device_policies = Vec::with_capacity(manifest.device_count());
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
    if let Some(animation) = loading_animation.take() {
        animation.stop();
    }
    drop(loading_animation);
    #[cfg(feature = "ea-protected")]
    let clock_page = match allocate_optional_zeroed_pages(boot_services, usize::from(ipm_index.is_some())) {
        Ok(page) => page,
        Err(status) => return status,
    };
    let device_ticks_per_ms = if device_policies.is_empty() {
        0
    } else {
        pci::prepare_device_clock(|us| boot_services.stall(us))
    };

    // SAFETY: All required firmware allocations are complete and no boot service
    // is used after this call.
    let (_runtime, firmware_map) =
        unsafe { system_table.exit_boot_services(MemoryType::LOADER_DATA) };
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

    if assignments.iter().any(|access| {
        !iommu_topology.as_ref().is_some_and(|t| {
            t.kind() == IommuKind::AmdVi && t.unit_count() == 1
        }) || !unsafe { pci::isolated_nvme_layout(access.requester()) }
    }) {
        halt_with_error("Unsupported isolated PCI endpoint", mboot::Error::DeviceQuarantineFailed)
    }

    if let Some(topology) = iommu_topology
        .as_ref()
        .filter(|t| ipm_index.is_some() && t.kind() == IommuKind::AmdVi)
    {
        let groups = topology
            .dma_aliases()
            .and_then(|aliases| quarantine.requester_groups(aliases));
        if let Some(groups) = groups.as_ref() {
            serial::print(format_args!(
                "[mBoot] AMD PCI requester groups: {}\n",
                groups.count()
            ));
        } else {
            log!("AMD PCI requester groups unavailable");
        }

        for policy in &device_policies {
            if !groups.as_ref().is_some_and(|g| g.single_requester(policy.requester)) {
                halt_with_error("shared PCI requester", mboot::Error::DeviceQuarantineFailed)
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
        serial::print(format_args!("[mBoot] PCI bus masters disabled before protected dispatch\n"));
    }
    // VT-d can retain only the firmware-declared GOP and stolen-memory ranges
    // while scanout remains active. AMD-Vi does not use that temporary Intel
    // context: quarantine its display until the Hardware Domain owns it.
    let deferred_display = quarantine.display_requester.filter(|requester| {
        ipm_index.is_none()
            && !quarantine.active_requesters().contains(requester)
            && iommu_topology.is_some_and(|topology| {
                topology.kind() == IommuKind::IntelVtd
                    && topology.covers_requester(0, *requester)
            })
    });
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
        if let Some((base, limit)) = unsafe { pci::intel_graphics_stolen_range(requester) } {
            let Some(topology) = iommu_topology.as_mut() else {
                halt_with_error("Intel graphics DMA range", mboot::Error::InvalidState)
            };
            if topology
                .reserve_identity_range(0, requester, base, limit)
                .is_err()
            {
                halt_with_error("Intel graphics DMA range", mboot::Error::InvalidPage)
            }
            log!(
                "PCI display {:04x} retains Intel stolen-memory DMA range {:#x}..={:#x}",
                requester,
                base,
                limit
            );
        }
    }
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
    let mut pci_assignments = pci::AssignmentTable::new();
    log!("PCI ownership table: {} device(s)", devices.len());
    let mut dma_remapper = if let Some(topology) = iommu_topology {
        // SAFETY: Tables were allocated and zeroed before ExitBootServices, PCI
        // bus mastering is disabled, and mBoot now exclusively owns IOMMU MMIO.
        let remapper = match unsafe {
            iommu::DmaRemapper::initialize(topology, &iommu_resources, deferred_display)
        } {
            Ok(remapper) => remapper,
            Err(error) => {
                log!("IOMMU protection initialization failed: {:?}", error);
                display::iommu_initialization_failure(iommu_error_label(error));
                halt()
            }
        };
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
            } else if topology.reserved_mappings().is_empty() {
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
    // SAFETY: Firmware teardown and DMA quarantine are complete. AP resources
    // remain reserved and each AP enters its own descriptor tables and stack.
    match unsafe { host_cpus.start() } {
        Ok(count) => log!("host CPUs online: {} (APs parked)", count),
        Err(_) => halt_with_error("host AP startup", mboot::Error::InvalidState),
    }
    let preemption_timer = unsafe { timer::initialize() };
    if isolated_nvme && !preemption_timer {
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
        if query_only && prepared.role == DomainRole::System {
            if let Err(error) = image::check_system_mailbox(&prepared.images.image, ea_mailbox::PAGE) {
                halt_with_error("System mailbox overlaps image", error);
            }
        }
        #[cfg(not(feature = "ea-protected"))]
        let code = None;
        #[cfg(feature = "ea-protected")]
        // 固定イメージだけを対象にする。動的にコードを配置する OS は別の契約を要する。
        let code = if ipm_index.is_some() && prepared.image_format == ManifestImageFormat::NativeElf
            && (prepared.role == DomainRole::Ipm || prepared.role == DomainRole::Application
                || (prepared.role == DomainRole::System && prepared.images.initramfs.is_none()))
        {
            match image::native_code(&prepared.images.image) {
                Ok(code) if code.start() + code.length() <= ea_mailbox::PAGE => Some(code),
                Ok(_) => halt_with_error("EA code overlaps mailbox", mboot::Error::InvalidPage),
                Err(error) => halt_with_error("EA executable range", error),
            }
        } else {
            None
        };
        // SAFETY: Every page was allocated from UEFI for exclusive mBoot use and
        // remains identity-mapped.
        let nested = match unsafe { NestedPageTable::initialize_with_code(backend, prepared.nested_pages, code) } {
            Ok(table) => table,
            Err(error) => halt_with_error("nested page table", error),
        };
        // SAFETY: This stopped Domain exclusively owns its guest pages.
        let staging = if direct_indices.contains(&index) {
            if device_window_start(&nested) != STAGING_START + CodeStaging::SIZE {
                halt_with_error("driver staging layout", mboot::Error::InvalidPage);
            }
            match unsafe { CodeStaging::install(&nested, STAGING_START, prepared.stage_table) } {
                Ok(stage) => Some(stage),
                Err(error) => halt_with_error("driver staging NPT", error),
            }
        } else {
            None
        };
        #[cfg(feature = "ea-protected")]
        let change = if staging.is_some() {
            // 対象がまだ実行されていない間に元のページを書き込み禁止にする。
            unsafe { ea_code::prepare(&mut prepared, &nested) }
                .unwrap_or_else(|error| halt_with_error("driver code rule", error))
        } else {
            None
        };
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
                    if staging.is_some() { STAGING_START } else { device_window_start(&nested) },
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
        let clock = if ipm_index == Some(index) {
            // IPM のイメージと起動モジュールの配置後、最初の実行前に固定する。
            match unsafe {
                ea_clock::Clock::install(&nested, guest_image.loaded_end(), clock_page, &prepared.entropy_root)
            } {
                Ok(clock) => clock,
                Err(error) => halt_with_error("EA clock page", error),
            }
        } else {
            None
        };
        let mut opregion_storage = prepared.opregion_storage;
        let mut opregion_report = mboot::boot_log::ProbeReport::new();
        let intel_graphics_opregion = if prepared.role == DomainRole::Hardware {
            deferred_display.and_then(|requester| {
                prepare_intel_graphics_opregion(&nested, &memory_map, requester,
                    &mut opregion_report, &mut opregion_storage)
            })
        } else {
            None
        };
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
        if let Err(error) = domain.mark_ready() {
            halt_with_error("Domain", error);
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
        if let Err(error) = domain.start() {
            halt_with_error("Domain start", error);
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
        let excluded = if staging.is_some() {
            isolated_dma_exclusions(&prepared.images.image)
                .unwrap_or_else(|error| halt_with_error("driver exclusions", error))
        } else {
            mboot::memory::CodeRanges::default()
        };
        runtime_domains.push(RuntimeDomain {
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
            intel_graphics_opregion,
            opregion_report,
            opregion_storage,
            boot_log: mboot::boot_log::BootLog::new(),
        });
    }

    #[cfg(feature = "ea-protected")]
    let mut deadline: Option<isolated::Deadline> = None;
    #[cfg(feature = "ea-protected")]
    let mut driver_exits: [DriverExits; mboot::manifest::MAX_DOMAIN_COUNT] =
        core::array::from_fn(|_| DriverExits::default());
    #[cfg(feature = "ea-protected")]
    let mut pending_stop: Option<isolated::StopReason> = None;
    let mut event_channels = EventChannelTable::new();
    #[cfg(feature = "ea-protected")]
    let mut ea_mailbox = ea_mailbox::Mailbox::<{ ea_mailbox::LIMIT }, 4>::new();
    #[cfg(feature = "ea-protected")]
    let mut block_access = block_adapter.then_some(mboot::effect::BlockAccess::Pending);
    #[cfg(feature = "ea-protected")]
    let adapter_index = runtime_domains.iter().position(|item| item.domain.role() == DomainRole::Hardware);
    #[cfg(feature = "ea-protected")]
    let mut block_mailbox = ea_mailbox::Mailbox::<512, 2>::new();
    #[cfg(feature = "ea-protected")]
    let mut ea_publication = ea_publication::Publication::new(
        &runtime_domains[0].entropy_root,
        manifest.recovery_channel().unwrap_or(false),
    );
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
    if block_adapter && !mboot::effect::BlockAccess::channels_connected(&event_channels) {
        halt_with_error("Protected block channels", mboot::Error::InvalidManifest)
    }

    #[cfg(feature = "ea-protected")]
    if !BOOT_CODE_RULE.is_empty() && !runtime_domains.iter().any(|item| item.change.is_some()) {
        halt_with_error("unbound driver code rule", mboot::Error::InvalidState);
    }

    let mut scheduler = CooperativeScheduler::new();
    let mut owners = [None; mboot::manifest::MAX_DOMAIN_COUNT];
    for (slot, runtime) in owners.iter_mut().zip(&runtime_domains) {
        *slot = runtime.virtualization.owner();
    }
    let mut completed = None;
    let frequency = timer::tsc_frequency_hz();
    let slice_ticks = frequency.unwrap_or(0) / 1_000;
    let guest_tsc_khz = cpuid::guest_tsc_khz(frequency, device_ticks_per_ms);
    if isolated_nvme {
        serial::print(format_args!("[mBoot] isolated NVMe TSC kHz={}\n", guest_tsc_khz));
    }

    loop {
        display::loading_tick();
        #[cfg(feature = "ea-protected")]
        let monitor_running = ipm_index.is_some_and(|ipm| {
            runtime_domains[ipm].domain.state() == DomainState::Running
        });
        #[cfg(feature = "ea-protected")]
        let expired = deadline.is_some_and(|limit| limit.expired(timer::now()));
        #[cfg(feature = "ea-protected")]
        let stop = assignments.iter().zip(&direct_indices).find_map(|(access, &driver)| {
            access.stop_reason(runtime_domains[driver].domain.state(), expired)
        });
        #[cfg(feature = "ea-protected")]
        let interrupted = stop.is_some() || (isolated_nvme && !monitor_running)
            || block_access.is_some_and(|access| {
                runtime_domains.iter().any(|runtime| {
                    access.interrupted_by(runtime.domain.id().get(), runtime.domain.state())
                })
            });
        #[cfg(feature = "ea-protected")]
        if interrupted || !monitor_running {
            ea_publication.close();
        }
        #[cfg(feature = "ea-protected")]
        if let Some(range) = ea_publication.residual_mapping() {
            revoke_ea_mapping(&mut runtime_domains, range);
            ea_publication.mapping_revoked(range);
            if !monitor_running {
                if ea_publication.gate_open() || ea_publication.residual_mapping().is_some() {
                    halt_with_error("IPM failure left an active mapping", mboot::Error::InvalidState);
                }
                serial::print(format_args!("[mBoot] IPM unavailable; gate closed and mapping revoked\n"));
            }
        }
        #[cfg(feature = "ea-protected")]
        if interrupted {
            // Both vCPUs are stopped. Revoke any remaining device ownership
            // before stopping dispatch, even if the failing peer was not the owner.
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
                    &mut devices,
                    &mut pci_assignments,
                    &mut dma_remapper,
                );
            }
            if let Some(reason) = stop.filter(|_| monitor_running) {
                serial::print(format_args!("[mBoot] isolated NVMe {}; DMA revoked\n", reason.label()));
                // Do not dispatch a queued exit after revocation. Only IPM
                // may run, to record quarantine before the protected stop.
                deadline = None;
                pending_stop = Some(reason);
                completed = None;
                runnable.fill(false);
                for access in &mut assignments {
                    if access.phase() != Phase::Retired && !access.advance(Phase::Retired) {
                        halt_with_error("Unexpected device state", mboot::Error::InvalidState);
                    }
                }
                notify_revocation(&assignments, ipm_index, &mut runtime_domains, &mut runnable);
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
        let pending_devices = pci::take_pending_device_interrupts();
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
        let queued = completed.take();
        let Some(index) = queued.as_ref().map(|(index, _)| *index)
            .or_else(|| scheduler.next_in_slice(&runnable, timer::now(), slice_ticks)) else {
            if pci_assignments.has_active() {
                // SAFETY: The mBoot IDT owns every enabled device vector. STI is
                // immediately followed by HLT, and the handler returns with IF clear.
                unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)) };
                continue;
            }
            break;
        };
        // No management operation runs until both CPUs have returned. Always
        // consume the second exit before selecting another pair, even if the
        // first exit changes a peer's runnable state.
        let vm_exit = if let Some((_, exit)) = queued {
            exit
        } else {
            let entry = prepare_entry(&mut runtime_domains[index]);
            if let Some(peer) = mboot::scheduler::parallel_peer(&runnable, &owners[..runnable.len()], index) {
                let (runtime, other) = if index < peer {
                    let (left, right) = runtime_domains.split_at_mut(peer);
                    (&mut left[index], &mut right[0])
                } else {
                    let (left, right) = runtime_domains.split_at_mut(index);
                    (&mut right[0], &mut left[peer])
                };
                let other_entry = prepare_entry(other);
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
        let runtime = &mut runtime_domains[index];
        let smp::GuestExit { exit: vm_exit, kernel_hypercall } = match vm_exit {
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
                    &mut devices,
                    &mut pci_assignments,
                    &mut dma_remapper,
                    manifest,
                    raw_reason,
                    instruction_pointer,
                    paging_state,
                );
                continue;
            }
            Err(error) => halt_with_error("vCPU entry", error),
        };
        let slot = runtime.domain.id().get().wrapping_sub(isolated::DRIVER) as usize;
        #[cfg(feature = "ea-protected")]
        if assignments.get(slot).is_some_and(|access| access.phase() == Phase::Active) {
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
            isolate_crashed_domain(
                index,
                &mut runtime_domains,
                &mut runnable,
                &mut grants,
                &mut event_channels,
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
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
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
                manifest,
                vm_exit.raw_reason,
                instruction_pointer,
                0,
            );
            continue;
        }
        runtime.resume_kind = ResumeKind::Hypercall;
        // Hypercalls carry Domain authority and are reserved for its kernel.
        // Reject user instructions without stopping the Domain or dispatching
        // any operation. Resume advances only the rejected instruction.
        if !kernel_hypercall {
            runtime.pending_result = HYPERCALL_UNSUPPORTED;
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if ea_code::handles(vm_exit.hypercall_number) {
            let result = ea_code::dispatch(
                &mut runtime_domains, &mut runnable, index, ipm_index, &assignments, vm_exit,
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

            // After a stream burst the monitor has no pending mailbox reply.
            // It can still opt into delivery while parked, as in SEND_WAIT.
            let receive = !send && monitor && vm_exit.arg1 == 1
                && runtime.stream != ea_stream::Binding::Unbound;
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
                    &mut ea_mailbox, &mut block_access, &mut runtime_domains,
                    &mut runnable, index, &event_channels, vm_exit,
                );
                if result != HYPERCALL_SUCCESS {
                    runtime_domains[index].pending_result = result;
                    continue;
                }
            }
            let runtime = &mut runtime_domains[index];
            let ready = runtime.waiting.wait_for_mailbox(ports, send || receive, |port| {
                ea_mailbox.pending(ea_mailbox::Endpoint { domain, port })
                    || event_channels.peer(domain, port).is_none()
            });

            // The sender can exit first in a paired run. Deliver an already
            // queued notice through the same checked path as an explicit RECEIVE.
            let port = ready.trailing_zeros();
            let mut result = ready;
            if receive && ready.is_power_of_two()
                && matches!(runtime.stream, ea_stream::Binding::Connected(_, p) if p == port)
            {
                let delivery = mboot::VmExit {
                    hypercall_number: ea_mailbox::RECEIVE,
                    arg0: u64::from(port),
                    arg1: 0,
                    arg2: 0,
                    ..vm_exit
                };
                let length = handle_ea_mailbox(
                    &mut ea_mailbox, &mut block_access, &mut runtime_domains,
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
        if matches!(
            vm_exit.hypercall_number,
            ea_mailbox::SEND | ea_mailbox::RECEIVE | ea_stream::NOTIFY
        ) {
            let before = block_access;
            let result = if block_adapter && vm_exit.arg0 == 16 {
                handle_ea_mailbox(
                    &mut block_mailbox, &mut block_access, &mut runtime_domains,
                    &mut runnable, index, &event_channels, vm_exit,
                )
            } else {
                handle_ea_mailbox(
                    &mut ea_mailbox, &mut block_access, &mut runtime_domains,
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
                &runtime_domains, index, vm_exit.arg0, vm_exit.arg1, vm_exit.arg2,
            );
            runtime_domains[index].pending_result = result.unwrap_or(HYPERCALL_INVALID_ARGUMENT);
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::VERIFY_CODE_RULE {
            runtime.pending_result = if ipm_index == Some(index)
                && vm_exit.arg1 == 0 && vm_exit.arg2 == 0
            {
                verify_code_rule(runtime, vm_exit.arg0).unwrap_or(HYPERCALL_INVALID_ARGUMENT)
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
            continue;
        }
        #[cfg(feature = "ea-protected")]
        if vm_exit.hypercall_number == ea_publication::DEVICE_QUARANTINED {
            if ipm_index != Some(index) || !runtime.ready
                || !isolated::acknowledge_next(&mut assignments, vm_exit.arg0, vm_exit.arg1, vm_exit.arg2)
            {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }

            if assignments.iter().any(|access| access.phase() == Phase::Retired) {
                runtime.pending_result = isolated::SEQUENCE;
                continue;
            }
            runnable[index] = false;
            serial::print(format_args!("[mBoot] IPM confirmed device quarantine\n"));
            if let Some(reason) = pending_stop {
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
            } else if block_access.is_some() || isolated_nvme {
                let mut frames = [0; isolated::MAX_OFFER_BYTES];
                let mediated;
                let offer = if let Some(access) = block_access.as_mut() {
                    mediated = access.offer(quarantine.inventory());
                    mediated.as_ref().map(|frame| frame.as_slice())
                } else {
                    isolated::offer_all(&mut assignments, quarantine.inventory(), &mut frames)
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
        if matches!(
            vm_exit.hypercall_number,
            ea_publication::CONTROL | ea_publication::SEAL | ea_publication::READ_VIEW | ea_publication::MEASURE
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
        let mut direct = assignments.get_mut(slot);
        let direct_owner = runtime.domain.role() == DomainRole::Driver
            && direct.as_ref().is_some_and(|state| state.permits_owner(runtime.domain.id().get()));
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
            let destination = owner.domain.nested_pages().output_address(
                vm_exit.arg1, size_of::<PciDeviceInfo>() as u64, &owner.excluded,
            );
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
                        && devices.can_read_config(domain_id, requester) =>
                {
                    runtime_domains[index]
                        .intel_graphics_opregion
                        .as_ref()
                        .filter(|opregion| {
                            opregion.requester == requester && offset == 0xfc
                        })
                        .map(|opregion| opregion.guest_address)
                        .unwrap_or_else(|| {
                            // Do not expose an uncopied host SystemMemory pointer
                            // as a guest address. Other devices/config offsets are unchanged.
                            if requester == 0x10 && offset == 0xfc
                                && unsafe { pci::config_read(requester, 0) }
                                    .is_ok_and(|id| id & 0xffff == 0x8086)
                            {
                                return 0;
                            }
                            unsafe { pci::config_read(requester, offset) }
                                .map_or(HYPERCALL_INVALID_ARGUMENT, u64::from)
                        })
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
            let destination = owner.domain.nested_pages().output_address(
                vm_exit.arg2, size_of::<PciDeviceResource>() as u64, &owner.excluded,
            );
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
                                if manifest.device_count() > 1 {
                                    serial::print(format_args!(
                                        "[mBoot] isolated NVMe {:04x} active for Driver {} queue IRQ {:#x}\n",
                                        requester, domain_id, activation.physical_vectors[1]
                                    ));
                                }
                                driver_exits[index].start = timer::now();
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
        // Stop the driver at its acknowledgement and revoke DMA before reporting completion.
        if direct_owner && vm_exit.hypercall_number == HypercallNumber::Ready as u64 {
            let Some(access) = direct.filter(|access| access.phase() == Phase::Active) else {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            };
            if runtime.ready
                || vm_exit.arg0 != 0 || vm_exit.arg1 != 0 || vm_exit.arg2 != 0
            {
                runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                continue;
            }

            #[cfg(feature = "ea-protected")]
            let ready_ticks = timer::now();
            runnable[index] = false;
            if !release_pci_device(
                index,
                &mut runtime_domains,
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
                access.requester(),
            ) {
                halt_with_error("Isolated device revocation", mboot::Error::InvalidState);
            }
            #[cfg(feature = "ea-protected")]
            {
                if !access.advance(Phase::Retired) {
                    halt_with_error("Unexpected device retirement", mboot::Error::InvalidState);
                }
                notify_revocation(&assignments, ipm_index, &mut runtime_domains, &mut runnable);
                driver_exits[index].report(ready_ticks);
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
            let released = authorized
                && vm_exit.arg1 == 0
                && vm_exit.arg2 == 0
                && requester.is_some_and(|requester| {
                    release_pci_device(
                        index,
                        &mut runtime_domains,
                        &mut devices,
                        &mut pci_assignments,
                        &mut dma_remapper,
                        requester,
                    )
                });
            runtime_domains[index].pending_result = if released {
                #[cfg(feature = "ea-protected")]
                if let Some(access) = direct {
                    if !access.advance(Phase::Retired) {
                        halt_with_error("Unexpected device release", mboot::Error::InvalidState);
                    }
                    runnable[index] = false;
                    notify_revocation(&assignments, ipm_index, &mut runtime_domains, &mut runnable);
                } else if !block_access.as_mut().is_some_and(|access| access.released()) {
                    halt_with_error("Unexpected device release", mboot::Error::InvalidState);
                }
                serial::print(format_args!(
                    "[mBoot] PCI requester {:04x} returned to IOMMU deny-all by Hardware Domain {}\n",
                    requester.unwrap_or(0),
                    domain_id
                ));
                HYPERCALL_SUCCESS
            } else {
                HYPERCALL_INVALID_ARGUMENT
            };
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
            let destination = owner.domain.nested_pages().output_address(
                vm_exit.arg1, size_of::<DomainCrashInfo>() as u64, &owner.excluded,
            );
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
                    &mut devices,
                    &mut pci_assignments,
                    &mut dma_remapper,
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
                &mut devices,
                &mut pci_assignments,
                &mut dma_remapper,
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
                matches!(
                    runtime.domain.role(),
                    DomainRole::System | DomainRole::Hardware
                ),
                runtime.domain.role() == DomainRole::Hardware,
                runtime.domain.nested_pages(),
                vm_exit.arg0,
                vm_exit.arg1,
                vm_exit.arg2,
                &devices,
                &pci_assignments,
                dma_remapper.as_ref(),
                runtime.intel_graphics_opregion.as_ref(),
                &runtime.opregion_report,
                &mut runtime.boot_log,
            ),
            number if number == HypercallNumber::Yield as u64 => {
                runtime.yield_count += 1;
                HYPERCALL_SUCCESS
            }
            number if number == HypercallNumber::Ready as u64 => {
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
                        if block_access.is_some_and(|access| access != mboot::effect::BlockAccess::Offered)
                            || assignments.iter().any(|access| access.phase() != Phase::Offered)
                            || !ea_publication.activate(has_clients && !query_only)
                        {
                            runtime.pending_result = HYPERCALL_INVALID_ARGUMENT;
                            continue;
                        }
                        if isolated_nvme {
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
                        runnable.fill(true);
                        // Without any clients there is no mailbox work. Keep IPM
                        // alive and the initial gate closed without polling.
                        if !has_clients {
                            runnable[index] = false;
                        }
                        // Linux may take many slices to boot. Do not poll a device
                        // queue before IPM has delivered an authorized request.
                        #[cfg(feature = "ea-protected")]
                        if let Some(adapter) = adapter_index {
                            runnable[adapter] = false;
                        }
                        if (has_clients && !query_only) || isolated_nvme {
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
        log!(
            "bootstrap complete; {} Domain(s) stopped cleanly; {} crash(es) recovered",
            stopped_domains,
            recovered_crashes
        );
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
    devices: &mut DeviceTable,
    pci_assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
    manifest: LaunchManifest<'_>,
    raw_reason: u64,
    fault_address: u64,
    fault_info: u64,
) {
    let domain_id = runtime_domains[index].domain.id();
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
        devices,
        pci_assignments,
        dma_remapper,
    );
    log!(
        "Domain {} crashed and was isolated: exit={:#x} address={:#x} info={:#x}",
        domain_id.get(),
        raw_reason,
        fault_address,
        fault_info
    );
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

fn cleanup_domain_resources(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    _runnable: &mut [bool],
    grants: &mut GrantTable,
    event_channels: &mut EventChannelTable,
    devices: &mut DeviceTable,
    pci_assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
) {
    let domain_id = runtime_domains[index].domain.id();
    #[cfg(feature = "ea-protected")]
    ea_stream::disconnect(runtime_domains, index);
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
        if !release_pci_device(
            index,
            runtime_domains,
            devices,
            pci_assignments,
            dma_remapper,
            requester,
        ) {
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
                if runtime.staging.is_some() { STAGING_START } else {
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
    if let Some(opregion) = runtime.intel_graphics_opregion.as_ref() {
        install_intel_graphics_opregion(runtime.domain.nested_pages(), opregion, &runtime.opregion_storage);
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
    allow_display: bool,
    allow_device_status: bool,
    memory: &NestedPageTable,
    address: u64,
    len: u64,
    detail: u64,
    devices: &DeviceTable,
    assignments: &pci::AssignmentTable,
    remapper: Option<&iommu::DmaRemapper>,
    opregion: Option<&IntelGraphicsOpRegion>,
    opregion_report: &mboot::boot_log::ProbeReport,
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
    if !cfg!(debug_assertions) {
        if allow_display && !allow_device_status && detail == 0
            && bytes == b"IPM query channel verified\n"
        {
            serial::print(format_args!("[Domain {}] IPM query channel verified\n", domain_id.get()));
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
                    use core::fmt::Write;
                    // Boot Services have ended: diagnostics must not allocate.
                    let mut report = mboot::boot_log::ProbeReport::new();
                    let _ = report.write_str(message);
                    // Only inspect display functions already assigned to this
                    // caller; no guest-provided address selects a host read.
                    let mut device_index = 0;
                    while let Some(info) = devices.query(domain_id.get(), device_index) {
                        device_index += 1;
                        if info.class != 3 || info.owner_domain != domain_id.get() {
                            continue;
                        }
                        if bytes.starts_with(b"GPU MMIO CHECK\n") && info.requester == 0x10 {
                            // Only the stopped caller's assigned Intel GPU and a fixed,
                            // read-only sanity register; never use a guest-supplied address.
                            let id = unsafe { assignments.config_read(domain_id.get(), info.requester, 0) };
                            if id.is_ok_and(|value| value & 0xffff == 0x8086) {
                                if let Some(bar) = assignments.assigned_bar(domain_id.get(), info.requester, 0) {
                                    let command = unsafe { assignments.config_read(domain_id.get(), info.requester, 4) };
                                    let _ = writeln!(report, "HOST BAR0 HPA {:x} GPA {:x} SIZE {:x}",
                                        bar.physical_address, bar.guest_address, bar.length);
                                    let _ = writeln!(report, "HOST PCI COMMAND {:?}", command.map(|value| value & 0xffff));
                                    if bar.length >= 0xa18c && command.is_ok_and(|value| value & 2 != 0) {
                                        // SAFETY: this assigned BAR has already been mapped for host
                                        // MMIO during claim; offset is aligned and within its extent.
                                        let reg = (bar.physical_address + 0xa188) as *const u32;
                                        let first = unsafe { core::ptr::read_volatile(reg) };
                                        let second = unsafe { core::ptr::read_volatile(reg) };
                                        let _ = writeln!(report, "HOST FORCEWAKE_MT {:08x} {:08x}", first, second);
                                    } else {
                                        let _ = writeln!(report, "HOST READ SKIPPED: BAR RANGE / MEMORY DECODE");
                                    }
                                }
                            }
                        }
                        if let Some(remapper) = remapper {
                            use core::fmt::Write;
                            let _ = writeln!(
                                report,
                                "mBoot {:04x} DMA IOVA=0..{:x} HPA={:x}..{:x} (end exclusive)",
                                info.requester,
                                memory.guest_memory_size(),
                                memory.guest_base(),
                                memory.guest_base() + memory.guest_memory_size()
                            );
                            for mapping in remapper.reserved_mappings().iter().filter(|mapping| {
                                mapping.segment == 0 && mapping.requester == info.requester
                            })
                            {
                                let _ = writeln!(
                                    report, "DMA identity={:x}..={:x}", mapping.base, mapping.limit
                                );
                            }
                            // SAFETY: mBoot owns configuration access and the
                            // stopped caller owns this display function.
                            if let Some((base, limit)) = unsafe {
                                pci::intel_graphics_stolen_range(info.requester)
                            } {
                                let _ = writeln!(report, "Intel stolen={:x}..={:x}", base, limit);
                            } else {
                                let _ = writeln!(report, "Intel stolen=none");
                            }
                            let copied = opregion.filter(|region| region.requester == info.requester);
                            let _ = writeln!(report, "mBoot OpRegion copied={} guest={:x}",
                                copied.is_some(), copied.map_or(0, |region| region.guest_address));
                        }
                    }
                    if opregion_report.text().is_empty() {
                        let _ = writeln!(report, "OPREGION PREPARE NOT ATTEMPTED");
                    } else {
                        let _ = report.write_str(opregion_report.text());
                    }
                    crate::serial::print(format_args!("{}", &report.text()[message.len()..]));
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
                pci::PciError::UnsupportedHeader => b"HEADER ERROR",
                pci::PciError::UnsupportedBar => b"BAR TYPE ERROR",
                pci::PciError::InvalidBar => b"BAR VALUE ERROR",
                pci::PciError::DeviceWindowExhausted => b"WINDOW ERROR",
                pci::PciError::InterruptUnavailable => b"IRQ ERROR",
                pci::PciError::RegisterWriteFailed => b"PCI WRITE ERROR",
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
    if isolated_driver && (descriptor.restrict_nvme().is_none()
        || runtime_domains[index].domain.nested_pages().guest_memory_size() != isolated::NVME.dma_bytes
        || !unsafe { pci::isolated_nvme_layout(requester) })
    {
        return false;
    }
    // Linux rebuilds its virtual BARs from the resource table. Keep the
    // isolated controller inside the guest address width even with high MMIO.
    let code = runtime_domains[index].excluded;
    if isolated_driver && !code.covers(STAGING_START, isolated::NVME.dma_bytes) {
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
        let Some(start) = guest_base.checked_add(0x14_0000) else {
            return false;
        };
        if guest_size < 0x14_6000 {
            return false;
        }
        (start, 6 * 4096)
    };
    if let Err(error) = unsafe { remapper.assign_excluding(0, requester, domain_id, guest_base, guest_size, &code) } {
        if remapper.check_revocation().is_err() {
            halt_with_error("PCI DMA rollback incomplete", mboot::Error::InvalidState)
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
        if unsafe { remapper.detach(0, requester, domain_id) }.is_err() {
            halt_with_error("PCI DMA rollback", mboot::Error::InvalidState)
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

fn release_pci_device(
    index: usize,
    runtime_domains: &mut [RuntimeDomain],
    devices: &mut DeviceTable,
    assignments: &mut pci::AssignmentTable,
    dma_remapper: &mut Option<iommu::DmaRemapper>,
    requester: u16,
) -> bool {
    let domain_id = runtime_domains[index].domain.id().get();
    if devices.can_release(domain_id, requester).is_err() {
        return false;
    }
    // 所有権の確認後は、停止に失敗した機器をゲストに戻さない。
    let Some(remapper) = dma_remapper.as_mut() else {
        halt_with_error("PCI DMA remapper missing", mboot::Error::InvalidState)
    };
    let descriptor = unsafe { assignments.deactivate(domain_id, requester) }
        .unwrap_or_else(|error| {
            log!("PCI requester {:04x} shutdown failed: {:?}", requester, error);
            halt_with_error("PCI device shutdown", mboot::Error::InvalidState)
        });

    if let Err(error) = unsafe { remapper.detach(0, requester, domain_id) } {
        log!("PCI requester {:04x} DMA revocation failed: {:?}", requester, error);
        halt_with_error("PCI DMA revocation incomplete", mboot::Error::InvalidState)
    }
    if !restore_pci_mapping(index, runtime_domains, descriptor.guest_bars()) {
        halt_with_error("PCI mapping restore", mboot::Error::InvalidState)
    }

    // DMA and guest register mappings are gone before the reset starts.
    let reset = unsafe { pci::function_level_reset(&descriptor) };
    let reusable = !cfg!(feature = "ea-protected")
        && reset == pci::ResetStatus::Responsive
        && unsafe { pci::restore_descriptor(&descriptor) }.is_ok();
    let release = if !reusable {
        serial::print(format_args!(
            "[mBoot] PCI requester {:04x} retired until reboot; FLR {:?}\n",
            requester, reset
        ));
        devices.retire(domain_id, requester)
    } else {
        devices.release(domain_id, requester)
    };
    if assignments.remove(domain_id, requester).is_err() || release.is_err() {
        halt_with_error("PCI release state", mboot::Error::InvalidState)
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
    let target = domains.iter().find(|item| {
        u64::from(item.domain.id().get()) == domain && item.restart_count == 0
            && matches!(item.domain.role(), DomainRole::System | DomainRole::Driver)
    })?;
    let original = image::original_code_page(&target.images.image, page).ok()?;

    // 検証済みの ELF のみを読む。実行中のゲスト RAM からは取得しない。
    let out = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, 4096) };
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
fn verify_code_rule(caller: &RuntimeDomain, size: u64) -> Option<u64> {
    let key = CODE_RULE_KEY?;
    if size > 4096 || caller.restart_count != 0 {
        return None;
    }
    let address = ea_control_page(caller, size)?;

    // IPM の専用制御ページ。署名確認中は単一の vCPU が停止している。
    let file = unsafe { core::slice::from_raw_parts(address as *const u8, size as usize) };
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
    use ea_publication::{FRAME_LIMIT, READ_VIEW, SEAL};

    let caller = &domains[index];
    if exit.arg2 != 0 {
        return HYPERCALL_INVALID_ARGUMENT;
    }
    let Some(guest) = ea_control_page(caller, FRAME_LIMIT as u64) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };
    let owner = ea_owner(caller);
    let mut message = [0; FRAME_LIMIT];
    if exit.hypercall_number == ea_publication::RECOVERY_CHECK {
        return publication.recovery_epoch(owner, exit.arg0, exit.arg1)
            .unwrap_or(HYPERCALL_INVALID_ARGUMENT);
    }
    let reply = if exit.hypercall_number == READ_VIEW {
        publication.read_view(owner, exit.arg0, exit.arg1, &mut message)
    } else {
        // SEAL with no output retains the original ID-only calling convention.
        let resume = exit.hypercall_number == ea_publication::RECOVERY_SEAL;
        let return_digest = exit.hypercall_number == SEAL && exit.arg1 == 32;
        if resume && exit.arg1 != 0 {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        if (exit.arg1 != 0 && !return_digest) || exit.arg0 == 0 || exit.arg0 > FRAME_LIMIT as u64 {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let size = exit.arg0 as usize;
        // SAFETY: The IPM's single vCPU is stopped on the measured entry. The
        // checked page is private and the request fits in the dedicated buffer.
        unsafe { copy_nonoverlapping(guest as *const u8, message.as_mut_ptr(), size) };
        if resume {
            let Some(candidate) = publication.seal_successor(owner, &message[..size]) else {
                return HYPERCALL_INVALID_ARGUMENT;
            };
            // SAFETY: IPM の専用ページの先頭 32 バイトは上で検査済み。
            unsafe { copy_nonoverlapping(candidate.projection_digest.as_ptr(), guest as *mut u8, 32) };
            return candidate.expected_generation.get();
        }
        if exit.hypercall_number == SEAL {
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
        if exit.hypercall_number == ea_publication::MEASURE {
            use sha2::{Digest, Sha256};

            #[cfg(feature = "ea-reply-loss-test")]
            serial::print(format_args!("[mBoot] EA recovery: MEASURE\n"));
            let digest = Sha256::digest(&message[..size]);
            message[..32].copy_from_slice(&digest);
            Some(32)
        } else {
            let map = |range| handle_ea_mapping(domains, index, range);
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
fn handle_ea_mapping(
    domains: &mut [RuntimeDomain],
    caller_index: usize,
    range: mboot::memory::EffectGuestRange,
) -> mboot::effect::Handoff {
    use mboot::effect::Handoff;
    use ea_publication::{IPM_DOMAIN, MAPPING_DOMAIN};

    let Ok(pages) = u32::try_from(range.length() / 4096) else {
        return Handoff::NotIssued;
    };
    let end = range.start() + range.length();

    let caller = &domains[caller_index].domain;
    let source = caller.nested_pages();
    if caller.id().get() != IPM_DOMAIN
        || caller.role() != DomainRole::Ipm
        || end > device_window_start(source)
    {
        return Handoff::NotIssued;
    }
    // 配送中は両ドメインが停止している。IPM が検査した私有ページだけを共有する。
    let Ok(host_page) = (unsafe { source.verified_private_range(range) }) else {
        return Handoff::NotIssued;
    };
    let Some(target) = domains.iter_mut().find(|runtime| {
        runtime.domain.id().get() == MAPPING_DOMAIN
            && runtime.restart_count == 0
            && runtime.domain.role() == DomainRole::System
            && runtime.domain.state() == DomainState::Running
            && runtime.started
    }) else {
        return Handoff::NotIssued;
    };
    let memory = target.domain.nested_pages();
    if end > device_window_start(memory)
        // 別の割当を上書きせず、元の私有ページが残っている場合だけ置き換える。
        || unsafe { memory.verified_private_range(range) }.is_err()
    {
        return Handoff::NotIssued;
    }

    // SAFETY: Both domains have one vCPU and only the dispatch loop can
    // enter them. The fixed pages sit in private, device-free guest RAM.
    unsafe {
        if let Err(error) = memory.map_shared_range(range.start(), host_page, pages, false) {
            halt_with_error("EA diagnostic mapping", error);
        }
        if let Err(error) = target.virtualization.flush_nested(memory.hardware_root()) {
            halt_with_error("EA diagnostic mapping flush", error);
        }
    }
    Handoff::HandedOff
}

#[cfg(feature = "ea-protected")]
fn revoke_ea_mapping(domains: &mut [RuntimeDomain], range: mboot::memory::EffectGuestRange) {
    use ea_publication::MAPPING_DOMAIN;

    let Ok(pages) = u32::try_from(range.length() / 4096) else {
        halt_with_error("EA diagnostic range", mboot::Error::InvalidPage);
    };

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
    // SAFETY: Dispatch remains stopped while the original backing is restored
    // and the nested translation is invalidated before the next guest entry.
    unsafe {
        // 旧割当の不一致を上書きして停止済みと報告してはならない。
        if let Err(error) = memory.verify_readonly_range(range, source) {
            halt_with_error("EA revocation mapping mismatch", error);
        }
        if let Err(error) = memory.restore_owned_range(range.start(), pages) {
            halt_with_error("EA diagnostic revocation", error);
        }
        if let Err(error) = target.virtualization.flush_nested(memory.hardware_root()) {
            halt_with_error("EA diagnostic revocation flush", error);
        }
        // 停止を記録する前に全リーフが元の私有ページと権限に戻ったことを確認する。
        if let Err(error) = memory.verified_private_range(range) {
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

    // A bound System can supply the 16 notice bytes in registers. Normalize
    // the transport here so delivery, backpressure and sender identity use
    // the same checks as a mailbox send. Only IPM interprets the notice.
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
    let span = (ea_mailbox::PREFIX + N) as u64;
    if address.checked_add(4096).is_none_or(|end| end > device_window_start(memory)) {
        return HYPERCALL_INVALID_ARGUMENT;
    }
    let Some(page) = memory.guest_host_address(address, span) else {
        return HYPERCALL_INVALID_ARGUMENT;
    };

    if matches!(exit.hypercall_number, ea_mailbox::SEND | ea_mailbox::SEND_WAIT) {
        if exit.arg1 == 0 || exit.arg1 > N as u64 {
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
        let frame = if inline {
            notice.as_slice()
        } else {
            // SAFETY: The caller is stopped. The checked page is private RAM
            // outside the grant, device and adapter DMA windows.
            unsafe { core::slice::from_raw_parts(page as *const u8, exit.arg1 as usize) }
        };
        let endpoint = ea_mailbox::Endpoint { domain: peer, port: peer_port };
        let next = if let Some(access) = *block_access {
            let Some(next) = access.on_send(domain.get(), peer.get(), port, peer_port, frame) else {
                return HYPERCALL_INVALID_ARGUMENT;
            };
            Some(next)
        } else {
            None
        };
        let generation = u64::from(caller.restart_count) + 1;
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
        if direct {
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
            length = exit.arg1;
        } else if !mailbox.send(domain, generation, endpoint, frame) {
            return HYPERCALL_INVALID_ARGUMENT;
        }

        *block_access = next;
        let ready = receiver.waiting.wake_for_mailbox(port_mask);
        if ready != 0 {
            receiver.pending_result = ready | (length << ea_mailbox::SIZE_SHIFT);
            runnable[target] = true;
        }
        HYPERCALL_SUCCESS
    } else {
        if exit.arg1 != 0 {
            return HYPERCALL_INVALID_ARGUMENT;
        }
        let Some(delivery) = mailbox.receive(ea_mailbox::Endpoint { domain, port }) else {
            return 0;
        };
        // SAFETY: The caller exited and the private span was checked above.
        unsafe { write_mailbox(page, &delivery.prefix, &delivery.frame[..delivery.size]) };
        if let Some(access) = block_access {
            access.on_receive(domain.get(), port);
        }
        delivery.size as u64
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

// PVH の予約領域を下へ拡張する。共有窓と機器用のアドレスは変更しない。
const STAGING_START: u64 = isolated::NVME.dma_bytes
    - (MAX_GRANT_WINDOW_PAGES + DEVICE_WINDOW_PAGES) as u64 * 4096 - CodeStaging::SIZE;

fn isolated_dma_exclusions(kernel: &[u8]) -> Result<mboot::memory::CodeRanges, mboot::Error> {
    let mut ranges = image::linux_code_ranges(kernel)?;
    // Linux に渡した通常 RAM の上端から、変更案・機器・共有窓をまとめて除外する。
    ranges.insert(STAGING_START, isolated::NVME.dma_bytes - STAGING_START)?;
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

fn prepare_intel_graphics_opregion(
    memory: &NestedPageTable,
    memory_map: &BootMemoryMap,
    requester: u16,
    report: &mut mboot::boot_log::ProbeReport,
    image: &mut Vec<u8>,
) -> Option<IntelGraphicsOpRegion> {
    use core::fmt::Write;
    // SAFETY: serialized PCI access for the firmware display selected by mBoot.
    let raw_asls = unsafe { pci::config_read(requester, 0xfc) };
    let _ = writeln!(report, "OPREGION HOST ASLS {:08x}", raw_asls.unwrap_or(u32::MAX));
    // SAFETY: PCI configuration ownership belongs exclusively to mBoot here.
    let Some(host_address) = (unsafe { pci::intel_graphics_opregion_address(requester) }) else {
        let _ = writeln!(report, "OPREGION STOP: ABSENT / INVALID ASLS OR DEVICE");
        return None;
    };
    if !memory_map.contains_firmware_memory(host_address, pci::INTEL_GRAPHICS_OPREGION_SIZE) {
        let _ = writeln!(report, "OPREGION STOP: SOURCE NOT FIRMWARE MEMORY");
        for region in memory_map.regions[..memory_map.len].iter().filter(|region| {
            host_address < region.start.saturating_add(region.len)
                && host_address.saturating_add(pci::INTEL_GRAPHICS_OPREGION_SIZE) > region.start
        }).take(2) {
            let _ = writeln!(report, "SOURCE REGION {:x}+{:x} USABLE {} MMIO {}",
                region.start, region.len, region.usable, region.mmio);
        }
        log!(
            "Intel graphics OpRegion {:#x} is not contained in firmware-owned SystemMemory",
            host_address
        );
        return None;
    }
    if image.capacity() < DEVICE_WINDOW_BYTES as usize {
        let _ = writeln!(report, "OPREGION STOP: PREALLOCATED STORAGE MISSING");
        return None;
    }
    image.resize(pci::INTEL_GRAPHICS_OPREGION_SIZE as usize, 0);
    // SAFETY: The firmware memory map contains this complete reserved range and
    // mBoot retains the boot-time identity mapping after ExitBootServices.
    unsafe {
        copy_nonoverlapping(
            host_address as *const u8,
            image.as_mut_ptr(),
            image.len(),
        )
    };
    if image.get(..16) != Some(b"IntelGraphicsMem") {
        let _ = writeln!(report, "OPREGION STOP: BAD SIGNATURE {:02x?}", &image[..16]);
        log!(
            "Intel graphics OpRegion at {:#x} has an invalid signature",
            host_address
        );
        return None;
    }
    let version = pci::intel_opregion_version(&image).unwrap_or((0, 0));
    let _ = writeln!(report, "OPREGION VERSION {}.{} MBOX {:08x}",
        version.0, version.1, read_u32_le(&image, 88).unwrap_or(0));
    if !copy_external_intel_vbt(
        image,
        host_address,
        device_window_start(memory),
        memory_map,
        report,
    ) {
        return None;
    }
    let opregion = IntelGraphicsOpRegion {
        requester,
        guest_address: device_window_start(memory),
        image_size: image.len(),
    };
    install_intel_graphics_opregion(memory, &opregion, image);
    let _ = writeln!(report, "OPREGION COPY OK GPA {:x} HPA {:x} SIZE {:x}",
        opregion.guest_address,
        memory.guest_host_address(opregion.guest_address, opregion.image_size as u64).unwrap_or(0),
        opregion.image_size);
    log!(
        "Intel graphics OpRegion copied for Hardware Domain: host={:#x} guest={:#x} size={}",
        host_address,
        opregion.guest_address,
        opregion.image_size
    );
    Some(opregion)
}

fn copy_external_intel_vbt(
    image: &mut Vec<u8>,
    host_opregion: u64,
    guest_opregion: u64,
    memory_map: &BootMemoryMap,
    report: &mut mboot::boot_log::ProbeReport,
) -> bool {
    use core::fmt::Write;
    const MAILBOXES_OFFSET: usize = 88;
    const MAILBOX_ASLE: u32 = 1 << 2;
    const ASLE_RVDA_OFFSET: usize = 0x3ba;
    const ASLE_RVDS_OFFSET: usize = 0x3c2;

    let Some((major, minor)) = pci::intel_opregion_version(image) else {
        return false;
    };
    let Some(mailboxes) = read_u32_le(image, MAILBOXES_OFFSET) else {
        return false;
    };
    if major < 2 || mailboxes & MAILBOX_ASLE == 0 {
        return true;
    }
    let Some(rvda) = read_u64_le(image, ASLE_RVDA_OFFSET) else {
        return false;
    };
    let Some(rvds) = read_u32_le(image, ASLE_RVDS_OFFSET).map(u64::from) else {
        return false;
    };
    let _ = writeln!(report, "VBT RVDA {:x} RVDS {:x}", rvda, rvds);
    if rvda == 0 || rvds == 0 {
        return true;
    }

    let relative = major > 2 || minor >= 1;
    let (host_vbt, guest_offset) = if relative {
        if rvda < pci::INTEL_GRAPHICS_OPREGION_SIZE {
            let _ = writeln!(report, "VBT STOP: RELATIVE OFFSET OVERLAPS OPREGION");
            log!("Intel graphics relative VBT overlaps its OpRegion");
            return false;
        }
        let Some(host_vbt) = host_opregion.checked_add(rvda) else {
            let _ = writeln!(report, "VBT STOP: HOST ADDRESS OVERFLOW");
            return false;
        };
        (host_vbt, rvda)
    } else {
        (rvda, pci::INTEL_GRAPHICS_OPREGION_SIZE)
    };
    let Some(guest_end) = guest_offset.checked_add(rvds) else {
        let _ = writeln!(report, "VBT STOP: GUEST RANGE OVERFLOW");
        return false;
    };
    if guest_end > DEVICE_WINDOW_BYTES
        || !memory_map.contains_firmware_memory(host_vbt, rvds)
    {
        let _ = writeln!(report, "VBT STOP: WINDOW_OK {} FIRMWARE_MEMORY {}",
            guest_end <= DEVICE_WINDOW_BYTES, memory_map.contains_firmware_memory(host_vbt, rvds));
        let _ = writeln!(report, "VBT HOST {:x} GUEST OFFSET {:x} SIZE {:x}", host_vbt, guest_offset, rvds);
        log!(
            "Intel graphics external VBT rejected: host={:#x} offset={:#x} size={}",
            host_vbt,
            guest_offset,
            rvds
        );
        return false;
    }
    let Ok(guest_offset) = usize::try_from(guest_offset) else {
        return false;
    };
    let Ok(guest_end) = usize::try_from(guest_end) else {
        return false;
    };
    if guest_end > image.capacity() {
        let _ = writeln!(report, "VBT STOP: PREALLOCATED STORAGE TOO SMALL");
        return false;
    }
    image.resize(guest_end, 0);
    // SAFETY: The complete VBT source lies in firmware-owned SystemMemory and
    // the destination is the validated, exclusively owned Vec range.
    unsafe {
        copy_nonoverlapping(
            host_vbt as *const u8,
            image.as_mut_ptr().add(guest_offset),
            rvds as usize,
        )
    };
    if image.get(guest_offset..guest_offset + 4) != Some(b"$VBT") {
        let _ = writeln!(report, "VBT STOP: BAD SIGNATURE");
        log!("Intel graphics external VBT has an invalid signature");
        return false;
    }
    if !relative {
        let guest_vbt = guest_opregion + guest_offset as u64;
        image[ASLE_RVDA_OFFSET..ASLE_RVDA_OFFSET + 8]
            .copy_from_slice(&guest_vbt.to_le_bytes());
    }
    log!(
        "Intel graphics external VBT copied: guest={:#x} size={} version={}.{}",
        guest_opregion + guest_offset as u64,
        rvds,
        major,
        minor
    );
    true
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?))
}

fn install_intel_graphics_opregion(
    memory: &NestedPageTable,
    opregion: &IntelGraphicsOpRegion,
    storage: &[u8],
) {
    let Some(destination) = memory.guest_host_address(
        opregion.guest_address,
        opregion.image_size as u64,
    ) else {
        halt_with_error("Intel graphics OpRegion", mboot::Error::InvalidPage)
    };
    // SAFETY: The Domain is stopped and the Device Window is reserved from all
    // image, stack, boot-module, and Grant allocations.
    unsafe {
        copy_nonoverlapping(
            storage[..opregion.image_size].as_ptr(),
            destination as *mut u8,
            opregion.image_size,
        )
    };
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
    let mut resources = Vec::with_capacity(topology.unit_count());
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

fn allocate_nested_pages(
    boot_services: &BootServices,
    guest_pages: usize,
    private_driver: bool,
) -> Result<NestedPageResources, Status> {
    // The isolated driver receives only the compact window used by insert_native.
    let (level3_pages, level2_pages, device_level1_pages) = if private_driver {
        let start = (guest_pages as u64 * 4096).max(DEVICE_WINDOW_START);
        NestedPageResources::compact_device_tables(start, DEVICE_WINDOW_BYTES)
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
        if private_driver && NestedPageResources::supports_large_ram(guest_base, guest_pages) {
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
                // One reusable signature buffer, released before VM allocation.
                let mut scratch = Vec::new();
                let len = image.len().min(16 * 1024 * 1024);
                if scratch.try_reserve_exact(len).is_err() {
                    return Err(Status::OUT_OF_RESOURCES);
                }
                scratch.resize(len, 0);
                match mboot::effect::ModuleCatalog::verify_boot_image(
                    &image, config.initramfs_sha256, &mut scratch,
                ) {
                    Ok(count) => log!("IPM boot modules verified: {}", count),
                    Err(error) => {
                        serial::print(format_args!(
                            "[mBoot] IPM boot module verification failed: {:?}\n",
                            error
                        ));
                        return Err(Status::SECURITY_VIOLATION);
                    }
                }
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
        return NetworkBundle::parse(bytes)
            .and_then(|bundle| bundle.file(path))
            .map(Vec::from)
            .map_err(|_| Status::LOAD_ERROR);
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
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| Status::OUT_OF_RESOURCES)?;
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

fn halt_with_error(stage: &str, error: mboot::Error) -> ! {
    serial::print(format_args!("[mBoot] stopped at {}\n", stage));
    log!("{} initialization failed: {:?}", stage, error);
    match error {
        mboot::Error::VmcsWriteFailed(field) => display::vmcs_failure(field),
        mboot::Error::GuestEntryFailed(instruction_error) => {
            display::vm_entry_failure(instruction_error)
        }
        _ => display::failure(halt_error_code(stage, error)),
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
