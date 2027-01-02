use bootui::{Diagnostic, Image, LoadingScreen, PixelFormat as BootPixelFormat, Surface};
use core::ffi::c_void;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
use uefi::table::boot::{BootServices, EventType, TimerTrigger, Tpl};
use uefi::Event;

include!(concat!(env!("OUT_DIR"), "/boot_logo.rs"));

static ADDRESS: AtomicUsize = AtomicUsize::new(0);
static WIDTH: AtomicUsize = AtomicUsize::new(0);
static HEIGHT: AtomicUsize = AtomicUsize::new(0);
static STRIDE: AtomicUsize = AtomicUsize::new(0);
static ORDER: AtomicU8 = AtomicU8::new(0);
static DISPLAY_MODE: AtomicU8 = AtomicU8::new(0);
static LOADING_PHASE: AtomicU8 = AtomicU8::new(0);
static START_TICKS: AtomicU64 = AtomicU64::new(0);
static TICKS_PER_MILLISECOND: AtomicU64 = AtomicU64::new(0);
static RENDERING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FramebufferInfo {
    pub address: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}

// EFI_EDID_ACTIVE_PROTOCOL, on the same output as the GOP framebuffer.
#[repr(C)]
#[uefi::proto::unsafe_protocol("bd8c1056-9f36-44ec-92a8-a6337f817986")]
struct ActiveEdid {
    size: u32,
    data: *const u8,
}

fn preferred_size(bs: &BootServices, handle: uefi::Handle) -> Option<(usize, usize)> {
    let params = uefi::table::boot::OpenProtocolParams {
        handle, agent: bs.image_handle(), controller: None,
    };
    // SAFETY: read the firmware-owned block synchronously, without disconnecting its driver.
    let edid = unsafe {
        bs.open_protocol::<ActiveEdid>(params, uefi::table::boot::OpenProtocolAttributes::GetProtocol)
    }.ok()?;
    if edid.size < 128 || edid.data.is_null() {
        return None;
    }
    // SAFETY: the active protocol owns at least one EDID block until closed.
    let block = unsafe { core::slice::from_raw_parts(edid.data, 128) };
    if block[..8] != [0, 255, 255, 255, 255, 255, 255, 0]
        || block.iter().copied().fold(0u8, u8::wrapping_add) != 0
        || block[24] & 2 == 0 || block[54..56] == [0, 0]
    {
        return None;
    }
    let active = |i: usize| usize::from(block[i]) | (usize::from(block[i + 2] & 0xf0) << 4);
    let size = (active(56), active(59));
    (size.0 > 0 && size.1 > 0).then_some(size)
}

pub fn initialize(boot_services: &BootServices) -> bool {
    let Ok(handles) = boot_services.find_handles::<GraphicsOutput>() else {
        return false;
    };
    let console = uefi::table::system_table_boot().and_then(|table| {
        // SAFETY: during boot services stdout_handle belongs to the live UEFI system table.
        let raw = table.as_ptr().cast::<uefi_raw::table::system::SystemTable>();
        unsafe { uefi::Handle::from_ptr((*raw).stdout_handle) }
    });
    // ConOut may be a text splitter without GOP. Prefer a connected panel next.
    for priority in 0..3 {
        for &handle in &handles {
            let rank = if Some(handle) == console { 0 }
                else if preferred_size(boot_services, handle).is_some() { 1 }
                else { 2 };
            if rank == priority && attach_output(boot_services, handle) {
                return true;
            }
        }
    }
    false
}

fn attach_output(bs: &BootServices, handle: uefi::Handle) -> bool {
    use uefi::table::boot::{OpenProtocolAttributes, OpenProtocolParams};
    let params = OpenProtocolParams { handle, agent: bs.image_handle(), controller: None };
    // SAFETY: only inspect the current mode. No SetMode, callbacks, or outstanding
    // protocol references across firmware exit. Keep the console driver connected.
    let Ok(output) = (unsafe {
        bs.open_protocol::<GraphicsOutput>(params, OpenProtocolAttributes::GetProtocol)
    }) else {
        return false;
    };
    let info = output.current_mode_info();
    let order = match info.pixel_format() {
        PixelFormat::Rgb => 1,
        PixelFormat::Bgr => 2,
        PixelFormat::Bitmask => {
            let Some(mask) = info.pixel_bitmask() else { return false };
            match (mask.red, mask.green, mask.blue, mask.reserved) {
                (0xff, 0xff00, 0xff0000, 0xff000000) => 1,
                (0xff0000, 0xff00, 0xff, 0xff000000) => 2,
                _ => return false,
            }
        }
        PixelFormat::BltOnly => return false,
    };
    let (width, height) = info.resolution();
    let stride = info.stride();
    let Some(bytes) = stride.checked_mul(height).and_then(|n| n.checked_mul(4)) else {
        return false;
    };
    // SAFETY: GraphicsOutput is repr(transparent). Read only the GOP descriptor
    // while the protocol is open, without creating a mutable framebuffer borrow.
    let raw = (&*output as *const GraphicsOutput).cast::<uefi_raw::protocol::console::GraphicsOutputProtocol>();
    let Some(mode) = (unsafe { (*raw).mode.as_ref() }) else { return false };
    let base = mode.frame_buffer_base as usize;
    if width == 0 || height == 0 || stride < width || base == 0 || base % 4 != 0
        || bytes > mode.frame_buffer_size || bytes > isize::MAX as usize || base.checked_add(bytes).is_none()
    {
        return false;
    }
    super::serial::print(format_args!("[mBoot] GOP {width}x{height} stride={stride} format={order}\n"));
    ADDRESS.store(base, Ordering::Release);
    WIDTH.store(width, Ordering::Relaxed);
    HEIGHT.store(height, Ordering::Relaxed);
    STRIDE.store(stride, Ordering::Relaxed);
    ORDER.store(order, Ordering::Relaxed);
    true
}

/// Ends mBoot framebuffer output before the firmware display controller is
/// transferred to mDriver. Serial logging remains available after handoff.
pub fn handoff() {
    DISPLAY_MODE.store(0, Ordering::Release);
    ADDRESS.store(0, Ordering::Release);
    WIDTH.store(0, Ordering::Relaxed);
    HEIGHT.store(0, Ordering::Relaxed);
    STRIDE.store(0, Ordering::Relaxed);
    ORDER.store(0, Ordering::Relaxed);
}

/// Replaces firmware text output with the mochiOS boot scene.
pub fn show_loading(secure_boot_disabled: bool) {
    if !with_surface(|surface| {
        if let Ok(logo) = Image::new(
            BOOT_LOGO_RGBA,
            BOOT_LOGO_WIDTH,
            BOOT_LOGO_HEIGHT,
            BOOT_LOGO_WIDTH as usize * 4,
        ) {
            LoadingScreen::new(logo).paint(surface, 0);
            if secure_boot_disabled {
                LoadingScreen::caption(surface, "This system isn't enable Secure Boot.");
            }
        }
    }) {
        return;
    }
    LOADING_PHASE.store(0, Ordering::Relaxed);
    DISPLAY_MODE.store(1, Ordering::Release);
}

pub fn stage(text: &str) {
    if !text.ends_with('%') {
        super::serial::print(format_args!("[mBoot] stage: {text}\n"));
    }
    if DISPLAY_MODE.load(Ordering::Acquire) != 1 {
        return;
    }
    with_surface(|surface| LoadingScreen::status(surface, text));
}

#[cfg(feature = "ea-protected")]
pub fn progress(label: &str, before: usize, done: usize, total: usize) {
    loading_tick();
    let percent = done * 100 / total;
    if before != 0 && before * 100 / total == percent {
        return;
    }
    // Verification also runs after ExitBootServices, without an allocator.
    let mut line = [b' '; 32];
    let n = label.len();
    if n + 5 > line.len() {
        return;
    }
    line[..n].copy_from_slice(label.as_bytes());
    for i in 0..3 {
        let value = percent / [100, 10, 1][i];
        if value > 0 || i == 2 {
            line[n + 1 + i] = b'0' + (value % 10) as u8;
        }
    }
    line[n + 4] = b'%';
    stage(core::str::from_utf8(&line[..n + 5]).unwrap_or(label));
}

/// Refreshes at a fixed rate both before and after ExitBootServices.
pub fn loading_tick() {
    if DISPLAY_MODE.load(Ordering::Acquire) != 1 {
        return;
    }
    let _ = with_surface(|surface| {
        let frequency = TICKS_PER_MILLISECOND.load(Ordering::Acquire);
        if frequency == 0 {
            return;
        }
        let elapsed = read_ticks().saturating_sub(START_TICKS.load(Ordering::Relaxed)) / frequency;
        let phase = LoadingScreen::phase_at(elapsed);
        if phase != LOADING_PHASE.load(Ordering::Relaxed) {
            LoadingScreen::paint_spinner(surface, elapsed);
            LOADING_PHASE.store(phase, Ordering::Relaxed);
        }
    });
}

fn read_ticks() -> u64 {
    // SAFETY: firmware loading and the host event loop run on the BSP.
    unsafe {
        core::arch::x86_64::_mm_lfence();
        core::arch::x86_64::_rdtsc()
    }
}

/// Owns the firmware event used to animate the loading scene.
pub struct LoadingAnimation<'boot> {
    boot_services: &'boot BootServices,
    event: Option<Event>,
}

impl LoadingAnimation<'_> {
    /// Stops the callback before boot services disappear.
    pub fn stop(mut self) {
        self.close();
    }

    fn close(&mut self) {
        let Some(event) = self.event.take() else {
            return;
        };
        let _ = self
            .boot_services
            .set_timer(&event, TimerTrigger::Cancel);
        let _ = self.boot_services.close_event(event);
    }
}

impl Drop for LoadingAnimation<'_> {
    fn drop(&mut self) {
        self.close();
    }
}

/// Starts a firmware timer that refreshes the loading animation at 30 Hz.
pub fn start_loading_animation(boot_services: &BootServices) -> Option<LoadingAnimation<'_>> {
    let start = read_ticks();
    boot_services.stall(10_000);
    let end = read_ticks();
    START_TICKS.store(end, Ordering::Relaxed);
    TICKS_PER_MILLISECOND.store(
        end.saturating_sub(start).max(10) / 10,
        Ordering::Release,
    );
    unsafe extern "efiapi" fn tick(_event: Event, _context: Option<NonNull<c_void>>) {
        loading_tick();
    }

    // SAFETY: the callback touches only atomics and the firmware framebuffer.
    // The returned event is stopped before ExitBootServices.
    let event = unsafe {
        boot_services.create_event(
            EventType::TIMER | EventType::NOTIFY_SIGNAL,
            Tpl::NOTIFY,
            Some(tick),
            None,
        )
    }
    .ok()?;
    if boot_services
        .set_timer(&event, TimerTrigger::Periodic(333_333))
        .is_err()
    {
        let _ = boot_services.close_event(event);
        return None;
    }
    Some(LoadingAnimation {
        boot_services,
        event: Some(event),
    })
}

fn with_surface(draw: impl FnOnce(&mut Surface<'_>)) -> bool {
    if RENDERING
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return false;
    }
    let rendered = (|| {
        let info = framebuffer_info()?;
        let length = usize::try_from(info.size).ok()?;
        let format = match info.format {
            1 => BootPixelFormat::Rgb,
            2 => BootPixelFormat::Bgr,
            _ => return None,
        };
        // SAFETY: GOP provided this complete framebuffer range, `initialize`
        // validated its extent, and `RENDERING` serializes mutable access.
        let pixels = unsafe { core::slice::from_raw_parts_mut(info.address as *mut u8, length) };
        let mut surface = Surface::new(
            pixels,
            info.width,
            info.height,
            info.stride,
            format,
        )
        .ok()?;
        draw(&mut surface);
        Some(())
    })()
    .is_some();
    RENDERING.store(false, Ordering::Release);
    rendered
}

pub fn framebuffer_info() -> Option<FramebufferInfo> {
    let address = ADDRESS.load(Ordering::Acquire) as u64;
    let width = u32::try_from(WIDTH.load(Ordering::Relaxed)).ok()?;
    let height = u32::try_from(HEIGHT.load(Ordering::Relaxed)).ok()?;
    let stride = u32::try_from(STRIDE.load(Ordering::Relaxed)).ok()?;
    let format = u32::from(ORDER.load(Ordering::Relaxed));
    let size = u64::from(stride)
        .checked_mul(u64::from(height))?
        .checked_mul(4)?;
    (address != 0 && size != 0).then_some(FramebufferInfo {
        address,
        size,
        width,
        height,
        stride,
        format,
    })
}

#[cfg(feature = "ea-protected")]
pub fn present_private(info: FramebufferInfo, memory: &mboot::memory::NestedPageTable, exit: mboot::VmExit) -> bool {
    use mboot::memory::EffectGuestRange;
    let (width, height) = (exit.arg1 as u32, (exit.arg1 >> 32) as u32);
    let Some(len) = (width as usize).checked_mul(height as usize).and_then(|n| n.checked_mul(4)) else {
        return false;
    };
    if len == 0 || len > mnu_abi::hypervisor::FIRMWARE_FRAMEBUFFER_MAX_TRANSFER { return false; }
    let offset = exit.arg2 & 4095;
    let span = (offset + len as u64 + 4095) & !4095;
    let Ok(range) = EffectGuestRange::new(exit.arg2 - offset, span) else { return false };
    // The sole System vCPU is stopped; no shared, executable or device pages.
    let Ok(host) = (unsafe { memory.verified_private_range(range) }) else { return false };
    let bytes = unsafe { core::slice::from_raw_parts((host + offset) as *const u8, len) };
    let shown = present_firmware_frame(info, exit.arg0 as u32, (exit.arg0 >> 32) as u32, width, height, bytes);
    static PRESENTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if shown && !PRESENTED.swap(true, Ordering::Relaxed) {
        super::serial::print(format_args!("[mBoot] live console first display update\n"));
    }
    shown
}

/// Copies a bounded, tightly packed pixel rectangle into the firmware scanout.
/// The caller validates that `pixels` belongs to the stopped System Domain.
pub fn present_firmware_frame(
    info: FramebufferInfo,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    pixels: &[u8],
) -> bool {
    let Some(right) = x.checked_add(width) else {
        return false;
    };
    let Some(bottom) = y.checked_add(height) else {
        return false;
    };
    let Some(row_bytes) = usize::try_from(width)
        .ok()
        .and_then(|width| width.checked_mul(4))
    else {
        return false;
    };
    let Some(expected) = row_bytes.checked_mul(height as usize) else {
        return false;
    };
    if width == 0
        || height == 0
        || right > info.width
        || bottom > info.height
        || pixels.len() != expected
    {
        return false;
    }
    DISPLAY_MODE.store(0, Ordering::Release);
    let framebuffer = info.address as *mut u8;
    let destination_row = info.stride as usize * 4;
    for row in 0..height as usize {
        let destination = (y as usize + row) * destination_row + x as usize * 4;
        let source = row * row_bytes;
        for column in 0..width as usize {
            let source = source + column * 4;
            let destination = destination + column * 4;
            unsafe {
                if info.format == 2 {
                    framebuffer
                        .add(destination)
                        .cast::<u32>()
                        .write_volatile(u32::from_ne_bytes([
                            pixels[source],
                            pixels[source + 1],
                            pixels[source + 2],
                            0,
                        ]));
                } else {
                    framebuffer.add(destination).write_volatile(pixels[source + 2]);
                    framebuffer
                        .add(destination + 1)
                        .write_volatile(pixels[source + 1]);
                    framebuffer
                        .add(destination + 2)
                        .write_volatile(pixels[source]);
                    framebuffer.add(destination + 3).write_volatile(0);
                }
            }
        }
    }
    true
}

pub fn gpu_dma_transition(requester: u16, step: &[u8]) {
    let step = core::str::from_utf8(step).unwrap_or("Display");
    super::serial::print(format_args!("[mBoot] display PCI {requester:04x}: {step}\n"));
    stage(step);
}

pub fn iommu_register_failure(requester: u16, status: u32, fault: u32, root: u64) {
    iommu_register_report(requester, b"ENABLE ERROR", status, fault, root);
}

pub fn iommu_register_state(_requester: u16, _status: u32, _fault: u32, _root: u64) {}

pub fn iommu_initialization_failure(detail: &[u8]) {
    show(b"", b"IOMMU ERROR");
    draw_detail(detail, 2);
}

fn iommu_register_report(
    requester: u16,
    title: &[u8],
    status: u32,
    fault: u32,
    root: u64,
) {
    show(b"IOMMU", title);
    draw_hex(u64::from(requester), 2);
    let mut status_line = *b"GSTS 00000000";
    write_hex_u32(&mut status_line[5..13], status);
    draw_detail(&status_line, 3);
    let mut fault_line = *b"FSTS 00000000";
    write_hex_u32(&mut fault_line[5..13], fault);
    draw_detail(&fault_line, 4);
    let mut root_line = *b"RTLO 00000000";
    write_hex_u32(&mut root_line[5..13], root as u32);
    draw_detail(&root_line, 5);
}

pub fn domain_crash(domain_id: u32, raw_reason: u64, address: u64, info: u64) {
    show(b"DOMAIN", b"CRASH");
    let mut detail = *b"00 0000";
    write_hex_u8(&mut detail[0..2], domain_id as u8);
    write_hex_u16(&mut detail[3..7], raw_reason as u16);
    draw_detail(&detail, 2);
    let mut location = *b"ADDR 00000000";
    write_hex_u32(&mut location[5..13], address as u32);
    draw_detail(&location, 3);
    if raw_reason == 2 {
        let mut cr0 = *b"CR0  00000000";
        write_hex_u32(&mut cr0[5..13], (info >> 32) as u32);
        draw_detail(&cr0, 4);
        let mut cr3 = *b"CR3  00000000";
        write_hex_u32(&mut cr3[5..13], info as u32);
        draw_detail(&cr3, 5);
    } else {
        let mut context = *b"INFO 00000000";
        write_hex_u32(&mut context[5..13], info as u32);
        draw_detail(&context, 4);
    }
}

pub fn backend(_intel: bool) {}

pub fn bootstrap_success() {}

pub fn isolation_success() {}

pub fn mochios_ready() {
    stage("Starting desktop");
}

pub fn hardware_ready() {}

pub fn mdriver_query(_index: u16, _requester: Option<u16>) {}

pub fn mdriver_claim(_requester: u16) {}

pub fn mdriver_claim_failure(requester: u16, stage: &[u8]) {
    show(b"MDRIVER", stage);
    draw_hex(u64::from(requester), 2);
}

pub fn mdriver_bar_value_failure(requester: u16, failure: crate::pci::BarProbeFailure) {
    show(b"MDRIVER", b"BAR VALUE ERROR");
    draw_hex(u64::from(requester), 2);
    let mut bar = *b"BAR 00 REASON 00";
    write_hex_u8(&mut bar[4..6], failure.index);
    write_hex_u8(&mut bar[14..16], failure.reason);
    draw_detail(&bar, 3);
    let mut value = *b"VALUE 00000000 00000000";
    write_hex_u32(&mut value[6..14], failure.high);
    write_hex_u32(&mut value[15..23], failure.low);
    draw_detail(&value, 4);
    let mut mask = *b"MASK  00000000 00000000";
    write_hex_u32(&mut mask[6..14], failure.mask_high);
    write_hex_u32(&mut mask[15..23], failure.mask_low);
    draw_detail(&mask, 5);
}

pub fn mdriver_dma_map_failure(requester: u16, detail: &[u8]) {
    show(b"MDRIVER", b"DMA MAP ERROR");
    draw_hex(u64::from(requester), 2);
    draw_detail(detail, 3);
}

fn pci_failure(rid: u16, check: &str, reason: &str) {
    use core::fmt::Write;

    let mut stage = mboot::boot_log::ProbeReport::new();
    let _ = write!(stage, "詳細   PCI {:02x}:{:02x}.{}   /   {check}",
        rid >> 8, (rid >> 3) & 31, rid & 7);
    DISPLAY_MODE.store(2, Ordering::Release);
    with_surface(|s| {
        Diagnostic::failure(s, "Error 10", stage.text(), reason, "機器の設定を確認できませんでした。");
        Diagnostic::detail(s, 1, "", "この画面を撮影してください。");
    });
}

pub fn pci_probe_failure(rid: u16, error: crate::pci::PciError) {
    let mut reason = mboot::boot_log::ProbeReport::new();
    let _ = error.describe_probe(crate::pci::last_bar_probe_failure(), &mut reason);
    pci_failure(rid, "Resource probe", reason.text());
}

pub fn pci_window_failure(rid: u16, error: crate::pci::WindowError) {
    use crate::pci::WindowError::*;
    let reason = match error {
        RequesterMismatch => "PCI device mismatch",
        AlreadyAssigned => "Device already assigned",
        DmaSizeMismatch => "DMA size mismatch",
        MissingPcie => "PCIe capability missing",
        MissingFunctionReset => "Function reset unavailable",
        MissingMsi => "MSI unavailable",
        MissingMsix => "MSI-X unavailable",
        MsiBarSize(size) => {
            use core::fmt::Write;
            let mut detail = mboot::boot_log::ProbeReport::new();
            let _ = write!(detail, "MSI BAR0: {size} bytes, no signed match");
            return pci_failure(rid, "Resource window", detail.text());
        }
        MsixOnMsiOnlyContract => "MSI-X conflicts with MSI policy",
        MsiEnabled => "MSI already enabled",
        InvalidCapability => "Invalid PCI capability",
        InterruptCountMismatch => "Interrupt count mismatch",
        InputRegisterRange => "Input registers outside BAR",
        BarLayout => "BAR layout mismatch",
        SignedRegionMismatch => "Signed region mismatch",
    };
    pci_failure(rid, "Resource window", reason);
}

/// Firmware services and the allocator may no longer be available here.
pub fn halt_failure(code: u8, stage: &str, error: mboot::Error) {
    use core::fmt::Write;

    DISPLAY_MODE.store(2, Ordering::Release);
    let mut label = *b"Error 00";
    label[6] += (code / 10) % 10;
    label[7] += code % 10;
    let mut reason = mboot::boot_log::ProbeReport::new();
    let _ = write!(reason, "{error:?}");
    let hint = match error {
        mboot::Error::DeviceQuarantineFailed if stage.contains("USB") || stage.contains("xHCI") =>
            "外付け機器を減らし、別の USB 端子で試してください。",
        mboot::Error::DeviceQuarantineFailed =>
            "機器の設定を確認できませんでした。",
        mboot::Error::VirtualizationDisabled =>
            "UEFI 設定で CPU の仮想化が有効か確認してください。",
        mboot::Error::UnsupportedIommu | mboot::Error::IommuInitializationFailed =>
            "UEFI 設定で VT-d または AMD-Vi が有効か確認してください。",
        mboot::Error::InvalidImage | mboot::Error::ImageDigestMismatch =>
            "起動メディアの内容を確認してください。",
        _ => "安全のため、起動を停止しました。",
    };
    let _ = with_surface(|s| Diagnostic::failure(
        s, core::str::from_utf8(&label).unwrap_or("Error"), stage, reason.text(), hint,
    ));
}

pub fn failure(code: u8) {
    let reason = match code {
        1 => "CPU does not expose VMX or SVM",
        2 => "Cannot read launch manifest",
        3 => "Launch manifest verification failed",
        4 => "Not enough address space IDs",
        5 => "Invalid domain or device policy",
        6 => "Unsupported domain configuration",
        7 => "Cannot read domain image or initramfs",
        8 => "Domain image or initramfs verification failed",
        9 => "Expected one system domain",
        11 => "Host control page allocation failed",
        12 => "vCPU control page allocation failed",
        13 => "Domain memory allocation failed",
        14 => "MSR allocation failed",
        15 => "Invalid ACPI IOMMU description",
        16 => "IOMMU and CPU backend mismatch",
        17 => "Missing ACPI IOMMU description",
        18 => "IOMMU table allocation failed",
        53 => "Domain hypercall failed",
        60 => "Network boot download failed",
        61 => "No secure entropy source",
        99 => "System domain reported a boot failure",
        _ => "Unknown boot failure",
    };
    let mut label = *b"Error 00";
    label[6] += (code / 10) % 10;
    label[7] += code % 10;
    DISPLAY_MODE.store(2, Ordering::Release);
    let hint = match code {
        2 | 3 | 7 | 8 => "起動メディアの内容を確認してください。",
        _ => "この画面を撮影してください。",
    };
    with_surface(|s| Diagnostic::failure(s, core::str::from_utf8(&label).unwrap_or("Error"),
        "詳細", reason, hint));
}

pub fn pci_dma_failure(requester: u16) {
    show(b"", b"PCI DMA");
    draw_hex(u64::from(requester), 2);
}

pub fn boot_failure(stage: &str, status: uefi::Status) {
    if DISPLAY_MODE.swap(2, Ordering::AcqRel) != 2 {
        let mut code = *b"UEFI 00000000";
        write_hex_u32(&mut code[5..], status.0 as u32);
        with_surface(|s| Diagnostic::failure(s, "", stage,
            core::str::from_utf8(&code).unwrap_or("UEFI error"), "この画面を撮影してください。"));
    }
    draw_detail(b"Press Esc to return to firmware", 5);
}

pub fn pci_isolation_failure(reason: &str, rid: u16, peer: Option<u16>) {
    use core::fmt::Write;
    let mut detail = mboot::boot_log::ProbeReport::new();
    let _ = detail.write_str(reason);
    if let Some(id) = peer {
        let _ = write!(detail, " / PCI {:02x}:{:02x}.{}", id >> 8, (id >> 3) & 31, id & 7);
    }
    pci_failure(rid, "Isolation", detail.text());
}

pub fn input_choice(index: usize, count: usize, rid: u16, id: u32, devices: &str) {
    let label = alloc::format!("{} of {}    {devices}", index + 1, count);
    let pci = alloc::format!("PCI {:02x}:{:02x}.{}    {:04x}:{:04x}",
        rid >> 8, (rid >> 3) & 31, rid & 7, id as u16, id >> 16);
    DISPLAY_MODE.store(2, Ordering::Release);
    with_surface(|s| {
        s.clear(bootui::Color::BLACK);
        Diagnostic::detail(s, 0, "", "Choose the USB ports to use");
        Diagnostic::detail(s, 2, "", &label);
        Diagnostic::detail(s, 3, "", &pci);
        Diagnostic::detail(s, 4, "", "Up / Down to select    Enter to start    Esc to cancel");
    });
}

pub fn usb_candidates(first: u16, second: u16) {
    for (i, rid) in [first, second].into_iter().enumerate() {
        let mut text = *b"xHCI 00:00.0";
        write_hex_u8(&mut text[5..7], (rid >> 8) as u8);
        write_hex_u8(&mut text[8..10], ((rid >> 3) & 31) as u8);
        text[11] += (rid & 7) as u8;
        draw_detail(&text, i + 2);
    }
}

pub fn nvme_candidates(first: (u16, u16, u16), second: (u16, u16, u16)) {
    show(b"NVME", b"");
    draw_pci_identity(first, 1);
    draw_pci_identity(second, 2);
}

pub fn storage_candidates(
    first: Option<(u16, u16, u16, u8)>,
    second: Option<(u16, u16, u16, u8)>,
) {
    show(b"STORAGE", b"");
    let Some((requester, vendor, device, subclass)) = first else {
        draw_detail(b"NONE", 1);
        return;
    };
    draw_pci_identity((requester, vendor, device), 1);
    if let Some((requester, vendor, device, _)) = second {
        draw_pci_identity((requester, vendor, device), 2);
    } else {
        let mut text = *b"CLASS 0100";
        write_hex_u8(&mut text[8..10], subclass);
        draw_detail(&text, 2);
    }
}

fn draw_pci_identity((requester, vendor, device): (u16, u16, u16), y: usize) {
    let mut text = [b' '; 14];
    write_hex_u16(&mut text[0..4], requester);
    write_hex_u16(&mut text[5..9], vendor);
    write_hex_u16(&mut text[10..14], device);
    draw_detail(&text, y);
}

fn write_hex_u16(output: &mut [u8], value: u16) {
    for (index, digit) in output.iter_mut().enumerate() {
        let nibble = ((value >> ((3 - index) * 4)) & 0xf) as u8;
        *digit = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + nibble - 10
        };
    }
}

fn write_hex_u8(output: &mut [u8], value: u8) {
    for (index, digit) in output.iter_mut().enumerate() {
        let nibble = (value >> ((1 - index) * 4)) & 0xf;
        *digit = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + nibble - 10
        };
    }
}

fn write_hex_u32(output: &mut [u8], value: u32) {
    for (index, digit) in output.iter_mut().enumerate() {
        let nibble = ((value >> ((7 - index) * 4)) & 0xf) as u8;
        *digit = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + nibble - 10
        };
    }
}

pub fn vmcs_failure(field: u64) {
    show(b"", b"VMCS");
    draw_hex(field, 2);
}

pub fn vm_entry_failure(instruction_error: u64) {
    show(b"", b"VMX");
    draw_hex(instruction_error, 2);
}

fn draw_hex(value: u64, y: usize) {
    let mut digits = [b'0'; 4];
    for (index, digit) in digits.iter_mut().enumerate() {
        let shift = (3 - index) * 4;
        let nibble = ((value >> shift) & 0xf) as u8;
        *digit = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + nibble - 10
        };
    }
    draw_detail(&digits, y);
}

fn show(title: &[u8], status: &[u8]) {
    DISPLAY_MODE.store(2, Ordering::Release);
    let _ = with_surface(|s| Diagnostic::paint(
        s, core::str::from_utf8(title).unwrap_or(""),
        core::str::from_utf8(status).unwrap_or("Error"),
    ));
}

fn draw_detail(text: &[u8], row: usize) {
    let value = core::str::from_utf8(text).unwrap_or("?");
    let _ = with_surface(|s| Diagnostic::detail(s, row.saturating_sub(1), "", value));
}
