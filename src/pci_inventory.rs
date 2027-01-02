//! UEFI が公開した PCI 機能を非排他的に観測する。署名済みの物理機器を照合し、起動後に再検査する。

use alloc::{string::String, vec::Vec};
use core::{fmt::Write, ptr};
use mboot::{
    iommu::{IommuTopology, PhysicalRoute},
    pci::inventory::{scope, Header},
};
use uefi::proto::{
    device_path::{DevicePath, DeviceSubType, DeviceType},
    unsafe_protocol,
};
use uefi::table::boot::{BootServices, OpenProtocolAttributes, OpenProtocolParams};
use uefi::{Handle, Identify, Status};

// EFI_PCI_IO_PROTOCOL の GetLocation まで。未使用の操作は呼び出せない形にする。
#[repr(C)]
#[unsafe_protocol("4cf5b200-68b8-4ca5-9eec-b23e3f50029a")]
struct PciIo {
    poll_mem_io_and_access: [usize; 6],
    read: unsafe extern "efiapi" fn(*const Self, u32, u32, usize, *mut u32) -> Status,
    write_copy_map_unmap_allocate_free_flush: [usize; 7],
    location: unsafe extern "efiapi" fn(
        *const Self,
        *mut usize,
        *mut usize,
        *mut usize,
        *mut usize,
    ) -> Status,
}

impl PciIo {
    fn location(&self) -> Option<(u16, u16)> {
        let (mut segment, mut bus, mut device, mut function) = (0, 0, 0, 0);
        // UEFI が返す各 UINTN の格納先は呼び出し中有効。
        let status =
            unsafe { (self.location)(self, &mut segment, &mut bus, &mut device, &mut function) };
        if status != Status::SUCCESS || bus > 255 || device > 31 || function > 7 {
            return None;
        }
        Some((
            segment.try_into().ok()?,
            ((bus << 8) | (device << 3) | function) as u16,
        ))
    }

    fn word(&self, offset: u16) -> Option<u32> {
        let mut value = 0;
        // EfiPciIoWidthUint32 で構成空間を 1 語だけ読む。
        let status = unsafe { (self.read)(self, 2, offset.into(), 1, &mut value) };
        (status == Status::SUCCESS).then_some(value)
    }
}

#[cfg(feature = "ea-protected")]
pub struct UsbMedia {
    pub controller: u16,
    pub port: u8,
    pub identity: u32,
}

#[cfg(feature = "ea-protected")]
pub fn usb_media(bt: &BootServices, agent: Handle, esp: Handle) -> Option<UsbMedia> {
    let params = |handle| OpenProtocolParams {
        handle,
        agent,
        controller: None,
    };
    // PCI 機能までの経路を UEFI で解決し、残りの先頭からルートポートを読む。
    let path =
        unsafe { bt.open_protocol::<DevicePath>(params(esp), OpenProtocolAttributes::GetProtocol) }
            .ok()?;
    let mut rest: &DevicePath = &path;
    let handle = bt.locate_device_path::<PciIo>(&mut rest).ok()?;
    let usb = rest.node_iter().next()?;
    if usb.full_type() != (DeviceType::MESSAGING, DeviceSubType::MESSAGING_USB) {
        return None;
    }
    let &[port, _interface] = usb.data() else {
        return None;
    };
    // 取得時には所有権を変えず、構成空間以外のレジスターには触れない。
    let io =
        unsafe { bt.open_protocol::<PciIo>(params(handle), OpenProtocolAttributes::GetProtocol) }
            .ok()?;
    let (segment, controller) = io.location()?;
    let identity = io.word(0)?;
    if segment != 0 || matches!(identity as u16, 0 | 0xffff) || io.word(8)? >> 16 != 0x0c03 {
        return None;
    }
    Some(UsbMedia {
        controller,
        port,
        identity,
    })
}

// A UEFI input path is only a hint among signed placements. Never grant
// access here. Recheck the selected PCI identity after firmware exit.
fn input_parent(bt: &BootServices, agent: Handle, handle: Handle) -> Option<u16> {
    let params = |handle| OpenProtocolParams { handle, agent, controller: None };
    // SAFETY: GetProtocol borrows firmware-owned interfaces only within this call.
    let path = unsafe { bt.open_protocol::<DevicePath>(params(handle), OpenProtocolAttributes::GetProtocol) }.ok()?;
    if path.instance_iter().count() != 1 { return None; }
    let mut rest: &DevicePath = &path;
    let pci = bt.locate_device_path::<PciIo>(&mut rest).ok()?;
    if rest.node_iter().next()?.full_type() != (DeviceType::MESSAGING, DeviceSubType::MESSAGING_USB) {
        return None;
    }
    // SAFETY: only read PCI location while the protocol is open.
    let io = unsafe { bt.open_protocol::<PciIo>(params(pci), OpenProtocolAttributes::GetProtocol) }.ok()?;
    let (segment, rid) = io.location()?;
    (segment == 0).then_some(rid)
}

// EFI_USB_IO_PROTOCOL through UsbGetInterfaceDescriptor. Only read the
// current interface. Never claim the device or change its configuration.
#[repr(C)]
#[unsafe_protocol("2b2f68d6-0cd2-44cf-8e8b-bba20b1b5b75")]
struct UsbIo {
    transfer_and_descriptors: [usize; 8],
    interface: unsafe extern "efiapi" fn(*const Self, *mut [u8; 9]) -> Status,
}

pub fn choose_input(
    bt: &BootServices, agent: Handle, policy: &[u8], key: [u8; 32],
    input: &mut uefi::proto::console::text::Input, warning: bool, topology: Option<&IommuTopology>,
    peer: Option<&mut Option<(u16, u32)>>,
) -> Result<Option<(u16, u32)>, Status> {
    use mboot::effect::device_window::Window;
    use uefi::proto::console::{pointer::Pointer, text::{Input, Key, ScanCode}};
    let mut candidates = Vec::new();
    let mut functions = Vec::new();
    let handles = bt.find_handles::<PciIo>().unwrap_or_default();
    for handle in handles {
        let params = OpenProtocolParams { handle, agent, controller: None };
        // SAFETY: no driver disconnect, no device register writes.
        let Ok(io) = (unsafe { bt.open_protocol::<PciIo>(params, OpenProtocolAttributes::GetProtocol) }) else { continue };
        let Some((0, rid)) = io.location() else { continue };
        functions.push(rid);
        if io.word(8).map(|v| v >> 8) != Some(0x0c0330) { continue; }
        let Some(id) = io.word(0) else { continue };
        if matches!(id as u16, 0 | 0xffff) { continue; }
        let device = mboot::pci::PciFunction {
            requester: rid, vendor: id as u16, device: (id >> 16) as u16,
            class: 12, subclass: 3, programming_interface: 0x30, revision: 0,
        };
        if Window::select_input(policy, key, &[device]).is_some() {
            candidates.push((rid, id));
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    // Preflight can only exclude candidates. Post-exit quarantine still
    // establishes the actual grouping and owns all authorization decisions.
    let mut denied = None;
    candidates.retain(|&(rid, _)| {
        let Some(t) = topology else { return true };
        let sibling = functions.iter().copied().find(|&other| other != rid && other >> 3 == rid >> 3);
        let reason = if t.dma_aliases().is_none() {
            Some(t.physical_rejection().unwrap_or("Incomplete DMA topology"))
        } else if sibling.is_some() {
            Some("PCI slot shared with another function")
        } else if t.dma_aliases().unwrap_or_default().iter().any(|a| {
            a.target == rid || (a.first..=a.last).contains(&rid)
        }) {
            Some("Shared DMA alias")
        } else if t.kind() == mboot::iommu::IommuKind::IntelVtd {
            let mut probe = *t;
            probe.select_intel_input(rid).err().map(|_| {
                if t.reserved_mappings().iter().any(|r| r.requester == rid) {
                    "VT-d: USB controller has reserved DMA memory"
                } else { "VT-d: no unique unit for USB controller" }
            })
        } else { None };
        if let Some(reason) = reason {
            crate::serial::print(format_args!("[mBoot] rejected USB {rid:04x}: {reason}\n"));
            denied.get_or_insert((rid, sibling, reason));
            return false;
        }
        true
    });
    if candidates.is_empty() {
        if let Some((rid, peer, reason)) = denied {
            if crate::display::framebuffer_info().is_some() {
                crate::display::pci_isolation_failure(reason, rid, peer);
            }
            return Err(Status::SECURITY_VIOLATION);
        }
        return Ok(None);
    }
    // Pin even a single candidate across ExitBootServices, including its
    // vendor/device identity. A rejected peer cannot be chosen manually.
    if peer.is_some() && candidates.len() < 2 { return Err(Status::NOT_FOUND); }
    if candidates.len() == 1 { return Ok(candidates.first().copied()); }

    use mboot::pci::inventory::InputPorts;
    let mut ports = alloc::vec![InputPorts::default(); candidates.len()];
    let parent = |h| {
        let rid = input_parent(bt, agent, h)?;
        candidates.iter().position(|c| c.0 == rid)
    };
    for h in bt.find_handles::<Input>().unwrap_or_default() {
        if let Some(i) = parent(h) { ports[i].keyboard = true; }
    }
    for h in bt.find_handles::<Pointer>().unwrap_or_default() {
        if let Some(i) = parent(h) { ports[i].pointer = true; }
    }
    // Some firmware exposes only a merged console without a USB device path.
    for handle in bt.find_handles::<UsbIo>().unwrap_or_default() {
        let Some(i) = parent(handle) else { continue };
        let params = OpenProtocolParams { handle, agent, controller: None };
        // SAFETY: the firmware protocol remains open for the synchronous read.
        let Ok(io) = (unsafe { bt.open_protocol::<UsbIo>(params, OpenProtocolAttributes::GetProtocol) })
            else { continue };
        let mut descriptor = [0u8; 9];
        // SAFETY: EFI_USB_INTERFACE_DESCRIPTOR is a packed nine-byte record.
        if unsafe { (io.interface)(&*io, &mut descriptor) } == Status::SUCCESS {
            ports[i].observe(&descriptor);
        }
    }
    for ((rid, _), port) in candidates.iter().zip(&ports) {
        crate::serial::print(format_args!("[mBoot] USB {rid:04x}: {}\n", port.label()));
    }
    if let Some(peer) = peer {
        // Both controllers remain live. Prefer ports with attached HID devices
        // over empty ports when the machine exceeds the signed driver count.
        let mut indices: Vec<_> = (0..ports.len()).collect();
        indices.sort_by_key(|&i| !(ports[i].keyboard || ports[i].pointer));
        let (a, b) = (candidates[indices[0]], candidates[indices[1]]);
        if a.0 == b.0 { return Err(Status::SECURITY_VIOLATION); }
        *peer = Some(b);
        return Ok(Some(a));
    }
    if let Some(i) = InputPorts::preferred(&ports) {
        let choice = candidates[i];
        crate::serial::print(format_args!("[mBoot] UEFI input parent {:04x}\n", choice.0));
        return Ok(Some(choice));
    }

    if crate::display::framebuffer_info().is_none() { return Ok(None); }
    crate::serial::print(format_args!("[mBoot] waiting for USB controller selection\n"));
    input.reset(false).map_err(|e| e.status())?;
    let mut index = 0;
    loop {
        let (rid, id) = candidates[index];
        crate::display::input_choice(index, candidates.len(), rid, id, ports[index].label());
        let mut events = [input.wait_for_key_event().ok_or(Status::UNSUPPORTED)?];
        bt.wait_for_event(&mut events).map_err(|e| e.status())?;
        match input.read_key().map_err(|e| e.status())? {
            Some(Key::Special(ScanCode::UP)) => index = (index + candidates.len() - 1) % candidates.len(),
            Some(Key::Special(ScanCode::DOWN)) => index = (index + 1) % candidates.len(),
            Some(Key::Special(ScanCode::ESCAPE)) => return Err(Status::ABORTED),
            Some(Key::Printable(c)) if char::from(c) == '\r' => {
                crate::display::show_loading(warning);
                crate::serial::print(format_args!("[mBoot] manual USB choice {rid:04x}\n"));
                return Ok(Some((rid, id)));
            }
            _ => {}
        }
    }
}

struct Device {
    segment: u16,
    rid: u16,
    path: String,
    owner: &'static str,
    ivhd: Option<Result<u16, ()>>,
    header: Result<Header, &'static str>,
}

pub struct Inventory(Vec<Device>);

fn owner(bt: &BootServices, handle: Handle) -> &'static str {
    // BootServices は uefi_raw の透過ラッパー。取得した一覧はこの場で解放する。
    let raw = unsafe { &*ptr::from_ref(bt).cast::<uefi_raw::table::boot::BootServices>() };
    let mut entries = ptr::null();
    let mut count = 0;
    let status = unsafe {
        (raw.open_protocol_information)(handle.as_ptr(), &PciIo::GUID, &mut entries, &mut count)
    };
    if status != Status::SUCCESS || entries.is_null() {
        return "open-info-unavailable";
    }
    let list = unsafe { core::slice::from_raw_parts(entries, count) };
    let state = if list.iter().any(|e| e.attributes & 0x20 != 0) {
        "exclusive"
    } else if list.iter().any(|e| e.attributes & 0x10 != 0) {
        "firmware-driver"
    } else if list.iter().any(|e| e.attributes & 8 != 0) {
        "child-controller"
    } else {
        "no-driver-record"
    };
    let _ = unsafe { bt.free_pool(entries.cast_mut().cast()) };
    state
}

fn path(bt: &BootServices, params: OpenProtocolParams, rid: u16) -> Option<String> {
    // 経路を複製してからプロトコルを閉じ、ポインターは保持しない。
    let path =
        unsafe { bt.open_protocol::<DevicePath>(params, OpenProtocolAttributes::GetProtocol) }
            .ok()?;
    if path.instance_iter().count() != 1 {
        return None;
    }
    let mut result = String::new();
    let mut last = None;
    for node in path.node_iter() {
        if node.full_type() != (DeviceType::HARDWARE, DeviceSubType::HARDWARE_PCI) {
            if last.is_some() {
                return None;
            }
            continue;
        }
        let &[function, device] = node.data() else {
            return None;
        };
        if function > 7 || device > 31 {
            return None;
        }
        last = Some(device << 3 | function);
        write!(result, "/{device:02x}.{function}").ok()?;
    }
    (last == Some(rid as u8)).then_some(result)
}

pub fn collect(bt: &BootServices, agent: Handle) -> Inventory {
    let mut devices = Vec::new();
    let Ok(handles) = bt.find_handles::<PciIo>() else {
        crate::serial::print(format_args!(
            "[mBoot] PCI inventory unavailable: no PCI I/O handles\n"
        ));
        return Inventory(devices);
    };
    for (index, handle) in handles.into_iter().enumerate() {
        let params = || OpenProtocolParams {
            handle,
            agent,
            controller: None,
        };
        let owner = owner(bt, handle);
        // GetProtocol はドライバーを切断しない。構成空間の読み取り以外は行わない。
        let Ok(io) =
            (unsafe { bt.open_protocol::<PciIo>(params(), OpenProtocolAttributes::GetProtocol) })
        else {
            crate::serial::print(format_args!(
                "[mBoot] PCI handle={index} owner={owner} reject=open-failed\n"
            ));
            continue;
        };
        let Some((segment, rid)) = io.location() else {
            crate::serial::print(format_args!(
                "[mBoot] PCI handle={index} owner={owner} reject=location-unavailable\n"
            ));
            continue;
        };
        let header = Header::read(|at| io.word(at));
        drop(io);
        let path = path(bt, params(), rid).unwrap_or_else(|| String::from("missing-or-invalid"));
        devices.push(Device {
            segment,
            rid,
            path,
            owner,
            ivhd: None,
            header,
        });
    }
    Inventory(devices)
}

impl Inventory {
    pub fn matches(
        &self,
        target: mboot::manifest::ManifestDevice,
        topology: &IommuTopology,
    ) -> bool {
        let mut found = self
            .0
            .iter()
            .filter(|device| device.segment == target.segment && device.rid == target.requester);
        let Some(device) = found.next() else {
            return false;
        };
        let unit = device.ivhd.and_then(Result::ok);
        if found.next().is_some() || target.segment != 0 || device.path == "missing-or-invalid"
            || !device.header.as_ref().is_ok_and(|header| {
                target.matches_physical(device.segment, device.rid, header.id, header.class)
            })
        {
            return false;
        }

        let rid = device.rid;
        match topology.physical_route(rid, unit) {
            Ok(PhysicalRoute::Ivhd(id)) => super::serial::print(format_args!(
                "[mBoot] AMD-Vi requester={rid:04x} IVHD={id:04x} scope verified\n"
            )),
            Ok(PhysicalRoute::Drhd(index)) => super::serial::print(format_args!(
                "[mBoot] VT-d requester={rid:04x} DRHD={index} scope verified\n"
            )),
            Err(reason) => {
                super::serial::print(format_args!(
                    "[mBoot] DMA requester={rid:04x} scope rejected: {reason}\n"
                ));
                return false;
            }
        }
        true
    }

    pub fn record_ivhd(&mut self, unit: u16, first: u16, last: u16) {
        for device in &mut self.0 {
            if device.segment != 0 || !(first..=last).contains(&device.rid) {
                continue;
            }
            device.ivhd = match device.ivhd {
                None => Some(Ok(unit)),
                Some(Ok(previous)) if previous == unit => Some(Ok(unit)),
                _ => Some(Err(())),
            };
        }
    }

    pub fn report(&self, topology: Option<&IommuTopology>) {
        for device in &self.0 {
            let Device {
                segment,
                rid,
                path,
                owner,
                ivhd,
                header,
            } = device;
            let route = scope(topology, *segment, *rid);
            let mut line = alloc::format!(
                "[mBoot] PCI {segment:04x}:{:02x}:{:02x}.{} path={path} owner={owner} dma={route}",
                rid >> 8,
                (rid >> 3) & 31,
                rid & 7
            );
            if route.starts_with("IVRS-") {
                match ivhd {
                    Some(Ok(unit)) => {
                        let _ = write!(line, " IVHD={unit:04x}");
                    }
                    Some(Err(())) => line.push_str(" IVHD=ambiguous"),
                    None => line.push_str(" IVHD=no-matching-entry"),
                }
            }
            match header {
                Ok(h) => {
                    let _ = write!(
                        line,
                        " id={:08x} class={:06x} cmd={:04x} BAR={:08x?} irq={:?} defer={}",
                        h.id,
                        h.class,
                        h.command,
                        h.bars,
                        h.interrupts,
                        h.blocker()
                    );
                }
                Err(reason) => {
                    let _ = write!(line, " reject={reason}");
                }
            }
            crate::serial::print(format_args!("{line}\n"));
        }
    }
}
