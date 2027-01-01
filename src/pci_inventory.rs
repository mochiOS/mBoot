//! UEFI が公開した PCI 機能を非排他的に観測する。署名済みの物理機器を照合し、起動後に再検査する。

use alloc::{string::String, vec::Vec};
use core::{fmt::Write, ptr};
use mboot::{
    iommu::IommuTopology,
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
        let verified = found.next().is_none()
            && target.segment == 0
            && topology.physical_scope(target.requester, unit)
            && device.path != "missing-or-invalid"
            && device.header.as_ref().is_ok_and(|header| {
                target.matches_physical(device.segment, device.rid, header.id, header.class)
            });
        if let (true, Some(id)) = (verified, unit) {
            super::serial::print(format_args!(
                "[mBoot] AMD-Vi requester={:04x} IVHD={:04x} scope verified\n", device.rid, id
            ));
        }
        verified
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
