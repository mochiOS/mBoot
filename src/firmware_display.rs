//! 旧起動経路のファームウェア情報。ホストのアドレスをゲストに渡さない。

use super::{
    device_window_start, halt_with_error, pci, BootMemoryMap, NestedPageTable, DEVICE_WINDOW_BYTES,
    HYPERCALL_INVALID_ARGUMENT,
};
use alloc::{boxed::Box, vec::Vec};
use core::{fmt::Write, ptr::copy_nonoverlapping};
use mboot::{boot_log::ProbeReport, device::DeviceTable, iommu::DmaRemapper};

struct Region {
    requester: u16,
    guest_address: u64,
    image_size: usize,
}

/// 旧起動でのみ作る。保護起動のドメインには複製領域も診断バッファも不要。
pub(super) struct Handoff {
    storage: Vec<u8>,
    region: Option<Region>,
    report: ProbeReport,
}

impl Handoff {
    pub(super) fn allocate() -> Box<Self> {
        // UEFI のアロケーターが使える間に再起動分も含めて確保する。
        Box::new(Self {
            storage: Vec::with_capacity(DEVICE_WINDOW_BYTES as usize),
            region: None,
            report: ProbeReport::new(),
        })
    }

    pub(super) fn prepare(
        &mut self,
        memory: &NestedPageTable,
        map: &BootMemoryMap,
        requester: u16,
    ) {
        self.region = prepare(memory, map, requester, &mut self.report, &mut self.storage);
    }

    pub(super) fn restore(&self, memory: &NestedPageTable) {
        if let Some(region) = &self.region {
            install(memory, region, &self.storage);
        }
    }

    /// # Safety
    /// 呼び出し元が PCI 設定空間の所有者と読み取り権限を確認する。
    pub(super) unsafe fn read_config(&self, requester: u16, offset: u16) -> u64 {
        if offset == u16::from(pci::INTEL_GRAPHICS_ASLS) {
            if let Some(copy) = self
                .region
                .as_ref()
                .filter(|copy| copy.requester == requester)
            {
                return copy.guest_address;
            }
            // 転送できなかった場合はホストの SystemMemory ポインタを隠す。
            if unsafe { pci::config_read(requester, 0) }
                .is_ok_and(|id| pci::firmware_pointer(requester, offset, id))
            {
                return 0;
            }
        }

        unsafe { pci::config_read(requester, offset) }.map_or(HYPERCALL_INVALID_ARGUMENT, u64::from)
    }

    pub(super) fn diagnose(
        &self,
        owner: u32,
        memory: &NestedPageTable,
        devices: &DeviceTable,
        remapper: Option<&DmaRemapper>,
    ) {
        let mut report = ProbeReport::new();
        let mut index = 0;
        while let Some(info) = devices.query(owner, index) {
            index += 1;
            if info.class != 3 || info.owner_domain != owner {
                continue;
            }
            if let Some(dma) = remapper {
                self.describe(&mut report, memory, dma, info.requester);
            }
        }
        if self.report.text().is_empty() {
            let _ = writeln!(report, "OPREGION PREPARE NOT ATTEMPTED");
        } else {
            let _ = report.write_str(self.report.text());
        }
        crate::serial::print(format_args!("{}", report.text()));
    }

    fn describe(
        &self,
        report: &mut ProbeReport,
        memory: &NestedPageTable,
        dma: &DmaRemapper,
        requester: u16,
    ) {
        let _ = writeln!(
            report,
            "mBoot {:04x} DMA IOVA=0..{:x} HPA={:x}..{:x} (end exclusive)",
            requester,
            memory.guest_memory_size(),
            memory.guest_base(),
            memory.guest_base() + memory.guest_memory_size()
        );
        for mapping in dma
            .reserved_mappings()
            .iter()
            .filter(|mapping| mapping.segment == 0 && mapping.requester == requester)
        {
            let _ = writeln!(
                report,
                "DMA identity={:x}..={:x}",
                mapping.base, mapping.limit
            );
        }
        let copied = self
            .region
            .as_ref()
            .filter(|region| region.requester == requester);
        let _ = writeln!(
            report,
            "mBoot OpRegion copied={} guest={:x}",
            copied.is_some(),
            copied.map_or(0, |region| region.guest_address)
        );
    }
}

/// 起動時から走査中の画面を維持する場合だけ、予約済みの領域を登録する。
pub(super) fn reserve_scanout(topology: Option<&mut mboot::iommu::IommuTopology>, requester: u16) {
    // PCI の所有権はまだファームウェアからゲストに移っていない。
    let Some((base, limit)) = (unsafe { pci::intel_graphics_stolen_range(requester) }) else {
        return;
    };
    let Some(topology) = topology else {
        halt_with_error("Firmware display DMA range", mboot::Error::InvalidState)
    };
    if topology
        .reserve_identity_range(0, requester, base, limit)
        .is_err()
    {
        halt_with_error("Firmware display DMA range", mboot::Error::InvalidPage)
    }
    log!(
        "PCI display {:04x} retains reserved DMA range {:#x}..={:#x}",
        requester,
        base,
        limit
    );
}

fn prepare(
    memory: &NestedPageTable,
    memory_map: &BootMemoryMap,
    requester: u16,
    report: &mut mboot::boot_log::ProbeReport,
    image: &mut Vec<u8>,
) -> Option<Region> {
    // 起動時の表示機器を選択した mBoot だけが PCI 設定を参照する。
    let raw_asls = unsafe { pci::config_read(requester, u16::from(pci::INTEL_GRAPHICS_ASLS)) };
    let _ = writeln!(
        report,
        "OPREGION HOST ASLS {:08x}",
        raw_asls.unwrap_or(u32::MAX)
    );
    let Some(host_address) = (unsafe { pci::intel_graphics_opregion_address(requester) }) else {
        let _ = writeln!(report, "OPREGION STOP: ABSENT / INVALID ASLS OR DEVICE");
        return None;
    };
    if !memory_map.contains_firmware_memory(host_address, pci::INTEL_GRAPHICS_OPREGION_SIZE) {
        let _ = writeln!(report, "OPREGION STOP: SOURCE NOT FIRMWARE MEMORY");
        for region in memory_map.regions[..memory_map.len]
            .iter()
            .filter(|region| {
                host_address < region.start.saturating_add(region.len)
                    && host_address.saturating_add(pci::INTEL_GRAPHICS_OPREGION_SIZE) > region.start
            })
            .take(2)
        {
            let _ = writeln!(
                report,
                "SOURCE REGION {:x}+{:x} USABLE {} MMIO {}",
                region.start, region.len, region.usable, region.mmio
            );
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
    // 予約領域全体を確認済み。UEFI 終了後も起動時の恒等写像が有効。
    unsafe { copy_nonoverlapping(host_address as *const u8, image.as_mut_ptr(), image.len()) };
    if image.get(..16) != Some(b"IntelGraphicsMem") {
        let _ = writeln!(report, "OPREGION STOP: BAD SIGNATURE {:02x?}", &image[..16]);
        log!(
            "Intel graphics OpRegion at {:#x} has an invalid signature",
            host_address
        );
        return None;
    }
    let version = pci::intel_opregion_version(&image).unwrap_or((0, 0));
    let _ = writeln!(
        report,
        "OPREGION VERSION {}.{} MBOX {:08x}",
        version.0,
        version.1,
        read_u32_le(&image, 88).unwrap_or(0)
    );
    if !copy_external_intel_vbt(
        image,
        host_address,
        device_window_start(memory),
        memory_map,
        report,
    ) {
        return None;
    }
    let opregion = Region {
        requester,
        guest_address: device_window_start(memory),
        image_size: image.len(),
    };
    install(memory, &opregion, image);
    let _ = writeln!(
        report,
        "OPREGION COPY OK GPA {:x} HPA {:x} SIZE {:x}",
        opregion.guest_address,
        memory
            .guest_host_address(opregion.guest_address, opregion.image_size as u64)
            .unwrap_or(0),
        opregion.image_size
    );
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
    if guest_end > DEVICE_WINDOW_BYTES || !memory_map.contains_firmware_memory(host_vbt, rvds) {
        let _ = writeln!(
            report,
            "VBT STOP: WINDOW_OK {} FIRMWARE_MEMORY {}",
            guest_end <= DEVICE_WINDOW_BYTES,
            memory_map.contains_firmware_memory(host_vbt, rvds)
        );
        let _ = writeln!(
            report,
            "VBT HOST {:x} GUEST OFFSET {:x} SIZE {:x}",
            host_vbt, guest_offset, rvds
        );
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
    // VBT 全体がファームウェアの領域内にあり、転送先は専有バッファ内に収まる。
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
        image[ASLE_RVDA_OFFSET..ASLE_RVDA_OFFSET + 8].copy_from_slice(&guest_vbt.to_le_bytes());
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
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn install(memory: &NestedPageTable, opregion: &Region, storage: &[u8]) {
    let Some(destination) =
        memory.guest_host_address(opregion.guest_address, opregion.image_size as u64)
    else {
        halt_with_error("Intel graphics OpRegion", mboot::Error::InvalidPage)
    };
    // 停止中の VM の機器専用領域に限り、イメージ、スタック、起動モジュール、共有領域と重ならない。
    unsafe {
        copy_nonoverlapping(
            storage[..opregion.image_size].as_ptr(),
            destination as *mut u8,
            opregion.image_size,
        )
    };
}
