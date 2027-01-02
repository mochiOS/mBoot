//! 起動時に読み込んだ System だけを、署名済みの初期イメージへ読み取り専用で提供する。

use super::pci_inventory::{usb_media, UsbMedia};
use super::{RuntimeDomain, BOOT_EXEC_PAGES, CODE_RULE_KEY};
use alloc::vec::Vec;
use mboot::effect::{system_disk, SystemDisk};
use mboot::effect::media::{Index, UNIT};

const SYSTEM_INDEX: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/system.index"));
const DATA_INDEX: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/data.index"));
use mboot::memory::EffectGuestRange;
use mboot::VmExit;
use sha2::{Digest, Sha256};
use uefi::proto::device_path::{DevicePath, DeviceType, DeviceSubType};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::block::BlockIO;
use uefi::proto::media::partition::{GptPartitionType, PartitionInfo};
use uefi::table::boot::{AllocateType, BootServices, MemoryType, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol};
use uefi::{guid, Handle, Status};
use mnu_abi::boot_media as wire;

pub const EXCHANGE: u64 = 0x4541_0150;
pub const DATA_READ: u32 = wire::DATA_READ as u32;
pub const DATA_WRITE: u32 = wire::DATA_WRITE as u32;
pub const DATA_FLUSH: u32 = wire::DATA_FLUSH as u32;
const SYSTEM: GptPartitionType = GptPartitionType(guid!("6d6f6368-694f-5300-8000-6d5061727401"));
const CHUNK: usize = 2 * 1024 * 1024;

pub struct Image {
    pub(super) layout: SystemDisk<'static>,
    chunks: Vec<u64>,
    observed: bool,
    live: Option<Snapshot>,
}

pub enum BootMedia {
    Usb(UsbMedia),
    Http,
}

// Match the entire parent path, never a disk number or a GPT label alone.
// A network interface may itself sit behind USB. The terminal transport wins.
fn boot_parent(path: &DevicePath) -> Option<(&[u8], bool)> {
    if path.instance_iter().count() != 1 { return None; }
    let mut nodes = path.node_iter();
    let mut length = 0;
    let mut http = None;
    while let Some(node) = nodes.next() {
        match node.full_type() {
            (DeviceType::MESSAGING, DeviceSubType::MESSAGING_USB) => http = Some(false),
            (DeviceType::MESSAGING, DeviceSubType::MESSAGING_URI) => {
                let uri = node.data().strip_suffix(&[0]).unwrap_or(node.data());
                let rest = uri.strip_prefix(b"http://").or_else(|| uri.strip_prefix(b"https://"))?;
                if rest.is_empty() || rest[0] == b'/' || rest.iter().any(|b| !b.is_ascii_graphic()) {
                    return None;
                }
                http = Some(true);
            }
            (DeviceType::MEDIA, DeviceSubType::MEDIA_HARD_DRIVE) if nodes.next().is_none() => {
                return Some((path.as_bytes().get(..length)?, http?));
            }
            (DeviceType::MEDIA, _) => return None,
            _ if http.is_some() => return None,
            _ => {}
        }
        length += usize::from(node.length());
    }
    None
}

fn live_handles(bt: &BootServices, image: Handle, layout: &SystemDisk, count: u64)
    -> Result<(Handle, Handle, BootMedia), Status>
{
    const DATA: GptPartitionType = GptPartitionType(guid!("6d6f6368-694f-5300-8000-6d5061727402"));
    let esp = bt.open_protocol_exclusive::<LoadedImage>(image)
        .map_err(|e| e.status())?.device().ok_or(Status::NOT_FOUND)?;
    // Read only the firmware path. Exclusive access may disconnect a driver
    // even before we know whether the partition belongs to our USB device.
    let parent_of = |handle| {
        let params = OpenProtocolParams { handle, agent: image, controller: None };
        // SAFETY: hash immutable path bytes immediately while boot services
        // are active, without calling firmware or retaining any protocol pointer.
        let path = unsafe { bt.open_protocol::<DevicePath>(params, OpenProtocolAttributes::GetProtocol) }.ok()?;
        boot_parent(&path).map(|(prefix, http)| (Sha256::digest(prefix), http))
    };
    let parent = parent_of(esp).ok_or(Status::UNSUPPORTED)?;
    let data_start = layout.first.checked_add(layout.sectors).ok_or(Status::INVALID_PARAMETER)?;
    let mut system = None;
    let mut data = None;
    for h in bt.find_handles::<PartitionInfo>().map_err(|e| e.status())? {
        if h == esp { continue; }
        if parent_of(h).as_ref() != Some(&parent) { continue; }
        let info = bt.open_protocol_exclusive::<PartitionInfo>(h).map_err(|e| e.status())?;
        let Some(entry) = info.gpt_partition_entry() else { continue };
        let kind = entry.partition_type_guid;
        let slot = if kind == SYSTEM && entry.starting_lba == layout.first
            && entry.num_blocks() == Some(layout.sectors) {
            &mut system
        } else if kind == DATA && entry.starting_lba == data_start && entry.num_blocks() == Some(count) {
            &mut data
        } else { continue };
        if slot.replace(h).is_some() { return Err(Status::SECURITY_VIOLATION); }
    }
    let media = if parent.1 {
        BootMedia::Http
    } else {
        BootMedia::Usb(usb_media(bt, image, esp).ok_or(Status::UNSUPPORTED)?)
    };
    Ok((system.ok_or(Status::NOT_FOUND)?, data.ok_or(Status::NOT_FOUND)?, media))
}

struct Snapshot {
    media: BootMedia,
    chunks: Vec<u64>,
    sectors: u64,
}

fn select(bt: &BootServices, layout: &SystemDisk) -> Result<Handle, Status> {
    let mut selected = None;
    for handle in bt.find_handles::<PartitionInfo>().map_err(|e| e.status())? {
        let Ok(info) = bt.open_protocol_exclusive::<PartitionInfo>(handle) else {
            continue;
        };
        let Some(entry) = info.gpt_partition_entry() else {
            continue;
        };
        let kind = entry.partition_type_guid;
        if kind != SYSTEM
            || entry.starting_lba != layout.first
            || entry.num_blocks() != Some(layout.sectors)
        {
            continue;
        }
        if selected.replace(handle).is_some() {
            return Err(Status::SECURITY_VIOLATION);
        }
    }
    selected.ok_or(Status::NOT_FOUND)
}

pub fn load(bt: &BootServices, image: Handle) -> Result<Option<Image>, Status> {
    if BOOT_EXEC_PAGES.is_empty() {
        if super::LIVE_DATA.is_some() { return Err(Status::SECURITY_VIOLATION); }
        return Ok(None);
    }
    let key = CODE_RULE_KEY.ok_or(Status::SECURITY_VIOLATION)?;
    let Some(layout) = system_disk(BOOT_EXEC_PAGES, key).map_err(|_| Status::SECURITY_VIOLATION)?
    else {
        if super::LIVE_DATA.is_some() { return Err(Status::SECURITY_VIOLATION); }
        return Ok(None);
    };
    let (chunks, live) = if let Some((sectors, _)) = super::LIVE_DATA {
        if layout.adapter.is_some() { return Err(Status::SECURITY_VIOLATION); }
        let (system, data, media) = live_handles(bt, image, &layout, sectors)?;
        let http = matches!(media, BootMedia::Http);

        // 両方を占有できるまで読み込みを開始しない。片方だけ先に解放しない。
        let system = Partition::open(bt, system, layout.sectors)?;
        let data = Partition::open(bt, data, sectors)?;
        let chunks = snapshot(bt, &data, "Reading Data", http.then_some(DATA_INDEX))?;
        let system_chunks = snapshot(bt, &system, "Reading System", http.then_some(SYSTEM_INDEX))?;

        data.check()?;
        system.check()?;
        drop((data, system));
        super::serial::print(format_args!("[mBoot] System+Data BlockIO released\n"));
        (system_chunks, Some(Snapshot { media, chunks, sectors }))
    } else {
        let handle = select_external(bt, &layout)?;
        let system = Partition::open(bt, handle, layout.sectors)?;
        let chunks = snapshot(bt, &system, "Reading System", None)?;
        system.check()?;
        (chunks, None)
    };
    Ok(Some(Image { layout, chunks, observed: false, live }))
}

fn select_external(bt: &BootServices, layout: &SystemDisk) -> Result<Handle, Status> {
    match select(bt, layout) {
        Err(Status::NOT_FOUND) => {
            // UEFI が起動媒体しか接続していない場合に PCI の子デバイスを列挙する。
            let pci = guid!("4cf5b200-68b8-4ca5-9eec-b23e3f50029a");
            let search = uefi::table::boot::SearchType::ByProtocol(&pci);
            let handles = bt.locate_handle_buffer(search).map_err(|e| e.status())?;
            for &device in handles.iter() {
                let _ = bt.connect_controller(device, None, None, true);
            }
            select(bt, layout)
        }
        other => other,
    }
}

struct Partition<'a> {
    io: ScopedProtocol<'a, BlockIO>,
    media_id: u32,
    sectors: u64,
}

impl<'a> Partition<'a> {
    fn open(bt: &'a BootServices, handle: Handle, sectors: u64) -> Result<Self, Status> {
        let io = bt.open_protocol_exclusive::<BlockIO>(handle).map_err(|e| e.status())?;
        let media_id = io.media().media_id();
        let partition = Self { io, media_id, sectors };
        partition.check()?;
        Ok(partition)
    }

    fn check(&self) -> Result<(), Status> {
        let media = self.io.media();
        if !media.is_media_present() || media.media_id() != self.media_id {
            return Err(Status::MEDIA_CHANGED);
        }
        if !media.is_logical_partition() || media.block_size() != 512
            || media.io_align() > 4096 || self.sectors == 0
            || media.last_block() != self.sectors - 1
        {
            return Err(Status::UNSUPPORTED);
        }
        Ok(())
    }
}

fn snapshot(bt: &BootServices, partition: &Partition<'_>, label: &str, hashes: Option<&[u8]>) -> Result<Vec<u64>, Status> {
    super::display::stage(label);
    let size = usize::try_from(partition.sectors).ok()
        .and_then(|n| n.checked_mul(512)).ok_or(Status::BAD_BUFFER_SIZE)?;
    let index = hashes.map(|h| Index::open(h, size).ok_or(Status::SECURITY_VIOLATION)).transpose()?;
    let mut transferred = 0usize;
    let mut chunks = super::reserve_vec(size.div_ceil(CHUNK))?;
    for offset in (0..size).step_by(CHUNK) {
        let len = (size - offset).min(CHUNK);
        let address = bt
            .allocate_pages(
                AllocateType::AnyPages,
                MemoryType::LOADER_DATA,
                len.div_ceil(4096),
            )
            .map_err(|e| e.status())?;
        if address == 0 {
            return Err(Status::OUT_OF_RESOURCES);
        }
        // UEFI が割り当てた専用ページ。起動後もゲストや機器には割り当てない。
        let data = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, len) };
        let mut read = |at: usize, bytes: &mut [u8]| {
            partition.io.read_blocks(partition.media_id, (at / 512) as u64, bytes)
                .map_err(|e| e.status())?;
            transferred += bytes.len();
            Ok::<_, Status>(())
        };
        if let Some(index) = &index {
            index.read_sparse(offset, data, read)?;
        } else {
            read(offset, data)?;
        }
        chunks.push(address);
        super::display::progress(label, offset, offset + len, size);
    }
    super::serial::print(format_args!("[mBoot] {label}: {transferred}/{size} bytes fetched\n"));
    Ok(chunks)
}

impl Snapshot {
    fn verify(&self) -> bool {
        let Some(table) = Index::open(DATA_INDEX, self.sectors as usize * 512) else { return false };
        for (index, &ptr) in self.chunks.iter().enumerate() {
            super::display::progress("Checking Data", index, index + 1, self.chunks.len());
            let size = (self.sectors as usize * 512 - index * CHUNK).min(CHUNK);
            // Firmware has exited and DMA is stopped. Verify before first use.
            let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, size) };
            if !bytes.chunks(UNIT).enumerate().all(|(n, b)| table.matches(index * CHUNK + n * UNIT, b)) {
                return false;
            }
        }
        true
    }

    fn transfer(&mut self, lba: u64, bytes: &mut [u8], write: bool) -> Option<()> {
        if lba.checked_add((bytes.len() / 512) as u64)? > self.sectors { return None; }
        let mut pos = usize::try_from(lba.checked_mul(512)?).ok()?;
        let mut rest = bytes;
        while !rest.is_empty() {
            let size = rest.len().min(CHUNK - pos % CHUNK);
            let ptr = self.chunks.get(pos / CHUNK)?.checked_add((pos % CHUNK) as u64)?;
            // This snapshot owns dedicated host pages. No guest, device or
            // firmware mapping is retained and no transfer writes back to USB.
            let data = unsafe { core::slice::from_raw_parts_mut(ptr as *mut u8, size) };
            let (part, tail) = rest.split_at_mut(size);
            if write { data.copy_from_slice(part); } else { part.copy_from_slice(data); }
            pos += size;
            rest = tail;
        }
        Some(())
    }
}

impl Image {
    pub fn media(&self) -> Option<&BootMedia> {
        self.live.as_ref().map(|snapshot| &snapshot.media)
    }


    // DMA 停止後の内容を検証する。読み込み中の一時的な値は認可に使わない。
    pub fn verify(&self) -> bool {
        if let Some(live) = &self.live {
            let Some(table) = Index::open(SYSTEM_INDEX, self.layout.sectors as usize * 512) else { return false };
            return (0..self.chunks.len()).all(|index| {
                super::display::progress("Checking System", index, index + 1, self.chunks.len());
                self.chunk(index).chunks(UNIT).enumerate().all(|(n, b)| table.matches(index * CHUNK + n * UNIT, b))
            }) && live.verify();
        }
        let mut hash = Sha256::new();
        for index in 0..self.chunks.len() {
            hash.update(self.chunk(index));
        }
        let digest: [u8; 32] = hash.finalize().into();
        digest == self.layout.digest
    }

    fn chunk(&self, index: usize) -> &[u8] {
        let bytes = (self.layout.sectors as usize * 512 - index * CHUNK).min(CHUNK);
        // load が確保して読み込んだ範囲だけを参照する。ファームウェアは終了済み。
        unsafe { core::slice::from_raw_parts(self.chunks[index] as *const u8, bytes) }
    }

    fn read(&self, offset: u64, target: &mut [u8]) -> Option<()> {
        if self.layout.metadata(offset, target) {
            return Some(());
        }
        let start = self.layout.payload_offset(offset, target.len())?;
        let chunk = self.chunk(start / CHUNK);
        let source = &chunk[start % CHUNK..];
        let count = source.len().min(target.len());
        target[..count].copy_from_slice(&source[..count]);
        if count < target.len() {
            let tail = target.len() - count;
            target[count..].copy_from_slice(&self.chunk(start / CHUNK + 1)[..tail]);
        }
        Some(())
    }

    pub fn dispatch(&mut self, caller: &RuntimeDomain, exit: VmExit, data_sectors: u64) -> Option<u64> {
        let len = exit.arg2 >> 32;
        let command = u64::from(exit.arg2 as u32);
        let data = self.layout.adapter.is_some() || self.live.is_some();
        match command {
            0 if exit.arg0 | exit.arg1 | len == 0 => return Some(1),
            wire::IDENTIFY if exit.arg0 | exit.arg1 | len == 0 => {
                return wire::volumes(self.layout.sectors, data);
            }
            wire::DATA_SECTORS if data && exit.arg0 | exit.arg1 | len == 0 => return Some(self.live.as_ref().map_or(data_sectors, |volume| volume.sectors)),
            wire::SYSTEM_ORIGIN if exit.arg0 | exit.arg1 | len == 0 => return Some(self.layout.first),
            wire::DATA_ORIGIN if data && exit.arg0 | exit.arg1 | len == 0 => {
                return self.layout.first.checked_add(self.layout.sectors);
            }
            wire::DATA_FLUSH if self.live.is_some() && exit.arg0 | exit.arg1 | len == 0 => return Some(0),
            wire::DATA_READ | wire::DATA_WRITE if self.live.is_some() && len != 0 && len % 512 == 0 => {}
            wire::SYSTEM_READ if len != 0 && len % 512 == 0 => {}
            _ => return None,
        }
        let offset = exit.arg0.checked_mul(512)?.checked_add(SystemDisk::START)?;
        let page = exit.arg1 & !4095;
        let within = exit.arg1 - page;
        if len > 4096 - within
            || !caller.boot_ram.contains(&page)
        {
            return None;
        }
        let range = EffectGuestRange::new(page, 4096).ok()?;
        // 呼出し元を停止した状態で書き込み可能な私有 RAM だけを受け付ける。
        let memory = caller.domain.nested_pages();
        let address = unsafe { memory.verified_private_range(range).ok()? };
        let output = unsafe {
            core::slice::from_raw_parts_mut((address + within) as *mut u8, len as usize)
        };
        if command != wire::SYSTEM_READ {
            self.live.as_mut()?.transfer(exit.arg0, output, command == wire::DATA_WRITE)?;
            return Some(0);
        }
        self.read(offset, output)?;
        if !self.observed {
            self.observed = true;
            super::serial::print(format_args!("[mBoot] System snapshot payload read\n"));
        }
        Some(0)
    }
}
