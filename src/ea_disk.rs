//! 起動時に読み込んだ System だけを、署名済みの初期イメージへ読み取り専用で提供する。

use super::{RuntimeDomain, BOOT_EXEC_PAGES, CODE_RULE_KEY};
use alloc::vec::Vec;
use mboot::effect::{system_disk, SystemDisk};
use mboot::memory::EffectGuestRange;
use mboot::VmExit;
use sha2::{Digest, Sha256};
use uefi::proto::media::block::BlockIO;
use uefi::proto::media::partition::{GptPartitionType, PartitionInfo};
use uefi::table::boot::{AllocateType, BootServices, MemoryType};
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

pub fn load(bt: &BootServices) -> Result<Option<Image>, Status> {
    if BOOT_EXEC_PAGES.is_empty() {
        return Ok(None);
    }
    let key = CODE_RULE_KEY.ok_or(Status::SECURITY_VIOLATION)?;
    let Some(layout) = system_disk(BOOT_EXEC_PAGES, key).map_err(|_| Status::SECURITY_VIOLATION)?
    else {
        return Ok(None);
    };
    let handle = match select(bt, &layout) {
        Err(Status::NOT_FOUND) => {
            // UEFI が起動媒体しか接続していない場合に PCI の子デバイスを列挙する。
            let pci = guid!("4cf5b200-68b8-4ca5-9eec-b23e3f50029a");
            let search = uefi::table::boot::SearchType::ByProtocol(&pci);
            let handles = bt.locate_handle_buffer(search).map_err(|e| e.status())?;
            for &device in handles.iter() {
                let _ = bt.connect_controller(device, None, None, true);
            }
            select(bt, &layout)?
        }
        other => other?,
    };
    let io = bt
        .open_protocol_exclusive::<BlockIO>(handle)
        .map_err(|e| e.status())?;
    let media = io.media();
    if !media.is_media_present()
        || !media.is_logical_partition()
        || media.block_size() != 512
        || media.io_align() > 4096
        || media.last_block() != layout.sectors - 1
    {
        return Err(Status::UNSUPPORTED);
    }

    let size = layout.sectors as usize * 512;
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
        io.read_blocks(media.media_id(), (offset / 512) as u64, data)
            .map_err(|e| e.status())?;
        chunks.push(address);
    }
    Ok(Some(Image {
        layout,
        chunks,
        observed: false,
    }))
}

impl Image {
    // DMA 停止後の内容を検証する。読み込み中の一時的な値は認可に使わない。
    pub fn verify(&self) -> bool {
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
        match u64::from(exit.arg2 as u32) {
            0 if exit.arg0 | exit.arg1 | len == 0 => return Some(1),
            wire::IDENTIFY if exit.arg0 | exit.arg1 | len == 0 => {
                return wire::volumes(self.layout.sectors, self.layout.adapter.is_some());
            }
            wire::DATA_SECTORS if self.layout.adapter.is_some() && exit.arg0 | exit.arg1 | len == 0 => return Some(data_sectors),
            wire::SYSTEM_ORIGIN if exit.arg0 | exit.arg1 | len == 0 => return Some(self.layout.first),
            wire::DATA_ORIGIN if self.layout.adapter.is_some() && exit.arg0 | exit.arg1 | len == 0 => {
                return self.layout.first.checked_add(self.layout.sectors);
            }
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
        self.read(offset, output)?;
        if !self.observed {
            self.observed = true;
            super::serial::print(format_args!("[mBoot] System snapshot payload read\n"));
        }
        Some(0)
    }
}
