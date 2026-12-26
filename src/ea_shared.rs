//! 起動中に公開する System と専用 VM の一方向共有。検査窓は IPM だけが読む。

use super::{external_device_window_start, grant_window_size, RuntimeDomain};
use mboot::Error;

// BAR と共有領域が同じ大ページを使わないように分ける。
pub const DRIVER_OFFSET: u64 = 2 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
pub enum Writer {
    System,
    Driver,
}

pub struct Region {
    pub host: u64,
    pub system: usize,
    pub driver: usize,
    monitor: usize,
    offset: u64,
    bytes: u64,
    writer: Writer,
    published: bool,
}

impl Region {
    pub fn new(host: u64, system: usize, driver: usize, monitor: usize,
               offset: u64, bytes: u64, writer: Writer) -> Self {
        Self { host, system, driver, monitor, offset, bytes, writer, published: false }
    }

    pub fn published(&self) -> bool {
        self.published
    }

    pub fn address(&self, index: usize, vm: &RuntimeDomain) -> Option<u64> {
        let offset = if index == self.system {
            self.offset
        } else if index == self.driver {
            DRIVER_OFFSET
        } else {
            return None;
        };
        external_device_window_start(vm.domain.nested_pages()).checked_add(offset)
    }

    fn inspect(&self, vm: &mut RuntimeDomain, attach: bool) -> Result<(), Error> {
        let memory = vm.domain.nested_pages();
        let span = self.offset.checked_add(self.bytes).ok_or(Error::InvalidPage)?;
        if self.bytes == 0 || span > grant_window_size(memory) || (self.bytes | span) & 4095 != 0 {
            return Err(Error::InvalidPage);
        }

        let start = memory.guest_memory_size() - span;
        let pages = u32::try_from(self.bytes / 4096).map_err(|_| Error::InvalidPage)?;
        unsafe {
            if attach {
                memory.map_shared_range(start, self.host, pages, false)?;
            } else {
                memory.restore_owned_range(start, pages)?;
                vm.virtualization.flush_nested(memory.hardware_root())?;
            }
        }
        Ok(())
    }

    pub fn prepare(&self, domains: &mut [RuntimeDomain]) -> Result<(), Error> {
        if self.system == self.driver || self.system == self.monitor || self.driver == self.monitor {
            return Err(Error::InvalidState);
        }
        self.inspect(&mut domains[self.monitor], true)
    }

    fn endpoints(&self) -> [(usize, bool); 2] {
        [(self.system, self.writer == Writer::System), (self.driver, self.writer == Writer::Driver)]
    }

    // 公開処理と同じ端点・権限を IPM に渡す。先頭は System、続いて専用 VM。
    pub fn plan(&self, domains: &[RuntimeDomain]) -> [u8; 24] {
        let mut bytes = [0; 24];
        for ((index, writable), record) in self.endpoints().into_iter().zip(bytes[..16].chunks_exact_mut(8)) {
            record[..4].copy_from_slice(&domains[index].domain.id().get().to_le_bytes());
            let rights = if writable { 3u32 } else { 1u32 };
            record[4..].copy_from_slice(&rights.to_le_bytes());
        }
        bytes[16..].copy_from_slice(&self.bytes.to_le_bytes());
        bytes
    }

    // 再検査は両端の vCPU を停止した状態で行う。片側でも不一致なら更新しない。
    pub fn checked_plan(&self, domains: &[RuntimeDomain]) -> Option<[u8; 24]> {
        if !self.published {
            return None;
        }
        for (index, writable) in self.endpoints() {
            let vm = domains.get(index)?;
            let guest = self.address(index, vm)?;
            let memory = vm.domain.nested_pages();
            unsafe { memory.check_external_shared(guest, self.host, self.bytes, writable).ok()? };
        }
        Some(self.plan(domains))
    }

    pub fn publish(&mut self, domains: &mut [RuntimeDomain], run: &[bool], caller: usize) -> Result<(), Error> {
        if self.published || caller != self.monitor || domains[caller].ready
            || self.endpoints().iter().any(|&(i, _)| run[i] || domains[i].started)
        {
            return Err(Error::InvalidState);
        }

        // 両端の初回入場前。公開途中に失敗したらどちらにも実行を渡さない。
        self.inspect(&mut domains[self.monitor], false)?;
        for (index, writable) in self.endpoints() {
            let vm = &domains[index];
            let guest = self.address(index, vm).ok_or(Error::InvalidPage)?;
            let memory = vm.domain.nested_pages();
            unsafe {
                memory.map_external_shared(guest, self.host, self.bytes, writable)?;
                if index == self.system {
                    memory.map_guest_identity_device_range(guest, self.bytes)?;
                }
            }
        }
        self.published = true;
        Ok(())
    }
}

// 停止後は物理ページを再使用しない。全共有を外してから VM ごとに一度だけ失効させる。
pub fn revoke(regions: [Option<Region>; 2], domains: &mut [RuntimeDomain], scratch: u64) -> Result<u64, Error> {
    let mut pending = 0u64;
    for region in regions.iter().flatten().filter(|r| r.published) {
        for (index, writable) in region.endpoints() {
            let vm = &domains[index];
            let guest = region.address(index, vm).ok_or(Error::InvalidPage)?;
            unsafe {
                vm.domain.nested_pages().revoke_external_shared(guest, region.host, region.bytes, writable)?;
            }
            pending |= 1u64.checked_shl(index as u32).ok_or(Error::InvalidState)?;
        }
    }

    while pending != 0 {
        let vm = &mut domains[pending.trailing_zeros() as usize];
        if vm.started {
            unsafe { vm.virtualization.drain_nested(scratch, vm.guest)? };
        }
        pending &= pending - 1;
    }
    let revoked = super::timer::now();
    for region in regions.iter().flatten().filter(|r| r.published) {
        let name = if region.writer == Writer::Driver { "input" } else { "display" };
        super::serial::print(format_args!("[mBoot] {} mappings revoked: System and Driver\n", name));
    }
    Ok(revoked)
}
