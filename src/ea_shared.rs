//! 起動中に公開する System と専用 VM の一方向共有。検査窓は IPM だけが読む。

use super::{external_device_window_start, grant_window_size, RuntimeDomain};
use mboot::memory::EffectGuestRange;
use mboot::Error;

// BAR と共有領域が同じ大ページを使わないように分ける。
pub const DRIVER_OFFSET: u64 = 2 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
pub enum Writer {
    System,
    Driver,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Private,
    SystemOnly,
    Shared,
}

pub struct Region {
    pub host: u64,
    pub system: usize,
    pub driver: usize,
    monitor: usize,
    offset: u64,
    system_offset: u64,
    bytes: u64,
    writer: Writer,
    state: State,
}

impl Region {
    pub fn new(host: u64, system: usize, driver: usize, monitor: usize,
               offset: u64, bytes: u64, writer: Writer) -> Self {
        Self { host, system, driver, monitor, offset, system_offset: offset, bytes, writer, state: State::Private }
    }

    // IPM の検査窓は固定。System 側のみファームウェアの表示寸法に合わせる。
    pub fn place_after_framebuffer(&mut self, size: u64) -> Result<(), Error> {
        if self.published() || size == 0 || self.writer != Writer::Driver {
            return Err(Error::InvalidState);
        }
        self.system_offset = size.checked_add(4095).ok_or(Error::InvalidPage)? & !4095;
        Ok(())
    }

    pub fn published(&self) -> bool {
        self.state != State::Private
    }

    pub fn address(&self, index: usize, vm: &RuntimeDomain) -> Option<u64> {
        let offset = if index == self.system {
            self.system_offset
        } else if index == self.driver {
            DRIVER_OFFSET
        } else {
            return None;
        };
        external_device_window_start(vm.domain.nested_pages()).checked_add(offset)
    }

    fn inspection_range(&self, vm: &RuntimeDomain) -> Result<EffectGuestRange, Error> {
        let memory = vm.domain.nested_pages();
        let span = self.offset.checked_add(self.bytes).ok_or(Error::InvalidPage)?;
        if span > grant_window_size(memory) {
            return Err(Error::InvalidPage);
        }
        let start = memory.guest_memory_size().checked_sub(span).ok_or(Error::InvalidPage)?;
        EffectGuestRange::new(start, self.bytes)
    }

    // 読取り窓を外した後は、IPM の私有領域と元の権限が全ページで復元されていること。
    fn check_private(&self, vm: &RuntimeDomain) -> Result<(), Error> {
        let range = self.inspection_range(vm)?;
        let memory = vm.domain.nested_pages();
        // IPM を含む全 vCPU の停止中に上位表とリーフを続けて照合する。
        unsafe {
            let private = memory.verified_monitor_range(range)?;
            if private.abs_diff(self.host) < self.bytes {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }

    fn inspect(&self, vm: &mut RuntimeDomain, attach: bool) -> Result<(), Error> {
        let range = self.inspection_range(vm)?;
        let pages = u32::try_from(range.length() / 4096).map_err(|_| Error::InvalidPage)?;
        let memory = vm.domain.nested_pages();
        // 初回入場前に取り付け、IPM の承認で停止した時点で解除する。
        if attach {
            self.check_private(vm)?;
            return unsafe { memory.map_shared_range(range.start(), self.host, pages, false) };
        }

        unsafe {
            memory.verify_readonly_range(range, self.host)?;
            memory.restore_owned_range(range.start(), pages)?;
            vm.virtualization.flush_nested(memory.hardware_root())?;
        }
        self.check_private(vm)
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

    fn original_endpoints(&self, domains: &[RuntimeDomain]) -> bool {
        [self.system, self.driver, self.monitor].into_iter().all(|index| {
            domains.get(index).is_some_and(|vm| vm.restart_count == 0)
        })
    }

    // 再検査は両端の vCPU を停止した状態で行う。片側でも不一致なら更新しない。
    pub fn checked_plan(&self, domains: &[RuntimeDomain]) -> Option<[u8; 24]> {
        if !self.published() || !self.original_endpoints(domains) {
            return None;
        }
        self.check_private(domains.get(self.monitor)?).ok()?;
        for (index, writable) in self.endpoints() {
            let vm = domains.get(index)?;
            let guest = self.address(index, vm)?;
            let memory = vm.domain.nested_pages();
            if index == self.driver && vm.ready != (self.state == State::Shared) {
                return None;
            }
            if index == self.driver && self.state == State::SystemOnly {
                unsafe { memory.check_external_pending(guest, self.host, self.bytes).ok()? };
            } else {
                unsafe { memory.check_external_shared(guest, self.host, self.bytes, writable).ok()? };
            }
        }
        Some(self.plan(domains))
    }

    pub fn publish(&mut self, domains: &mut [RuntimeDomain], run: &[bool], caller: usize) -> Result<(), Error> {
        if self.published() || caller != self.monitor || !self.original_endpoints(domains) || domains[caller].ready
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
                if index == self.driver {
                    memory.prepare_external_shared(guest, self.host, self.bytes)?;
                    continue;
                }
                memory.map_external_shared(guest, self.host, self.bytes, writable)?;
                memory.map_guest_identity_device_range(guest, self.bytes)?;
            }
        }
        self.state = State::SystemOnly;
        Ok(())
    }

    // 初回の Ready で、IPM が既に許可した向きにだけ Driver 側を開く。
    pub fn attach_driver(&mut self, domains: &mut [RuntimeDomain], caller: usize) -> Result<(), Error> {
        if self.state != State::SystemOnly || caller != self.driver || !self.original_endpoints(domains) {
            return Err(Error::InvalidState);
        }
        let vm = &mut domains[caller];
        if vm.ready || !vm.started {
            return Err(Error::InvalidState);
        }

        let guest = self.address(caller, vm).ok_or(Error::InvalidPage)?;
        let memory = vm.domain.nested_pages();
        let writable = self.writer == Writer::Driver;
        // 呼び出し元は VMEXIT 中。次回入場前に新しい変換を反映する。
        unsafe {
            memory.check_external_pending(guest, self.host, self.bytes)?;
            memory.map_external_shared(guest, self.host, self.bytes, writable)?;
            memory.check_external_shared(guest, self.host, self.bytes, writable)?;
            vm.virtualization.flush_nested(memory.hardware_root())?;
        }
        self.state = State::Shared;
        Ok(())
    }
}

// 停止後は物理ページを再使用しない。全共有を外してから VM ごとに一度だけ失効させる。
pub fn revoke(regions: [Option<Region>; 2], domains: &mut [RuntimeDomain], scratch: u64) -> Result<u64, Error> {
    let mut pending = 0u64;
    for region in regions.iter().flatten().filter(|r| r.published()) {
        for (index, writable) in region.endpoints() {
            let vm = &domains[index];
            let guest = region.address(index, vm).ok_or(Error::InvalidPage)?;
            if index == region.driver && region.state == State::SystemOnly {
                unsafe { vm.domain.nested_pages().check_external_pending(guest, region.host, region.bytes)? };
                continue;
            }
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
    for region in regions.iter().flatten().filter(|r| r.published()) {
        let name = if region.writer == Writer::Driver { "input" } else { "display" };
        super::serial::print(format_args!("[mBoot] {} mappings revoked: System and Driver\n", name));
    }
    Ok(revoked)
}
