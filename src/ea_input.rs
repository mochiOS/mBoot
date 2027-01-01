//! 入力専用 VM から System に一方向で公開するページ。機器による DMA は許可しない。

use super::{ea_display, ea_shared::{Region, Writer}, RuntimeDomain};
use mboot::{Error, VmExit};

pub const APPROVE: u64 = 0x4541_0126;
pub const DESCRIBE: u64 = 0x4541_0127;
pub const BYTES: u64 = 4096;

pub struct Channel {
    pub region: Region,
    slot: u64,
    queried: [bool; 2],
}

impl Channel {
    pub fn new(host: u64, monitor: usize, writer: usize, reader: usize, slot: usize) -> Self {
        let slot = slot as u64;
        Self {
            region: Region::new(host, reader, writer, monitor, ea_display::BYTES + slot * BYTES, BYTES, Writer::Driver),
            slot,
            queried: [false; 2],
        }
    }

    pub fn place_after_framebuffer(&mut self, size: u64) -> Result<(), Error> {
        let end = size.checked_add(self.slot * BYTES).ok_or(Error::InvalidPage)?;
        self.region.place_after_framebuffer(end)
    }

    // Linux は自分の端点だけを番号 0 で照会する。System のみが両方を選べる。
    pub fn accepts(&self, caller: usize, slot: u64) -> bool {
        (caller == self.region.system && slot == self.slot) || (caller == self.region.driver && slot == 0)
    }

    pub fn approve(
        &mut self, domains: &mut [RuntimeDomain], run: &[bool], caller: usize, exit: VmExit,
    ) -> Result<(), Error> {
        if (exit.arg0, exit.arg1, exit.arg2) != (BYTES, 1, self.slot) {
            return Err(Error::InvalidState);
        }
        self.region.publish(domains, run, caller)
    }

    pub fn describe(&mut self, caller: usize, vm: &RuntimeDomain, exit: VmExit) -> Option<u64> {
        if !self.region.published() || !vm.ready || !self.accepts(caller, exit.arg0) || exit.arg1 | exit.arg2 != 0 {
            return None;
        }
        let guest = self.region.address(caller, vm)?;
        let seen = &mut self.queried[usize::from(caller == self.region.driver)];
        if !*seen {
            super::serial::print(format_args!("[mBoot] input page queried by Domain {}\n", vm.domain.id().get()));
            *seen = true;
        }
        Some(guest)
    }
}
