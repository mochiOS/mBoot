//! 入力専用 VM から System に一方向で公開するページ。機器による DMA は許可しない。

use super::{ea_display, ea_shared::{Region, Writer}, RuntimeDomain};
use mboot::{Error, VmExit};

pub const APPROVE: u64 = 0x4541_0126;
pub const DESCRIBE: u64 = 0x4541_0127;
pub const BYTES: u64 = 4096;

pub struct Channel {
    pub region: Region,
    queried: [bool; 2],
}

impl Channel {
    pub fn new(host: u64, monitor: usize, writer: usize, reader: usize) -> Self {
        Self {
            region: Region::new(host, reader, writer, monitor, ea_display::BYTES, BYTES, Writer::Driver),
            queried: [false; 2],
        }
    }

    pub fn approve(
        &mut self, domains: &mut [RuntimeDomain], run: &[bool], caller: usize, exit: VmExit,
    ) -> Result<(), Error> {
        if (exit.arg0, exit.arg1, exit.arg2) != (BYTES, 1, 0) {
            return Err(Error::InvalidState);
        }
        self.region.publish(domains, run, caller)
    }

    pub fn describe(&mut self, caller: usize, vm: &RuntimeDomain, exit: VmExit) -> Option<u64> {
        if !self.region.published() || !vm.ready || (exit.arg0, exit.arg1, exit.arg2) != (0, 0, 0) {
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
