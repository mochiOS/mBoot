//! 画素専用の共有領域。IPM の確認が済むまで両端の VM は起動しない。

use super::{display::FramebufferInfo, ea_shared::{Region, Writer, DRIVER_OFFSET}, RuntimeDomain};
use mboot::{Error, VmExit};
use mnu_abi::hypervisor::FRAMEBUFFER_FORMAT_BGR;

pub const APPROVE: u64 = 0x4541_0124;
pub const DESCRIBE: u64 = 0x4541_0125;
pub use mboot::effect::surface::BYTES;
use mboot::effect::surface::{Damage, Patch, HEIGHT, WIDTH};
use mboot::memory::EffectGuestRange;
pub const PAGES: u32 = (BYTES / 4096) as u32;

pub const APERTURE: u64 = DRIVER_OFFSET + BYTES;

pub struct Surface {
    pub region: Region,
    damage: Damage,
    presented: bool,
}

impl Surface {
    pub fn new(host: u64, reader: usize, monitor: usize, writer: usize) -> Self {
        Self {
            region: Region::new(host, writer, reader, monitor, 0, BYTES, Writer::System),
            damage: Damage::default(),
            presented: false,
        }
    }

    pub fn info(&self, guest: u64) -> FramebufferInfo {
        FramebufferInfo {
            address: guest,
            size: BYTES,
            width: WIDTH,
            height: HEIGHT,
            stride: WIDTH,
            format: FRAMEBUFFER_FORMAT_BGR,
        }
    }

    pub fn approve(
        &mut self, domains: &mut [RuntimeDomain], run: &[bool], caller: usize, exit: VmExit,
    ) -> Result<(), Error> {
        if (exit.arg0, exit.arg1, exit.arg2) != (u64::from(WIDTH), u64::from(HEIGHT), 1) {
            return Err(Error::InvalidState);
        }
        self.region.publish(domains, run, caller)
    }

    pub fn present(&mut self, caller: usize, vm: &RuntimeDomain, exit: VmExit) -> Option<u64> {
        if !self.region.published() || caller != self.region.system || !vm.ready {
            return None;
        }

        let patch = Patch::new(exit.arg0, exit.arg1)?;
        let offset = exit.arg2 & 4095;
        let span = (offset + patch.bytes as u64 + 4095) & !4095;
        let range = EffectGuestRange::new(exit.arg2 - offset, span).ok()?;
        let memory = vm.domain.nested_pages();
        // 停止中の System の私有ページから、承認済み画面の指定行だけを更新する。
        let source = unsafe { memory.verified_private_range(range) }.ok()? + offset;
        let destination = self.region.host as usize + patch.offset;
        for row in 0..patch.bytes / patch.row_bytes {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (source as usize + row * patch.row_bytes) as *const u8,
                    (destination + row * WIDTH as usize * 4) as *mut u8,
                    patch.row_bytes,
                );
            }
        }
        self.damage.record(patch);
        Some(0)
    }

    pub fn describe(&mut self, caller: usize, vm: &RuntimeDomain, exit: VmExit) -> Option<u64> {
        if !self.region.published() || caller != self.region.driver || !vm.ready || exit.arg2 != 0 || (exit.arg0 != 3 && exit.arg1 != 0) {
            return None;
        }
        match exit.arg0 {
            0 => self.region.address(caller, vm),
            1 => Some((u64::from(WIDTH) << 32) | u64::from(HEIGHT)),
            2 => self.damage.begin(),
            3 => {
                let result = self.damage.finish(exit.arg1)?;
                if !self.presented {
                    super::serial::print(format_args!("[mBoot] Driver reported first display update\n"));
                    self.presented = true;
                }
                Some(result)
            }
            _ => None,
        }
    }
}
