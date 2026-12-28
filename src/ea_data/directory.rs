//! 署名された専用領域への要求。System の私有ページを IPM や機器には共有しない。

use super::{ea_control_page, EffectGuestRange, RuntimeDomain, VmExit, Volume, HYPERCALL_INVALID_ARGUMENT};

pub(super) const EPOCH: u32 = 9;
pub(super) const SUBMIT: u32 = 10;
const REQUEST: u64 = 0x4541_013d;
pub(super) const REPLY: u64 = 0x4541_013e;
const MAX_FRAME: usize = 512;
const EXCHANGE_BYTES: usize = 4 + MAX_FRAME;
const MAX_REPLY: usize = 60;
const MAX_REFERENCE_REPLY: usize = 78;

impl Volume {
    pub(super) fn request_directory(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
        exit: VmExit,
    ) -> Option<()> {
        if !self.accepted || self.pending_metadata.count() != 0 || !self.channel.directory_ready()
            || !self.decisions.can_submit() || self.directory_reply.is_some() || self.buffer.is_some()
            || run[self.monitor] || run[self.adapter] || !guests[self.system].boot_ram.contains(&exit.arg1)
        {
            return None;
        }

        let length = (exit.arg2 >> 32) as usize;
        let range = EffectGuestRange::new(exit.arg1, 4096).ok()?;
        let memory = guests[self.system].domain.nested_pages();
        let address = unsafe { memory.verified_private_range(range).ok()? };
        let epoch = self.decisions.boot_epoch();
        if exit.arg2 as u32 == EPOCH && exit.arg0 == 0 && length == 8 {
            #[cfg(feature = "ea-data-trace")]
            super::super::serial::print(format_args!("[mBoot] Data directory epoch requested\n[mBoot] Data directory generation {epoch}\n"));
            unsafe { (address as *mut [u8; 8]).write(epoch.to_le_bytes()) };
            return Some(());
        }
        if exit.arg2 as u32 != SUBMIT || exit.arg0 != epoch || !(MAX_REPLY..=MAX_FRAME).contains(&length) {
            return None;
        }

        let page = ea_control_page(&guests[self.monitor], 4096)? as *mut u8;
        // IPM はこの長さと要求だけを受け取る。送信主体は VM の識別子で確定する。
        unsafe {
            (page as *mut [u8; 4]).write((length as u32).to_le_bytes());
            core::ptr::copy_nonoverlapping(address as *const u8, page.add(4), length);
        }
        #[cfg(feature = "ea-data-trace")]
        super::super::serial::print(format_args!("[mBoot] Data directory submitted\n"));
        let limit = if length == MAX_FRAME { MAX_REPLY + 256 } else { length.min(MAX_REFERENCE_REPLY) };
        self.directory_reply = Some((range, limit));
        run[self.system] = false;
        guests[self.monitor].pending_result = REQUEST;
        run[self.monitor] = true;
        Some(())
    }

    pub(super) fn return_directory(
        &mut self,
        guests: &mut [RuntimeDomain],
        run: &mut [bool],
        exit: VmExit,
    ) -> Option<()> {
        let (range, limit) = self.directory_reply?;
        if !self.channel.directory_ready() || !self.decisions.current(exit.arg1, exit.arg2)
            || exit.arg0 > limit as u64 || run[self.system] || run[self.adapter]
        {
            return None;
        }

        // 返信先は要求時のゲスト領域に固定し、送出直前に再検査する。
        let destination = Self::transfer_page(guests, run, self.system, self.adapter, Some(range))?;
        let page = ea_control_page(&guests[self.monitor], 4096)? as *mut u8;
        let length = exit.arg0 as usize;
        #[cfg(feature = "ea-directory-loss-test")]
        let length = if length > MAX_REFERENCE_REPLY {
            super::super::serial::print(format_args!("[mBoot] Data directory content reply lost\n"));
            0
        } else {
            length
        };

        if length != 0 {
            unsafe { core::ptr::copy_nonoverlapping(page.add(4), destination as *mut u8, length) };
        }
        // 拒否や再送で応答が短くても、長さ欄と元の書き込み本文まで消去する。
        unsafe { core::ptr::write_bytes(page, 0, EXCHANGE_BYTES) };
        #[cfg(feature = "ea-data-trace")]
        {
            for offset in 0..EXCHANGE_BYTES {
                if unsafe { page.add(offset).read_volatile() } != 0 {
                    return None;
                }
            }
            super::super::serial::print(format_args!("[mBoot] Data directory exchange cleared\n"));
        }
        self.directory_reply = None;
        guests[self.system].pending_result = if length == 0 { HYPERCALL_INVALID_ARGUMENT } else { exit.arg0 };
        run[self.monitor] = false;
        run[self.system] = true;
        Some(())
    }
}
