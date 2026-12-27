//! IPM 専用の時計ページ。更新は vCPU を停止したまま、再入場の直前に行う。

use core::ptr::{read_volatile, write_volatile};
use mboot::{memory::NestedPageTable, Error};
use sha2::{Digest, Sha256};

const ADDRESS: u64 = mboot::image::IPM_CLOCK_PAGE;
const SIZE: u64 = 4096;
const REQUEST: u64 = u64::from_le_bytes(*b"EACLOCK?");
const VERSION: u64 = u64::from_le_bytes(*b"EACLOCK1");

/// 現在の TSC には休止中の連続性と境界までの遅延上限がない。
/// 時計ページと同じく、保証できない時刻を発行や開示に使用しない。
pub fn boundary() -> Option<mboot::effect::TimedBoundary> {
    None
}

pub struct Clock {
    page: u64,
    sequence: u64,
}

impl Clock {
    /// # Safety
    /// page は mBoot が確保して消去した専用ページ。IPM の初回実行前にだけ呼ぶ。
    pub unsafe fn install(
        memory: &NestedPageTable,
        end: u64,
        page: u64,
        entropy: &[u8; 32],
    ) -> Result<Option<Self>, Error> {
        if end < ADDRESS + SIZE {
            return Ok(None);
        }
        let original = memory
            .guest_host_address(ADDRESS, SIZE)
            .ok_or(Error::InvalidPage)?;
        if unsafe { read_volatile(original as *const u64) } != REQUEST {
            return Ok(None);
        }

        let digest = Sha256::new()
            .chain_update(b"mBoot EA clock epoch v1")
            .chain_update(entropy)
            .finalize();
        let epoch = u64::from_le_bytes(digest[..8].try_into().unwrap());
        if epoch == 0 || page == 0 {
            return Err(Error::InvalidState);
        }

        // 時計の世代と制御通信の起動番号は別々に導出する。
        let boot_epoch = crate::ea_publication::Publication::boot_epoch(entropy);

        // 復旧通知には制御通信路の番号を流用しない。
        let digest = Sha256::new()
            .chain_update(b"mBoot EA recovery epoch v1")
            .chain_update(entropy)
            .finalize();
        let recovery_epoch = u64::from_le_bytes(digest[..8].try_into().unwrap());
        if recovery_epoch == 0 {
            return Err(Error::InvalidState);
        }
        #[cfg(feature = "ea-boot-replay-test")]
        crate::serial::print(format_args!("[mBoot] EA recovery epoch {}\n", recovery_epoch));

        // 元のゲスト RAM は公開しない。通常の共有窓や DMA 領域と別の物理ページを使う。
        unsafe {
            memory.map_shared_page(ADDRESS, page, false)?;
            write_volatile(page as *mut u64, VERSION);
            write_volatile((page + 8) as *mut u64, epoch);
            write_volatile((page + 64) as *mut u64, boot_epoch.get());
            write_volatile((page + 72) as *mut u64, recovery_epoch);
        }
        Ok(Some(Self { page, sequence: 0 }))
    }

    pub fn refresh(&mut self, ticks: u64) {
        // 生の TSC に休止中の進行と発行遅延の保証はない。保証フラグは常に 0。
        // 世代が尽きた場合も 0 のままにし、過去の標本を再利用しない。
        self.sequence = self.sequence.saturating_add(1);
        let sequence = if self.sequence == u64::MAX {
            0
        } else {
            self.sequence
        };

        // このページの書き手は管理 CPU だけで、読み手の IPM は停止中。
        unsafe {
            write_volatile((self.page + 24) as *mut u64, ticks);
            write_volatile((self.page + 16) as *mut u64, sequence);
        }
    }
}
