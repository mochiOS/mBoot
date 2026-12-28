//! 署名済みの共有枠。共有元の書き込み停止から両側の復元までを管理する。

use core::num::NonZeroU64;

use super::{MappingBacking, NestedPageTable, PAGE_SIZE};
use crate::Error;

#[derive(Clone, Copy, PartialEq)]
enum Offer {
    Private,
    Pending(NonZeroU64),
    Published(NonZeroU64),
    Closed(NonZeroU64),
}

pub struct ShareWindow {
    backing: MappingBacking,
    offer: Offer,
}

impl ShareWindow {
    pub fn new(backing: MappingBacking) -> Self {
        Self { backing, offer: Offer::Private }
    }

    pub fn backing(&self) -> MappingBacking {
        self.backing
    }

    pub fn reserve(&mut self, serial: NonZeroU64, observed: Option<MappingBacking>) -> Result<(), Error> {
        if self.offer != Offer::Private || observed != Some(self.backing) {
            return Err(Error::InvalidState);
        }
        self.offer = Offer::Pending(serial);
        Ok(())
    }

    pub fn active(&self) -> Option<NonZeroU64> {
        match self.offer {
            Offer::Pending(id) | Offer::Published(id) => Some(id),
            _ => None,
        }
    }

    pub fn published(&self) -> bool {
        matches!(self.offer, Offer::Published(_))
    }

    /// # Safety
    /// 全 vCPU の停止中に呼び、所有 CPU が古い変換を失効させるまで再入場させない。
    pub unsafe fn freeze(&self, source: &NestedPageTable) -> Result<(), Error> {
        let b = self.backing;
        if !matches!(self.offer, Offer::Pending(_)) || unsafe { source.verified_private_range(b.range)? } != b.source {
            return Err(Error::InvalidState);
        }
        let pages = u32::try_from(b.range.length() / PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        unsafe { source.map_shared_range(b.range.start(), b.source, pages, false) }
    }

    /// # Safety
    /// 検査中は両側の vCPU と表の更新を止め、機器からの書き込みも禁止する。
    pub unsafe fn verify(&self, source: &NestedPageTable, target: &NestedPageTable) -> Result<(), Error> {
        let b = self.backing;
        if self.active().is_none() {
            return Err(Error::InvalidState);
        }
        unsafe {
            source.verify_readonly_range(b.range, b.source)?;
            if self.published() {
                b.verify_revocation(target, b.range, b.source)
            } else {
                b.verify_restored(target, b.range)
            }
        }
    }

    /// # Safety
    /// 共有元の書き込み停止を確認後、再入場させずに内容を検査する。
    pub unsafe fn contents(&self) -> &[u8] {
        let b = self.backing;
        unsafe { core::slice::from_raw_parts(b.source as *const u8, b.range.length() as usize) }
    }

    /// # Safety
    /// 検査から無効化完了まで全 vCPU を止める。エラー時は再入場させない。
    pub unsafe fn publish(&mut self, target: &NestedPageTable, serial: NonZeroU64) -> Result<(), Error> {
        let b = self.backing;
        if self.offer != Offer::Pending(serial) {
            return Err(Error::InvalidState);
        }
        let pages = u32::try_from(b.range.length() / PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        unsafe { b.install_checked(target, b.range, b.source, pages)? };
        self.offer = Offer::Published(serial);
        Ok(())
    }

    /// # Safety
    /// 受け手の古い変換を失効させるまで共有元を読み取り専用に保つ。
    pub unsafe fn withdraw(&mut self, target: &NestedPageTable) -> Result<(), Error> {
        let Offer::Published(id) = self.offer else { return Err(Error::InvalidState) };
        let b = self.backing;
        unsafe { b.remove_readonly(target, b.range, b.source)? };
        self.offer = Offer::Pending(id);
        Ok(())
    }

    /// # Safety
    /// 受け手の停止・復元確認後に限り、共有元の書き込みを戻す。
    pub unsafe fn thaw(&self, source: &NestedPageTable) -> Result<(), Error> {
        if !matches!(self.offer, Offer::Pending(_)) {
            return Err(Error::InvalidState);
        }
        let b = self.backing;
        let pages = u32::try_from(b.range.length() / PAGE_SIZE).map_err(|_| Error::InvalidPage)?;
        unsafe {
            source.verify_readonly_range(b.range, b.source)?;
            source.restore_owned_range(b.range.start(), pages)
        }
    }

    // 同じ取消の再確認は許す。閉鎖後も予約時の両側の物理ページを照合する。
    pub fn close(&mut self, serial: NonZeroU64, observed: Option<MappingBacking>) -> Result<(), Error> {
        let (Offer::Pending(id) | Offer::Closed(id)) = self.offer else {
            return Err(Error::InvalidState);
        };
        if id != serial || observed != Some(self.backing) {
            return Err(Error::InvalidState);
        }
        self.offer = Offer::Closed(id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{EffectGuestRange, PAGE_SIZE};

    #[test]
    fn close_requires_the_original_offer_and_both_backings() {
        let original = MappingBacking {
            range: EffectGuestRange::new(0, 3 * PAGE_SIZE).unwrap(),
            source: 0x20_0000,
            target: 0x40_0000,
        };
        let mut window = ShareWindow::new(original);
        let serial = NonZeroU64::new(7).unwrap();
        let other = NonZeroU64::new(8).unwrap();
        let invalid = [
            None,
            Some(MappingBacking { source: original.source + PAGE_SIZE, ..original }),
            Some(MappingBacking { target: original.target + PAGE_SIZE, ..original }),
            Some(MappingBacking { range: EffectGuestRange::new(0, PAGE_SIZE).unwrap(), ..original }),
        ];
        assert!(window.close(serial, Some(original)).is_err());
        for moved in invalid {
            assert!(window.reserve(serial, moved).is_err());
        }
        window.reserve(serial, Some(original)).unwrap();
        assert!(window.reserve(other, Some(original)).is_err());
        assert!(window.close(other, Some(original)).is_err());
        for moved in invalid {
            assert!(window.close(serial, moved).is_err());
        }
        window.close(serial, Some(original)).unwrap();
        assert!(window.reserve(serial, Some(original)).is_err());
        assert!(window.reserve(other, Some(original)).is_err());
        assert!(window.close(other, Some(original)).is_err());
        assert!(window.close(serial, None).is_err());
        window.close(serial, Some(original)).unwrap();
    }
}
