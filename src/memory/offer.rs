//! 署名済みの共有枠と、実ページを公開する前の申請の寿命。

use core::num::NonZeroU64;

use super::MappingBacking;
use crate::Error;

#[derive(Clone, Copy, PartialEq)]
enum Offer {
    Private,
    Pending(NonZeroU64),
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
