//! A dedicated untrusted PCI owner has no legacy hardware capability.
//! Only the authenticated IPM boot transaction can open this gate.

use crate::pci::PciFunction;

pub const DRIVER: u32 = 5;
pub const REQUESTER: u16 = 0x18;
pub const LEASE_MS: u16 = 10_000;

#[derive(Clone, Copy)]
pub struct Deadline {
    start: u64,
    ticks: u64,
}

impl Deadline {
    pub fn new(start: u64, ticks_per_ms: u64) -> Option<Self> {
        let ticks = ticks_per_ms.checked_mul(u64::from(LEASE_MS))?;
        (ticks != 0).then_some(Self { start, ticks })
    }

    pub fn expired(self, now: u64) -> bool {
        now.wrapping_sub(self.start) >= self.ticks
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Assignment {
    Pending,
    Offered,
    Reserved,
    Claimed,
    Active,
    Retired,
}

impl Assignment {
    pub fn offer(&mut self, inventory: &[PciFunction]) -> Option<[u8; 24]> {
        if *self != Self::Pending || inventory.len() > 256 {
            return None;
        }
        let (index, function) = inventory
            .iter()
            .enumerate()
            .find(|(_, f)| f.requester == REQUESTER)?;
        if (function.vendor, function.device, function.class, function.subclass)
            != (0x1b36, 0x0010, 1, 8)
        {
            return None;
        }

        let mut frame = [0; 24];
        frame[..4].copy_from_slice(&[2, 2, index as u8, 1]);
        frame[4..6].copy_from_slice(&REQUESTER.to_le_bytes());
        frame[6..8].copy_from_slice(&function.vendor.to_le_bytes());
        frame[8..10].copy_from_slice(&function.device.to_le_bytes());
        frame[10..12].copy_from_slice(&LEASE_MS.to_le_bytes());
        frame[12..16].copy_from_slice(&DRIVER.to_le_bytes());
        frame[16..].copy_from_slice(&1_u64.to_le_bytes());
        *self = Self::Offered;
        Some(frame)
    }

    pub fn permits(self, owner: u32, requester: u16) -> bool {
        owner == DRIVER
            && requester == REQUESTER
            && matches!(self, Self::Reserved | Self::Claimed | Self::Active)
    }

    pub fn advance(&mut self, next: Self) -> bool {
        if !matches!(
            (*self, next),
            (Self::Offered, Self::Reserved)
                | (Self::Reserved, Self::Claimed)
                | (Self::Claimed, Self::Active)
                | (Self::Claimed | Self::Active, Self::Retired)
        ) {
            return false;
        }
        *self = next;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_requires_a_clock_and_expires_across_counter_wrap() {
        assert!(Deadline::new(0, 0).is_none());
        assert!(Deadline::new(0, u64::MAX).is_none());
        let deadline = Deadline::new(u64::MAX - 999, 2).unwrap();
        assert!(!deadline.expired(18_999));
        assert!(deadline.expired(19_000));
    }

    #[test]
    fn only_the_reserved_owner_can_use_the_endpoint_until_retirement() {
        let mut state = Assignment::Pending;
        assert!(!state.advance(Assignment::Reserved));
        let mut disk = PciFunction {
            requester: REQUESTER,
            class: 1,
            subclass: 8,
            ..PciFunction::default()
        };
        assert!(state.offer(&[disk]).is_none());
        disk.vendor = 0x1b36;
        disk.device = 0x10;
        let frame = state.offer(&[disk]).unwrap();
        assert_eq!(&frame[..12], &[2, 2, 0, 1, 24, 0, 0x36, 0x1b, 16, 0, 0x10, 0x27]);
        assert!(!state.permits(DRIVER, REQUESTER));
        assert!(state.advance(Assignment::Reserved));
        assert!(!state.permits(2, REQUESTER));
        assert!(!state.permits(DRIVER, 0x10));
        assert!(!state.advance(Assignment::Active));
        assert!(state.advance(Assignment::Claimed));
        assert!(state.advance(Assignment::Active));
        assert!(state.permits(DRIVER, REQUESTER));
        assert!(state.advance(Assignment::Retired));
        assert!(!state.permits(DRIVER, REQUESTER));
        assert!(state.offer(&[disk]).is_none());
    }
}
