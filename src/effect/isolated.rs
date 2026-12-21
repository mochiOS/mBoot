//! A dedicated untrusted PCI owner has no legacy hardware capability.
//! Only the authenticated IPM boot transaction can open this gate.

use crate::manifest::ISOLATED_DMA_BYTES;
use crate::pci::PciFunction;

pub const DRIVER: u32 = 5;
pub const REQUESTER: u16 = 0x18;
pub const LEASE_MS: u16 = 10_000;
pub const OFFER_BYTES: usize = 48;

// The current profile binds one group once per boot. Neither owner can restart.
pub const SEQUENCE: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Access {
    pub dma_bytes: u64,
    pub mmio_bytes: u64,
    pub bar: u8,
    pub interrupts: u8,
    pub mmio_offset: u32,
}

pub const NVME: Access = Access {
    dma_bytes: ISOLATED_DMA_BYTES,
    mmio_bytes: 2 * 4096,
    bar: 0,
    interrupts: 2,
    mmio_offset: 0,
};

impl Access {
    fn encode(self, frame: &mut [u8; OFFER_BYTES]) {
        const DMA_READ_WRITE: u8 = 3;
        const FUNCTION_LEVEL_RESET: u8 = 1;

        frame[24..32].copy_from_slice(&self.dma_bytes.to_le_bytes());
        frame[32..40].copy_from_slice(&self.mmio_bytes.to_le_bytes());
        frame[40] = self.bar;
        frame[41] = self.interrupts;
        frame[42] = DMA_READ_WRITE;
        frame[43] = FUNCTION_LEVEL_RESET;
        frame[44..].copy_from_slice(&self.mmio_offset.to_le_bytes());
    }
}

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
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopReason {
    Expired,
    DriverStopped,
    DriverCrashed,
}

impl StopReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::Expired => "lease expired",
            Self::DriverStopped => "driver stopped",
            Self::DriverCrashed => "driver crashed",
        }
    }
}

impl Assignment {
    /// A stopped driver stays stopped while IPM confirms quarantine. Never
    /// start another revocation on an exit from the monitor itself.
    pub fn stop_reason(self, driver: crate::domain::DomainState, expired: bool) -> Option<StopReason> {
        use crate::domain::DomainState;

        if matches!(self, Self::Retired | Self::Quarantined) {
            return None;
        }
        match driver {
            DomainState::Crashed => Some(StopReason::DriverCrashed),
            DomainState::Stopped => Some(StopReason::DriverStopped),
            _ if expired => Some(StopReason::Expired),
            _ => None,
        }
    }

    pub fn offer(
        &mut self,
        inventory: &[PciFunction],
        private_bytes: u64,
    ) -> Option<[u8; OFFER_BYTES]> {
        if *self != Self::Pending || inventory.len() > 256 || private_bytes != NVME.dma_bytes {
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

        let mut frame = [0; OFFER_BYTES];
        frame[..4].copy_from_slice(&[3, 2, index as u8, 1]);
        frame[4..6].copy_from_slice(&REQUESTER.to_le_bytes());
        frame[6..8].copy_from_slice(&function.vendor.to_le_bytes());
        frame[8..10].copy_from_slice(&function.device.to_le_bytes());
        frame[10..12].copy_from_slice(&LEASE_MS.to_le_bytes());
        frame[12..16].copy_from_slice(&DRIVER.to_le_bytes());
        frame[16..24].copy_from_slice(&1_u64.to_le_bytes());
        NVME.encode(&mut frame);
        *self = Self::Offered;
        Some(frame)
    }

    pub fn permits(self, owner: u32, requester: u16) -> bool {
        owner == DRIVER
            && requester == REQUESTER
            && matches!(self, Self::Reserved | Self::Claimed | Self::Active)
    }

    pub fn acknowledge(&mut self, group: u64, generation: u64, sequence: u64) -> bool {
        if *self != Self::Retired || (group, generation, sequence) != (1, 1, SEQUENCE) {
            return false;
        }
        *self = Self::Quarantined;
        true
    }

    pub fn advance(&mut self, next: Self) -> bool {
        if !matches!(
            (*self, next),
            (Self::Offered, Self::Reserved)
                | (Self::Reserved, Self::Claimed)
                | (Self::Claimed, Self::Active)
                | (Self::Reserved | Self::Claimed | Self::Active, Self::Retired)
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
    fn loss_of_a_driver_revokes_once_even_at_the_deadline() {
        use crate::domain::DomainState::{Crashed, Running, Stopped};

        for mut state in [Assignment::Reserved, Assignment::Claimed, Assignment::Active] {
            assert_eq!(state.stop_reason(Running, false), None);
            assert_eq!(state.stop_reason(Running, true), Some(StopReason::Expired));
            assert_eq!(state.stop_reason(Stopped, false), Some(StopReason::DriverStopped));
            assert_eq!(state.stop_reason(Crashed, true), Some(StopReason::DriverCrashed));
            assert!(state.advance(Assignment::Retired));
            assert_eq!(state.stop_reason(Crashed, true), None);
            assert!(state.acknowledge(1, 1, SEQUENCE));
            assert_eq!(state.stop_reason(Stopped, false), None);
        }
    }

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
        assert!(state.offer(&[disk], ISOLATED_DMA_BYTES).is_none());
        disk.vendor = 0x1b36;
        disk.device = 0x10;
        assert!(state.offer(&[disk], ISOLATED_DMA_BYTES - 4096).is_none());
        let frame = state.offer(&[disk], ISOLATED_DMA_BYTES).unwrap();
        assert_eq!(&frame[24..32], &ISOLATED_DMA_BYTES.to_le_bytes());
        assert_eq!(&frame[32..40], &8192_u64.to_le_bytes());
        assert_eq!(&frame[40..], &[0, 2, 3, 1, 0, 0, 0, 0]);
        assert_eq!(&frame[..12], &[3, 2, 0, 1, 24, 0, 0x36, 0x1b, 16, 0, 0x10, 0x27]);
        assert!(!state.permits(DRIVER, REQUESTER));
        assert!(state.advance(Assignment::Reserved));
        assert!(!state.permits(2, REQUESTER));
        assert!(!state.permits(DRIVER, 0x10));
        assert!(!state.advance(Assignment::Active));
        assert!(state.advance(Assignment::Claimed));
        assert!(state.advance(Assignment::Active));
        assert!(state.permits(DRIVER, REQUESTER));
        assert!(!state.acknowledge(1, 1, 1));
        assert!(state.advance(Assignment::Retired));
        assert!(!state.acknowledge(2, 1, 1));
        assert!(!state.acknowledge(1, 2, 1));
        assert!(!state.acknowledge(1, 1, 2));
        assert!(state.acknowledge(1, 1, 1));
        assert!(!state.acknowledge(1, 1, 1));
        assert!(!state.permits(DRIVER, REQUESTER));
        assert!(state.offer(&[disk], ISOLATED_DMA_BYTES).is_none());
    }
}
