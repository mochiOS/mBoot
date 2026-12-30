//! One protected Application per signed launch. All transitions run on the
//! serialized VM-exit path with the three vCPUs stopped.
use crate::Error;

pub const EXCHANGE: u64 = 0x4541_0151;
pub const RECEIVE: u64 = EXCHANGE + 1;
pub const ACCEPT: u64 = EXCHANGE + 2;
pub const INSPECT: u64 = EXCHANGE + 3;
pub const DECIDE: u64 = EXCHANGE + 4;
pub const REPLY: u64 = EXCHANGE + 5;
pub const PUBLISH: u64 = EXCHANGE + 6;
pub const REVOKE: u64 = EXCHANGE + 7;
pub const RETIRED: u64 = EXCHANGE + 8;
pub const MAXIMUM: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Idle,
    Submitted,
    Validating,
    Reviewing,
    Executing,
    Releasing,
    Blocked,
    Quarantined,
    Erased,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub boot: u64,
    pub system: u64,
    pub guest: u64,
    pub monitor: u64,
    pub image: [u8; 32],
}

pub struct Gate {
    route: Route,
    phase: Phase,
    deadline: u64,
    last: u64,
    ticket: u64,
    destination: u64,
    operation: u32,
    size: usize,
    decision: Option<u16>,
    data: [u8; MAXIMUM],
}

impl Gate {
    pub fn new(route: Route, now: u64, expires: u64) -> Result<Self, Error> {
        if [route.boot, route.guest, route.system, route.monitor, now].contains(&0)
            || route.image == [0; 32]
            || expires <= now
        {
            return Err(Error::InvalidState);
        }
        Ok(Self {
            route,
            phase: Phase::Idle,
            deadline: expires,
            last: now,
            ticket: 0,
            destination: 0,
            operation: 0,
            size: 0,
            decision: None,
            data: [0; MAXIMUM],
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn ticket(&self) -> u64 {
        self.ticket
    }
    pub fn operation(&self) -> u32 {
        self.operation
    }
    pub fn destination(&self) -> u64 {
        self.destination
    }
    pub fn deadline(&self) -> u64 {
        self.deadline
    }
    pub fn frame(&self) -> &[u8] {
        &self.data[..self.size]
    }

    pub fn live(&mut self, route: Route, now: u64) -> bool {
        if matches!(
            self.phase,
            Phase::Blocked | Phase::Erased | Phase::Quarantined
        ) {
            return false;
        }
        if route != self.route || now < self.last || now >= self.deadline {
            self.block();
            return false;
        }
        self.last = now;
        true
    }

    pub fn submit(&mut self, destination: u64, operation: u32, source: &[u8]) -> Option<()> {
        if self.phase != Phase::Idle
            || !(1..=3).contains(&operation)
            || destination == 0
            || destination & 4095 != 0
            || !(24..=MAXIMUM).contains(&source.len())
        {
            return None;
        }
        self.ticket = self.ticket.checked_add(1)?;
        self.decision = None;
        self.destination = destination;
        self.operation = operation;
        self.size = source.len();
        self.data[..source.len()].copy_from_slice(source);
        self.phase = Phase::Submitted;
        Some(())
    }

    pub fn receive(&mut self) -> Option<&[u8]> {
        if self.phase != Phase::Submitted {
            return None;
        }
        self.phase = Phase::Validating;
        Some(self.frame())
    }

    pub fn review(&mut self) -> Option<()> {
        if self.phase != Phase::Validating {
            return None;
        }
        self.phase = Phase::Reviewing;
        Some(())
    }

    pub fn decide(&mut self, ticket: u64, result: u16) -> Option<()> {
        if self.phase != Phase::Reviewing || self.ticket != ticket || result > 7 {
            return None;
        }
        self.decision = Some(result);
        self.phase = Phase::Executing;
        Some(())
    }

    pub fn reply(&mut self, data: &[u8]) -> Option<bool> {
        if !matches!(self.phase, Phase::Executing | Phase::Validating) || data.len() != self.size {
            return None;
        }
        let status = u16::from_le_bytes([data[22], data[23]]);
        let approved = self.decision == Some(0);
        if !approved {
            // Local validation and policy rejection can only echo public identity.
            if !(1..=7).contains(&status)
                || self.decision.is_some_and(|value| value != status)
                || data[..20] != self.data[..20]
                || data[20..22] != [0; 2]
                || data[24..].iter().any(|b| *b != 0)
            {
                return None;
            }
        }
        self.data[..self.size].copy_from_slice(data);
        self.phase = Phase::Releasing;
        Some(approved)
    }

    /// Consume the IPM decision at the copy, with no intervening guest entry.
    pub fn publish(
        &mut self,
        route: Route,
        now: u64,
        ticket: u64,
        address: u64,
        out: &mut [u8],
    ) -> Option<()> {
        if !self.live(route, now)
            || self.phase != Phase::Releasing
            || self.ticket != ticket
            || self.destination != address
            || self.size != out.len()
        {
            return None;
        }
        let terminal =
            self.operation == 3 && self.decision == Some(0) || matches!(self.data[22], 2 | 8);
        out.copy_from_slice(self.frame());
        self.data.fill(0);
        self.phase = if terminal {
            Phase::Blocked
        } else {
            Phase::Idle
        };
        Some(())
    }

    pub fn block(&mut self) {
        if !matches!(self.phase, Phase::Erased | Phase::Quarantined) {
            self.phase = Phase::Blocked;
            self.data.fill(0);
        }
    }

    pub fn retire(
        &mut self,
        stop: impl FnOnce() -> bool,
        flush: impl FnOnce() -> bool,
        erase: impl FnOnce() -> bool,
    ) -> bool {
        if self.phase != Phase::Blocked {
            return false;
        }
        self.phase = Phase::Quarantined;
        if !stop() || !flush() || !erase() {
            return false;
        }
        self.phase = Phase::Erased;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: Route = Route {
        boot: 1,
        system: 2,
        guest: 3,
        monitor: 4,
        image: [1; 32],
    };

    fn pending() -> Gate {
        let mut gate = Gate::new(ROUTE, 1, 20).unwrap();
        let mut frame = [0; 26];
        gate.submit(4096, 2, &frame).unwrap();
        frame[0] = 1;
        assert_eq!(gate.receive().unwrap()[0], 0);
        gate.review().unwrap();
        assert!(gate.decide(2, 0).is_none());
        gate.decide(1, 0).unwrap();
        assert!(gate.review().is_none());
        assert_eq!(gate.reply(&frame), Some(true));
        gate
    }

    #[test]
    fn publication_and_revocation_are_serialized() {
        for fault in 0..8 {
            let mut gate = pending();
            let mut out = [0; 26];
            let mut route = ROUTE;
            match fault {
                0 => gate.block(),
                1 => route.boot += 1,
                2 => route.system += 1,
                3 => route.guest += 1,
                4 => route.monitor += 1,
                5 => route.image[0] += 1,
                _ => {}
            }
            let now = if fault == 6 { 20 } else { 2 };
            assert!(gate.publish(route, now, 1, 8192, &mut out).is_none());
            assert_eq!(
                gate.publish(route, now, 1, 4096, &mut out).is_some(),
                fault == 7
            );
            gate.block();
            assert!(gate.publish(ROUTE, 3, 1, 4096, &mut out).is_none());
            assert_eq!(out[0], u8::from(fault == 7));
        }
    }

    #[test]
    fn failed_retirement_never_reopens() {
        for fault in 0..4 {
            let mut gate = pending();
            gate.block();
            assert_eq!(
                gate.retire(|| fault != 0, || fault != 1, || fault != 2),
                fault == 3
            );
            assert!(!gate.live(ROUTE, 3));
            assert!(gate.submit(4096, 1, &[0; 58]).is_none());
            assert_eq!(
                gate.phase(),
                if fault == 3 {
                    Phase::Erased
                } else {
                    Phase::Quarantined
                }
            );
        }
    }
}
