//! One read of sector zero on the disposable virtio disk. The measured
//! adapter owns the queue. mBoot owns the device and disclosure transitions.
const ADAPTER: u32 = 2;
const IPM: u32 = 4;
const CLIENT: u32 = 5;
const REQUESTER: u16 = 0x18;
const READ: u8 = 1;
const COMPLETED: u8 = 2;
const ACK: u8 = 4;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BlockAccess {
    #[default]
    Closed,
    Authorized,
    Claimed,
    Released,
    Reported,
    Confirmed,
    Delivered,
    Done,
}

impl BlockAccess {
    pub fn waiting_for_reply(self) -> bool {
        matches!(self, Self::Reported | Self::Delivered)
    }

    /// Only commit the returned state once the frame has actually been queued.
    pub fn on_send(
        self,
        sender: u32,
        peer: u32,
        port: u32,
        peer_port: u32,
        frame: &[u8],
    ) -> Option<Self> {
        if sender != ADAPTER && peer != ADAPTER {
            return Some(self);
        }
        if port != peer_port {
            return None;
        }
        match (self, sender, peer, port, frame) {
            (Self::Closed, IPM, ADAPTER, 15, [READ]) => Some(Self::Authorized),
            (Self::Released, ADAPTER, IPM, 15, [COMPLETED]) => Some(Self::Reported),
            (Self::Reported, IPM, ADAPTER, 15, [ACK]) => Some(Self::Confirmed),
            (Self::Confirmed, ADAPTER, CLIENT, 16, data) if data.len() == 512 => {
                Some(Self::Delivered)
            }
            (Self::Delivered, CLIENT, ADAPTER, 16, [ACK]) => Some(Self::Done),
            _ => None,
        }
    }

    pub fn claim(&mut self, owner: u32, requester: u16) -> bool {
        if (*self, owner, requester) != (Self::Authorized, ADAPTER, REQUESTER) {
            return false;
        }
        *self = Self::Claimed;
        true
    }

    pub fn released(&mut self) -> bool {
        if *self != Self::Claimed {
            return false;
        }
        *self = Self::Released;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_requires_a_single_authenticated_ipm_request() {
        let mut state = BlockAccess::Closed;
        assert!(!state.claim(ADAPTER, REQUESTER));
        assert!(!state.released());
        assert_eq!(state.on_send(CLIENT, ADAPTER, 15, 15, &[READ]), None);
        assert_eq!(state.on_send(IPM, ADAPTER, 15, 15, &[READ, 0]), None);
        assert_eq!(state.on_send(IPM, ADAPTER, 15, 16, &[READ]), None);
        state = state.on_send(IPM, ADAPTER, 15, 15, &[READ]).unwrap();
        assert!(!state.claim(CLIENT, REQUESTER));
        assert!(!state.claim(ADAPTER, REQUESTER + 1));
        assert!(state.claim(ADAPTER, REQUESTER));
        assert!(!state.claim(ADAPTER, REQUESTER));
        assert_eq!(state.on_send(IPM, ADAPTER, 15, 15, &[READ]), None);
    }

    #[test]
    fn disclosure_requires_dma_release_and_ipm_confirmation() {
        let data = [0; 512];
        let mut state = BlockAccess::Claimed;
        assert_eq!(state.on_send(ADAPTER, IPM, 15, 15, &[COMPLETED]), None);
        assert_eq!(state.on_send(ADAPTER, CLIENT, 16, 16, &data), None);
        assert!(state.released());
        assert_eq!(state.on_send(ADAPTER, CLIENT, 16, 16, &data), None);
        state = state.on_send(ADAPTER, IPM, 15, 15, &[COMPLETED]).unwrap();
        assert!(state.waiting_for_reply());
        state = state.on_send(IPM, ADAPTER, 15, 15, &[ACK]).unwrap();
        assert!(!state.waiting_for_reply());
        assert_eq!(state.on_send(ADAPTER, CLIENT, 16, 16, &data[..511]), None);
        assert_eq!(state.on_send(ADAPTER, 3, 16, 16, &data), None);
        state = state.on_send(ADAPTER, CLIENT, 16, 16, &data).unwrap();
        assert_eq!(state.on_send(ADAPTER, CLIENT, 16, 16, &data), None);
        assert!(state.waiting_for_reply());
        state = state.on_send(CLIENT, ADAPTER, 16, 16, &[ACK]).unwrap();
        assert!(!state.waiting_for_reply());
        assert_eq!(state, BlockAccess::Done);
        assert_eq!(state.on_send(IPM, ADAPTER, 15, 15, &[READ]), None);
    }
}
