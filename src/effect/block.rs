//! One read of sector zero on the disposable virtio disk. The measured
//! adapter owns the queue. mBoot owns the device and disclosure transitions.

use crate::domain::DomainState;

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
    Pending,
    Offered,
    Closed,
    Authorized,
    Claimed,
    Released,
    ReportQueued,
    Reported,
    Confirmed,
    DataQueued,
    Delivered,
    Done,
}

impl BlockAccess {
    /// Export only the measured adapter's device. The client cannot supply
    /// either the PCI identity or the index used by the IPM inventory bitmap.
    #[cfg(target_arch = "x86_64")]
    pub fn offer(&mut self, inventory: &[crate::pci::PciFunction]) -> Option<[u8; 24]> {
        if *self != Self::Pending || inventory.len() > 256 {
            return None;
        }
        let (index, function) = inventory
            .iter()
            .enumerate()
            .find(|(_, f)| f.requester == REQUESTER)?;
        if function.vendor != 0x1af4 || !matches!(function.device, 0x1001 | 0x1042) {
            return None;
        }

        let mut frame = [0; 24];
        frame[0] = 1; // version
        frame[1] = 1; // mediated disposable block adapter
        frame[2] = index as u8;
        frame[3] = 1; // one inventory member
        frame[4..6].copy_from_slice(&function.requester.to_le_bytes());
        frame[6..8].copy_from_slice(&function.vendor.to_le_bytes());
        frame[8..10].copy_from_slice(&function.device.to_le_bytes());
        frame[12..16].copy_from_slice(&ADAPTER.to_le_bytes());
        frame[16..24].copy_from_slice(&1_u64.to_le_bytes()); // non-restartable owner

        *self = Self::Offered;
        Some(frame)
    }

    pub fn accept(&mut self) -> bool {
        if *self != Self::Offered {
            return false;
        }
        *self = Self::Closed;
        true
    }

    #[cfg(any(test, feature = "ea-protected"))]
    pub fn channels_connected(channels: &crate::event::EventChannelTable) -> bool {
        use crate::domain::DomainId;

        // Each device-side guest has one control port and one data port.
        // An extra peer would bypass the measured topology.
        if channels.endpoint_count(DomainId::new(CLIENT)) != 2
            || channels.endpoint_count(DomainId::new(ADAPTER)) != 2
        {
            return false;
        }

        [(CLIENT, 14, IPM), (ADAPTER, 15, IPM), (ADAPTER, 16, CLIENT)]
            .into_iter()
            .all(|(owner, port, peer)| {
                channels.peer(DomainId::new(owner), port) == Some((DomainId::new(peer), port))
            })
    }

    pub fn interrupted_by(self, domain: u32, state: DomainState) -> bool {
        self != Self::Done
            && matches!(domain, ADAPTER | IPM | CLIENT)
            && state != DomainState::Running
    }

    pub fn waiting_for_reply(self) -> bool {
        matches!(self, Self::ReportQueued | Self::Reported | Self::DataQueued | Self::Delivered)
    }

    /// A queued frame is not a receipt. Only the designated recipient can
    /// acknowledge it after mBoot has copied it into that domain's mailbox.
    pub fn on_receive(&mut self, domain: u32, port: u32) {
        *self = match (*self, domain, port) {
            (Self::ReportQueued, IPM, 15) => Self::Reported,
            (Self::DataQueued, CLIENT, 16) => Self::Delivered,
            _ => *self,
        };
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
            (Self::Released, ADAPTER, IPM, 15, [COMPLETED]) => Some(Self::ReportQueued),
            (Self::Reported, IPM, ADAPTER, 15, [ACK]) => Some(Self::Confirmed),
            (Self::Confirmed, ADAPTER, CLIENT, 16, data) if data.len() == 512 => {
                Some(Self::DataQueued)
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
    fn protected_block_requires_all_three_channels() {
        use crate::domain::DomainId;
        use crate::event::EventChannelTable;

        let mut channels = EventChannelTable::new();
        let ipm = DomainId::new(IPM);
        let adapter = DomainId::new(ADAPTER);
        let client = DomainId::new(CLIENT);

        channels.connect(ipm, 14, client, 14).unwrap();
        channels.connect(adapter, 15, ipm, 15).unwrap();
        assert!(!BlockAccess::channels_connected(&channels));
        channels.connect(client, 16, adapter, 16).unwrap();
        assert!(BlockAccess::channels_connected(&channels));

        for owner in [client, adapter] {
            let extra = DomainId::new(3);
            channels.connect(extra, 17, owner, 17).unwrap();
            assert!(!BlockAccess::channels_connected(&channels));
            channels.disconnect_domain(extra);
            assert!(BlockAccess::channels_connected(&channels));
        }

        channels.disconnect_domain(client);
        channels.connect(ipm, 14, client, 14).unwrap();
        channels.connect(client, 17, adapter, 16).unwrap();
        assert!(!BlockAccess::channels_connected(&channels));
    }

    #[test]
    fn interrupted_handoff_requires_cleanup_until_acknowledged() {
        for peer in [IPM, CLIENT, ADAPTER] {
            assert!(BlockAccess::Claimed.interrupted_by(peer, DomainState::Crashed));
            assert!(BlockAccess::DataQueued.interrupted_by(peer, DomainState::Stopped));
            assert!(!BlockAccess::Delivered.interrupted_by(peer, DomainState::Running));
            assert!(!BlockAccess::Done.interrupted_by(peer, DomainState::Stopped));
        }
        assert!(!BlockAccess::Reported.interrupted_by(3, DomainState::Stopped));
    }

    #[test]
    fn unrelated_receives_do_not_authorize_acknowledgements() {
        let mut state = BlockAccess::ReportQueued;
        state.on_receive(IPM, 14);
        state.on_receive(CLIENT, 15);
        assert_eq!(state, BlockAccess::ReportQueued);

        let mut state = BlockAccess::DataQueued;
        state.on_receive(CLIENT, 14);
        state.on_receive(IPM, 16);
        assert_eq!(state, BlockAccess::DataQueued);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn requires_inventory_and_acceptance_before_read() {
        let mut state = BlockAccess::Pending;
        let mut functions = [crate::pci::PciFunction::default(); 2];
        functions[1].requester = REQUESTER;
        assert!(!state.accept());
        assert!(state.offer(&functions).is_none());
        functions[1].vendor = 0x1af4;
        functions[1].device = 0x1042;
        let frame = state.offer(&functions).unwrap();
        assert_eq!(&frame[..12], &[1, 1, 1, 1, 24, 0, 0xf4, 0x1a, 0x42, 0x10, 0, 0]);
        assert_eq!(&frame[12..], &[2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert!(state.offer(&functions).is_none());
        assert!(state.on_send(IPM, ADAPTER, 15, 15, &[READ]).is_none());
        assert!(state.accept());
        assert!(!state.accept());
        assert_eq!(state.on_send(IPM, ADAPTER, 15, 15, &[READ]), Some(BlockAccess::Authorized));
    }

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
        assert_eq!(state.on_send(IPM, ADAPTER, 15, 15, &[ACK]), None);
        state.on_receive(IPM, 15);
        assert!(state.waiting_for_reply());
        state = state.on_send(IPM, ADAPTER, 15, 15, &[ACK]).unwrap();
        assert!(!state.waiting_for_reply());
        assert_eq!(state.on_send(ADAPTER, CLIENT, 16, 16, &data[..511]), None);
        assert_eq!(state.on_send(ADAPTER, 3, 16, 16, &data), None);
        state = state.on_send(ADAPTER, CLIENT, 16, 16, &data).unwrap();
        assert_eq!(state.on_send(ADAPTER, CLIENT, 16, 16, &data), None);
        assert!(state.waiting_for_reply());
        assert_eq!(state.on_send(CLIENT, ADAPTER, 16, 16, &[ACK]), None);
        state.on_receive(CLIENT, 16);
        assert!(state.waiting_for_reply());
        state = state.on_send(CLIENT, ADAPTER, 16, 16, &[ACK]).unwrap();
        assert!(!state.waiting_for_reply());
        assert_eq!(state, BlockAccess::Done);
        assert_eq!(state.on_send(IPM, ADAPTER, 15, 15, &[READ]), None);
    }
}
