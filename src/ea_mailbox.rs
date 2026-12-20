//! Bounded messages on measured manifest endpoints.
use mboot::domain::DomainId;

pub const SEND: u64 = 0x4541_0100;
pub const RECEIVE: u64 = 0x4541_0101;
pub const WAIT: u64 = 0x4541_0109;
pub const SEND_WAIT: u64 = 0x4541_010a;
// SEND_WAIT returns a ready port mask and an optional pre-delivered byte count.
pub const SIZE_SHIFT: u32 = 48;
pub const PAGE: u64 = 0x30000;
pub const LIMIT: usize = 128;
pub const PREFIX: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub domain: DomainId,
    pub port: u32,
}

pub fn sender_prefix(sender: DomainId, generation: u64) -> [u8; PREFIX] {
    let mut prefix = [0; PREFIX];
    prefix[..8].copy_from_slice(&u64::from(sender.get()).to_le_bytes());
    prefix[8..].copy_from_slice(&generation.to_le_bytes());
    prefix
}

#[derive(Clone, Copy)]
pub struct Delivery<const N: usize> {
    recipient: Endpoint,
    pub prefix: [u8; PREFIX],
    pub frame: [u8; N],
    pub size: usize,
}

pub struct Mailbox<const N: usize, const SLOTS: usize>([Option<Delivery<N>>; SLOTS]);

impl<const N: usize, const SLOTS: usize> Mailbox<N, SLOTS> {
    pub const fn new() -> Self {
        Self([None; SLOTS])
    }

    pub fn pending(&self, recipient: Endpoint) -> bool {
        self.0.iter().flatten().any(|delivery| delivery.recipient == recipient)
    }

    pub fn send(
        &mut self,
        sender: DomainId,
        generation: u64,
        recipient: Endpoint,
        frame: &[u8],
    ) -> bool {
        if frame.is_empty() || frame.len() > N || self.pending(recipient) {
            return false;
        }
        let Some(slot) = self.0.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        let prefix = sender_prefix(sender, generation);
        let mut data = [0; N];
        data[..frame.len()].copy_from_slice(frame);
        *slot = Some(Delivery {
            recipient,
            prefix,
            frame: data,
            size: frame.len(),
        });
        true
    }

    pub fn receive(&mut self, recipient: Endpoint) -> Option<Delivery<N>> {
        self.0
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|e| e.recipient == recipient))?
            .take()
    }
}
