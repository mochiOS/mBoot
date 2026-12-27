//! 起動設定で確定した端点間の固定長メールボックス。
use crate::domain::DomainId;

pub const SEND: u64 = 0x4541_0100;
pub const RECEIVE: u64 = 0x4541_0101;
pub const WAIT: u64 = 0x4541_0109;
pub const SEND_WAIT: u64 = 0x4541_010a;
pub const TRACKED_SEND: u64 = 0x4541_0132;
pub const TAKE_RECEIPT: u64 = 0x4541_0133;
pub const CANCEL_DELIVERY: u64 = 0x4541_0134;

pub fn tracked_call(number: u64) -> bool {
    matches!(number, TRACKED_SEND | TAKE_RECEIPT | CANCEL_DELIVERY)
}

// SEND_WAIT は受信可能なポートと、直接転送したバイト数を返す。
pub const SIZE_SHIFT: u32 = 48;
pub const PAGE: u64 = 0x30000;
pub const LIMIT: usize = 128;
pub const PREFIX: usize = 16;

pub const MEMORY_PORT: u32 = 11;
pub const APPLICATION: Endpoint = Endpoint { domain: DomainId::new(3), port: 12 };
pub const OPERATIONS_PORT: u32 = 17;

#[derive(Clone, Copy)]
pub struct SystemPorts {
    pub memory: bool,
    pub operations: bool,
}

impl SystemPorts {
    fn contains(self, port: u32) -> bool {
        match port {
            MEMORY_PORT => self.memory,
            OPERATIONS_PORT => self.operations,
            _ => false,
        }
    }
}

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

// IPM の開示記録は一枠。キューの空きと受信ページへの転送完了を区別する。
struct Transfer {
    recipient: Endpoint,
    delivered: bool,
}

pub struct Mailbox<const N: usize, const SLOTS: usize> {
    slots: [Option<Delivery<N>>; SLOTS],
    serial: u64,
    transfer: Option<Transfer>,
    system_session: Option<(SystemPorts, [u8; PREFIX])>,
    application_session: Option<[u8; PREFIX]>,
}

impl<const N: usize, const SLOTS: usize> Mailbox<N, SLOTS> {
    pub const fn new() -> Self {
        Self {
            slots: [None; SLOTS], serial: 0, transfer: None,
            system_session: None, application_session: None,
        }
    }

    /// System 専用の通信路だけを起動番号に結び付ける。送信者の認証は従来どおり行う。
    pub fn bind_system(&mut self, ports: SystemPorts, epoch: core::num::NonZeroU64) -> [u8; PREFIX] {
        let session = sender_prefix(DomainId::new(1), epoch.get());
        self.system_session = Some((ports, session));
        session
    }

    pub fn bind_application(&mut self, epoch: core::num::NonZeroU64) -> [u8; PREFIX] {
        let session = sender_prefix(APPLICATION.domain, epoch.get());
        self.application_session = Some(session);
        session
    }

    /// 直接転送と待ち行列が分岐する前に、今回の起動で作られた要求か確認する。
    pub fn outgoing<'a>(&self, sender: Endpoint, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let session = match self.system_session {
            Some((ports, session)) if sender.domain.get() == 1 && ports.contains(sender.port) => Some(session),
            _ if sender == APPLICATION => self.application_session,
            _ => None,
        };
        let frame = match session {
            Some(prefix) => bytes.strip_prefix(&prefix)?,
            None => bytes,
        };
        (!frame.is_empty() && frame.len() <= N).then_some(frame)
    }

    pub fn pending(&self, recipient: Endpoint) -> bool {
        self.slots.iter().flatten().any(|delivery| delivery.recipient == recipient)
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
        let Some(slot) = self.slots.iter_mut().find(|slot| slot.is_none()) else {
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

    /// 通番の上位ビットはエラー応答に残す。未確認の転送を上書きしない。
    pub fn send_tracked(&mut self, sender: DomainId, recipient: Endpoint, frame: &[u8]) -> Option<u64> {
        if self.transfer.is_some() || self.serial >= i64::MAX as u64 {
            return None;
        }
        if !self.send(sender, 1, recipient, frame) {
            return None;
        }

        self.serial += 1;
        self.transfer = Some(Transfer { recipient, delivered: false });
        Some(self.serial)
    }

    pub fn take_receipt(&mut self, recipient: Endpoint, serial: u64) -> Option<bool> {
        let transfer = self.transfer.as_ref()?;
        if recipient != transfer.recipient || serial != self.serial {
            return None;
        }
        if !transfer.delivered {
            return Some(false);
        }

        self.transfer = None;
        Some(true)
    }

    /// 受信ページへの書き込みと同じキューで直列化する。転送済みなら後続の本文には触れない。
    pub fn cancel_delivery(&mut self, recipient: Endpoint, serial: u64) -> Option<bool> {
        if self.take_receipt(recipient, serial)? {
            return Some(true);
        }

        let slot = self.slots.iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|e| e.recipient == recipient))?;
        *slot = None;
        self.transfer = None;
        Some(false)
    }

    pub fn receive(
        &mut self, recipient: Endpoint, generation: u64, write: impl FnOnce(&[u8; PREFIX], &[u8]),
    ) -> Option<usize> {
        let tracked = self.transfer.as_mut().filter(|t| !t.delivered && t.recipient == recipient);
        // 追跡対象は初回起動の端点だけ。再起動した受信側に旧本文を渡さない。
        if tracked.is_some() && generation != 1 {
            return None;
        }
        let delivery = self.slots.iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|e| e.recipient == recipient))?
            .take()?;
        write(&delivery.prefix, &delivery.frame[..delivery.size]);
        if let Some(transfer) = tracked {
            transfer.delivered = true;
        }
        Some(delivery.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPM: DomainId = DomainId::new(4);
    const OPERATIONS: SystemPorts = SystemPorts { memory: false, operations: true };
    const SYSTEM: Endpoint = Endpoint { domain: DomainId::new(1), port: 17 };
    const OTHER: Endpoint = Endpoint { domain: DomainId::new(1), port: 11 };

    #[test]
    fn system_frames_are_scoped_to_one_boot() {
        let mut queue = Mailbox::<8, 2>::new();
        let mut bytes = [0u8; PREFIX + 9];
        bytes[PREFIX..].fill(7);
        bytes[..PREFIX].copy_from_slice(&queue.bind_system(OPERATIONS, 1.try_into().unwrap()));
        assert_eq!(queue.outgoing(SYSTEM, &bytes[..PREFIX + 8]), Some(&bytes[PREFIX..PREFIX + 8]));
        assert_eq!(queue.outgoing(SYSTEM, &bytes), None);
        assert_eq!(queue.outgoing(SYSTEM, &bytes[..PREFIX]), None);
        assert_eq!(queue.outgoing(SYSTEM, b"EA01"), None);

        let mut next = Mailbox::<8, 2>::new();
        let current = next.bind_system(OPERATIONS, ((1u64 << 32) | 1).try_into().unwrap());
        assert_eq!(next.outgoing(SYSTEM, &bytes[..PREFIX + 8]), None);
        bytes[..PREFIX].copy_from_slice(&current);
        bytes[0] = 4;
        assert_eq!(next.outgoing(SYSTEM, &bytes[..PREFIX + 8]), None);
        assert_eq!(next.outgoing(OTHER, b"EA01"), Some(&b"EA01"[..]));
        let reply = Endpoint { domain: IPM, port: 17 };
        assert_eq!(next.outgoing(reply, b"EA01"), Some(&b"EA01"[..]));
    }

    #[test]
    fn memory_requests_require_the_current_session_on_the_bound_port_only() {
        let mut queue = Mailbox::<8, 2>::new();
        let ports = SystemPorts { memory: true, operations: false };
        let mut bytes = [0; PREFIX + 4];
        bytes[..PREFIX].copy_from_slice(&queue.bind_system(ports, 12.try_into().unwrap()));
        bytes[PREFIX..].copy_from_slice(b"EA01");
        assert_eq!(queue.outgoing(OTHER, &bytes), Some(&bytes[PREFIX..]));
        assert_eq!(queue.outgoing(OTHER, b"EA01"), None);
        assert_eq!(queue.outgoing(SYSTEM, b"EA01"), Some(&b"EA01"[..]));

        let mut next = Mailbox::<8, 2>::new();
        let both = SystemPorts { operations: true, ..ports };
        let current = next.bind_system(both, 13.try_into().unwrap());
        for sender in [OTHER, SYSTEM] {
            assert_eq!(next.outgoing(sender, &bytes), None);
        }
        bytes[..PREFIX].copy_from_slice(&current);
        for sender in [OTHER, SYSTEM] {
            assert_eq!(next.outgoing(sender, &bytes), Some(&bytes[PREFIX..]));
        }
    }

    #[test]
    fn application_and_system_prefixes_are_not_interchangeable() {
        let mut queue = Mailbox::<8, 2>::new();
        let epoch = 23.try_into().unwrap();
        let system = queue.bind_system(OPERATIONS, epoch);
        let application = queue.bind_application(epoch);
        let mut bytes = [0; PREFIX + 4];
        bytes[PREFIX..].copy_from_slice(b"EA01");
        bytes[..PREFIX].copy_from_slice(&system);
        assert_eq!(queue.outgoing(APPLICATION, &bytes), None);

        bytes[..PREFIX].copy_from_slice(&application);
        assert_eq!(queue.outgoing(SYSTEM, &bytes), None);
        assert_eq!(queue.outgoing(APPLICATION, &bytes), Some(&bytes[PREFIX..]));
        assert_eq!(queue.outgoing(APPLICATION, b"EA01"), None);
        bytes[PREFIX - 1] ^= 0x80;
        assert_eq!(queue.outgoing(APPLICATION, &bytes), None);
    }

    #[test]
    fn receipt_follows_copy_to_the_original_recipient_only() {
        let mut queue = Mailbox::<8, 2>::new();
        let mut frame = [1, 2, 3];
        let serial = queue.send_tracked(IPM, SYSTEM, &frame).unwrap();
        frame.fill(0);
        assert_eq!(queue.take_receipt(SYSTEM, serial), Some(false));
        assert_eq!(queue.receive(SYSTEM, 2, |_, _| panic!()), None);
        assert!(queue.pending(SYSTEM));

        assert!(queue.send(IPM, 1, OTHER, &[9]));
        assert_eq!(queue.receive(OTHER, 1, |_, bytes| assert_eq!(bytes, [9])), Some(1));
        assert_eq!(queue.take_receipt(SYSTEM, serial), Some(false));
        let size = queue.receive(SYSTEM, 1, |prefix, bytes| {
            assert_eq!(*prefix, sender_prefix(IPM, 1));
            assert_eq!(bytes, [1, 2, 3]);
        });
        assert_eq!(size, Some(3));
        assert_eq!(queue.take_receipt(OTHER, serial), None);
        assert_eq!(queue.take_receipt(SYSTEM, serial + 1), None);
        assert_eq!(queue.send_tracked(IPM, SYSTEM, &[4]), None);
        assert_eq!(queue.take_receipt(SYSTEM, serial), Some(true));
        assert_eq!(queue.take_receipt(SYSTEM, serial), None);
    }

    #[test]
    fn cancellation_only_withdraws_the_matching_unread_frame() {
        let mut queue = Mailbox::<8, 2>::new();
        let serial = queue.send_tracked(IPM, SYSTEM, &[1]).unwrap();
        assert!(queue.send(IPM, 1, OTHER, &[2]));
        assert_eq!(queue.cancel_delivery(OTHER, serial), None);
        assert_eq!(queue.cancel_delivery(SYSTEM, serial + 1), None);
        assert!(queue.pending(SYSTEM));
        assert_eq!(queue.cancel_delivery(SYSTEM, serial), Some(false));
        assert_eq!(queue.receive(SYSTEM, 1, |_, _| panic!()), None);
        assert_eq!(queue.take_receipt(SYSTEM, serial), None);
        assert_eq!(queue.receive(OTHER, 1, |_, bytes| assert_eq!(bytes, [2])), Some(1));

        let next = queue.send_tracked(IPM, SYSTEM, &[3]).unwrap();
        assert_eq!(queue.cancel_delivery(SYSTEM, serial), None);
        assert_eq!(queue.receive(SYSTEM, 1, |_, bytes| assert_eq!(bytes, [3])), Some(1));
        assert!(queue.send(IPM, 1, SYSTEM, &[4]));
        assert_eq!(queue.cancel_delivery(SYSTEM, next), Some(true));
        assert_eq!(queue.cancel_delivery(SYSTEM, next), None);
        assert_eq!(queue.receive(SYSTEM, 1, |_, bytes| assert_eq!(bytes, [4])), Some(1));
    }

    #[test]
    fn occupied_slots_and_exhausted_serials_never_create_receipts() {
        let mut queue = Mailbox::<8, 1>::new();
        assert!(queue.send(IPM, 1, SYSTEM, &[1]));
        assert_eq!(queue.send_tracked(IPM, SYSTEM, &[2]), None);
        assert_eq!(queue.send_tracked(IPM, OTHER, &[2]), None);
        assert_eq!(queue.take_receipt(SYSTEM, 1), None);
        assert_eq!(queue.receive(SYSTEM, 1, |_, _| {}), Some(1));
        assert_eq!(queue.send_tracked(IPM, SYSTEM, &[]), None);
        assert_eq!(queue.send_tracked(IPM, SYSTEM, &[1; 9]), None);
        assert_eq!(queue.serial, 0);

        queue.serial = i64::MAX as u64 - 1;
        let serial = queue.send_tracked(IPM, SYSTEM, &[3]).unwrap();
        assert_eq!(queue.receive(SYSTEM, 1, |_, _| {}), Some(1));
        assert_eq!(queue.take_receipt(SYSTEM, serial), Some(true));
        assert_eq!(queue.send_tracked(IPM, SYSTEM, &[4]), None);
        assert!(!queue.pending(SYSTEM));
        assert!(queue.send(IPM, 1, SYSTEM, &[5]));
    }
}
