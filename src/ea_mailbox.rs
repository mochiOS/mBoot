//! 起動設定で確定した端点間の固定長メールボックス。
use crate::domain::DomainId;
use crate::effect::{BoundaryClock, Deadline, TimedBoundary};

pub const SEND: u64 = 0x4541_0100;
pub const RECEIVE: u64 = 0x4541_0101;
pub const WAIT: u64 = 0x4541_0109;
pub const SEND_WAIT: u64 = 0x4541_010a;
pub const TIMED_SEND: u64 = 0x4541_0140;
pub const WINDOW_SIZE: usize = 24;
pub const TRACKED_SEND: u64 = 0x4541_0132;
pub const TAKE_RECEIPT: u64 = 0x4541_0133;
pub const CANCEL_DELIVERY: u64 = 0x4541_0134;

pub fn tracked_call(number: u64) -> bool {
    matches!(number, TIMED_SEND | TRACKED_SEND | TAKE_RECEIPT | CANCEL_DELIVERY)
}

// SEND_WAIT は受信可能なポートと、直接転送したバイト数を返す。
pub const SIZE_SHIFT: u32 = 48;
pub const PAGE: u64 = 0x30000;
pub const LIMIT: usize = 128;
pub const PREFIX: usize = 16;

pub const MEMORY_PORT: u32 = 11;
pub const SYSTEM_SHARE_PORT: u32 = 31;
pub const APPLICATION_SHARE_PORT: u32 = 32;
pub const APPLICATION: Endpoint = Endpoint { domain: DomainId::new(3), port: 12 };
pub const OPERATIONS_PORT: u32 = 17;
pub const PROCESS_PORT: u32 = 20;

#[derive(Clone, Copy)]
pub struct SystemPorts {
    pub memory: bool,
    pub operations: bool,
    pub process: bool,
    pub separate_share: bool,
}

impl SystemPorts {
    fn contains(self, port: u32) -> bool {
        match port {
            MEMORY_PORT => self.memory,
            OPERATIONS_PORT => self.operations,
            PROCESS_PORT => self.process,
            SYSTEM_SHARE_PORT => self.separate_share,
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
    recipient_generation: u64,
    pub prefix: [u8; PREFIX],
    pub frame: [u8; N],
    pub size: usize,
}

// IPM の開示記録は一枠。キューの空きと受信ページへの転送完了を区別する。
struct Transfer {
    recipient: Endpoint,
    receipt: Receipt,
    deadline: Option<Deadline>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Receipt {
    Pending = 0,
    Delivered = 1,
    Withdrawn = 2,
}

// 閉じた端点を未登録の通常ポートとして扱わない。予約は起動中保持する。
struct Session {
    prefix: [u8; PREFIX],
    retired: bool,
}

pub struct Mailbox<const N: usize, const SLOTS: usize> {
    slots: [Option<Delivery<N>>; SLOTS],
    serial: u64,
    transfer: Option<Transfer>,
    #[cfg(feature = "ea-process-receipt-test")]
    pub defer_receipt: bool,
    clock: BoundaryClock,
    system_session: Option<(SystemPorts, Session)>,
    application_session: Option<Session>,
}

impl<const N: usize, const SLOTS: usize> Mailbox<N, SLOTS> {
    pub const fn new() -> Self {
        Self {
            slots: [None; SLOTS], serial: 0, transfer: None, clock: BoundaryClock::Initial,
            system_session: None, application_session: None,
            #[cfg(feature = "ea-process-receipt-test")]
            defer_receipt: false,
        }
    }

    /// 起動時の予約は一度だけ設定する。再登録には別途認可が必要。
    pub fn bind_system(&mut self, ports: SystemPorts, epoch: core::num::NonZeroU64) -> Option<[u8; PREFIX]> {
        if self.system_session.is_some() {
            return None;
        }
        let prefix = sender_prefix(DomainId::new(1), epoch.get());
        self.system_session = Some((ports, Session { prefix, retired: false }));
        Some(prefix)
    }

    pub fn bind_application(&mut self, epoch: core::num::NonZeroU64) -> Option<[u8; PREFIX]> {
        if self.application_session.is_some() {
            return None;
        }
        let prefix = sender_prefix(APPLICATION.domain, epoch.get());
        self.application_session = Some(Session { prefix, retired: false });
        Some(prefix)
    }

    fn session(&self, endpoint: Endpoint) -> Option<&Session> {
        match &self.system_session {
            Some((ports, session)) if endpoint.domain.get() == 1 && ports.contains(endpoint.port) => Some(session),
            Some((ports, _)) if ports.separate_share && endpoint.domain == APPLICATION.domain
                && endpoint.port == APPLICATION_SHARE_PORT => self.application_session.as_ref(),
            _ if endpoint == APPLICATION => self.application_session.as_ref(),
            _ => None,
        }
    }

    /// 起動時に予約した端点の利用権は、同じ番号で再起動した VM に移さない。
    pub fn accepts_generation(&self, endpoint: Endpoint, generation: u64) -> bool {
        generation != 0 && self.session(endpoint).is_none_or(|s| generation == 1 && !s.retired)
    }

    /// 直接転送と待ち行列が分岐する前に、今回の起動で作られた要求か確認する。
    pub fn outgoing<'a>(&self, sender: Endpoint, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let frame = match self.session(sender) {
            Some(session) if session.retired => return None,
            Some(session) => bytes.strip_prefix(&session.prefix)?,
            None => bytes,
        };
        (!frame.is_empty() && frame.len() <= N).then_some(frame)
    }

    pub fn pending(&self, recipient: Endpoint) -> bool {
        self.slots.iter().flatten().any(|delivery| delivery.recipient == recipient)
    }

    /// 別世代の未読分は空き枠に数えず、待機解除にも使わない。
    pub fn pending_for(&self, recipient: Endpoint, generation: u64) -> bool {
        self.slots.iter().flatten().any(|delivery| {
            delivery.recipient == recipient && delivery.recipient_generation == generation
        })
    }

    pub fn send(
        &mut self,
        sender: DomainId,
        generation: u64,
        recipient: Endpoint,
        frame: &[u8],
    ) -> bool {
        self.send_to(sender, generation, recipient, 1, frame)
    }

    pub fn send_to(
        &mut self, sender: DomainId, generation: u64, recipient: Endpoint,
        recipient_generation: u64, frame: &[u8],
    ) -> bool {
        if generation == 0 || !self.accepts_generation(recipient, recipient_generation)
            || frame.is_empty() || frame.len() > N || self.pending(recipient)
        {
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
            recipient_generation,
            prefix,
            frame: data,
            size: frame.len(),
        });
        true
    }

    /// 通番の上位ビットはエラー応答に残す。未確認の転送を上書きしない。
    pub fn send_tracked(&mut self, sender: DomainId, recipient: Endpoint, frame: &[u8]) -> Option<u64> {
        self.enqueue(sender, recipient, frame, None)
    }

    /// 期限は IPM の私有ページから本文と同時に固定し、受信者には渡さない。
    pub fn send_timed(
        &mut self, sender: DomainId, recipient: Endpoint, bytes: &[u8], timing: Option<TimedBoundary>,
    ) -> Option<u64> {
        let (header, frame) = bytes.split_at_checked(WINDOW_SIZE)?;
        let deadline = Deadline {
            clock_epoch: u64::from_le_bytes(header[..8].try_into().ok()?).try_into().ok()?,
            not_before: u64::from_le_bytes(header[8..16].try_into().ok()?),
            expires_at: u64::from_le_bytes(header[16..].try_into().ok()?),
        };
        if frame.is_empty() || frame.len() > N || deadline.not_before >= deadline.expires_at {
            return None;
        }
        self.clock.check(deadline, timing).ok()?;
        self.enqueue(sender, recipient, frame, Some(deadline))
    }

    fn enqueue(
        &mut self, sender: DomainId, recipient: Endpoint, frame: &[u8], deadline: Option<Deadline>,
    ) -> Option<u64> {
        if self.transfer.is_some() || self.serial >= i64::MAX as u64 {
            return None;
        }
        if !self.send(sender, 1, recipient, frame) {
            return None;
        }

        self.serial += 1;
        self.transfer = Some(Transfer { recipient, receipt: Receipt::Pending, deadline });
        Some(self.serial)
    }

    pub fn take_receipt(&mut self, recipient: Endpoint, serial: u64) -> Option<Receipt> {
        let transfer = self.transfer.as_ref()?;
        if recipient != transfer.recipient || serial != self.serial {
            return None;
        }
        let receipt = transfer.receipt;
        if receipt != Receipt::Pending {
            self.transfer = None;
        }
        Some(receipt)
    }

    /// 受信ページへの書き込みと同じキューで直列化する。転送済みなら後続の本文には触れない。
    pub fn cancel_delivery(&mut self, recipient: Endpoint, serial: u64) -> Option<bool> {
        match self.take_receipt(recipient, serial)? {
            Receipt::Delivered => return Some(true),
            Receipt::Withdrawn => return Some(false),
            Receipt::Pending => {}
        }

        self.withdraw_pending()?;
        self.transfer = None;
        Some(false)
    }

    /// IPM 停止時は未受信の本文だけを取り除き、最後の転送結果と通番を残す。
    pub fn withdraw_pending(&mut self) -> Option<u64> {
        let transfer = self.transfer.as_mut()?;
        if transfer.receipt != Receipt::Pending {
            return None;
        }

        let slot = self.slots.iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|e| e.recipient == transfer.recipient))?;
        *slot = None;
        transfer.receipt = Receipt::Withdrawn;
        Some(self.serial)
    }

    /// 通信路を外す前に両方向の未読分を破棄する。配達済みの証拠は変更しない。
    pub fn disconnect(&mut self, domain: DomainId) -> Option<u64> {
        let session = match domain.get() {
            1 => self.system_session.as_mut().map(|(_, session)| session),
            _ if domain == APPLICATION.domain => self.application_session.as_mut(),
            _ => None,
        };
        if let Some(session) = session {
            session.retired = true;
        }

        let sender = u64::from(domain.get()).to_le_bytes();
        let mut withdrawn = None;
        for slot in &mut self.slots {
            let Some(delivery) = slot else { continue };
            if delivery.recipient.domain != domain && delivery.prefix[..8] != sender {
                continue;
            }
            let recipient = delivery.recipient;
            *slot = None;
            let Some(transfer) = &mut self.transfer else { continue };
            if transfer.recipient == recipient && transfer.receipt == Receipt::Pending {
                transfer.receipt = Receipt::Withdrawn;
                withdrawn = Some(self.serial);
            }
        }
        withdrawn
    }

    pub fn receive(
        &mut self, recipient: Endpoint, generation: u64, write: impl FnOnce(&[u8; PREFIX], &[u8]),
    ) -> Option<usize> {
        self.receive_at(recipient, generation, || None, write)
    }

    pub fn receive_at(
        &mut self, recipient: Endpoint, generation: u64, timing: impl FnOnce() -> Option<TimedBoundary>,
        write: impl FnOnce(&[u8; PREFIX], &[u8]),
    ) -> Option<usize> {
        let tracked = self.transfer.as_mut()
            .filter(|t| t.receipt == Receipt::Pending && t.recipient == recipient);
        // 追跡の有無にかかわらず、送信時に確定した受信世代だけが本文を取り出せる。
        let delivery = self.slots.iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|e| {
                e.recipient == recipient && e.recipient_generation == generation
            }))?
            .take()?;
        // 本文を取り出した後、私有ページへの書込み直前にだけ時計を再取得する。
        let deadline = tracked.as_ref().and_then(|transfer| transfer.deadline);
        if deadline.is_some_and(|limit| self.clock.check(limit, timing()).is_err()) {
            tracked?.receipt = Receipt::Withdrawn;
            return None;
        }
        write(&delivery.prefix, &delivery.frame[..delivery.size]);
        if let Some(transfer) = tracked {
            transfer.receipt = Receipt::Delivered;
        }
        Some(delivery.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect::ClockSample;

    const IPM: DomainId = DomainId::new(4);
    const OPERATIONS: SystemPorts = SystemPorts { memory: false, operations: true, process: false, separate_share: false };
    const SYSTEM: Endpoint = Endpoint { domain: DomainId::new(1), port: 17 };
    const OTHER: Endpoint = Endpoint { domain: DomainId::new(1), port: 11 };

    #[test]
    fn system_frames_are_scoped_to_one_boot() {
        let mut queue = Mailbox::<8, 2>::new();
        let mut bytes = [0u8; PREFIX + 9];
        bytes[PREFIX..].fill(7);
        bytes[..PREFIX].copy_from_slice(&queue.bind_system(OPERATIONS, 1.try_into().unwrap()).unwrap());
        assert_eq!(queue.outgoing(SYSTEM, &bytes[..PREFIX + 8]), Some(&bytes[PREFIX..PREFIX + 8]));
        assert_eq!(queue.outgoing(SYSTEM, &bytes), None);
        assert_eq!(queue.outgoing(SYSTEM, &bytes[..PREFIX]), None);
        assert_eq!(queue.outgoing(SYSTEM, b"EA01"), None);

        let mut next = Mailbox::<8, 2>::new();
        let current = next.bind_system(OPERATIONS, ((1u64 << 32) | 1).try_into().unwrap()).unwrap();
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
        let ports = SystemPorts { memory: true, operations: false, process: false, separate_share: false };
        let mut bytes = [0; PREFIX + 4];
        bytes[..PREFIX].copy_from_slice(&queue.bind_system(ports, 12.try_into().unwrap()).unwrap());
        bytes[PREFIX..].copy_from_slice(b"EA01");
        assert_eq!(queue.outgoing(OTHER, &bytes), Some(&bytes[PREFIX..]));
        assert_eq!(queue.outgoing(OTHER, b"EA01"), None);
        assert_eq!(queue.outgoing(SYSTEM, b"EA01"), Some(&b"EA01"[..]));

        let mut next = Mailbox::<8, 2>::new();
        let both = SystemPorts { operations: true, ..ports };
        let current = next.bind_system(both, 13.try_into().unwrap()).unwrap();
        for sender in [OTHER, SYSTEM] {
            assert_eq!(next.outgoing(sender, &bytes), None);
        }
        bytes[..PREFIX].copy_from_slice(&current);
        for sender in [OTHER, SYSTEM] {
            assert_eq!(next.outgoing(sender, &bytes), Some(&bytes[PREFIX..]));
        }
    }

    #[test]
    fn separate_share_ports_follow_their_own_vm_session() {
        let mut queue = Mailbox::<8, 2>::new();
        let epoch = 23.try_into().unwrap();
        let ports = SystemPorts { memory: true, process: true, operations: false, separate_share: true };
        let system = queue.bind_system(ports, epoch).unwrap();
        let application = queue.bind_application(epoch).unwrap();
        let map = Endpoint { domain: SYSTEM.domain, port: SYSTEM_SHARE_PORT };
        let offer = Endpoint { domain: APPLICATION.domain, port: APPLICATION_SHARE_PORT };
        let mut bytes = [0; PREFIX + 1];
        bytes[..PREFIX].copy_from_slice(&application);
        assert_eq!(queue.outgoing(offer, &bytes), Some(&bytes[PREFIX..]));
        assert_eq!(queue.outgoing(map, &bytes), None);
        queue.disconnect(APPLICATION.domain);
        assert_eq!(queue.outgoing(offer, &bytes), None);
        bytes[..PREFIX].copy_from_slice(&system);
        assert_eq!(queue.outgoing(map, &bytes), Some(&bytes[PREFIX..]));
        queue.disconnect(SYSTEM.domain);
        assert_eq!(queue.outgoing(map, &bytes), None);
    }

    #[test]
    fn application_and_system_prefixes_are_not_interchangeable() {
        let mut queue = Mailbox::<8, 2>::new();
        let epoch = 23.try_into().unwrap();
        let system = queue.bind_system(OPERATIONS, epoch).unwrap();
        let application = queue.bind_application(epoch).unwrap();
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
    fn disconnect_drops_both_directions_before_reusing_a_port() {
        let mut queue = Mailbox::<8, 3>::new();
        let monitor = Endpoint { domain: IPM, port: APPLICATION.port };
        assert!(queue.send(APPLICATION.domain, 1, monitor, b"request"));
        assert!(queue.send(IPM, 1, APPLICATION, b"reply"));
        let ticket = queue.send_tracked(IPM, SYSTEM, b"kept").unwrap();

        assert_eq!(queue.disconnect(APPLICATION.domain), None);
        assert_eq!(queue.receive(APPLICATION, 2, |_, _| panic!()), None);
        assert_eq!(queue.receive(monitor, 1, |_, _| panic!()), None);
        assert!(queue.send(APPLICATION.domain, 2, monitor, b"new"));
        assert_eq!(queue.receive(monitor, 1, |prefix, frame| {
            assert_eq!(*prefix, sender_prefix(APPLICATION.domain, 2));
            assert_eq!(frame, b"new");
        }), Some(3));
        assert_eq!(queue.receive(SYSTEM, 1, |_, frame| assert_eq!(frame, b"kept")), Some(4));
        assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Delivered));
    }

    #[test]
    fn queued_messages_only_wake_the_generation_selected_at_send() {
        let mut queue = Mailbox::<8, 2>::new();
        assert!(!queue.send_to(IPM, 1, OTHER, 0, b"none"));
        assert!(queue.send_to(IPM, 1, OTHER, 2, b"second"));
        for generation in [0, 1, 3, u64::MAX] {
            assert!(!queue.pending_for(OTHER, generation));
            assert_eq!(queue.receive(OTHER, generation, |_, _| panic!()), None);
            assert!(!queue.send_to(IPM, 1, OTHER, generation, b"new"));
        }

        assert!(queue.pending_for(OTHER, 2));
        assert_eq!(queue.receive(OTHER, 2, |prefix, bytes| {
            assert_eq!(*prefix, sender_prefix(IPM, 1));
            assert_eq!(bytes, b"second");
        }), Some(6));
        assert!(!queue.pending(OTHER));
    }

    #[test]
    fn boot_bound_ports_do_not_follow_a_restarted_domain() {
        let mut queue = Mailbox::<8, 2>::new();
        let epoch = core::num::NonZeroU64::new(17).unwrap();
        queue.bind_application(epoch).unwrap();
        queue.bind_system(OPERATIONS, epoch).unwrap();
        for endpoint in [APPLICATION, SYSTEM] {
            assert!(queue.accepts_generation(endpoint, 1));
            assert!(!queue.accepts_generation(endpoint, 2));
            assert!(!queue.send_to(IPM, 1, endpoint, 2, b"new"));
            assert!(!queue.pending(endpoint));
        }
        assert!(queue.send_to(IPM, 1, OTHER, 2, b"other"));
        assert!(queue.pending_for(OTHER, 2));
    }

    #[test]
    fn disconnect_keeps_the_boot_port_closed_without_affecting_other_ports() {
        let epoch = core::num::NonZeroU64::new(17).unwrap();
        let mut queue = Mailbox::<8, 2>::new();
        let app = queue.bind_application(epoch).unwrap();
        let system = queue.bind_system(OPERATIONS, epoch).unwrap();
        assert_eq!(queue.bind_application(epoch), None);
        assert_eq!(queue.bind_system(OPERATIONS, epoch), None);

        for (port, prefix) in [(APPLICATION, app), (SYSTEM, system)] {
            let mut bytes = [0; PREFIX + 1];
            bytes[..PREFIX].copy_from_slice(&prefix);
            assert_eq!(queue.outgoing(port, &bytes), Some(&bytes[PREFIX..]));
            assert!(queue.send(IPM, 1, port, b"reply"));
            assert_eq!(queue.disconnect(port.domain), None);
            assert!(!queue.pending(port));
            assert!(!queue.accepts_generation(port, 1));
            assert!(!queue.accepts_generation(port, 2));
            assert_eq!(queue.outgoing(port, &bytes), None);
            assert_eq!(queue.outgoing(port, b"raw"), None);
            assert!(!queue.send(IPM, 1, port, b"again"));
        }

        assert_eq!(queue.bind_application(epoch), None);
        assert_eq!(queue.bind_system(OPERATIONS, epoch), None);
        assert_eq!(queue.outgoing(OTHER, b"raw"), Some(&b"raw"[..]));
    }

    #[test]
    fn disconnect_only_withdraws_unread_transfers_once() {
        for domain in [IPM, SYSTEM.domain] {
            let mut queue = Mailbox::<8, 2>::new();
            let ticket = queue.send_tracked(IPM, SYSTEM, b"pending").unwrap();
            assert_eq!(queue.disconnect(domain), Some(ticket));
            assert_eq!(queue.disconnect(domain), None);
            assert_eq!(queue.receive(SYSTEM, 1, |_, _| panic!()), None);
            assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Withdrawn));
            assert_eq!(queue.take_receipt(SYSTEM, ticket), None);

            let next = queue.send_tracked(IPM, SYSTEM, b"done").unwrap();
            assert_eq!(queue.receive(SYSTEM, 1, |_, _| {}), Some(4));
            assert!(queue.send(IPM, 1, SYSTEM, b"later"));
            assert_eq!(queue.disconnect(domain), None);
            assert!(!queue.pending(SYSTEM));
            assert_eq!(queue.take_receipt(SYSTEM, next), Some(Receipt::Delivered));
        }
    }

    #[test]
    fn receipt_follows_copy_to_the_original_recipient_only() {
        let mut queue = Mailbox::<8, 2>::new();
        let mut frame = [1, 2, 3];
        let serial = queue.send_tracked(IPM, SYSTEM, &frame).unwrap();
        frame.fill(0);
        assert_eq!(queue.take_receipt(SYSTEM, serial), Some(Receipt::Pending));
        assert_eq!(queue.receive(SYSTEM, 2, |_, _| panic!()), None);
        assert!(queue.pending(SYSTEM));

        assert!(queue.send(IPM, 1, OTHER, &[9]));
        assert_eq!(queue.receive(OTHER, 1, |_, bytes| assert_eq!(bytes, [9])), Some(1));
        assert_eq!(queue.take_receipt(SYSTEM, serial), Some(Receipt::Pending));
        let size = queue.receive(SYSTEM, 1, |prefix, bytes| {
            assert_eq!(*prefix, sender_prefix(IPM, 1));
            assert_eq!(bytes, [1, 2, 3]);
        });
        assert_eq!(size, Some(3));
        assert_eq!(queue.take_receipt(OTHER, serial), None);
        assert_eq!(queue.take_receipt(SYSTEM, serial + 1), None);
        assert_eq!(queue.send_tracked(IPM, SYSTEM, &[4]), None);
        assert_eq!(queue.take_receipt(SYSTEM, serial), Some(Receipt::Delivered));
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
    fn monitor_stop_withdraws_only_unread_payload_and_preserves_evidence() {
        let mut queue = Mailbox::<8, 2>::new();
        let ticket = queue.send_tracked(IPM, SYSTEM, b"query").unwrap();
        assert!(queue.send(IPM, 1, OTHER, b"other"));
        assert_eq!(queue.withdraw_pending(), Some(ticket));
        assert_eq!(queue.withdraw_pending(), None);
        assert_eq!(queue.receive(SYSTEM, 1, |_, _| panic!()), None);
        assert!(queue.pending(OTHER));
        assert_eq!(queue.send_tracked(IPM, SYSTEM, b"new"), None);
        assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Withdrawn));
        assert_eq!(queue.take_receipt(SYSTEM, ticket), None);
    }

    #[test]
    fn monitor_stop_preserves_delivery_and_successor_on_the_same_port() {
        let mut queue = Mailbox::<8, 1>::new();
        let ticket = queue.send_tracked(IPM, SYSTEM, b"query").unwrap();
        assert_eq!(queue.receive(SYSTEM, 1, |_, data| assert_eq!(data, b"query")), Some(5));
        assert!(queue.send(IPM, 1, SYSTEM, b"next"));
        assert_eq!(queue.withdraw_pending(), None);
        assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Delivered));
        assert_eq!(queue.receive(SYSTEM, 1, |_, data| assert_eq!(data, b"next")), Some(4));
    }

    fn timed_frame() -> [u8; WINDOW_SIZE + 1] {
        let mut bytes = [0; WINDOW_SIZE + 1];
        bytes[0] = 7;
        bytes[8] = 10;
        bytes[16] = 20;
        bytes[WINDOW_SIZE] = 42;
        bytes
    }

    fn timing(latest: u64) -> TimedBoundary {
        TimedBoundary {
            sample: ClockSample { epoch: 7.try_into().unwrap(), earliest: 10, latest },
            max_delay: 1,
        }
    }

    #[test]
    fn deadline_is_frozen_and_checked_again_at_the_copy() {
        let mut queue = Mailbox::<8, 2>::new();
        let mut bytes = timed_frame();
        let ticket = queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(12))).unwrap();
        bytes.fill(0);
        assert_eq!(queue.receive_at(SYSTEM, 2, || panic!(), |_, _| panic!()), None);
        assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Pending));
        let copied = queue.receive_at(SYSTEM, 1, || Some(timing(18)), |_, frame| assert_eq!(frame, [42]));
        assert_eq!(copied, Some(1));
        assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Delivered));
        assert_eq!(queue.take_receipt(SYSTEM, ticket), None);
    }

    #[test]
    fn late_or_untrusted_copy_leaves_only_a_withdrawal_receipt() {
        let original = timing(14);
        let mut wrong_epoch = original;
        wrong_epoch.sample.epoch = 8.try_into().unwrap();
        let mut reversed = original;
        reversed.sample.earliest = 15;

        for now in [
            None, Some(timing(19)), Some(timing(20)), Some(timing(u64::MAX)),
            Some(wrong_epoch), Some(reversed), Some(timing(13)),
        ] {
            let mut queue = Mailbox::<8, 1>::new();
            let ticket = queue.send_timed(IPM, SYSTEM, &timed_frame(), Some(original)).unwrap();
            assert_eq!(queue.receive_at(SYSTEM, 1, || now, |_, _| panic!()), None);
            assert!(!queue.pending(SYSTEM));
            assert!(queue.send(IPM, 1, SYSTEM, &[17]));
            assert_eq!(queue.take_receipt(OTHER, ticket), None);
            assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Withdrawn));
            assert_eq!(queue.take_receipt(SYSTEM, ticket), None);
            assert_eq!(queue.receive(SYSTEM, 1, |_, frame| assert_eq!(frame, [17])), Some(1));
        }
    }

    #[test]
    fn earliest_time_cannot_move_back_even_inside_the_window() {
        let mut queue = Mailbox::<8, 1>::new();
        let mut original = timing(14);
        original.sample.earliest = 12;
        let ticket = queue.send_timed(IPM, SYSTEM, &timed_frame(), Some(original)).unwrap();
        let mut later = timing(15);
        later.sample.earliest = 11;
        assert_eq!(queue.receive_at(SYSTEM, 1, || Some(later), |_, _| panic!()), None);
        assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Withdrawn));
    }

    #[test]
    fn expired_attempt_keeps_the_observation_for_the_next_window() {
        let mut bytes = timed_frame();
        let mut queue = Mailbox::<8, 1>::new();
        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(20))), None);
        bytes[16] = 30;
        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(18))), None);
        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(21))), None);

        let mut queue = Mailbox::<8, 1>::new();
        assert_eq!(queue.send_timed(IPM, SYSTEM, &timed_frame(), Some(timing(20))), None);
        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(21))), Some(1));
    }

    #[test]
    fn taking_a_receipt_does_not_reset_the_clock() {
        let mut queue = Mailbox::<8, 1>::new();
        let bytes = timed_frame();
        let ticket = queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(12))).unwrap();
        assert_eq!(queue.receive_at(SYSTEM, 1, || Some(timing(16)), |_, _| {}), Some(1));
        assert_eq!(queue.take_receipt(SYSTEM, ticket), Some(Receipt::Delivered));

        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(15))), None);
        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(17))), None);
        assert_eq!(queue.serial, ticket);
        assert!(queue.send(IPM, 1, SYSTEM, &[1]));
        assert_eq!(queue.receive_at(SYSTEM, 1, || panic!(), |_, _| {}), Some(1));
    }

    #[test]
    fn withdrawal_after_clock_loss_blocks_later_timed_sends() {
        let mut queue = Mailbox::<8, 1>::new();
        let bytes = timed_frame();
        let ticket = queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(12))).unwrap();
        assert_eq!(queue.receive_at(SYSTEM, 1, || None, |_, _| panic!()), None);
        assert_eq!(queue.cancel_delivery(SYSTEM, ticket), Some(false));
        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(14))), None);
        assert!(!queue.pending(SYSTEM));
    }

    #[test]
    fn timed_send_requires_a_valid_window_and_a_guaranteed_clock() {
        let mut queue = Mailbox::<8, 1>::new();
        let bytes = timed_frame();
        for length in 0..=WINDOW_SIZE {
            assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes[..length], Some(timing(12))), None);
        }
        for (index, value) in [(0, 0), (0, 8), (8, 13), (16, 10), (16, 13)] {
            let mut queue = Mailbox::<8, 1>::new();
            let mut malformed = bytes;
            malformed[index] = value;
            assert_eq!(queue.send_timed(IPM, SYSTEM, &malformed, Some(timing(12))), None);
        }
        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, None), None);
        assert_eq!(queue.serial, 0);
        assert_eq!(queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(12))), None);

        let mut queue = Mailbox::<8, 1>::new();
        let ticket = queue.send_timed(IPM, SYSTEM, &bytes, Some(timing(12))).unwrap();
        assert_eq!(queue.receive(SYSTEM, 1, |_, _| panic!()), None);
        assert!(queue.send(IPM, 1, SYSTEM, &[3]));
        assert_eq!(queue.cancel_delivery(SYSTEM, ticket), Some(false));
        assert!(queue.pending(SYSTEM));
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
        assert_eq!(queue.take_receipt(SYSTEM, serial), Some(Receipt::Delivered));
        assert_eq!(queue.send_tracked(IPM, SYSTEM, &[4]), None);
        assert!(!queue.pending(SYSTEM));
        assert!(queue.send(IPM, 1, SYSTEM, &[5]));
    }
}
