use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

use super::ControlError;

// 同期は各制御の所有者が行い、通番は起動中の一意性だけを保証する。
pub(super) static LAST: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlushTicket(NonZeroU64);

impl FlushTicket {
    fn next(last: &AtomicU64) -> Option<Self> {
        let previous = last.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1)).ok()?;
        NonZeroU64::new(previous + 1).map(Self)
    }
}

pub(super) enum Flush {
    Idle,
    Reserved(FlushTicket),
    // BSP は None。番号の枯渇時も解除待ちを残す。
    Pending { cpu: Option<u32>, epoch: NonZeroU64, ticket: Option<FlushTicket> },
}

impl Flush {
    /// 同じ停止範囲のページは一度の無効化で処理する。
    pub fn reserve(&mut self, last: &AtomicU64) -> Result<(), ControlError> {
        match self {
            Self::Idle => *self = Self::Reserved(FlushTicket::next(last).ok_or(ControlError::Limit)?),
            Self::Reserved(_) => (),
            Self::Pending { .. } => return Err(ControlError::Conflict),
        }
        Ok(())
    }

    pub fn begin(&mut self, cpu: Option<u32>, epoch: NonZeroU64) -> Result<(), ControlError> {
        let Self::Reserved(ticket) = *self else {
            return Err(ControlError::Conflict);
        };
        *self = Self::Pending { cpu, epoch, ticket: Some(ticket) };
        Ok(())
    }

    pub fn pending(&self) -> bool {
        matches!(self, Self::Pending { .. })
    }

    pub fn ticket(&self, owner: Option<u32>, generation: NonZeroU64) -> Option<FlushTicket> {
        match *self {
            Self::Pending { cpu, epoch, ticket } if cpu == owner && epoch == generation => ticket,
            _ => None,
        }
    }

    /// 一部の復元しか確認できなかった場合も、前の入場結果を再利用しない。
    pub fn retry(&mut self, last: &AtomicU64) -> Result<(), ControlError> {
        let Self::Pending { ticket, .. } = self else {
            return Err(ControlError::Conflict);
        };
        *ticket = FlushTicket::next(last);
        ticket.map(|_| ()).ok_or(ControlError::Limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_flush_ticket_is_reserved_before_issue_and_never_reused() {
        let last = AtomicU64::new(u64::MAX - 1);
        let mut accepted = Flush::Idle;
        let mut denied = Flush::Idle;
        let epoch = NonZeroU64::MIN;
        accepted.reserve(&last).unwrap();
        accepted.reserve(&last).unwrap();
        assert!(accepted.ticket(None, epoch).is_none());
        assert_eq!(denied.reserve(&last), Err(ControlError::Limit));
        assert!(!denied.pending());

        accepted.begin(None, epoch).unwrap();
        assert_eq!(accepted.ticket(None, epoch), Some(FlushTicket(NonZeroU64::MAX)));
        assert_eq!(accepted.retry(&last), Err(ControlError::Limit));
        assert!(accepted.pending());
        assert!(accepted.ticket(None, epoch).is_none());
        assert_eq!(accepted.reserve(&last), Err(ControlError::Conflict));
        assert_eq!(last.load(Ordering::Relaxed), u64::MAX);
    }
}
