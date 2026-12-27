//! 専用 VM の割当期間。署名の上限と、再検査の応答期限を別々に保持する。

const INTERVAL_MS: u64 = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    ClockRollback,
    SignedLimit,
    ReviewTimeout(Option<u64>),
    InspectionFailed,
    Denied,
}

// 期限から検出、全機器の DMA 遮断、共有の失効までの各区間。単位は TSC tick。
#[derive(Debug, PartialEq, Eq)]
pub struct Cutoff {
    pub ticks_per_ms: u64,
    pub detection: u64,
    pub dma: u64,
    pub shared: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DeniedCutoff {
    pub ticks_per_ms: u64,
    pub dma: u64,
    pub shared: u64,
}

pub struct Lease {
    boot_epoch: u64,
    start: u64,
    last: u64,
    ticks_per_ms: u64,
    limit: u64,
    check_at: u64,
    until: u64,
    serial: u64,
    review_started: Option<u64>,
    failure: Option<Failure>,
}

impl Lease {
    pub fn new(boot_epoch: u64, start: u64, ticks_per_ms: u64, lifetime_ms: u32) -> Option<Self> {
        if boot_epoch == 0 || ticks_per_ms == 0 || lifetime_ms == 0 {
            return None;
        }
        let limit = start.checked_add(ticks_per_ms.checked_mul(u64::from(lifetime_ms))?)?;
        let mut lease = Self {
            boot_epoch, start, last: start, ticks_per_ms, limit, check_at: 0, until: 0, serial: 0, review_started: None, failure: None,
        };
        lease.extend(start);
        Some(lease)
    }

    fn extend(&mut self, now: u64) {
        let interval = self.ticks_per_ms.saturating_mul(INTERVAL_MS);
        self.check_at = now.saturating_add(interval).min(self.limit);
        // IPM に伝えた経過ミリ秒を基準に、端数で応答期限が延びないようにする。
        let sample = now - (now - self.start) % self.ticks_per_ms;
        self.until = sample.saturating_add(interval.saturating_mul(2)).min(self.limit);
    }

    pub fn expired(&self, now: u64) -> bool {
        self.failure.is_some() || now < self.last || now >= self.until
    }

    // 最初の停止理由を固定する。解除中の時刻や遅れて届いた応答では変更しない。
    pub fn observe(&mut self, now: u64) -> bool {
        if self.failure.is_some() {
            return false;
        }
        if now < self.last {
            self.failure = Some(Failure::ClockRollback);
        } else if now >= self.until {
            self.failure = Some(if self.until == self.limit {
                Failure::SignedLimit
            } else {
                Failure::ReviewTimeout(self.pending_serial())
            });
        }
        self.last = now;
        self.failure.is_none()
    }

    /// 取得・有効化時の不一致も次の定期検査を待たずに遮断する。
    pub fn reject_device(&mut self, now: u64) {
        if self.observe(now) {
            self.review_started = None;
            self.failure = Some(Failure::InspectionFailed);
        }
    }

    pub fn failure(&self) -> Option<Failure> {
        self.failure
    }

    pub fn cutoff(&self, detached: u64, revoked: u64) -> Option<Cutoff> {
        if !matches!(self.failure, Some(Failure::SignedLimit | Failure::ReviewTimeout(_))) {
            return None;
        }
        Some(Cutoff {
            ticks_per_ms: self.ticks_per_ms,
            detection: self.last.checked_sub(self.until)?,
            dma: detached.checked_sub(self.last)?,
            shared: revoked.checked_sub(detached)?,
        })
    }

    /// 期限内の拒否では、判定を受け取った時刻からの遮断時間だけを記録する。
    pub fn denied_cutoff(&self, detached: u64, revoked: u64) -> Option<DeniedCutoff> {
        if self.failure != Some(Failure::Denied) {
            return None;
        }
        Some(DeniedCutoff {
            ticks_per_ms: self.ticks_per_ms,
            dma: detached.checked_sub(self.last)?,
            shared: revoked.checked_sub(detached)?,
        })
    }

    pub fn boot_epoch(&self) -> u64 {
        self.boot_epoch
    }

    pub fn awaiting(&self, epoch: u64, serial: u64) -> bool {
        epoch == self.boot_epoch && self.pending_serial() == Some(serial)
    }

    pub fn checking(&self) -> bool {
        self.review_started.is_some()
    }

    pub fn pending_serial(&self) -> Option<u64> {
        self.checking().then_some(self.serial)
    }

    /// 検査を依頼した後は、応答の到着を待てる上限で起こす。
    pub fn wake_at(&self) -> u64 {
        if self.checking() { self.until } else { self.check_at.min(self.until) }
    }

    pub fn due(&self, now: u64) -> bool {
        !self.checking() && self.check_at < self.limit && now >= self.check_at && !self.expired(now)
    }

    pub fn begin(&mut self, now: u64) -> Option<(u64, u64)> {
        if !self.observe(now) || !self.due(now) {
            return None;
        }
        self.serial = self.serial.checked_add(1)?;
        self.review_started = Some(now);
        Some((self.serial, (now - self.start) / self.ticks_per_ms))
    }

    pub fn decide(&mut self, now: u64, epoch: u64, serial: u64, approved: bool) -> bool {
        if !self.observe(now) {
            return false;
        }
        let accepted = approved && self.awaiting(epoch, serial);
        if let Some(sample) = self.review_started.take().filter(|_| accepted) {
            self.extend(sample);
            return true;
        }

        self.failure = Some(Failure::Denied);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH: u64 = 43;

    #[test]
    fn idle_wakeup_tracks_review_timeout_and_signed_limit() {
        let mut lease = Lease::new(EPOCH, 9, 2, 12_000).unwrap();
        assert_eq!(lease.wake_at(), 10_009);
        assert_eq!(lease.begin(10_009), Some((1, 5000)));
        assert_eq!(lease.wake_at(), 20_009);
        assert!(lease.decide(11_000, EPOCH, 1, true));
        assert_eq!(lease.wake_at(), 20_009);
        assert_eq!(lease.begin(20_009), Some((2, 10_000)));
        assert_eq!(lease.wake_at(), 24_009);
        assert!(lease.decide(21_000, EPOCH, 2, true));
        assert_eq!(lease.wake_at(), 24_009);

        let short = Lease::new(EPOCH, 7, 3, 1).unwrap();
        assert_eq!(short.wake_at(), 10);
    }

    #[test]
    fn approval_cannot_extend_the_signed_limit() {
        let mut lease = Lease::new(EPOCH, 9, 2, 12_000).unwrap();
        assert!(!lease.due(10_008));
        assert_eq!(lease.begin(10_009), Some((1, 5000)));
        assert!(!lease.due(10_010));
        assert!(lease.decide(10_011, EPOCH, 1, true));
        assert_eq!(lease.begin(20_011), Some((2, 10_001)));
        assert!(lease.decide(20_012, EPOCH, 2, true));
        assert!(lease.observe(24_008));
        assert!(!lease.expired(24_008));
        assert!(!lease.observe(24_009));
        assert_eq!(lease.failure(), Some(Failure::SignedLimit));
        assert!(!lease.due(24_009));
    }

    #[test]
    fn review_latency_does_not_extend_the_inspection_window() {
        let mut lease = Lease::new(EPOCH, 3, 10, 60_000).unwrap();
        assert_eq!(lease.begin(50_012), Some((1, 5000)));
        assert_eq!(lease.pending_serial(), Some(1));
        assert!(lease.observe(80_000));
        assert!(lease.decide(99_999, EPOCH, 1, true));
        assert_eq!(lease.pending_serial(), None);
        assert!(!lease.due(100_011));
        assert!(lease.due(100_012));
        assert!(!lease.expired(150_002));
        assert!(lease.expired(150_003));
        assert!(lease.begin(150_003).is_none());
    }

    #[test]
    fn missing_late_replayed_and_denied_responses_close_access() {
        for (now, serial, approved) in [(10_000, 1, true), (5001, 0, true), (5001, 1, false)] {
            let mut lease = Lease::new(EPOCH, 0, 1, 60_000).unwrap();
            assert_eq!(lease.begin(5000), Some((1, 5000)));
            assert!(lease.expired(10_000));
            assert_eq!(lease.failure(), None);
            assert!(!lease.decide(now, EPOCH, serial, approved));
            assert!(lease.expired(now));
            assert!(lease.begin(15_000).is_none());
        }
    }

    #[test]
    fn late_decision_preserves_the_first_expired_boundary() {
        for (ms, cause) in [
            (9_000, Failure::SignedLimit),
            (12_000, Failure::ReviewTimeout(Some(1))),
        ] {
            let mut lease = Lease::new(EPOCH, 0, 1, ms).unwrap();
            assert_eq!(lease.begin(5000), Some((1, 5000)));
            assert!(!lease.decide(13_000, EPOCH, 1, true));
            assert!(!lease.observe(14_000));
            assert!(!lease.decide(15_000, EPOCH, 1, false));
            assert_eq!(lease.failure(), Some(cause));
        }
    }

    #[test]
    fn unavailable_monitor_and_rejected_review_are_distinct() {
        let mut busy = Lease::new(EPOCH, 0, 1, 30_000).unwrap();
        assert!(!busy.observe(10_000));
        assert_eq!(busy.failure(), Some(Failure::ReviewTimeout(None)));

        let mut denied = Lease::new(EPOCH, 0, 1, 30_000).unwrap();
        assert_eq!(denied.begin(5000), Some((1, 5000)));
        assert!(!denied.decide(5001, EPOCH, 1, false));
        assert!(!denied.observe(30_000));
        assert_eq!(denied.failure(), Some(Failure::Denied));
    }

    #[test]
    fn a_clock_rollback_never_reopens_access() {
        let mut lease = Lease::new(EPOCH, 0, 1, 60_000).unwrap();
        assert_eq!(lease.begin(8000), Some((1, 8000)));
        assert!(!lease.decide(6000, EPOCH, 1, true));
        assert!(!lease.observe(9000));
        assert_eq!(lease.failure(), Some(Failure::ClockRollback));

        let mut lease = Lease::new(EPOCH, 0, 1, 60_000).unwrap();
        assert!(lease.observe(100));
        assert!(!lease.observe(99));
        assert!(!lease.observe(101));
    }

    #[test]
    fn cutoff_uses_the_first_observation_and_the_actual_deadline() {
        for ms in [8_000, 60_000] {
            let mut lease = Lease::new(EPOCH, 100, 3, ms).unwrap();
            let deadline = 100 + 3 * u64::from(ms.min(10_000));
            assert_eq!(lease.begin(15_100), Some((1, 5000)));
            assert_eq!(lease.cutoff(deadline, deadline), None);
            assert!(!lease.observe(deadline + 7));
            assert!(!lease.observe(deadline + 9));
            assert_eq!(lease.cutoff(deadline + 6, deadline + 13), None);
            assert_eq!(lease.cutoff(deadline + 11, deadline + 10), None);
            assert_eq!(lease.cutoff(deadline + 11, deadline + 13), Some(Cutoff {
                ticks_per_ms: 3, detection: 7, dma: 4, shared: 2,
            }));
        }
    }

    #[test]
    fn device_change_closes_access_without_waiting_for_review() {
        let mut lease = Lease::new(EPOCH, 0, 1, 60_000).unwrap();
        lease.reject_device(1);
        assert!(lease.expired(1));
        assert_eq!(lease.begin(5000), None);
        assert_eq!(lease.failure(), Some(Failure::InspectionFailed));

        let mut pending = Lease::new(EPOCH, 0, 1, 60_000).unwrap();
        let (serial, _) = pending.begin(5000).unwrap();
        pending.reject_device(5001);
        assert_eq!(pending.pending_serial(), None);
        assert!(!pending.decide(5002, EPOCH, serial, true));
        assert_eq!(pending.failure(), Some(Failure::InspectionFailed));

        let mut expired = Lease::new(EPOCH, 0, 1, 12_000).unwrap();
        expired.reject_device(10_000);
        assert_eq!(expired.failure(), Some(Failure::ReviewTimeout(None)));
    }

    #[test]
    fn a_rejected_lease_has_no_expiry_sample() {
        let mut lease = Lease::new(EPOCH, 0, 1, 60_000).unwrap();
        assert_eq!(lease.begin(5000), Some((1, 5000)));
        assert!(!lease.decide(5001, EPOCH, 1, false));
        assert_eq!(lease.cutoff(10_001, 10_002), None);
        assert!(!lease.observe(60_000));
        assert_eq!(lease.denied_cutoff(5000, 5010), None);
        assert_eq!(lease.denied_cutoff(5008, 5007), None);
        assert_eq!(lease.denied_cutoff(5008, 5011), Some(DeniedCutoff {
            ticks_per_ms: 1, dma: 7, shared: 3,
        }));
        let mut expired = Lease::new(EPOCH, 0, 1, 5000).unwrap();
        assert!(!expired.observe(5001));
        assert_eq!(expired.denied_cutoff(5008, 5011), None);
    }

    #[test]
    fn previous_boot_cannot_renew_the_same_review() {
        assert!(Lease::new(0, 0, 1, 60_000).is_none());
        for old in [0, EPOCH - 1, EPOCH + (1 << 32)] {
            let mut lease = Lease::new(EPOCH, 0, 1, 60_000).unwrap();
            let (serial, _) = lease.begin(5_000).unwrap();
            assert!(lease.awaiting(EPOCH, serial));
            assert!(!lease.awaiting(old, serial));
            assert!(!lease.decide(5_001, old, serial, true));
            assert_eq!(lease.failure(), Some(Failure::Denied));
            assert!(!lease.decide(5_002, EPOCH, serial, true));
            assert!(lease.expired(5_002));
        }
    }

    #[test]
    fn unrepresentable_deadlines_fail_closed() {
        assert!(Lease::new(EPOCH, 0, 0, 1).is_none());
        assert!(Lease::new(EPOCH, 0, 1, 0).is_none());
        assert!(Lease::new(EPOCH, u64::MAX, 1, 1).is_none());
        assert!(Lease::new(EPOCH, 0, u64::MAX, 2).is_none());
    }
}
