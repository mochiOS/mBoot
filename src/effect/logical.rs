//! IPM の照会・変更スコープの停止記録。記録の受理だけでは再開しない。
use core::num::NonZeroU64;

use sha2::{Digest, Sha256};

use super::cbor::Decoder;
use super::wire::{nonzero, reference};
use super::resume::{verify, StoppedGate};
use super::{
    AuthenticatedRequest, BoundaryClock, ControlError, ControlRequest, Deadline, EndpointIdentity,
    FrozenCandidate, PublishedState, Reference, TimedBoundary, WireError,
};

const QUERY: (u64, u64) = (21, 20);
const EFFECT: (u64, u64) = (22, 24);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogicalStop {
    boot: NonZeroU64,
    revision: u64,
    version: NonZeroU64,
    epoch: u64,
    serial: u64,
    operation: u64,
    targets: NonZeroU64,
    control_generation: NonZeroU64,
    query: ScopeStop,
    effect: ScopeStop,
    digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ScopeStop {
    ack: u64,
    cutoff: u64,
    causes: u64,
}

impl ScopeStop {
    const EXPLICIT: u64 = 1;
    const CLOCK_CLOSED: u64 = 2;
    const SEQUENCE_EXHAUSTED: u64 = 4;

    fn read(data: &mut Decoder<'_>, (gate, control): (u64, u64)) -> Result<(NonZeroU64, Self), WireError> {
        data.fixed_array(7)?;
        if data.uint()? != gate || data.uint()? != 1 || data.uint()? != control {
            return Err(WireError::Malformed);
        }

        let generation = nonzero(data.uint()?)?;
        let stop = Self { ack: data.uint()?, cutoff: data.uint()?, causes: data.uint()? };
        let known = Self::EXPLICIT | Self::CLOCK_CLOSED | Self::SEQUENCE_EXHAUSTED;
        if stop.causes & Self::EXPLICIT == 0 || stop.causes & !known != 0
            || (stop.cutoff == u64::MAX) != (stop.causes & Self::SEQUENCE_EXHAUSTED != 0)
        {
            return Err(WireError::Malformed);
        }
        Ok((generation, stop))
    }

    // ACK は要求の回収位置。発行の境界とは独立し、新世代でも巻き戻さない。
    fn follows(self, old: Self, same_generation: bool) -> bool {
        self.ack >= old.ack && (!same_generation ||
            (self.cutoff == old.cutoff && self.causes & old.causes == old.causes))
    }
}

fn gate(data: &mut Decoder<'_>, id: u64, epoch: NonZeroU64, class: u64) -> Result<(), WireError> {
    data.fixed_array(3)?;
    let key = reference(data)?;
    if key.id.get() != id || key.generation != NonZeroU64::MIN
        || data.uint()? != epoch.get() || data.uint()? != class
    {
        return Err(WireError::Malformed);
    }
    Ok(())
}

/// IPM が保持する証票と二つの操作ゲートの射影を一つの予約枠に固定する。
struct LogicalSeal {
    stop: LogicalStop,
    global_epoch: NonZeroU64,
    candidate: FrozenCandidate,
    deadline: Option<Deadline>,
    bytes: [u8; Self::CAPACITY],
    split: usize,
    end: usize,
}

impl LogicalSeal {
    pub const CAPACITY: usize = 256 + 2048;

    pub fn contents(&self) -> (&[u8], &[u8]) {
        (&self.bytes[self.split..self.end], &self.bytes[..self.split])
    }

    pub fn matches(&self, stop: &LogicalStop, global_epoch: NonZeroU64) -> bool {
        self.stop == *stop && self.global_epoch == global_epoch
    }
}

// 証票の意味は IPM が検証する。mBoot は件数、参照順、依存先の範囲と符号化を確認する。
fn facts(data: &mut Decoder<'_>) -> Result<(), WireError> {
    let count = data.array()?;
    if count > 16 {
        return Err(WireError::Malformed);
    }
    let mut previous = 0;
    for index in 0..count {
        data.fixed_array(7)?;
        let id = reference(data)?.id.get();
        if id <= previous || data.uint()? == 0 {
            return Err(WireError::Malformed);
        }
        previous = id;
        data.uint()?;
        data.fixed_array(3)?;
        for _ in 0..3 {
            if !data.null() {
                reference(data)?;
            }
        }
        let flags = data.uint()?;
        let dependencies = data.uint()?;
        let cost = data.uint()?;
        if flags > 3 || dependencies >> count != 0 || dependencies & (1 << index) == 0
            || cost == 0 || cost > u64::from(u32::MAX)
        {
            return Err(WireError::Malformed);
        }
    }
    Ok(())
}

impl LogicalStop {
    fn read(boot: NonZeroU64, bytes: &[u8]) -> Result<Self, WireError> {
        let mut data = Decoder::new(bytes);
        data.fixed_array(10)?;
        if data.text()? != "ipm.stop.v4" || data.uint()? != boot.get() {
            return Err(WireError::Malformed);
        }

        let revision = data.uint()?;
        let version = nonzero(data.uint()?)?;
        let epoch = data.uint()?;
        let serial = data.uint()?;
        let operation = data.uint()?;
        let targets = nonzero(data.uint()?)?;
        if revision == 0 || revision >= u64::from(u32::MAX) || operation >= 64 || (epoch == 0) != (serial == 0) {
            return Err(WireError::Malformed);
        }

        let (control_generation, query) = ScopeStop::read(&mut data, QUERY)?;
        let (other, effect) = ScopeStop::read(&mut data, EFFECT)?;
        if control_generation != other {
            return Err(WireError::Malformed);
        }
        data.finish()?;
        Ok(Self {
            boot, revision, version, epoch, serial, operation, targets, control_generation, query, effect,
            digest: Sha256::digest(bytes).into(),
        })
    }

    fn preserves_scopes(&self, old: &Self) -> bool {
        let same_generation = self.control_generation == old.control_generation;
        self.query.follows(old.query, same_generation) && self.effect.follows(old.effect, same_generation)
    }

    fn follows(&self, old: &Self) -> bool {
        if self.boot != old.boot || self.operation != old.operation || self.targets != old.targets
            || self.revision < old.revision || !self.preserves_scopes(old)
            || self.control_generation != old.control_generation
            || (old.epoch != 0 && self.epoch != old.epoch)
        {
            return false;
        }

        // ACK と再遮断では修復版は進まない。修復ごとに版と申請番号がともに進む。
        if self.version == old.version {
            return self.serial == old.serial;
        }
        self.version > old.version && self.serial > old.serial
            && self.version.get() - old.version.get() <= self.serial - old.serial
    }

    /// 修復後の停止記録と照合する。結果を保存せず、ゲートも開かない。
    pub fn verify_resume(&self, global_epoch: NonZeroU64, bytes: &[u8]) -> Result<(), WireError> {
        if self.serial == 0 || self.version.get() == u64::MAX {
            return Err(WireError::Malformed);
        }
        let epoch = nonzero(self.epoch)?;
        let successor = epoch.checked_add(1).ok_or(WireError::Malformed)?;
        // 全体の世代は維持し、照会・変更だけを同時に進める。新しい許可は別の発行を要する。
        let mut data = Decoder::new(bytes);
        data.fixed_array(3)?;
        data.fixed_array(3)?;
        gate(&mut data, 11, global_epoch, 0)?;
        gate(&mut data, QUERY.0, successor, 6)?;
        gate(&mut data, EFFECT.0, successor, 6)?;
        data.fixed_array(0)?;

        let reference = |id| Reference {
            id: NonZeroU64::new(id).expect("登録済みの識別子"),
            generation: NonZeroU64::MIN,
        };
        let expected = [QUERY, EFFECT].into_iter().map(|(gate, control)| StoppedGate {
            gate: reference(gate),
            control: Reference { generation: self.control_generation, ..reference(control) },
            epoch,
            successor,
            digest: &self.digest,
        });
        verify(data, expected)
    }

    /// 固定後に入力ページを再利用しても、確定する内容は変わらない。
    fn seal(&self, global_epoch: NonZeroU64, projection: &[u8], state: &[u8]) -> Result<LogicalSeal, WireError> {
        if projection.len() > 256 || state.len() > 2048 {
            return Err(WireError::Malformed);
        }
        self.verify_resume(global_epoch, projection)?;
        let next = nonzero(self.epoch)?.checked_add(1).ok_or(WireError::Malformed)?;
        let mut data = Decoder::new(state);
        data.fixed_array(9)?;
        if data.text()? != "ipm.resume.v2" || data.uint()? != self.boot.get()
            || data.bytes()? != self.digest || data.uint()? != self.version.get() + 1
            || data.uint()? != next.get()
        {
            return Err(WireError::Malformed);
        }
        data.uint()?; // 発行済みの識別子
        data.uint()?; // 退役済みの識別子
        let deadline = Deadline::read_optional(&mut data)?;
        facts(&mut data)?;
        data.finish()?;

        let slot = |id| Reference { id, generation: next };
        let candidate = FrozenCandidate {
            expected_generation: self.version,
            reference: slot(NonZeroU64::new(25).unwrap()),
            digest: Sha256::digest(state).into(),
            projection: slot(NonZeroU64::new(26).unwrap()),
            projection_digest: Sha256::digest(projection).into(),
        };
        let split = projection.len();
        let end = split + state.len();
        let mut bytes = [0; LogicalSeal::CAPACITY];
        bytes[..split].copy_from_slice(projection);
        bytes[split..end].copy_from_slice(state);
        Ok(LogicalSeal { stop: *self, global_epoch, candidate, deadline, bytes, split, end })
    }

    fn accepted_after(&self, old: Option<&Self>) -> bool {
        old.map_or(self.serial == 0 && self.control_generation == NonZeroU64::MIN, |previous| self.follows(previous))
    }

    /// 旧記録を残したまま全項目を確認する。最初の停止は修復前に記録する。
    pub fn record(slot: &mut Option<Self>, boot: NonZeroU64, bytes: &[u8]) -> Result<[u8; 32], WireError> {
        let next = Self::read(boot, bytes)?;
        if !next.accepted_after(slot.as_ref()) {
            return Err(WireError::ReplayedSequence);
        }
        let digest = next.digest;
        *slot = Some(next);
        Ok(digest)
    }
}

/// 操作ゲート二つの固定領域。停止中の候補は公開済みの状態から参照できない。
pub struct LogicalSlot {
    boot: NonZeroU64,
    endpoint: EndpointIdentity,
    stop: Option<LogicalStop>,
    sealed: Option<LogicalSeal>,
    published: Option<PublishedState>,
    retired: Option<PublishedState>,
    stop_causes: u64,
    clock: BoundaryClock,
}

impl LogicalSlot {
    pub const fn new(boot: NonZeroU64, endpoint: EndpointIdentity) -> Self {
        Self {
            boot, endpoint, stop: None, sealed: None, published: None, retired: None,
            stop_causes: 0, clock: BoundaryClock::Initial,
        }
    }

    pub fn record(&mut self, bytes: &[u8]) -> Result<[u8; 32], WireError> {
        let next = LogicalStop::read(self.boot, bytes)?;
        if let (Some(published), Some(old)) = (self.published, self.stop) {
            // 再開後は次の停止だけを受け付け、旧発行の回収位置を引き継ぐ。
            let issued = published.candidate.ok_or(WireError::Malformed)?.reference.generation;
            let retired_without_issue = next.control_generation == old.control_generation
                && next.version == published.generation && next.query.ack == old.query.ack
                && next.effect.ack == old.effect.ack;
            if (!retired_without_issue && next.control_generation != issued)
                || next.serial != 0 || next.version < published.generation || next.revision <= old.revision
                || next.operation != old.operation || next.targets != old.targets
                || !next.preserves_scopes(&old)
            {
                return Err(WireError::ReplayedSequence);
            }
        } else if !next.accepted_after(self.stop.as_ref()) {
            return Err(WireError::ReplayedSequence);
        }
        let last = self.published.or(self.retired);
        let issued = last.and_then(|state| state.candidate);
        if next.epoch != 0 && issued.is_some_and(|old| old.reference.generation.get() != next.epoch) {
            return Err(WireError::ReplayedSequence);
        }

        let digest = next.digest;
        self.stop = Some(next);
        self.retired = last;
        self.published = None;
        self.sealed = None;
        Ok(digest)
    }

    pub fn check(&self, epoch: NonZeroU64, projection: &[u8]) -> bool {
        self.published.is_none() && self.stop.as_ref().is_some_and(|stop| {
            stop.verify_resume(epoch, projection).is_ok()
        })
    }

    pub fn seal(&mut self, epoch: NonZeroU64, projection: &[u8], state: &[u8]) -> Option<FrozenCandidate> {
        if self.published.is_some() {
            return None;
        }
        self.sealed = None;
        let seal = self.stop.as_ref()?.seal(epoch, projection, state).ok()?;
        let candidate = seal.candidate;
        self.sealed = Some(seal);
        Some(candidate)
    }

    /// 登録済みの再開要求専用。最終認可と時刻の確認後、両ゲートを同じ記述子で公開する。
    pub fn publish(
        &mut self,
        request: AuthenticatedRequest<'_>,
        global_epoch: NonZeroU64,
        authorize: impl FnOnce(FrozenCandidate) -> Result<Option<Deadline>, ControlError>,
        timing: impl FnOnce() -> Option<TimedBoundary>,
    ) -> Result<PublishedState, ControlError> {
        if self.published.is_some() || request.endpoint() != self.endpoint {
            return Err(ControlError::Denied);
        }
        let ControlRequest::Publish(publish) = request.request() else {
            return Err(ControlError::Invalid);
        };
        let stop = self.stop.as_ref().ok_or(ControlError::Denied)?;
        let seal = self.sealed.as_ref().ok_or(ControlError::Denied)?;
        if !seal.matches(stop, global_epoch) || !seal.candidate.matches(publish) {
            return Err(ControlError::Conflict);
        }
        let next = PublishedState {
            generation: stop.version.checked_add(1).ok_or(ControlError::Limit)?,
            candidate: Some(seal.candidate),
        };

        let deadline = authorize(seal.candidate)?;
        if publish.deadline != deadline || deadline != seal.deadline {
            return Err(ControlError::Denied);
        }
        if let Some(limit) = deadline {
            self.clock.check(limit, timing())?;
        }
        self.retired = None;
        self.stop_causes = 0;
        self.published = Some(next);
        Ok(next)
    }

    /// 専用の公開端点で認証された IPM が再開を承認する。期限は固定済みの原本から取る。
    pub fn publish_from_ipm(
        &mut self,
        request: AuthenticatedRequest<'_>,
        global_epoch: NonZeroU64,
        timing: impl FnOnce() -> Option<TimedBoundary>,
    ) -> super::ControlReply {
        let deadline = self.sealed.as_ref().map(|seal| seal.deadline);
        self.publish_reply(request, global_epoch, |_| deadline.ok_or(ControlError::Denied), timing)
    }

    /// 公開結果は状態照会と同じ記述子で返す。要求の通番は認証済みフレームから取得する。
    pub fn publish_reply(
        &mut self,
        request: AuthenticatedRequest<'_>,
        global_epoch: NonZeroU64,
        authorize: impl FnOnce(FrozenCandidate) -> Result<Option<Deadline>, ControlError>,
        timing: impl FnOnce() -> Option<TimedBoundary>,
    ) -> super::ControlReply {
        let sequence = request.sequence();
        let result = self.publish(request, global_epoch, authorize, timing);
        super::ControlReply::logical_publication(sequence, result)
    }

    /// 公開の応答が未着でも、同じ射影に属する照会と変更をまとめて停止する。
    pub fn close_reply(&mut self, request: AuthenticatedRequest<'_>) -> super::ControlReply {
        super::ControlReply::logical_close(request.sequence(), self.close(&request))
    }

    fn close(&mut self, request: &AuthenticatedRequest<'_>) -> Result<(), ControlError> {
        let ControlRequest::Close { control, target, issue_epoch, cause } = request.request() else {
            return Err(ControlError::Invalid);
        };
        let pair = (target.id.get(), control.id.get());
        let current = self.published.and_then(|state| state.candidate).ok_or(ControlError::Denied)?;
        if request.endpoint() != self.endpoint || ![QUERY, EFFECT].contains(&pair)
            || Some(control.generation) != self.stop.map(|stop| stop.control_generation) || target.generation != NonZeroU64::MIN
            || current.reference.generation != *issue_epoch
        {
            return Err(ControlError::Denied);
        }
        self.stop_causes |= super::control::cause_bit(cause);
        Ok(())
    }

    /// 再遮断後も直近の公開結果を返す。旧世代の利用を許可する情報は返さない。
    pub fn status(&self, request: AuthenticatedRequest<'_>, global_epoch: Option<NonZeroU64>)
        -> Result<super::ControlReply, ControlError>
    {
        if request.endpoint() != self.endpoint {
            return Err(ControlError::Denied);
        }
        // 照会経路に公開要求が届いても、候補やゲートには触れない。
        if matches!(request.request(), ControlRequest::Publish(_)) {
            return Ok(super::ControlReply::logical_publication(request.sequence(), Err(ControlError::Denied)));
        }
        if !matches!(request.request(), ControlRequest::StateStatus) {
            return Err(ControlError::Denied);
        }
        let stop = self.stop.as_ref().ok_or(ControlError::Denied)?;
        let last = self.published.or(self.retired).unwrap_or(PublishedState {
            generation: stop.version,
            candidate: None,
        });
        let closed = global_epoch.and_then(|epoch| self.published(epoch)).is_none();
        Ok(super::ControlReply::logical_state(request.sequence(), self.boot, last, closed))
    }

    /// 公開後の再照合では停止記録や固定領域を変更しない。
    pub fn verify_published(&self, global_epoch: NonZeroU64, projection: &[u8], state: &[u8])
        -> Option<FrozenCandidate>
    {
        let (published, saved_state, saved_projection) = self.published(global_epoch)?;
        if state != saved_state || projection != saved_projection {
            return None;
        }
        published.candidate
    }

    pub fn published(&self, global_epoch: NonZeroU64) -> Option<(PublishedState, &[u8], &[u8])> {
        if self.stop_causes != 0 {
            return None;
        }
        let published = self.published?;
        let seal = self.sealed.as_ref()?;
        if !seal.matches(self.stop.as_ref()?, global_epoch) {
            return None;
        }
        let (state, projection) = seal.contents();
        Some((published, state, projection))
    }
}
