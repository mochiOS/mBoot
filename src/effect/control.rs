use core::num::NonZeroU64;

use crate::memory::EffectGuestRange;

use super::{
    AuthenticatedRequest, ControlRequest, Deadline, EndpointIdentity, Plan, PlanKey, Reference, TimedBoundary,
};

type Result<T> = core::result::Result<T, ControlError>;

// 固定メモリ構成の停止原因。0 は失効、1 は結果不明、2 は期限到来。
const RESULT_UNAVAILABLE: u64 = 1 << 1;
const EXPIRED_CAUSE: u64 = 1 << 2;
// 時計の信頼喪失と未登録の原因は故障として広く遮断する。
const FAULT_CAUSE: u64 = 1 << 63;

fn cause_bit(encoded: &[u8]) -> u64 {
    match super::cbor::Decoder::new(encoded).uint() {
        Ok(index @ 0..=62) => 1 << index,
        _ => FAULT_CAUSE,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlError {
    Denied,
    Invalid,
    Conflict,
    Limit,
    ClockUnavailable,
    OutsideWindow,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermitState {
    Reserved = 0,
    Issuing = 1,
    HandedOff = 2,
    Unknown = 3,
    Done = 4,
    Cancelled = 5,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopePhase {
    Preparing,
    Ready,
    Blocked,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopPhase {
    Blocked = 0,
    Stopped = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Handoff {
    NotIssued,
    HandedOff,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockSample {
    pub epoch: NonZeroU64,
    pub earliest: u64,
    pub latest: u64,
}

impl ClockSample {
    fn check(self, deadline: Deadline, delay: u64) -> Result<()> {
        if self.earliest > self.latest || self.epoch != deadline.clock_epoch {
            return Err(ControlError::ClockUnavailable);
        }
        let latest_issue = self
            .latest
            .checked_add(delay)
            .ok_or(ControlError::ClockUnavailable)?;
        if self.earliest < deadline.not_before || latest_issue >= deadline.expires_at {
            return Err(ControlError::OutsideWindow);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScopeBinding {
    pub boot_epoch: NonZeroU64,
    pub endpoint: EndpointIdentity,
    pub target: Reference,
    pub control: Reference,
    pub stop_reservation: Reference,
    pub issue_epoch: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrozenCandidate {
    pub expected_generation: NonZeroU64,
    pub reference: Reference,
    pub digest: [u8; 32],
    pub projection: Reference,
    pub projection_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedState {
    pub generation: NonZeroU64,
    pub candidate: Option<FrozenCandidate>,
}

/// Returned only after matching the complete registration to a published row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidatedPlan {
    pub deadline: Option<Deadline>,
    pub mapping: Option<EffectGuestRange>,
}

#[derive(Clone, Copy)]
struct Permit {
    state: PermitState,
    issue_sequence: Option<NonZeroU64>,
    mapping_revoked: bool,
    completed_evidence: Option<[u8; 32]>,
}

impl Permit {
    fn state(self, phase: ScopePhase) -> PermitState {
        if phase == ScopePhase::Blocked
            && self.issue_sequence.is_none()
            && matches!(self.state, PermitState::Reserved | PermitState::Issuing)
        {
            PermitState::Cancelled
        } else {
            self.state
        }
    }
}

struct StoredPlan<const BYTES: usize> {
    key: PlanKey,
    len: usize,
    bytes: [u8; BYTES],
    deadline: Option<Deadline>,
    mapping: Option<EffectGuestRange>,
    registered_at: NonZeroU64,
    permit: Permit,
    previous: Option<(Reference, Permit)>,
}

impl<const BYTES: usize> StoredPlan<BYTES> {
    // Completing the request does not remove a continuing CPU mapping.
    // Only trusted stop evidence clears the issued range.
    fn live_mapping(&self, permit: Permit, stop: Option<StopPhase>) -> Option<EffectGuestRange> {
        permit.issue_sequence?;
        if permit.mapping_revoked || stop == Some(StopPhase::Stopped) {
            return None;
        }
        self.mapping
    }

    // Pin only the first version replaced during a read. The reserved slot
    // cannot be exhausted by an old reader or delay gate closure.
    fn preserve(&mut self, snapshot: Option<&Snapshot>) {
        if let Some(view) = snapshot {
            if self.previous.map(|(reference, _)| reference) != Some(view.reference) {
                self.previous = Some((view.reference, self.permit));
            }
        }
    }
}

struct Snapshot {
    reference: Reference,
    published: PublishedState,
    phase: ScopePhase,
    stop_phase: Option<StopPhase>,
    stop_causes: u64,
    cutoff: Option<NonZeroU64>,
}

pub struct PlanView<'a> {
    pub encoded: &'a [u8],
    pub state: PermitState,
    pub issue_sequence: Option<NonZeroU64>,
    pub live_mapping: Option<EffectGuestRange>,
    pub completed_evidence: Option<[u8; 32]>,
}

pub struct ControlView<'a, const PLANS: usize, const BYTES: usize> {
    snapshot: &'a Snapshot,
    scope: &'a ControlScope<PLANS, BYTES>,
}

impl<const PLANS: usize, const BYTES: usize> ControlView<'_, PLANS, BYTES> {
    pub fn binding(&self) -> ScopeBinding {
        self.scope.binding
    }

    pub fn published(&self) -> PublishedState {
        self.snapshot.published
    }

    pub fn phase(&self) -> ScopePhase {
        self.snapshot.phase
    }

    pub fn stop_phase(&self) -> Option<StopPhase> {
        self.snapshot.stop_phase
    }

    pub fn cutoff_sequence(&self) -> Option<NonZeroU64> {
        self.snapshot.cutoff
    }

    pub fn stop_causes(&self) -> u64 {
        self.snapshot.stop_causes
    }

    pub fn plan(&self, key: PlanKey) -> Option<PlanView<'_>> {
        let stored = self.scope.plans[self.scope.find(key)?].as_ref()?;
        if stored.registered_at > self.snapshot.published.generation {
            return None;
        }
        let permit = match stored.previous {
            Some((reference, previous)) if reference == self.snapshot.reference => previous,
            _ => stored.permit,
        };
        Some(PlanView {
            encoded: &stored.bytes[..stored.len],
            state: permit.state(self.snapshot.phase),
            issue_sequence: permit.issue_sequence,
            live_mapping: stored.live_mapping(permit, self.snapshot.stop_phase),
            completed_evidence: permit.completed_evidence,
        })
    }
}

/// 準備した枠は同じ排他区間で一度だけ引き渡す。世代をまたいで持ち出せない。
#[must_use]
pub(super) struct PreparedIssue<'a, const PLANS: usize, const BYTES: usize> {
    scope: &'a mut ControlScope<PLANS, BYTES>,
    index: usize,
}

impl<const PLANS: usize, const BYTES: usize> Drop for PreparedIssue<'_, PLANS, BYTES> {
    fn drop(&mut self) {
        let permit = &mut self.scope.plans[self.index].as_mut().unwrap().permit;
        if permit.state == PermitState::Issuing && permit.issue_sequence.is_none() {
            permit.state = PermitState::Cancelled;
        }
    }
}

impl<const PLANS: usize, const BYTES: usize> PreparedIssue<'_, PLANS, BYTES> {
    #[cfg(test)]
    pub(super) fn during_preparation(&mut self) -> &mut ControlScope<PLANS, BYTES> {
        self.scope
    }

    pub(super) fn handoff(self, transfer: impl FnOnce(&[u8]) -> Handoff) -> Result<PermitState> {
        let scope = &mut *self.scope;
        if scope.phase != ScopePhase::Ready {
            return Err(ControlError::Denied);
        }
        let plan = scope.plans[self.index].as_mut().unwrap();
        if plan.permit.state != PermitState::Issuing || plan.permit.issue_sequence.is_some() {
            return Err(ControlError::Conflict);
        }

        // 通知が失われても消費と対象を保持する。未発行を確認した場合だけ取り消す。
        let previous_issue = scope.last_issue;
        scope.last_issue = Some(scope.published.generation);
        plan.permit.issue_sequence = scope.last_issue;
        plan.permit.state = PermitState::HandedOff;
        plan.permit.state = match transfer(&plan.bytes[..plan.len]) {
            Handoff::NotIssued => {
                scope.last_issue = previous_issue;
                plan.permit.issue_sequence = None;
                PermitState::Cancelled
            }
            Handoff::HandedOff => PermitState::HandedOff,
            Handoff::Unknown => PermitState::Unknown,
        };
        Ok(plan.permit.state)
    }
}

/// Private state owned by the MBOOT dispatcher. The same exclusive borrow
/// orders gate closure, physical issue and descriptor publication.
pub struct ControlScope<const PLANS: usize, const BYTES: usize> {
    pub(super) binding: ScopeBinding,
    phase: ScopePhase,
    plans: [Option<StoredPlan<BYTES>>; PLANS],
    published: PublishedState,
    permanent_closed: bool,
    stopped: bool,
    stop_causes: u64,
    last_issue: Option<NonZeroU64>,
    last_clock: Option<ClockSample>,
    view_generation: u64,
    view: Option<Snapshot>,
}

impl<const PLANS: usize, const BYTES: usize> ControlScope<PLANS, BYTES> {
    pub const fn new(binding: ScopeBinding, publication_generation: NonZeroU64) -> Self {
        Self {
            binding,
            phase: ScopePhase::Preparing,
            plans: [const { None }; PLANS],
            permanent_closed: false,
            stopped: false,
            stop_causes: 0,
            last_issue: None,
            last_clock: None,
            view_generation: 0,
            view: None,
            published: PublishedState {
                generation: publication_generation,
                candidate: None,
            },
        }
    }

    /// The owner calls this after platform, boot authorization and reservations
    /// have been checked. It is deliberately absent from the guest protocol.
    pub fn activate_initialized(&mut self) -> Result<()> {
        if self.phase != ScopePhase::Preparing {
            return Err(ControlError::Conflict);
        }
        self.phase = ScopePhase::Ready;
        Ok(())
    }

    pub const fn phase(&self) -> ScopePhase {
        self.phase
    }

    pub const fn published(&self) -> PublishedState {
        self.published
    }

    pub fn status(&self, key: PlanKey) -> Option<PermitState> {
        self.permit_status(key).map(|(state, _)| state)
    }

    pub(super) fn permit_status(&self, key: PlanKey) -> Option<(PermitState, bool)> {
        let plan = self.plans[self.find(key)?].as_ref()?;
        Some((
            plan.permit.state(self.phase),
            plan.permit.issue_sequence.is_some(),
        ))
    }

    pub const fn permanent_closed(&self) -> bool {
        self.permanent_closed
    }

    pub fn view(
        &self,
        endpoint: EndpointIdentity,
        reference: Reference,
    ) -> Option<ControlView<'_, PLANS, BYTES>> {
        let snapshot = self.view.as_ref()?;
        if endpoint != self.binding.endpoint || reference != snapshot.reference {
            return None;
        }
        Some(ControlView {
            snapshot,
            scope: self,
        })
    }

    pub(super) fn acquire(&mut self, revision: NonZeroU64) -> Result<Reference> {
        if self.permanent_closed || revision != self.published.generation {
            return Err(ControlError::Conflict);
        }
        if self.view.is_some() {
            return Err(ControlError::Limit);
        }

        self.view_generation = self
            .view_generation
            .checked_add(1)
            .ok_or(ControlError::Limit)?;
        let reference = Reference {
            id: self.binding.endpoint.channel,
            generation: NonZeroU64::new(self.view_generation).unwrap(),
        };
        self.view = Some(Snapshot {
            reference,
            published: self.published,
            phase: self.phase,
            stop_phase: self.stop_phase(),
            stop_causes: self.stop_causes,
            cutoff: self.cutoff_sequence(),
        });
        Ok(reference)
    }

    pub(super) fn release(&mut self, reference: Reference) -> Result<()> {
        if self.view.as_ref().map(|view| view.reference) != Some(reference) {
            return Err(ControlError::Denied);
        }
        self.view = None;
        Ok(())
    }

    pub fn register(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        validate_contract: impl FnOnce(FrozenCandidate, &Plan<'_>) -> Option<ValidatedPlan>,
    ) -> Result<PermitState> {
        self.authenticate(request)?;
        let ControlRequest::Register(plan) = request.request() else {
            return Err(ControlError::Invalid);
        };
        if plan.target != self.binding.target
            || plan.stop_reservation != self.binding.stop_reservation
        {
            return Err(ControlError::Denied);
        }
        let encoded = plan.encoded();
        if let Some(index) = self.find(plan.key) {
            let stored = self.plans[index].as_ref().unwrap();
            if stored.bytes[..stored.len] == *encoded {
                return Ok(stored.permit.state(self.phase));
            }
            return Err(ControlError::Conflict);
        }
        self.check_gate(plan.issue_epoch)?;
        if encoded.len() > BYTES {
            return Err(ControlError::Limit);
        }
        let candidate = self.published.candidate.ok_or(ControlError::Denied)?;
        let slot = self
            .plans
            .iter()
            .position(Option::is_none)
            .ok_or(ControlError::Limit)?;
        let row = validate_contract(candidate, plan).ok_or(ControlError::Denied)?;
        let mut bytes = [0; BYTES];
        bytes[..encoded.len()].copy_from_slice(encoded);
        self.advance()?;
        self.plans[slot] = Some(StoredPlan {
            key: plan.key,
            len: encoded.len(),
            bytes,
            deadline: row.deadline,
            mapping: row.mapping,
            registered_at: self.published.generation,
            previous: None,
            permit: Permit {
                state: PermitState::Reserved,
                issue_sequence: None,
                mapping_revoked: false,
                completed_evidence: None,
            },
        });
        Ok(PermitState::Reserved)
    }

    /// 引き渡すまでは取消可能。結果が不明でも同じ許可では再発行しない。
    pub fn execute(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        sample_clock: impl FnOnce() -> Option<ClockSample>,
        proven_issue_delay: Option<u64>,
        handoff: impl FnOnce(&[u8]) -> Handoff,
    ) -> Result<PermitState> {
        self.execute_with(
            request,
            &mut (),
            |_| boundary(sample_clock, proven_issue_delay),
            |_, bytes| handoff(bytes),
        )
    }

    pub(super) fn execute_with<B>(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        backend: &mut B,
        timing: impl FnOnce(&mut B) -> Option<TimedBoundary>,
        handoff: impl FnOnce(&mut B, &[u8]) -> Handoff,
    ) -> Result<PermitState> {
        let prepared = self.prepare_issue(request, || timing(backend))?;
        prepared.handoff(|bytes| handoff(backend, bytes))
    }

    pub(super) fn prepare_issue(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        timing: impl FnOnce() -> Option<TimedBoundary>,
    ) -> Result<PreparedIssue<'_, PLANS, BYTES>> {
        self.authenticate(request)?;
        let ControlRequest::Execute(execute) = request.request() else {
            return Err(ControlError::Invalid);
        };
        self.check_gate(execute.issue_epoch)?;
        let index = self.find(execute.key).ok_or(ControlError::Denied)?;
        let plan = self.plans[index].as_ref().unwrap();
        if plan.permit.state != PermitState::Reserved {
            return Err(ControlError::Conflict);
        }
        if plan.deadline != execute.deadline {
            return Err(ControlError::Denied);
        }
        if let Some(deadline) = plan.deadline {
            // 探索時間を発行までの遅延に含めないように、照合後に採時する。
            self.check_clock(deadline, timing())?;
        }

        self.advance()?;
        let plan = self.plans[index].as_mut().unwrap();
        plan.preserve(self.view.as_ref());
        plan.permit.state = PermitState::Issuing;
        Ok(PreparedIssue { scope: self, index })
    }

    pub fn close(&mut self, request: &AuthenticatedRequest<'_>) -> Result<()> {
        self.authenticate(request)?;
        let ControlRequest::Close {
            control,
            target,
            issue_epoch,
            cause,
        } = request.request()
        else {
            return Err(ControlError::Invalid);
        };
        if (*control, *target, *issue_epoch)
            != (
                self.binding.control,
                self.binding.target,
                self.binding.issue_epoch,
            )
        {
            return Err(ControlError::Denied);
        }
        self.block_for(cause_bit(cause));
        Ok(())
    }

    /// Only an authenticated host observation adapter may report completion.
    /// There is no corresponding command on the IPM-to-MBOOT endpoint.
    pub fn record_completion(
        &mut self,
        key: PlanKey,
        epoch: NonZeroU64,
        evidence_digest: [u8; 32],
    ) -> Result<()> {
        if epoch != self.binding.issue_epoch {
            return Err(ControlError::Denied);
        }
        let index = self.find(key).ok_or(ControlError::Denied)?;
        let stored = self.plans[index].as_mut().unwrap();
        stored.preserve(self.view.as_ref());
        let plan = &mut stored.permit;
        if let Some(previous) = plan.completed_evidence {
            if plan.state != PermitState::Done {
                return Err(ControlError::Conflict);
            }
            if previous != evidence_digest {
                plan.state = PermitState::Unknown;
                self.phase = ScopePhase::Blocked;
                self.stop_causes |= FAULT_CAUSE;
                let _ = self.advance();
                return Err(ControlError::Conflict);
            }
            return Ok(());
        }
        if plan.issue_sequence.is_none()
            || !matches!(plan.state, PermitState::HandedOff | PermitState::Unknown)
        {
            return Err(ControlError::Conflict);
        }
        plan.completed_evidence = Some(evidence_digest);
        plan.state = PermitState::Done;
        let _ = self.advance();
        Ok(())
    }

    /// The owner measures both pinned allocations and binds them to the
    /// expected revision before entering this commit point.
    pub fn publish(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        measured: FrozenCandidate,
        sample_clock: impl FnOnce() -> Option<ClockSample>,
        proven_publish_delay: Option<u64>,
    ) -> Result<PublishedState> {
        self.publish_with(request, measured, || boundary(sample_clock, proven_publish_delay))
    }

    pub(super) fn publish_with(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        measured: FrozenCandidate,
        timing: impl FnOnce() -> Option<TimedBoundary>,
    ) -> Result<PublishedState> {
        self.authenticate(request)?;
        let ControlRequest::Publish(publish) = request.request() else {
            return Err(ControlError::Invalid);
        };
        self.check_gate(self.binding.issue_epoch)?;
        if publish.expected_generation != self.published.generation {
            return Err(ControlError::Conflict);
        }
        if measured.expected_generation != publish.expected_generation
            || measured.reference != publish.candidate
            || measured.digest != publish.digest
            || measured.projection != publish.projection
            || measured.projection_digest != publish.projection_digest
        {
            return Err(ControlError::Denied);
        }
        if let Some(deadline) = publish.deadline {
            self.check_clock(deadline, timing())?;
        }
        self.advance()?;
        // Without a proof of continuity, cut off all old grants. Slots are
        // allocated in order and never recycled, so no scan is needed here.
        if self.plans.first().is_some_and(Option::is_some) {
            self.phase = ScopePhase::Blocked;
            self.stop_causes |= FAULT_CAUSE;
        }
        self.published.candidate = Some(measured);
        Ok(self.published)
    }

    pub(super) fn authenticate(&self, request: &AuthenticatedRequest<'_>) -> Result<()> {
        if request.endpoint() != self.binding.endpoint {
            return Err(ControlError::Denied);
        }
        Ok(())
    }

    fn find(&self, key: PlanKey) -> Option<usize> {
        self.plans
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|plan| plan.key == key))
    }

    pub(super) fn check_gate(&self, epoch: NonZeroU64) -> Result<()> {
        if self.phase != ScopePhase::Ready || epoch != self.binding.issue_epoch {
            return Err(ControlError::Denied);
        }
        Ok(())
    }

    // A scope never reopens within its epoch. Once blocked the last
    // successful or uncertain handoff is the immutable cutoff.
    pub fn cutoff_sequence(&self) -> Option<NonZeroU64> {
        if self.phase == ScopePhase::Blocked {
            self.last_issue
        } else {
            None
        }
    }

    pub fn residual_mapping(&self, key: PlanKey) -> Option<EffectGuestRange> {
        let cutoff = self.cutoff_sequence()?;
        let stored = self.plans[self.find(key)?].as_ref()?;
        if stored.permit.issue_sequence? > cutoff {
            return None;
        }
        stored.live_mapping(stored.permit, self.stop_phase())
    }

    pub fn stop_phase(&self) -> Option<StopPhase> {
        match self.phase {
            ScopePhase::Blocked if self.stopped => Some(StopPhase::Stopped),
            ScopePhase::Blocked => Some(StopPhase::Blocked),
            _ => None,
        }
    }

    /// ホストが元のページを復元し、変換キャッシュを無効化した後にだけ呼ぶ。
    pub fn record_mapping_revoked(
        &mut self,
        target: Reference,
        epoch: NonZeroU64,
        key: PlanKey,
        range: EffectGuestRange,
    ) -> Result<()> {
        self.check_stop(target, epoch)?;
        let index = self.find(key).ok_or(ControlError::Denied)?;
        let stored = self.plans[index].as_mut().unwrap();
        if stored.mapping != Some(range) || stored.permit.issue_sequence.is_none() {
            return Err(ControlError::Denied);
        }
        if stored.permit.mapping_revoked {
            return Ok(());
        }

        stored.preserve(self.view.as_ref());
        stored.permit.mapping_revoked = true;

        // マッピング以外の発行済み操作には別途ホストの停止確認が必要。
        self.stopped = self.plans.iter().flatten().all(|plan| {
            plan.permit.issue_sequence.is_none() || plan.permit.mapping_revoked
        });
        let _ = self.advance();
        Ok(())
    }

    fn check_stop(&self, target: Reference, epoch: NonZeroU64) -> Result<()> {
        if target != self.binding.target || epoch != self.binding.issue_epoch {
            return Err(ControlError::Denied);
        }
        if self.phase != ScopePhase::Blocked {
            return Err(ControlError::Conflict);
        }
        Ok(())
    }

    /// 一括の停止確認で未解除のマッピングを消してはならない。
    pub fn record_stopped(&mut self, target: Reference, epoch: NonZeroU64) -> Result<()> {
        self.check_stop(target, epoch)?;
        if self.plans.iter().flatten().any(|plan| {
            plan.mapping.is_some() && plan.permit.issue_sequence.is_some() && !plan.permit.mapping_revoked
        }) {
            return Err(ControlError::Conflict);
        }
        if !self.stopped {
            self.stopped = true;
            let _ = self.advance();
        }
        Ok(())
    }

    /// 固定メモリ構成で発行前、または引き渡しと解除の両方を確認した計画に限る。
    /// 旧世代は遮断したまま、IPM が再検査するための次世代の識別子だけを返す。
    pub fn next_mapping_binding(
        &self,
        expected: ScopeBinding,
        revision: NonZeroU64,
    ) -> Result<ScopeBinding> {
        if self.binding != expected
            || self.published.generation != revision
            || self.stop_causes != RESULT_UNAVAILABLE
            || self.stop_phase() != Some(StopPhase::Stopped)
            || self.permanent_closed
        {
            return Err(ControlError::Denied);
        }

        if self.view.is_some() || revision == NonZeroU64::MAX {
            return Err(ControlError::Conflict);
        }

        // 停止だけでは結果不明の操作を確定できない。旧計画と発行番号も残す。
        if self.plans.iter().flatten().any(|plan| {
            plan.permit.issue_sequence.is_some()
                && (plan.mapping.is_none() || !plan.permit.mapping_revoked
                    || plan.permit.state != PermitState::HandedOff)
        }) {
            return Err(ControlError::Conflict);
        }

        let mut next = self.binding;
        next.issue_epoch = next.issue_epoch.checked_add(1).ok_or(ControlError::Limit)?;
        for reference in [&mut next.control, &mut next.stop_reservation] {
            reference.generation = reference.generation.checked_add(1).ok_or(ControlError::Limit)?;
        }
        Ok(next)
    }

    /// 旧世代の停止記録を残したまま、未公開の空の予約を用意する。
    pub(super) fn prepare_mapping_successor(&self, expected: ScopeBinding) -> Result<Self> {
        let revision = self.published.generation;
        let binding = self.next_mapping_binding(expected, revision)?;
        let mut next = Self::new(binding, revision.checked_add(1).ok_or(ControlError::Limit)?);
        next.view_generation = self.view_generation;
        next.last_clock = self.last_clock;
        Ok(next)
    }

    pub const fn current_binding(&self) -> ScopeBinding {
        self.binding
    }

    pub const fn stop_causes(&self) -> u64 {
        self.stop_causes
    }

    pub fn block(&mut self) {
        self.block_for(FAULT_CAUSE);
    }

    // All causes in this scope share the first cutoff and the same live records.
    fn block_for(&mut self, cause: u64) {
        if self.stop_causes & cause != 0 {
            return;
        }
        self.phase = ScopePhase::Blocked;
        self.stop_causes |= cause;
        let _ = self.advance();
    }

    // 同じ停止範囲の公開と発行で、最後の標本を共有する。
    fn check_clock(&mut self, deadline: Deadline, timing: Option<TimedBoundary>) -> Result<()> {
        let Some(timing) = timing else {
            self.block();
            return Err(ControlError::ClockUnavailable);
        };

        let now = timing.sample;
        let discontinuity = self.last_clock.is_some_and(|old| {
            old.epoch != now.epoch || now.earliest < old.earliest || now.latest < old.latest
        });
        if discontinuity {
            self.block();
            return Err(ControlError::ClockUnavailable);
        }

        let result = now.check(deadline, timing.max_delay);
        if result == Err(ControlError::ClockUnavailable) {
            self.block();
            return result;
        }

        self.last_clock = Some(now);
        // 遅延の余裕だけが不足する場合と、期限そのものに達した場合を区別する。
        if now.latest >= deadline.expires_at {
            self.block_for(EXPIRED_CAUSE);
        }
        result
    }

    fn advance(&mut self) -> Result<()> {
        let Some(next) = self.published.generation.checked_add(1) else {
            self.permanent_closed = true;
            self.phase = ScopePhase::Blocked;
            self.stop_causes |= FAULT_CAUSE;
            return Err(ControlError::Limit);
        };
        self.published.generation = next;
        Ok(())
    }
}

fn boundary(
    sample_clock: impl FnOnce() -> Option<ClockSample>,
    proven_delay: Option<u64>,
) -> Option<TimedBoundary> {
    Some(TimedBoundary {
        max_delay: proven_delay?,
        sample: sample_clock()?,
    })
}
