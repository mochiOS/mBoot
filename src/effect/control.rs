use core::num::NonZeroU64;

use crate::memory::EffectGuestRange;

use super::{
    AuthenticatedRequest, ControlRequest, Deadline, EndpointIdentity, Plan, PlanKey, Reference,
};

type Result<T> = core::result::Result<T, ControlError>;

// Reserve the high bit for host faults and causes outside this profile.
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
            .ok_or(ControlError::OutsideWindow)?;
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
    completed_evidence: Option<[u8; 32]>,
}

impl Permit {
    fn state(self, phase: ScopePhase) -> PermitState {
        if self.state == PermitState::Reserved && phase == ScopePhase::Blocked {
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
        if stop == Some(StopPhase::Stopped) {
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
                completed_evidence: None,
            },
        });
        Ok(PermitState::Reserved)
    }

    /// The adapter receives the frozen registration bytes after ISSUING has
    /// been recorded. If unwinding aborts the call, ISSUING is still consumed.
    pub fn execute(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        sample_clock: impl FnOnce() -> Option<ClockSample>,
        proven_issue_delay: Option<u64>,
        handoff: impl FnOnce(&[u8]) -> Handoff,
    ) -> Result<PermitState> {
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
            check_clock(deadline, sample_clock, proven_issue_delay)?;
        }

        self.advance()?;
        let plan = self.plans[index].as_mut().unwrap();
        plan.preserve(self.view.as_ref());
        plan.permit.state = PermitState::Issuing;
        let previous_issue = self.last_issue;
        self.last_issue = Some(self.published.generation);
        plan.permit.issue_sequence = self.last_issue;
        plan.permit.state = match handoff(&plan.bytes[..plan.len]) {
            Handoff::NotIssued => {
                self.last_issue = previous_issue;
                plan.permit.issue_sequence = None;
                PermitState::Cancelled
            }
            Handoff::HandedOff => PermitState::HandedOff,
            Handoff::Unknown => PermitState::Unknown,
        };
        Ok(plan.permit.state)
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
            if previous != evidence_digest || plan.state != PermitState::Done {
                plan.state = PermitState::Unknown;
                self.phase = ScopePhase::Blocked;
                self.stop_causes |= FAULT_CAUSE;
                let _ = self.advance();
                return Err(ControlError::Conflict);
            }
            return Ok(());
        }
        if !matches!(
            plan.state,
            PermitState::Issuing | PermitState::HandedOff | PermitState::Unknown
        ) {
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
            check_clock(deadline, sample_clock, proven_publish_delay)?;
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

    /// Called by the host after all access in this scope has been revoked.
    /// A guest request or a completion notification is not stop evidence.
    pub fn record_stopped(&mut self, target: Reference, epoch: NonZeroU64) -> Result<()> {
        if target != self.binding.target || epoch != self.binding.issue_epoch {
            return Err(ControlError::Denied);
        }
        if self.phase != ScopePhase::Blocked {
            return Err(ControlError::Conflict);
        }
        if !self.stopped {
            self.stopped = true;
            let _ = self.advance();
        }
        Ok(())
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

fn check_clock(
    deadline: Deadline,
    sample_clock: impl FnOnce() -> Option<ClockSample>,
    proven_delay: Option<u64>,
) -> Result<()> {
    let delay = proven_delay.ok_or(ControlError::ClockUnavailable)?;
    let sample = sample_clock().ok_or(ControlError::ClockUnavailable)?;
    sample.check(deadline, delay)
}
