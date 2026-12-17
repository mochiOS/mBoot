use core::num::NonZeroU64;

use super::{
    AuthenticatedRequest, ControlRequest, Deadline, EndpointIdentity, Plan, PlanKey, Reference,
};

type Result<T> = core::result::Result<T, ControlError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlError {
    Denied,
    Invalid,
    Conflict,
    Limit,
    ClockUnavailable,
    OutsideWindow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermitState {
    Reserved,
    Issuing,
    HandedOff,
    Unknown,
    Done,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopePhase {
    Preparing,
    Ready,
    Blocked,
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
    pub endpoint: EndpointIdentity,
    pub target: Reference,
    pub control: Reference,
    pub stop_reservation: Reference,
    pub issue_epoch: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrozenCandidate {
    pub reference: Reference,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedState {
    pub generation: NonZeroU64,
    pub candidate: Option<FrozenCandidate>,
}

struct StoredPlan<const BYTES: usize> {
    key: PlanKey,
    len: usize,
    bytes: [u8; BYTES],
    state: PermitState,
    completed_evidence: Option<[u8; 32]>,
}

/// Private state owned by the MBOOT dispatcher. The same exclusive borrow
/// orders gate closure, physical issue and descriptor publication.
pub struct ControlScope<const PLANS: usize, const BYTES: usize> {
    pub(super) binding: ScopeBinding,
    phase: ScopePhase,
    plans: [Option<StoredPlan<BYTES>>; PLANS],
    published: PublishedState,
}

impl<const PLANS: usize, const BYTES: usize> ControlScope<PLANS, BYTES> {
    pub const fn new(binding: ScopeBinding, publication_generation: NonZeroU64) -> Self {
        Self {
            binding,
            phase: ScopePhase::Preparing,
            plans: [const { None }; PLANS],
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
        self.find(key)
            .map(|index| self.plans[index].as_ref().unwrap().state)
    }

    pub fn register(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        validate_contract: impl FnOnce(&Plan<'_>) -> bool,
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
                return Ok(stored.state);
            }
            return Err(ControlError::Conflict);
        }
        self.check_gate(plan.issue_epoch)?;
        if encoded.len() > BYTES {
            return Err(ControlError::Limit);
        }
        let slot = self
            .plans
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(ControlError::Limit)?;
        if !validate_contract(plan) {
            return Err(ControlError::Denied);
        }
        let mut bytes = [0; BYTES];
        bytes[..encoded.len()].copy_from_slice(encoded);
        *slot = Some(StoredPlan {
            key: plan.key,
            len: encoded.len(),
            bytes,
            state: PermitState::Reserved,
            completed_evidence: None,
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
        let plan = self.plans[index].as_mut().unwrap();
        if plan.state != PermitState::Reserved {
            return Err(ControlError::Conflict);
        }
        check_clock(execute.deadline, sample_clock, proven_issue_delay)?;
        plan.state = PermitState::Issuing;
        plan.state = match handoff(&plan.bytes[..plan.len]) {
            Handoff::NotIssued => PermitState::Cancelled,
            Handoff::HandedOff => PermitState::HandedOff,
            Handoff::Unknown => PermitState::Unknown,
        };
        Ok(plan.state)
    }

    pub fn close(&mut self, request: &AuthenticatedRequest<'_>) -> Result<()> {
        self.authenticate(request)?;
        let ControlRequest::Close {
            control,
            target,
            issue_epoch,
            ..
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
        self.block();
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
        let plan = self.plans[index].as_mut().unwrap();
        if let Some(previous) = plan.completed_evidence {
            if previous != evidence_digest || plan.state != PermitState::Done {
                plan.state = PermitState::Unknown;
                self.block();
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
        Ok(())
    }

    /// The owner supplies the identity and digest already measured from the
    /// frozen, protected candidate allocation.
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
        if measured.reference != publish.candidate || measured.digest != publish.digest {
            return Err(ControlError::Denied);
        }
        let generation = self
            .published
            .generation
            .checked_add(1)
            .ok_or(ControlError::Limit)?;
        if let Some(deadline) = publish.deadline {
            check_clock(deadline, sample_clock, proven_publish_delay)?;
        }
        self.published = PublishedState {
            generation,
            candidate: Some(measured),
        };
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

    fn block(&mut self) {
        self.phase = ScopePhase::Blocked;
        for plan in self.plans.iter_mut().flatten() {
            if plan.state == PermitState::Reserved {
                plan.state = PermitState::Cancelled;
            }
        }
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
