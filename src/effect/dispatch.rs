use core::num::NonZeroU64;

use crate::memory::EffectGuestRange;

use super::{
    wire::HEADER_LEN, AuthenticatedRequest, ClockSample, ControlError, ControlRequest,
    ControlScope, FrozenCandidate, Handoff, PermitState, Plan, PlanKey, PublishedState, Reference,
    ScopeBinding, ScopePhase, StopPhase, ValidatedPlan,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimedBoundary {
    pub sample: ClockSample,
    /// Maximum ticks between this sample and the protected boundary.
    pub max_delay: u64,
}

/// Implemented by the trusted dispatcher owner. All callbacks run in the
/// protected scope; they must not wait for guests, device completion or I/O.
/// Handoff may issue only the frozen plan, and uncertainty consumes it.
pub trait ControlBackend {
    fn validate_contract(
        &mut self,
        candidate: FrozenCandidate,
        plan: &Plan<'_>,
    ) -> Option<ValidatedPlan>;
    fn issue_timing(&mut self) -> Option<TimedBoundary>;
    fn handoff(&mut self, frozen_plan: &[u8]) -> Handoff;

    /// 発行と停止で同じ範囲を使う。登録後の候補から範囲を引き直さない。
    fn handoff_mapping(&mut self, frozen_plan: &[u8], _range: EffectGuestRange) -> Handoff {
        self.handoff(frozen_plan)
    }

    fn frozen_candidate(&mut self, reference: Reference) -> Option<FrozenCandidate>;
    /// 旧行をすべて検証し、変更せず一件だけ追記した場合に限り旧候補を返す。
    fn preserved_candidate(&self) -> Option<FrozenCandidate> {
        None
    }

    fn publication_timing(&mut self) -> Option<TimedBoundary>;
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyStatus {
    Ok = 0,
    Denied = 1,
    Invalid = 2,
    Conflict = 3,
    Limit = 4,
    Unknown = 5,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyValue {
    None,
    Permit(PermitState),
    Published(NonZeroU64, FrozenCandidate),
    State(NonZeroU64, PublishedState, bool, bool),
    Control(ScopeBinding, StopPhase),
    Operation(PlanKey, NonZeroU64, PermitState, bool, Option<StopPhase>),
    View(NonZeroU64, Reference),
}

// STATE_STATUS has the largest reply: wrapper, two u64s, two references,
// two digests and two booleans, all at their maximum encoded width.
const REPLY_CAPACITY: usize = HEADER_LEN + 3 + 18 + 38 + 68 + 2;

/// A bounded EAP1 reply tied to the sequence of an accepted request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlReply {
    bytes: [u8; REPLY_CAPACITY],
    len: usize,
}

impl ControlReply {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub(super) fn logical_close(sequence: NonZeroU64, result: Result<(), ControlError>) -> Self {
        Self::new(sequence, result.map(|()| ReplyValue::None))
    }

    pub(super) fn logical_publication(
        sequence: NonZeroU64,
        result: Result<PublishedState, ControlError>,
    ) -> Self {
        let value = result.and_then(|state| {
            let candidate = state.candidate.ok_or(ControlError::Denied)?;
            Ok(ReplyValue::Published(state.generation, candidate))
        });
        Self::new(sequence, value)
    }

    pub(super) fn logical_state(
        sequence: NonZeroU64,
        boot: NonZeroU64,
        state: PublishedState,
        closed: bool,
    ) -> Self {
        Self::new(sequence, Ok(ReplyValue::State(boot, state, closed, false)))
    }

    fn new(sequence: NonZeroU64, result: Result<ReplyValue, ControlError>) -> Self {
        let (status, value) = match result {
            Ok(ReplyValue::Permit(PermitState::Issuing | PermitState::Unknown)) => {
                (ReplyStatus::Unknown, ReplyValue::None)
            }
            Ok(value) => (ReplyStatus::Ok, value),
            Err(error) => (ReplyStatus::from(error), ReplyValue::None),
        };
        let mut reply = Self {
            bytes: [0; REPLY_CAPACITY],
            len: HEADER_LEN,
        };
        reply.append(&[0x82, status as u8]);
        match value {
            ReplyValue::None => reply.append(&[0xf6]),
            ReplyValue::Permit(state) => reply.uint(state as u64),
            ReplyValue::Published(generation, candidate) => {
                reply.append(&[0x85]);
                reply.uint(generation.get());
                reply.descriptor(candidate);
            }
            ReplyValue::State(boot_epoch, state, closed, permanent) => {
                reply.append(&[0x88]);
                reply.uint(boot_epoch.get());
                reply.uint(state.generation.get());
                if let Some(candidate) = state.candidate {
                    reply.descriptor(candidate);
                } else {
                    reply.append(&[0xf6; 4]);
                }
                reply.boolean(closed);
                reply.boolean(permanent);
            }
            ReplyValue::Control(binding, phase) => {
                reply.append(&[0x84]);
                reply.reference(binding.control);
                reply.reference(binding.target);
                reply.uint(binding.issue_epoch.get());
                reply.uint(phase as u64);
            }
            ReplyValue::Operation(key, issue_epoch, state, spent, stop_phase) => {
                reply.append(&[0x86]);
                reply.reference(key.operation);
                reply.uint(u64::from(key.step));
                reply.uint(issue_epoch.get());
                reply.uint(state as u64);
                reply.boolean(spent);
                reply.append(&[stop_phase.map_or(0xf6, |phase| phase as u8)]);
            }
            ReplyValue::View(revision, reference) => {
                reply.append(&[0x82]);
                reply.uint(revision.get());
                reply.reference(reference);
            }
        }

        let payload_len = (reply.len - HEADER_LEN) as u32;
        reply.bytes[..12].copy_from_slice(b"EAP1\x01\0\0\0\x06\0\0\0");
        reply.bytes[12..16].copy_from_slice(&payload_len.to_le_bytes());
        reply.bytes[16..HEADER_LEN].copy_from_slice(&sequence.get().to_le_bytes());
        reply
    }

    fn append(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        self.bytes[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }

    fn reference(&mut self, reference: Reference) {
        self.append(&[0x82]);
        self.uint(reference.id.get());
        self.uint(reference.generation.get());
    }

    fn descriptor(&mut self, candidate: FrozenCandidate) {
        self.reference(candidate.reference);
        self.append(&[0x58, 32]);
        self.append(&candidate.digest);
        self.reference(candidate.projection);
        self.append(&[0x58, 32]);
        self.append(&candidate.projection_digest);
    }

    fn boolean(&mut self, value: bool) {
        self.append(&[if value { 0xf5 } else { 0xf4 }]);
    }

    fn uint(&mut self, value: u64) {
        let bytes = value.to_be_bytes();
        match value {
            0..=23 => self.append(&[value as u8]),
            24..=255 => self.append(&[0x18, bytes[7]]),
            256..=65_535 => {
                self.append(&[0x19]);
                self.append(&bytes[6..]);
            }
            65_536..=4_294_967_295 => {
                self.append(&[0x1a]);
                self.append(&bytes[4..]);
            }
            _ => {
                self.append(&[0x1b]);
                self.append(&bytes);
            }
        }
    }
}

impl From<ControlError> for ReplyStatus {
    fn from(error: ControlError) -> Self {
        match error {
            ControlError::Denied | ControlError::ClockUnavailable | ControlError::OutsideWindow => {
                Self::Denied
            }
            ControlError::Invalid => Self::Invalid,
            ControlError::Conflict => Self::Conflict,
            ControlError::Limit => Self::Limit,
        }
    }
}

impl<const PLANS: usize, const BYTES: usize> ControlScope<PLANS, BYTES> {
    pub fn dispatch(
        &mut self,
        request: AuthenticatedRequest<'_>,
        backend: &mut impl ControlBackend,
    ) -> ControlReply {
        let result = self.dispatch_authenticated(&request, backend);
        ControlReply::new(request.sequence(), result)
    }

    /// 一括公開後は、全行のダイジェストと再申請する一行のダイジェストが異なる。
    pub fn publish_mapping_retry<const SIZE: usize>(
        &mut self,
        request: AuthenticatedRequest<'_>,
        measured: FrozenCandidate,
        mapping: &super::SealedMapping<SIZE>,
        retired: &mut Option<Self>,
    ) -> ControlReply {
        let result = if mapping.digests() != (measured.digest, measured.projection_digest) {
            Err(ControlError::Denied)
        } else if let Some(old) = mapping.retry_of() {
            self.commit_successor(&request, measured, retired, old)
                .map(|state| ReplyValue::Published(state.generation, measured))
        } else {
            Err(ControlError::Denied)
        };
        ControlReply::new(request.sequence(), result)
    }

    pub(super) fn commit_successor(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        measured: FrozenCandidate,
        retired: &mut Option<Self>,
        stop: super::MappingStop,
    ) -> Result<PublishedState, ControlError> {
        self.authenticate(request)?;
        let ControlRequest::Publish(publish) = request.request() else {
            return Err(ControlError::Invalid);
        };
        if retired.is_some() || publish.deadline.is_some() {
            return Err(ControlError::Denied);
        }

        // 候補の準備後に追加された停止原因、未解放の読取り枠、世代の変更も検査する。
        let previous = self.published().candidate.ok_or(ControlError::Denied)?;
        if stop.binding != self.binding || stop.revision != self.published().generation
            || stop.candidate != previous || self.current_stop_digest() != Some(stop.digest())
        {
            return Err(ControlError::Denied);
        }

        let mut next = self.prepare_mapping_successor(self.binding)?;
        if measured.reference.id.get() != 1 || measured.projection.id.get() != 2
            || measured.reference.generation != next.binding.issue_epoch
            || measured.projection.generation != next.binding.issue_epoch
        {
            return Err(ControlError::Denied);
        }

        // 未公開の局所変数で通常の公開検査を行い、成功するまでは旧世代を変えない。
        next.activate_initialized()?;
        let state = next.publish(request, measured, || None, None)?;
        *retired = Some(core::mem::replace(self, next));
        Ok(state)
    }

    fn dispatch_authenticated(
        &mut self,
        request: &AuthenticatedRequest<'_>,
        backend: &mut impl ControlBackend,
    ) -> Result<ReplyValue, ControlError> {
        self.authenticate(request)?;
        match *request.request() {
            ControlRequest::Register(_) => self
                .register(request, |candidate, plan| {
                    backend.validate_contract(candidate, plan)
                })
                .map(ReplyValue::Permit),
            ControlRequest::Execute(_) => self
                .execute_with(request, backend, ControlBackend::issue_timing, |backend, plan, mapping| {
                    match mapping {
                        Some(range) => backend.handoff_mapping(plan, range),
                        None => backend.handoff(plan),
                    }
                })
                .map(ReplyValue::Permit),
            ControlRequest::Close { .. } => self.close(request).map(|()| ReplyValue::None),
            ControlRequest::Status { reference, step } => {
                let phase = self.stop_phase();
                if let Some(step) = step {
                    let key = PlanKey {
                        operation: reference,
                        step,
                    };
                    let (state, spent) = self.permit_status(key).ok_or(ControlError::Denied)?;
                    Ok(ReplyValue::Operation(
                        key,
                        self.binding.issue_epoch,
                        state,
                        spent,
                        phase,
                    ))
                } else if reference == self.binding.control {
                    Ok(ReplyValue::Control(
                        self.binding,
                        phase.ok_or(ControlError::Denied)?,
                    ))
                } else {
                    Err(ControlError::Denied)
                }
            }
            ControlRequest::Publish(publish) => {
                self.check_gate(self.binding.issue_epoch)?;
                let measured = backend
                    .frozen_candidate(publish.candidate)
                    .ok_or(ControlError::Denied)?;
                let state = self.publish_with(request, measured, backend.preserved_candidate(), || {
                    backend.publication_timing()
                })?;
                Ok(ReplyValue::Published(state.generation, measured))
            }
            ControlRequest::StateStatus => Ok(ReplyValue::State(
                self.binding.boot_epoch,
                self.published(),
                self.phase() != ScopePhase::Ready,
                self.permanent_closed(),
            )),
            ControlRequest::ViewAcquire(revision) => self
                .acquire(revision)
                .map(|reference| ReplyValue::View(revision, reference)),
            ControlRequest::ViewRelease(reference) => {
                self.release(reference).map(|()| ReplyValue::None)
            }
        }
    }
}
