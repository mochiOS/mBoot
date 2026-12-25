//! Platform adapter for the diagnostic memory contract.
use core::num::NonZeroU64;

use mboot::domain::DomainId;
use mboot::memory::EffectGuestRange;
use mboot::effect::{
    ControlBackend, ControlEndpoint, ControlRequest, ControlScope, DomainGeneration,
    EndpointIdentity, FrozenCandidate, Handoff, MappingProfile, PermitState, Plan, PlanKey,
    Reference, ResourceRef, ScopeBinding, ScopePhase, SealedMapping, TimedBoundary, ValidatedPlan,
};
use sha2::{Digest, Sha256};

pub const IPM_DOMAIN: u32 = 4;
pub const CONTROL: u64 = 0x4541_0102;
pub const SEAL: u64 = 0x4541_0103;
pub const STATUS_EXCHANGE: u64 = 0x4541_0105;
pub const READ_VIEW: u64 = 0x4541_0107;
pub const MEASURE: u64 = 0x4541_0108;
pub const DEVICE_INVENTORY: u64 = 0x4541_010b;
pub const DEVICE_QUARANTINED: u64 = 0x4541_010c;
pub const VERIFY_CODE_RULE: u64 = 0x4541_010f;
pub const READ_CODE_IMAGE: u64 = 0x4541_0110;
pub const RECOVERY_SEAL: u64 = 0x4541_0117;
pub const RECOVERY_CHECK: u64 = 0x4541_0116;
pub const PAGE: u64 = 0x31000;
pub const MAPPING_PAGE: u64 = 0x32000;
const MAPPING_WINDOW: u64 = 3 * 4096;
pub const MAPPING_DOMAIN: u32 = 1;
pub const FRAME_LIMIT: usize = 256;
pub const STATUS_PREFIX: usize = 16;

fn reference(id: u64) -> Reference {
    Reference {
        id: NonZeroU64::new(id).unwrap(),
        generation: NonZeroU64::MIN,
    }
}

fn mapping_key(epoch: NonZeroU64) -> PlanKey {
    PlanKey {
        operation: Reference { generation: epoch, ..reference(7) },
        step: 1,
    }
}

struct Registration {
    candidate: FrozenCandidate,
    mapping: SealedMapping<FRAME_LIMIT>,
}

pub struct Publication {
    endpoint: ControlEndpoint,
    binding: ScopeBinding,
    scope: ControlScope<1, 96>,
    retired: Option<ControlScope<1, 96>>,
    recovery: bool,
    sealed: Option<Registration>,
    inspected_boot_state: bool,
}

impl Publication {
    pub fn new(entropy: &[u8; 32], recovery: bool) -> Self {
        let digest = Sha256::new()
            .chain_update(b"EA boot epoch")
            .chain_update(entropy)
            .finalize();
        let epoch = u64::from_le_bytes(digest[..8].try_into().unwrap());
        // CONTROL は呼出し番号。認証済み要求と読取り枠は起動ごとの通信路に束縛する。
        let boot_epoch = NonZeroU64::new(epoch).expect("invalid EA boot epoch");
        let endpoint = EndpointIdentity {
            ipm: DomainGeneration {
                domain: DomainId::new(IPM_DOMAIN),
                generation: NonZeroU64::MIN,
            },
            channel: boot_epoch,
        };
        let binding = ScopeBinding {
            boot_epoch,
            endpoint,
            target: reference(2),
            control: reference(9),
            stop_reservation: reference(9),
            issue_epoch: NonZeroU64::MIN,
        };
        let scope = ControlScope::new(binding, NonZeroU64::MIN);
        Self {
            endpoint: ControlEndpoint::new(endpoint.ipm, endpoint.channel),
            binding,
            scope,
            retired: None,
            recovery,
            sealed: None,
            inspected_boot_state: false,
        }
    }

    pub fn recovery_epoch(&self, owner: DomainGeneration, target: u64, generation: u64) -> Option<u64> {
        if !self.recovery || owner != self.binding.endpoint.ipm
            || target != self.binding.target.id.get()
            || generation != self.binding.target.generation.get()
        {
            return None;
        }

        self.scope.next_mapping_binding(self.binding, self.scope.published().generation)
            .ok().map(|next| next.issue_epoch.get())
    }

    pub fn activate(&mut self, has_clients: bool) -> bool {
        self.inspected_boot_state && (!has_clients || self.scope.activate_initialized().is_ok())
    }

    pub fn seal(&mut self, owner: DomainGeneration, source: &[u8]) -> Option<&FrozenCandidate> {
        if owner.domain != DomainId::new(IPM_DOMAIN)
            || owner.generation != NonZeroU64::MIN
            || !self.gate_open()
            || self.sealed.is_some()
        {
            return None;
        }

        let sealed = Self::registration(self.binding, self.scope.published().generation, source)?;
        Some(&self.sealed.insert(sealed).candidate)
    }

    pub fn seal_successor(&mut self, owner: DomainGeneration, source: &[u8]) -> Option<&FrozenCandidate> {
        if self.retired.is_some() || self.recovery_epoch(owner, 2, 1)? != 2 {
            return None;
        }

        let revision = self.scope.published().generation;
        let previous = self.scope.published().candidate?;
        let binding = self.scope.next_mapping_binding(self.binding, revision).ok()?;
        let sealed = Self::registration(binding, revision.checked_add(1)?, source)?;
        if previous.digest != sealed.candidate.digest {
            return None;
        }

        // この時点では候補だけを固定する。停止記録と閉鎖中の世代は公開まで維持する。
        #[cfg(feature = "ea-resume-close-test")]
        if !self.gate_open() && self.binding.issue_epoch != sealed.candidate.reference.generation {
            crate::serial::print(format_args!("[mBoot] EA recovery: SEALED_WHILE_CLOSED\n"));
        }
        Some(&self.sealed.insert(sealed).candidate)
    }

    fn registration(binding: ScopeBinding, revision: NonZeroU64, source: &[u8]) -> Option<Registration> {
        // The launch profile reserves three pages, one permit and a shared cutoff
        // for every dependency, including both links in the delegation chain.
        let profile = MappingProfile {
            key: mapping_key(binding.issue_epoch),
            issue_epoch: binding.issue_epoch,
            principal: reference(u64::from(MAPPING_DOMAIN)),
            space: reference(3),
            region: reference(2),
            resource: ResourceRef {
                id: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            },
            resource_start: 0,
            offset: 0,
            length: MAPPING_WINDOW,
            gpa: MAPPING_PAGE,
            reservation: binding.stop_reservation,
            gates: &[
                (reference(11), 0),
                (reference(12), 1),
                (reference(13), 2),
                (reference(14), 2),
                (reference(15), 3),
                (reference(16), 4),
                (reference(17), 5),
                (reference(18), 6),
            ],
            authorities: &[
                (reference(8), NonZeroU64::MIN),
                (reference(10), NonZeroU64::new(2)?),
            ],
        };
        let mapping = profile.seal_window(source).ok()?;
        let (digest, projection_digest) = mapping.digests();
        let candidate = FrozenCandidate {
            expected_generation: revision,
            reference: Reference { generation: binding.issue_epoch, ..reference(1) },
            digest,
            projection: Reference { generation: binding.issue_epoch, ..reference(2) },
            projection_digest,
        };
        Some(Registration { candidate, mapping })
    }

    pub fn close(&mut self) {
        self.scope.block();
    }

    pub fn residual_mapping(&self) -> Option<EffectGuestRange> {
        self.scope.residual_mapping(mapping_key(self.binding.issue_epoch))
    }

    pub fn mapping_revoked(&mut self, range: EffectGuestRange) {
        self.scope
            .record_mapping_revoked(reference(2), self.binding.issue_epoch, mapping_key(self.binding.issue_epoch), range)
            .expect("mapping revoked before gate closure");
    }

    pub fn gate_open(&self) -> bool {
        self.scope.phase() == ScopePhase::Ready
    }

    pub fn control(
        &mut self,
        owner: DomainGeneration,
        frame: &mut [u8; FRAME_LIMIT],
        size: usize,
        map: Option<impl FnMut(EffectGuestRange) -> Handoff>,
    ) -> Option<usize> {
        let channel = self.binding.endpoint.channel;
        let request = self
            .endpoint
            .receive(owner, channel, frame.get(..size)?)
            .ok()?;
        if map.is_none()
            && !matches!(
                request.request(),
                ControlRequest::StateStatus | ControlRequest::Status { .. }
            )
        {
            return None;
        }

        if self.scope.phase() == ScopePhase::Preparing {
            if !matches!(request.request(), ControlRequest::StateStatus) {
                return None;
            }
            self.inspected_boot_state = true;
        }
        #[cfg(feature = "ea-register-failure-test")]
        if self.retired.is_none() && matches!(request.request(), ControlRequest::Register(_)) {
            return None;
        }

        let mut backend = MappingBackend {
            sealed: self.sealed.as_ref(),
            map,
        };
        #[cfg(feature = "ea-reply-loss-test")]
        let probe = match request.request() {
            ControlRequest::Publish(_) => Some(("PUBLISH", true)),
            ControlRequest::Register(_) => Some(("PLAN_REGISTER", true)),
            ControlRequest::Execute(_) => Some(("EXECUTE", true)),
            ControlRequest::StateStatus => Some(("STATE_STATUS", false)),
            ControlRequest::Status { step: Some(_), .. } => Some(("STATUS", false)),
            _ => None,
        };

        #[cfg(feature = "ea-publish-close-test")]
        let close_after_publish = matches!(request.request(), ControlRequest::Publish(_));
        let successor = self.sealed.as_ref().filter(|sealed| {
            sealed.candidate.reference.generation != self.binding.issue_epoch
                && matches!(request.request(), ControlRequest::Publish(_))
        });
        #[cfg(feature = "ea-resume-close-test")]
        let closing_successor = successor.is_some();

        let reply = if let Some(sealed) = successor {
            let reply = self.scope.publish_mapping_successor(request, sealed.candidate, &mut self.retired);
            self.binding = self.scope.current_binding();
            reply
        } else {
            self.scope.dispatch(request, &mut backend)
        };

        #[cfg(feature = "ea-publish-close-test")]
        if close_after_publish {
            self.scope.block();
        }

        #[cfg(feature = "ea-resume-close-test")]
        if closing_successor && self.retired.is_some() {
            self.scope.block();
            crate::serial::print(format_args!("[mBoot] EA recovery: SUCCESSOR_CLOSED\n"));
        }

        // A cancelled reservation never reached the mapping adapter. With
        // one non-reusable slot there is no earlier mapping to flush.
        if self.scope.phase() == ScopePhase::Blocked
            && matches!(self.scope.status(mapping_key(self.binding.issue_epoch)), None | Some(PermitState::Cancelled))
        {
            self.scope
                .record_stopped(reference(2), self.binding.issue_epoch)
                .expect("cancelled plan has a live mapping");
        }
        // Suppress delivery only after dispatch and all host-side effects.
        #[cfg(feature = "ea-reply-loss-test")]
        if let Some((kind, discard)) = probe {
            crate::serial::print(format_args!("[mBoot] EA recovery: {}\n", kind));
            // 実行済みの照会応答だけを落とし、登録時の照会と停止経路は残す。
            #[cfg(feature = "ea-execute-loss-test")]
            if kind == "STATUS" && self.scope.status(mapping_key(self.binding.issue_epoch)) == Some(PermitState::HandedOff) {
                // 初回の応答を失った後、停止済みの旧記録だけを再び照会可能にする。
                #[cfg(feature = "ea-execute-recovery-test")]
                if self.scope.stop_phase().is_some() || self.retired.is_some() {
                    let bytes = reply.as_bytes();
                    frame[..bytes.len()].copy_from_slice(bytes);
                    crate::serial::print(format_args!("[mBoot] EA recovery: HANDOFF_STATUS_RESTORED\n"));
                    return Some(bytes.len());
                }
                crate::serial::print(format_args!("[mBoot] EA recovery: LOST_HANDOFF_STATUS\n"));
                return Some(0);
            }
            if discard {
                return Some(0);
            }
        }

        let bytes = reply.as_bytes();
        frame[..bytes.len()].copy_from_slice(bytes);
        Some(bytes.len())
    }

    // This platform has one fixed contract. A reader gets a copy of the pinned
    // slot, never a mapping of the live dispatcher or a writable host address.
    pub fn read_view(
        &self,
        owner: DomainGeneration,
        id: u64,
        generation: u64,
        out: &mut [u8; FRAME_LIMIT],
    ) -> Option<usize> {
        let endpoint = EndpointIdentity { ipm: owner, channel: self.binding.endpoint.channel };
        let slot = Reference {
            id: NonZeroU64::new(id)?,
            generation: NonZeroU64::new(generation)?,
        };
        let view = self.scope.view(endpoint, slot)?;
        let binding = view.binding();
        let state = view.published();
        let plan = view.plan(mapping_key(self.binding.issue_epoch));
        let issue = plan.as_ref().and_then(|row| row.issue_sequence);

        // Fixed-width little-endian header. Zero denotes an absent reference
        // or issue sequence. The descriptor's digests follow the header.
        let fields = [
            binding.boot_epoch.get(),
            state.generation.get(),
            binding.issue_epoch.get(),
            state.candidate.map_or(0, |c| c.reference.id.get()),
            state.candidate.map_or(0, |c| c.reference.generation.get()),
            state.candidate.map_or(0, |c| c.projection.id.get()),
            state.candidate.map_or(0, |c| c.projection.generation.get()),
            issue.map_or(0, NonZeroU64::get),
        ];
        let mut end = 0;
        for value in fields {
            out[end..end + 8].copy_from_slice(&value.to_le_bytes());
            end += 8;
        }
        if let Some(candidate) = state.candidate {
            out[end..end + 32].copy_from_slice(&candidate.digest);
            out[end + 32..end + 64].copy_from_slice(&candidate.projection_digest);
        } else {
            out[end..end + 64].fill(0);
        }
        end += 64;
        out[end] = u8::from(view.phase() != ScopePhase::Ready);
        out[end + 1] = view.stop_phase().map_or(0xff, |phase| phase as u8);
        out[end + 2] = plan.as_ref().map_or(0xff, |row| row.state as u8);
        end += 3;
        if let Some(row) = plan {
            out[end..end + row.encoded.len()].copy_from_slice(row.encoded);
            end += row.encoded.len();

            // Optional plan trailer: pinned cutoff, live GPA and byte count.
            let values = [
                view.cutoff_sequence().map_or(0, NonZeroU64::get),
                row.live_mapping.map_or(0, EffectGuestRange::start),
                row.live_mapping.map_or(0, EffectGuestRange::length),
            ];
            for value in values {
                out[end..end + 8].copy_from_slice(&value.to_le_bytes());
                end += 8;
            }
        }
        Some(end)
    }

    pub fn exchange_status(
        &mut self,
        owner: DomainGeneration,
        frame: &mut [u8; FRAME_LIMIT],
        size: usize,
    ) -> Option<usize> {
        self.control(owner, frame, size, None::<fn(EffectGuestRange) -> Handoff>)
    }
}

struct MappingBackend<'a, F> {
    sealed: Option<&'a Registration>,
    map: Option<F>,
}

impl<F: FnMut(EffectGuestRange) -> Handoff> ControlBackend for MappingBackend<'_, F> {
    fn validate_contract(
        &mut self,
        candidate: FrozenCandidate,
        plan: &Plan<'_>,
    ) -> Option<ValidatedPlan> {
        let sealed = self.sealed?;
        if candidate != sealed.candidate {
            return None;
        }
        sealed.mapping.validate(plan)
    }

    fn frozen_candidate(&mut self, reference: Reference) -> Option<FrozenCandidate> {
        let sealed = self.sealed?;
        (sealed.candidate.reference == reference).then_some(sealed.candidate)
    }

    fn handoff(&mut self, _: &[u8]) -> Handoff {
        match (self.sealed, self.map.as_mut()) {
            (Some(sealed), Some(map)) => map(sealed.mapping.range()),
            _ => Handoff::NotIssued,
        }
    }

    fn issue_timing(&mut self) -> Option<TimedBoundary> {
        None
    }

    fn publication_timing(&mut self) -> Option<TimedBoundary> {
        None
    }
}
