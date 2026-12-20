//! Platform adapter for the single-page diagnostic contract.
use core::num::NonZeroU64;

use mboot::domain::DomainId;
use mboot::effect::{
    ControlBackend, ControlEndpoint, ControlRequest, ControlScope, DomainGeneration,
    EndpointIdentity, FrozenCandidate, Handoff, Plan, PlanKey, Reference, ScopeBinding, ScopePhase,
    TimedBoundary, ValidatedPlan,
};
use sha2::{Digest, Sha256};

pub const IPM_DOMAIN: u32 = 4;
pub const CONTROL: u64 = 0x4541_0102;
pub const SEAL: u64 = 0x4541_0103;
pub const STATUS_EXCHANGE: u64 = 0x4541_0105;
pub const READ_VIEW: u64 = 0x4541_0107;
pub const PAGE: u64 = 0x31000;
pub const MAPPING_PAGE: u64 = 0x32000;
pub const MAPPING_DOMAIN: u32 = 1;
pub const FRAME_LIMIT: usize = 256;
pub const STATUS_PREFIX: usize = 16;

// Diagnostic memory.map_region.v1 plan: target and resource references,
// resource offset, 4 KiB length, target GPA, and read-only permission.
const MAPPING_PLAN: [u8; 17] = [
    0x86, 0x82, 1, 1, 0x82, 1, 1, 0, 0x19, 0x10, 0, 0x1a, 0, 3, 0x20, 0, 1,
];

// The only accepted projection has seven gate dependencies, one untimed
// read-only mapping permit and no resume rows (tests/mboot_submit_fixture.h).
const PROJECTION_DIGEST: [u8; 32] = [
    0x38, 0x77, 0x3e, 0x95, 0x37, 0xe5, 0x74, 0xd5, 0xd7, 0xc0, 0x5a, 0xbe, 0x1b, 0x92, 0x93, 0x64,
    0x24, 0x0b, 0x09, 0x27, 0xa0, 0xc1, 0x5f, 0x7a, 0x97, 0xbc, 0xdb, 0x20, 0x0f, 0xe9, 0xb7, 0x1c,
];
const ENVELOPE: [u8; 14] = [
    0x87, 0x82, 0x01, 0x01, 0x00, 0x19, 0x10, 0x00, 0x01, 0x00, 0x82, 0x01, 0x01, 0xf6,
];

fn reference(id: u64) -> Reference {
    Reference {
        id: NonZeroU64::new(id).unwrap(),
        generation: NonZeroU64::MIN,
    }
}

struct SealedMapping {
    candidate: FrozenCandidate,
    // Keep the exact measured bytes pinned through reply loss and gate closure.
    _projection: [u8; 173],
}

pub struct Publication {
    endpoint: ControlEndpoint,
    scope: ControlScope<1, 64>,
    sealed: Option<SealedMapping>,
}

impl Publication {
    pub fn new(entropy: &[u8; 32]) -> Self {
        let digest = Sha256::new()
            .chain_update(b"EA boot epoch")
            .chain_update(entropy)
            .finalize();
        let epoch = u64::from_le_bytes(digest[..8].try_into().unwrap());
        let endpoint = EndpointIdentity {
            ipm: DomainGeneration {
                domain: DomainId::new(IPM_DOMAIN),
                generation: NonZeroU64::MIN,
            },
            channel: NonZeroU64::new(CONTROL).unwrap(),
        };
        let binding = ScopeBinding {
            boot_epoch: NonZeroU64::new(epoch).expect("invalid EA boot epoch"),
            endpoint,
            target: reference(1),
            control: reference(9),
            stop_reservation: reference(9),
            issue_epoch: NonZeroU64::MIN,
        };
        let mut scope = ControlScope::new(binding, NonZeroU64::MIN);
        scope.activate_initialized().unwrap();
        Self {
            endpoint: ControlEndpoint::new(endpoint.ipm, endpoint.channel),
            scope,
            sealed: None,
        }
    }

    pub fn seal(&mut self, source: &[u8]) -> Option<u64> {
        if !self.gate_open() || self.sealed.is_some() {
            return None;
        }
        let (plan, bytes) = source.split_at_checked(MAPPING_PLAN.len())?;
        let projection: [u8; 173] = bytes.try_into().ok()?;
        let projection_digest: [u8; 32] = Sha256::digest(projection).into();
        if plan != MAPPING_PLAN || projection_digest != PROJECTION_DIGEST {
            return None;
        }

        let candidate = FrozenCandidate {
            expected_generation: self.scope.published().generation,
            reference: reference(1),
            digest: Sha256::digest(MAPPING_PLAN).into(),
            projection: reference(2),
            projection_digest,
        };
        self.sealed = Some(SealedMapping {
            candidate,
            _projection: projection,
        });
        Some(candidate.reference.id.get())
    }

    pub fn close(&mut self) {
        self.scope.block();
    }

    pub fn mapping_revoked(&mut self) {
        self.scope
            .record_stopped(reference(u64::from(MAPPING_DOMAIN)), NonZeroU64::MIN)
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
        map: Option<impl FnMut() -> Handoff>,
    ) -> Option<usize> {
        let channel = NonZeroU64::new(CONTROL).unwrap();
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

        let mut backend = MappingBackend {
            sealed: self.sealed.as_ref(),
            map,
        };
        let reply = self.scope.dispatch(request, &mut backend);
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
        let endpoint = EndpointIdentity {
            ipm: owner,
            channel: NonZeroU64::new(CONTROL)?,
        };
        let slot = Reference {
            id: NonZeroU64::new(id)?,
            generation: NonZeroU64::new(generation)?,
        };
        let view = self.scope.view(endpoint, slot)?;
        let binding = view.binding();
        let state = view.published();
        let plan = view.plan(PlanKey {
            operation: reference(7),
            step: 1,
        });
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
        }
        Some(end)
    }

    pub fn exchange_status(
        &mut self,
        owner: DomainGeneration,
        frame: &mut [u8; FRAME_LIMIT],
        size: usize,
    ) -> Option<usize> {
        self.control(owner, frame, size, None::<fn() -> Handoff>)
    }
}

struct MappingBackend<'a, F> {
    sealed: Option<&'a SealedMapping>,
    map: Option<F>,
}

impl<F: FnMut() -> Handoff> ControlBackend for MappingBackend<'_, F> {
    fn validate_contract(
        &mut self,
        candidate: FrozenCandidate,
        plan: &Plan<'_>,
    ) -> Option<ValidatedPlan> {
        let sealed = self.sealed?;
        if candidate != sealed.candidate
            || plan.key.operation != reference(7)
            || plan.key.step != 1
            || plan.contract != "memory.map_region.v1"
            || plan.arguments != MAPPING_PLAN
            || plan.envelope != ENVELOPE
        {
            return None;
        }
        Some(ValidatedPlan { deadline: None })
    }

    fn frozen_candidate(&mut self, reference: Reference) -> Option<FrozenCandidate> {
        let sealed = self.sealed?;
        (sealed.candidate.reference == reference).then_some(sealed.candidate)
    }

    fn handoff(&mut self, _: &[u8]) -> Handoff {
        self.map.as_mut().map_or(Handoff::NotIssued, |map| map())
    }

    fn issue_timing(&mut self) -> Option<TimedBoundary> {
        None
    }

    fn publication_timing(&mut self) -> Option<TimedBoundary> {
        None
    }
}
