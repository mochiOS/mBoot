//! The untimed, read-only memory contract. All dependencies in this profile
//! share one cutoff: closing any of them closes the entire mapping scope.
use core::num::NonZeroU64;
use core::ops::Range;

use sha2::{Digest, Sha256};

use crate::memory::EffectGuestRange;

use super::cbor::Decoder;
use super::wire::{nonzero, plan_key, reference};
use super::{Plan, PlanKey, Reference, ValidatedPlan, WireError};

const CONTRACT: &str = "memory.map_region.v1";
const READ: u64 = 1;
const PAGE_SIZE: u64 = 4096;

type Result<T> = core::result::Result<T, WireError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceRef {
    pub id: NonZeroU64,
    pub generation: NonZeroU64,
}

/// MBOOT-owned registration. The physical adapter supplies the range, the
/// protected registry supplies the complete ordered gate and authority lists.
pub struct MappingProfile<'a> {
    pub key: PlanKey,
    pub issue_epoch: NonZeroU64,
    pub principal: Reference,
    pub space: Reference,
    pub region: Reference,
    pub resource: ResourceRef,
    pub resource_start: u64,
    pub offset: u64,
    pub length: u64,
    pub gpa: u64,
    pub reservation: Reference,
    pub gates: &'a [(Reference, u8)],
    pub authorities: &'a [(Reference, NonZeroU64)],
}

pub struct SealedMapping<const SIZE: usize> {
    bytes: [u8; SIZE],
    range: EffectGuestRange,
    arguments_len: usize,
    envelope: Range<usize>,
    key: PlanKey,
    issue_epoch: NonZeroU64,
    region: Reference,
    reservation: Reference,
    candidate_digest: [u8; 32],
    projection_digest: [u8; 32],
}

impl<const SIZE: usize> SealedMapping<SIZE> {
    pub fn range(&self) -> EffectGuestRange {
        self.range
    }

    pub fn digests(&self) -> ([u8; 32], [u8; 32]) {
        (self.candidate_digest, self.projection_digest)
    }

    pub fn validate(&self, plan: &Plan<'_>) -> Option<ValidatedPlan> {
        (plan.key == self.key
            && plan.issue_epoch == self.issue_epoch
            && plan.contract == CONTRACT
            && plan.target == self.region
            && plan.stop_reservation == self.reservation
            && plan.arguments == &self.bytes[..self.arguments_len]
            && plan.envelope == &self.bytes[self.envelope.clone()])
            .then_some(ValidatedPlan { deadline: None, mapping: Some(self.range) })
    }
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(WireError::Malformed)
}

impl MappingProfile<'_> {
    /// Select an aligned subrange of a registered one-to-one GPA window.
    /// Source and destination advance together, so a guest cannot substitute
    /// a different backing page for an otherwise valid destination.
    pub fn seal_window<const SIZE: usize>(mut self, source: &[u8]) -> Result<SealedMapping<SIZE>> {
        require(source.len() <= SIZE)?;
        let mut data = Decoder::new(source);
        data.fixed_array(6)?;
        require(reference(&mut data)? == self.space && reference(&mut data)? == self.region)?;
        let gpa = data.uint()?;
        let offset = data.uint()?;
        let length = data.uint()?;
        let delta = offset.checked_sub(self.offset).ok_or(WireError::Malformed)?;
        require(self.gpa.checked_add(delta) == Some(gpa))?;
        require(delta <= self.length && length <= self.length - delta)?;
        self.offset = offset;
        self.gpa = gpa;
        self.length = length;
        self.seal(source)
    }

    /// Seal two canonical values copied from the authenticated IPM endpoint.
    /// No guest-provided address is used by the physical mapping adapter.
    pub fn seal<const SIZE: usize>(&self, source: &[u8]) -> Result<SealedMapping<SIZE>> {
        require(source.len() <= SIZE)?;
        let mut input = Decoder::new(source);
        let arguments = input.value()?;
        let projection = input.value()?;
        input.finish()?;

        self.check_arguments(arguments)?;
        let candidate_digest = Sha256::digest(arguments).into();
        let mut data = Decoder::new(projection);
        data.fixed_array(3)?;
        self.check_gates(&mut data)?;

        data.fixed_array(1)?;
        data.fixed_array(14)?;
        require(plan_key(&mut data)? == self.key && data.uint()? == self.issue_epoch.get())?;
        require(data.text()? == CONTRACT && reference(&mut data)? == self.principal)?;
        require(reference(&mut data)? == self.region && data.null())?;

        data.fixed_array(self.authorities.len() as u64)?;
        let mut previous = 0;
        for &(authority, version) in self.authorities {
            data.fixed_array(2)?;
            require(authority.id.get() > previous && reference(&mut data)? == authority)?;
            require(data.uint()? == version.get())?;
            previous = authority.id.get();
        }
        data.fixed_array(self.gates.len() as u64)?;
        for &(gate, _) in self.gates {
            data.fixed_array(2)?;
            require(reference(&mut data)? == gate && data.uint()? == self.issue_epoch.get())?;
        }
        require(data.null() && data.bytes()? == candidate_digest)?;

        let start = source.len() - data.remaining_len();
        let envelope = data.value()?;
        self.check_envelope(envelope)?;
        require(reference(&mut data)? == self.reservation && data.uint()? == 0)?;
        data.fixed_array(0)?;
        data.finish()?;

        let mut bytes = [0; SIZE];
        bytes[..source.len()].copy_from_slice(source);
        Ok(SealedMapping {
            bytes,
            range: EffectGuestRange::new(self.gpa, self.length).map_err(|_| WireError::Malformed)?,
            arguments_len: arguments.len(),
            envelope: start..start + envelope.len(),
            key: self.key,
            issue_epoch: self.issue_epoch,
            region: self.region,
            reservation: self.reservation,
            candidate_digest,
            projection_digest: Sha256::digest(projection).into(),
        })
    }

    fn check_arguments(&self, arguments: &[u8]) -> Result<()> {
        let mut data = Decoder::new(arguments);
        data.fixed_array(6)?;
        require(reference(&mut data)? == self.space && reference(&mut data)? == self.region)?;
        require(data.uint()? == self.gpa && data.uint()? == self.offset)?;
        require(data.uint()? == self.length && data.uint()? == READ)?;
        require(self.length != 0 && self.gpa.checked_add(self.length).is_some())?;
        require((self.gpa | self.resource_start | self.offset | self.length) % PAGE_SIZE == 0)?;
        data.finish()
    }

    fn check_gates(&self, data: &mut Decoder<'_>) -> Result<()> {
        require(!self.authorities.is_empty())?;
        data.fixed_array(self.gates.len() as u64)?;
        let mut previous = 0;
        let mut counts = [0usize; 7];
        for &(gate, class) in self.gates {
            data.fixed_array(3)?;
            require(gate.id.get() > previous && reference(data)? == gate)?;
            require(data.uint()? == self.issue_epoch.get() && data.uint()? == u64::from(class))?;
            *counts
                .get_mut(usize::from(class))
                .ok_or(WireError::Malformed)? += 1;
            previous = gate.id.get();
        }
        require(counts == [1, 1, self.authorities.len(), 1, 1, 1, 1])
    }

    fn check_envelope(&self, envelope: &[u8]) -> Result<()> {
        let mut data = Decoder::new(envelope);
        data.fixed_array(7)?;
        data.fixed_array(2)?;
        let resource = ResourceRef {
            id: nonzero(data.uint()?)?,
            generation: nonzero(data.uint()?)?,
        };
        let start = self
            .resource_start
            .checked_add(self.offset)
            .ok_or(WireError::Malformed)?;
        require(resource == self.resource && start.checked_add(self.length).is_some())?;
        require(data.uint()? == start && data.uint()? == self.length)?;
        require(data.uint()? == READ && data.uint()? == 0)?;
        require(reference(&mut data)? == self.principal && data.null())?;
        data.finish()
    }
}
