//! The untimed, read-only memory contract. All dependencies in this profile
//! share one cutoff: closing any of them closes the entire mapping scope.
use core::num::NonZeroU64;
use core::ops::Range;

use sha2::{Digest, Sha256};

use crate::memory::EffectGuestRange;

use super::cbor::Decoder;
use super::resume::{self, StoppedGate};
use super::wire::{nonzero, plan_key, reference};
use super::{MappingStop, Plan, PlanKey, Reference, ValidatedPlan, WireError};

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
#[derive(Clone, Copy)]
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

// 現在のメモリ窓は三ページ。先頭の一件は従来の単一要求と同じ形式で保持する。
const MAX_MAPPINGS: usize = 3;

struct MappingRow {
    range: EffectGuestRange,
    key: PlanKey,
    arguments: Range<usize>,
    permit: Range<usize>,
    envelope: Range<usize>,
}

pub struct SealedMapping<const SIZE: usize> {
    bytes: [u8; SIZE],
    rows: [Option<MappingRow>; MAX_MAPPINGS],
    retry_of: Option<MappingStop>,
    gates: Range<usize>,
    count: usize,
    limit: usize,
    window: EffectGuestRange,
    issue_epoch: NonZeroU64,
    region: Reference,
    reservation: Reference,
    candidate_digest: [u8; 32],
    projection_digest: [u8; 32],
}

impl<const SIZE: usize> SealedMapping<SIZE> {
    pub fn range(&self) -> EffectGuestRange {
        self.rows[0].as_ref().unwrap().range
    }

    pub fn digests(&self) -> ([u8; 32], [u8; 32]) {
        (self.candidate_digest, self.projection_digest)
    }

    pub fn validate(&self, plan: &Plan<'_>) -> Option<ValidatedPlan> {
        let row = self.rows.iter().flatten().find(|row| row.key == plan.key)?;
        (plan.issue_epoch == self.issue_epoch
            && plan.contract == CONTRACT
            && plan.target == self.region
            && plan.stop_reservation == self.reservation
            && plan.arguments == &self.bytes[row.arguments.clone()]
            && plan.envelope == &self.bytes[row.envelope.clone()])
            .then_some(ValidatedPlan { deadline: None, mapping: Some(row.range) })
    }

    /// 旧表の最終要求と同じ引数の一件だけを、次世代の候補に結び付ける。
    fn bind_retry(mut self, old: &Self, proof: MappingStop) -> Result<Self> {
        let last = old.rows[old.count - 1].as_ref().ok_or(WireError::Malformed)?;
        let next = self.rows[0].as_ref().ok_or(WireError::Malformed)?;
        require(self.count == 1 && self.limit == 1 && self.retry_of.is_none())?;
        require(old.issue_epoch.checked_add(1) == Some(self.issue_epoch))?;
        require(self.region == old.region && self.window == old.window)?;
        require(self.bytes[next.arguments.clone()] == old.bytes[last.arguments.clone()])?;
        require(self.bytes[next.envelope.clone()] == old.bytes[last.envelope.clone()])?;
        self.retry_of = Some(proof);
        Ok(self)
    }

    pub(super) fn retry_of(&self) -> Option<MappingStop> {
        self.retry_of
    }

    fn preserves(&self, previous: &Self) -> bool {
        if self.count != previous.count + 1
            || self.limit != previous.limit
            || self.window != previous.window
            || self.bytes[self.gates.clone()] != previous.bytes[previous.gates.clone()]
        {
            return false;
        }
        self.rows.iter().flatten().zip(previous.rows.iter().flatten()).all(|(row, old)| {
            self.bytes[row.arguments.clone()] == previous.bytes[old.arguments.clone()]
                && self.bytes[row.permit.clone()] == previous.bytes[old.permit.clone()]
        })
    }
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(WireError::Malformed)
}

impl MappingProfile<'_> {
    pub fn seal_window<const SIZE: usize>(self, source: &[u8]) -> Result<SealedMapping<SIZE>> {
        self.seal_next(source, 1, None)
    }

    /// 公開済みの全行を残したまま、起動時に許可された窓内へ一件だけ追加する。
    pub fn seal_next<const SIZE: usize>(
        self,
        source: &[u8],
        limit: usize,
        previous: Option<&SealedMapping<SIZE>>,
    ) -> Result<SealedMapping<SIZE>> {
        let count = previous.map_or(1, |old| old.count + 1);
        require(count <= limit && limit <= MAX_MAPPINGS)?;
        let next = self.seal_rows(source, count, limit, true, None)?;
        if let Some(old) = previous {
            require(next.preserves(old))?;
        }
        Ok(next)
    }

    fn subrange(mut self, arguments: &[u8]) -> Result<Self> {
        let mut data = Decoder::new(arguments);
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
        Ok(self)
    }

    pub fn seal<const SIZE: usize>(&self, source: &[u8]) -> Result<SealedMapping<SIZE>> {
        self.seal_rows(source, 1, 1, false, None)
    }

    /// 通常の登録では空の ResumeTable だけを受理する。再開は停止済みの旧表に束縛する。
    pub fn seal_retry<const SIZE: usize>(
        self,
        source: &[u8],
        old: &SealedMapping<SIZE>,
        proof: MappingStop,
    ) -> Result<SealedMapping<SIZE>> {
        require(proof.binding.issue_epoch == old.issue_epoch && proof.binding.target == old.region)?;
        require(old.digests() == (proof.candidate.digest, proof.candidate.projection_digest))?;
        require(old.reservation == proof.binding.stop_reservation)?;
        require(self.reservation.id == old.reservation.id)?;
        require(old.reservation.generation.checked_add(1) == Some(self.reservation.generation))?;

        // 停止証拠が覆う旧表と同じゲートだけを再開する。発行世代は旧表の値で照合する。
        let mut gates = Decoder::new(&old.bytes[old.gates.clone()]);
        self.check_gates(&mut gates, old.issue_epoch)?;
        gates.finish()?;

        self.seal_rows(source, 1, 1, true, Some(proof))?.bind_retry(old, proof)
    }

    fn seal_rows<const SIZE: usize>(
        &self,
        source: &[u8],
        count: usize,
        limit: usize,
        window: bool,
        stop: Option<MappingStop>,
    ) -> Result<SealedMapping<SIZE>> {
        require(source.len() <= SIZE)?;
        let mut input = Decoder::new(source);
        let candidate = input.value()?;
        let projection = input.value()?;
        input.finish()?;

        let mut arguments = Decoder::new(candidate);
        if count > 1 {
            arguments.fixed_array(count as u64)?;
        }
        let mut data = Decoder::new(projection);
        data.fixed_array(3)?;
        let gate_start = source.len() - data.remaining_len();
        self.check_gates(&mut data, self.issue_epoch)?;
        let gates = gate_start..source.len() - data.remaining_len();
        data.fixed_array(count as u64)?;

        let mut rows: [Option<MappingRow>; MAX_MAPPINGS] = [const { None }; MAX_MAPPINGS];
        let mut candidate_digest = [0; 32];
        for index in 0..count {
            let start = candidate.len() - arguments.remaining_len();
            let value = arguments.value()?;
            let mut profile = if window { self.subrange(value)? } else { *self };
            profile.key.operation.id = self.key.operation.id.checked_add(index as u64).ok_or(WireError::Malformed)?;
            profile.check_arguments(value)?;
            let digest = Sha256::digest(value).into();
            if count == 1 {
                candidate_digest = digest;
            }
            let row = profile.check_row(&mut data, digest, start..start + value.len(), source.len())?;
            require(rows[..index].iter().flatten().all(|old| {
                old.range.start() + old.range.length() <= row.range.start()
                    || row.range.start() + row.range.length() <= old.range.start()
            }))?;
            rows[index] = Some(row);
        }
        arguments.finish()?;
        if let Some(proof) = stop {
            let expected = self.gates.iter().map(|&(gate, _)| StoppedGate {
                gate,
                epoch: proof.binding.issue_epoch,
                successor: self.issue_epoch,
                control: proof.binding.control,
                digest: &proof.digest,
            });
            resume::verify(data, expected)?;
        } else {
            data.fixed_array(0)?;
            data.finish()?;
        }

        let mut bytes = [0; SIZE];
        bytes[..source.len()].copy_from_slice(source);
        if count > 1 {
            candidate_digest = Sha256::digest(candidate).into();
        }
        Ok(SealedMapping {
            bytes,
            rows,
            retry_of: None,
            gates,
            count,
            limit,
            window: EffectGuestRange::new(self.gpa, self.length).map_err(|_| WireError::Malformed)?,
            issue_epoch: self.issue_epoch,
            region: self.region,
            reservation: self.reservation,
            candidate_digest,
            projection_digest: Sha256::digest(projection).into(),
        })
    }

    fn check_row(
        &self,
        data: &mut Decoder<'_>,
        digest: [u8; 32],
        arguments: Range<usize>,
        size: usize,
    ) -> Result<MappingRow> {
        let row_start = size - data.remaining_len();
        data.fixed_array(14)?;
        require(plan_key(data)? == self.key && data.uint()? == self.issue_epoch.get())?;
        require(data.text()? == CONTRACT && reference(data)? == self.principal)?;
        require(reference(data)? == self.region && data.null())?;

        data.fixed_array(self.authorities.len() as u64)?;
        let mut previous = 0;
        for &(authority, version) in self.authorities {
            data.fixed_array(2)?;
            require(authority.id.get() > previous && reference(data)? == authority)?;
            require(data.uint()? == version.get())?;
            previous = authority.id.get();
        }
        data.fixed_array(self.gates.len() as u64)?;
        for &(gate, _) in self.gates {
            data.fixed_array(2)?;
            require(reference(data)? == gate && data.uint()? == self.issue_epoch.get())?;
        }
        require(data.null() && data.bytes()? == digest)?;

        let start = size - data.remaining_len();
        let envelope = data.value()?;
        self.check_envelope(envelope)?;
        require(reference(data)? == self.reservation && data.uint()? == 0)?;
        Ok(MappingRow {
            range: EffectGuestRange::new(self.gpa, self.length).map_err(|_| WireError::Malformed)?,
            key: self.key,
            arguments,
            permit: row_start..size - data.remaining_len(),
            envelope: start..start + envelope.len(),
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

    fn check_gates(&self, data: &mut Decoder<'_>, epoch: NonZeroU64) -> Result<()> {
        require(!self.authorities.is_empty())?;
        data.fixed_array(self.gates.len() as u64)?;
        let mut previous = 0;
        let mut counts = [0usize; 7];
        for &(gate, class) in self.gates {
            data.fixed_array(3)?;
            require(gate.id.get() > previous && reference(data)? == gate)?;
            require(data.uint()? == epoch.get() && data.uint()? == u64::from(class))?;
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
