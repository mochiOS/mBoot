use core::num::NonZeroU64;

use crate::domain::DomainId;

use super::cbor::Decoder;

const MAX_PAYLOAD: usize = 1024 * 1024;
pub(super) const HEADER_LEN: usize = 24;
type Result<T> = core::result::Result<T, WireError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Malformed,
    WrongEndpoint,
    ReplayedSequence,
    WrongDirection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainGeneration {
    pub domain: DomainId,
    pub generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference {
    pub id: NonZeroU64,
    pub generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlanKey {
    pub operation: Reference,
    pub step: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deadline {
    pub clock_epoch: NonZeroU64,
    pub not_before: u64,
    pub expires_at: u64,
}

impl Deadline {
    pub(super) fn read_optional(data: &mut Decoder<'_>) -> Result<Option<Self>> {
        if data.null() {
            return Ok(None);
        }
        data.fixed_array(3)?;
        Self::new(nonzero(data.uint()?)?, data.uint()?, data.uint()?).map(Some)
    }

    fn new(clock_epoch: NonZeroU64, not_before: u64, expires_at: u64) -> Result<Self> {
        if not_before >= expires_at {
            return Err(WireError::Malformed);
        }
        Ok(Self {
            clock_epoch,
            not_before,
            expires_at,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan<'a> {
    pub key: PlanKey,
    pub issue_epoch: NonZeroU64,
    pub contract: &'a str,
    pub target: Reference,
    pub arguments: &'a [u8],
    pub envelope: &'a [u8],
    pub stop_reservation: Reference,
    encoded: &'a [u8],
}

impl<'a> Plan<'a> {
    pub const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Execute {
    pub key: PlanKey,
    pub issue_epoch: NonZeroU64,
    pub deadline: Option<Deadline>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Publish {
    pub expected_generation: NonZeroU64,
    pub candidate: Reference,
    pub digest: [u8; 32],
    pub projection: Reference,
    pub projection_digest: [u8; 32],
    pub deadline: Option<Deadline>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlRequest<'a> {
    Register(Plan<'a>),
    Execute(Execute),
    Close {
        control: Reference,
        target: Reference,
        issue_epoch: NonZeroU64,
        cause: &'a [u8],
    },
    Status {
        reference: Reference,
        step: Option<u32>,
    },
    Publish(Publish),
    StateStatus,
    ViewAcquire(NonZeroU64),
    ViewRelease(Reference),
}

/// MBOOT-owned endpoint state. The caller supplies the VM-exit owner and the
/// generation of the protected channel, never values taken from the frame.
pub struct ControlEndpoint {
    identity: EndpointIdentity,
    last_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointIdentity {
    pub ipm: DomainGeneration,
    pub channel: NonZeroU64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AuthenticatedRequest<'a> {
    endpoint: EndpointIdentity,
    sequence: NonZeroU64,
    request: ControlRequest<'a>,
}

impl<'a> AuthenticatedRequest<'a> {
    pub const fn endpoint(&self) -> EndpointIdentity {
        self.endpoint
    }

    pub const fn sequence(&self) -> NonZeroU64 {
        self.sequence
    }

    pub const fn request(&self) -> &ControlRequest<'a> {
        &self.request
    }
}

impl ControlEndpoint {
    pub const fn new(ipm: DomainGeneration, channel: NonZeroU64) -> Self {
        Self {
            identity: EndpointIdentity { ipm, channel },
            last_sequence: 0,
        }
    }

    /// The frame must have been copied into MBOOT-owned memory while all guest
    /// writers to its source were stopped. The returned view borrows that copy.
    pub fn receive<'a>(
        &mut self,
        owner: DomainGeneration,
        channel: NonZeroU64,
        frame: &'a [u8],
    ) -> Result<AuthenticatedRequest<'a>> {
        if owner != self.identity.ipm || channel != self.identity.channel {
            return Err(WireError::WrongEndpoint);
        }
        let (header, payload) = frame
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(WireError::Malformed)?;
        if &header[..8] != b"EAP1\x01\0\0\0" || header[10..12] != [0, 0] {
            return Err(WireError::Malformed);
        }
        let declared = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
        if declared != payload.len() || declared > MAX_PAYLOAD {
            return Err(WireError::Malformed);
        }
        let sequence = nonzero(u64::from_le_bytes(header[16..24].try_into().unwrap()))?;
        if sequence.get() <= self.last_sequence {
            return Err(WireError::ReplayedSequence);
        }
        let kind = u16::from_le_bytes(header[8..10].try_into().unwrap());
        let request = decode_request(kind, payload)?;
        self.last_sequence = sequence.get();
        Ok(AuthenticatedRequest {
            endpoint: self.identity,
            sequence,
            request,
        })
    }
}

fn decode_request(kind: u16, payload: &[u8]) -> Result<ControlRequest<'_>> {
    let mut data = Decoder::new(payload);
    let request = match kind {
        1 => {
            data.fixed_array(8)?;
            let key = plan_key(&mut data)?;
            let issue_epoch = nonzero(data.uint()?)?;
            let contract = data.text()?;
            if contract.is_empty()
                || contract.len() > 255
                || !contract.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(WireError::Malformed);
            }
            ControlRequest::Register(Plan {
                key,
                issue_epoch,
                contract,
                target: reference(&mut data)?,
                arguments: data.value()?,
                envelope: data.value()?,
                stop_reservation: reference(&mut data)?,
                encoded: payload,
            })
        }
        2 => {
            data.fixed_array(6)?;
            let key = plan_key(&mut data)?;
            let issue_epoch = nonzero(data.uint()?)?;
            let deadline = if data.null() {
                if !data.null() || !data.null() {
                    return Err(WireError::Malformed);
                }
                None
            } else {
                let not_before = data.uint()?;
                let expires_at = data.uint()?;
                let clock_epoch = nonzero(data.uint()?)?;
                Some(Deadline::new(clock_epoch, not_before, expires_at)?)
            };
            ControlRequest::Execute(Execute {
                key,
                issue_epoch,
                deadline,
            })
        }
        3 => {
            data.fixed_array(4)?;
            ControlRequest::Close {
                control: reference(&mut data)?,
                target: reference(&mut data)?,
                issue_epoch: nonzero(data.uint()?)?,
                cause: data.value()?,
            }
        }
        4 => {
            data.fixed_array(2)?;
            let reference = reference(&mut data)?;
            let step = if data.null() {
                None
            } else {
                Some(step(&mut data)?)
            };
            ControlRequest::Status { reference, step }
        }
        7 => {
            data.fixed_array(6)?;
            let expected_generation = nonzero(data.uint()?)?;
            let candidate = reference(&mut data)?;
            let digest = digest32(&mut data)?;
            let projection = reference(&mut data)?;
            let projection_digest = digest32(&mut data)?;
            let deadline = Deadline::read_optional(&mut data)?;
            ControlRequest::Publish(Publish {
                expected_generation,
                candidate,
                digest,
                projection,
                projection_digest,
                deadline,
            })
        }
        8 => {
            data.fixed_array(0)?;
            ControlRequest::StateStatus
        }
        9 => {
            data.fixed_array(1)?;
            ControlRequest::ViewAcquire(nonzero(data.uint()?)?)
        }
        10 => {
            data.fixed_array(1)?;
            ControlRequest::ViewRelease(reference(&mut data)?)
        }
        5 | 6 => return Err(WireError::WrongDirection),
        _ => return Err(WireError::Malformed),
    };
    data.finish()?;
    Ok(request)
}

pub(super) fn nonzero(value: u64) -> Result<NonZeroU64> {
    NonZeroU64::new(value).ok_or(WireError::Malformed)
}

pub(super) fn reference(data: &mut Decoder<'_>) -> Result<Reference> {
    data.fixed_array(2)?;
    Ok(Reference {
        id: nonzero(data.uint()?)?,
        generation: nonzero(data.uint()?)?,
    })
}

fn digest32(data: &mut Decoder<'_>) -> Result<[u8; 32]> {
    data.bytes()?.try_into().map_err(|_| WireError::Malformed)
}

fn step(data: &mut Decoder<'_>) -> Result<u32> {
    u32::try_from(nonzero(data.uint()?)?.get()).map_err(|_| WireError::Malformed)
}

pub(super) fn plan_key(data: &mut Decoder<'_>) -> Result<PlanKey> {
    Ok(PlanKey {
        operation: reference(data)?,
        step: step(data)?,
    })
}
