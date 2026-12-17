//! The descriptor and sealed candidates live in mBoot, separate from guest RAM.
use sha2::{Digest, Sha256};

pub const IPM_DOMAIN: u32 = 4;
pub const CONTROL: u64 = 0x4541_0102;
pub const SEAL: u64 = 0x4541_0103;
pub const MAP: u64 = 0x4541_0104;
pub const STATUS_EXCHANGE: u64 = 0x4541_0105;
pub const MAPPING_STOPPED: u64 = 0x4541_0106;
pub const PAGE: u64 = 0x31000;
pub const MAPPING_PAGE: u64 = 0x32000;
pub const MAPPING_DOMAIN: u32 = 1;
pub const FRAME_LIMIT: usize = 128;
pub const STATUS_PREFIX: usize = 16;
pub const CANDIDATE_LIMIT: usize = 64;

// Diagnostic memory.map_region.v1 plan: target and resource references,
// resource offset, 4 KiB length, target GPA, and read-only permission.
const MAPPING_PLAN: [u8; 17] = [
    0x86, 0x82, 1, 1, 0x82, 1, 1, 0, 0x19, 0x10, 0, 0x1a, 0, 3, 0x20, 0, 1,
];

const HEADER: usize = 24;
const CLOSE_GATE: u16 = 3;
const STATUS: u16 = 4;
const STATUS_SELECTOR: [u8; 5] = [0x82, 0x82, 1, 1, 0xf6];
const REPLY: u16 = 6;
const PUBLISH: u16 = 7;
const OK: u8 = 0;
const DENIED: u8 = 1;
const INVALID: u8 = 2;
const CONFLICT: u8 = 3;

struct Candidate {
    data: [u8; CANDIDATE_LIMIT],
    size: usize,
}

pub struct Publication {
    store: [Option<Candidate>; 4],
    generation: u64,
    current: Option<u64>,
    gate_open: bool,
    mapping_issued: bool,
    last_sequence: u64,
    last_status: Option<(u64, u64)>,
}

impl Publication {
    pub const fn new() -> Self {
        Self {
            store: [None, None, None, None],
            generation: 1,
            current: None,
            gate_open: true,
            mapping_issued: false,
            last_sequence: 0,
            last_status: None,
        }
    }

    pub fn seal(&mut self, source: &[u8]) -> Option<u64> {
        if !self.gate_open || source.is_empty() || source.len() > CANDIDATE_LIMIT {
            return None;
        }
        let index = self.store.iter().position(Option::is_none)?;
        let mut data = [0; CANDIDATE_LIMIT];
        data[..source.len()].copy_from_slice(source);
        self.store[index] = Some(Candidate {
            data,
            size: source.len(),
        });
        Some(index as u64 + 1)
    }

    pub fn close(&mut self) {
        self.gate_open = false;
    }

    pub fn gate_open(&self) -> bool {
        self.gate_open
    }

    pub fn issue_mapping(&mut self, generation: u64, tag: u64) -> bool {
        if !self.gate_open
            || self.mapping_issued
            || self.generation != generation
            || self.current != Some(tag)
        {
            return false;
        }
        let Some(candidate) = self.candidate(tag) else {
            return false;
        };
        if candidate != MAPPING_PLAN {
            return false;
        }
        self.mapping_issued = true;
        true
    }

    fn candidate(&self, tag: u64) -> Option<&[u8]> {
        let id = usize::try_from(tag.checked_sub(1)?).ok()?;
        let candidate = self.store.get(id)?.as_ref()?;
        Some(&candidate.data[..candidate.size])
    }

    pub fn control(&mut self, frame: &mut [u8; FRAME_LIMIT], size: usize) -> Option<usize> {
        let (kind, sequence, payload) = control_request(frame.get(..size)?)?;
        if sequence <= self.last_sequence {
            return None;
        }
        let mut input = Input(payload);
        let (status, descriptor) = match kind {
            PUBLISH => self.publish(&mut input),
            STATUS if input.take(STATUS_SELECTOR.len())? == STATUS_SELECTOR && input.finished() => {
                (OK, true)
            }
            CLOSE_GATE
                if input.take(9)? == [0x84, 0x82, 1, 1, 0x82, 1, 1, 1, 0] && input.finished() =>
            {
                self.close();
                (OK, false)
            }
            _ => (INVALID, false),
        };
        self.last_sequence = sequence;
        Some(self.reply(frame, sequence, status, descriptor))
    }

    pub fn exchange_status(
        &mut self,
        generation: u64,
        frame: &mut [u8; FRAME_LIMIT],
        size: usize,
    ) -> Option<usize> {
        let (kind, sequence, payload) = control_request(frame.get(..size)?)?;
        if kind != STATUS || payload != STATUS_SELECTOR {
            return None;
        }
        if self.last_status.is_some_and(|(previous_generation, previous_sequence)| {
            generation < previous_generation
                || (generation == previous_generation && sequence <= previous_sequence)
        }) {
            return None;
        }
        self.last_status = Some((generation, sequence));
        Some(self.reply(frame, sequence, OK, true))
    }

    fn reply(&self, frame: &mut [u8; FRAME_LIMIT], sequence: u64, status: u8, descriptor: bool) -> usize {
        frame[..HEADER].fill(0);
        frame[..8].copy_from_slice(b"EAP1\x01\0\0\0");
        frame[8..10].copy_from_slice(&REPLY.to_le_bytes());
        frame[16..24].copy_from_slice(&sequence.to_le_bytes());
        frame[HEADER..HEADER + 3].copy_from_slice(&[0x82, status, 0xf6]);
        let mut end = HEADER + 3;
        if descriptor {
            frame[HEADER + 2] = 0x82;
            end += write_uint(&mut frame[end..], self.generation);
            if let Some(candidate) = self.current {
                frame[end] = 0x82;
                end += 1;
                end += write_uint(&mut frame[end..], candidate);
                end += write_uint(&mut frame[end..], 1);
            } else {
                frame[end] = 0xf6;
                end += 1;
            }
        }
        frame[12..16].copy_from_slice(&((end - HEADER) as u32).to_le_bytes());
        end
    }

    fn publish(&mut self, input: &mut Input<'_>) -> (u8, bool) {
        let Some((expected, tag, digest, timed)) = input.publication() else {
            return (INVALID, false);
        };
        // The diagnostic does not have a trusted clock interval for publication.
        if !self.gate_open || self.mapping_issued || timed {
            return (DENIED, false);
        }
        if expected != self.generation {
            return (CONFLICT, false);
        }
        let Some(candidate) = self.candidate(tag) else {
            return (INVALID, false);
        };
        if Sha256::digest(candidate).as_slice() != digest {
            return (INVALID, false);
        }
        let Some(next) = self.generation.checked_add(1) else {
            self.close();
            return (DENIED, false);
        };
        // Only the mBoot dispatcher can enter this method. Gate closure and
        // both descriptor fields use that same serialized dispatch order.
        self.current = Some(tag);
        self.generation = next;
        (OK, true)
    }
}

fn control_request(frame: &[u8]) -> Option<(u16, u64, &[u8])> {
    let (header, payload) = frame.split_at_checked(HEADER)?;
    if payload.is_empty()
        || &header[..8] != b"EAP1\x01\0\0\0"
        || header[10..12] != [0, 0]
        || u32::from_le_bytes(header[12..16].try_into().ok()?) as usize != payload.len()
    {
        return None;
    }
    let kind = u16::from_le_bytes(header[8..10].try_into().ok()?);
    let sequence = u64::from_le_bytes(header[16..24].try_into().ok()?);
    (sequence != 0).then_some((kind, sequence, payload))
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (item, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(item)
    }

    fn finished(&self) -> bool {
        self.0.is_empty()
    }

    fn uint(&mut self) -> Option<u64> {
        let tag = self.take(1)?[0];
        if tag < 24 {
            return Some(u64::from(tag));
        }
        let width = match tag {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return None,
        };
        let value = self
            .take(width)?
            .iter()
            .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
        let minimum = match width {
            1 => 24,
            2 => 256,
            4 => 65_536,
            _ => 4_294_967_296,
        };
        (value >= minimum).then_some(value)
    }

    fn publication(&mut self) -> Option<(u64, u64, &'a [u8], bool)> {
        if self.take(1)? != [0x84] {
            return None;
        }
        let generation = self.uint()?;
        if generation == 0 || self.take(1)? != [0x82] {
            return None;
        }
        let id = self.uint()?;
        if id == 0 || self.uint()? != 1 || self.take(2)? != [0x58, 32] {
            return None;
        }
        let digest = self.take(32)?;
        let timed = match self.take(1)?[0] {
            0xf6 => false,
            0x83 => {
                let epoch = self.uint()?;
                let start = self.uint()?;
                let end = self.uint()?;
                if epoch == 0 || start >= end {
                    return None;
                }
                true
            }
            _ => return None,
        };
        self.finished().then_some((generation, id, digest, timed))
    }
}

fn write_uint(output: &mut [u8], value: u64) -> usize {
    if value < 24 {
        output[0] = value as u8;
        return 1;
    }
    let (tag, width) = match value {
        0..=255 => (24, 1),
        256..=65_535 => (25, 2),
        65_536..=4_294_967_295 => (26, 4),
        _ => (27, 8),
    };
    output[0] = tag;
    output[1..=width].copy_from_slice(&value.to_be_bytes()[8 - width..]);
    width + 1
}
