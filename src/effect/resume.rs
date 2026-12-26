//! 固定契約から得た停止証拠を、登録順に再開表の全行と照合する。
use core::num::NonZeroU64;

use super::cbor::Decoder;
use super::wire::reference;
use super::{Reference, WireError};

pub(super) struct StoppedGate<'a> {
    pub gate: Reference,
    pub epoch: NonZeroU64,
    pub successor: NonZeroU64,
    pub control: Reference,
    pub digest: &'a [u8; 32],
}

/// 検査中はゲートを変更しない。余分な行や末尾のデータも公開前に拒否する。
pub(super) fn verify<'a>(
    mut data: Decoder<'_>,
    expected: impl ExactSizeIterator<Item = StoppedGate<'a>>,
) -> Result<(), WireError> {
    if expected.len() == 0 {
        return Err(WireError::Malformed);
    }

    data.fixed_array(expected.len() as u64)?;
    let mut previous = 0;
    for row in expected {
        if row.gate.id.get() <= previous || row.epoch.checked_add(1) != Some(row.successor) {
            return Err(WireError::Malformed);
        }

        data.fixed_array(5)?;
        if reference(&mut data)? != row.gate
            || data.uint()? != row.epoch.get()
            || data.uint()? != row.successor.get()
            || reference(&mut data)? != row.control
            || data.bytes()? != row.digest
        {
            return Err(WireError::Malformed);
        }
        previous = row.gate.id.get();
    }
    data.finish()
}
