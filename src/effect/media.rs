//! Immutable media index embedded in the signed firmware application.
//! Hashes are positional. Never verify a slice and then reread it from DMA memory.
use sha2::{Digest, Sha256};

pub const UNIT: usize = 64 * 1024;

pub struct Index<'a> {
    hashes: &'a [u8],
    bytes: usize,
}

impl<'a> Index<'a> {
    pub fn open(hashes: &'a [u8], bytes: usize) -> Option<Self> {
        if bytes == 0 || bytes % 512 != 0 || hashes.len() != bytes.div_ceil(UNIT).checked_mul(32)? {
            return None;
        }
        Some(Self { hashes, bytes })
    }

    /// Read contiguous runs into a private, initially untrusted snapshot. Only
    /// full zero units identified by the embedded index can be reconstructed.
    /// The caller must still verify the complete snapshot after DMA stops.
    pub fn read_sparse<E>(
        &self,
        offset: usize,
        dst: &mut [u8],
        mut read: impl FnMut(usize, &mut [u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        static ZERO: [u8; UNIT] = [0; UNIT];
        let digest = Sha256::digest(ZERO);
        let mut start = 0;
        for i in 0..dst.len() / UNIT {
            let pos = i * UNIT;
            let Some(at) = offset.checked_add(pos) else { break };
            if at >= self.bytes || at % UNIT != 0 || self.bytes - at < UNIT {
                break;
            }
            let hash = at / UNIT * 32;
            if self.hashes[hash..hash + 32] != digest[..] {
                continue;
            }
            if start < pos {
                read(offset + start, &mut dst[start..pos])?;
            }
            dst[pos..pos + UNIT].fill(0);
            start = pos + UNIT;
        }
        if start < dst.len() {
            read(offset + start, &mut dst[start..])?;
        }
        Ok(())
    }

    pub fn matches(&self, offset: usize, private: &[u8]) -> bool {
        if offset >= self.bytes || offset % UNIT != 0
            || private.len() != (self.bytes - offset).min(UNIT)
        {
            return false;
        }
        let start = offset / UNIT * 32;
        self.hashes[start..start + 32] == Sha256::digest(private)[..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_snapshot_keeps_offsets_and_propagates_io_errors() {
        let mut table = [0; 32 * 6];
        for (i, value) in [7u8, 0, 1, 2, 0, 0].into_iter().enumerate() {
            let len = if i == 5 { 512 } else { UNIT };
            table[i * 32..][..32].copy_from_slice(&Sha256::digest(&[value; UNIT][..len]));
        }
        let index = Index::open(&table, 5 * UNIT + 512).unwrap();
        let mut out = [0xff; 4 * UNIT + 512];
        let mut calls = 0;
        index.read_sparse(UNIT, &mut out, |at, bytes| {
            calls += 1;
            if calls == 1 {
                assert_eq!((at, bytes.len()), (2 * UNIT, 2 * UNIT));
                bytes[..UNIT].fill(1);
                bytes[UNIT..].fill(2);
            } else {
                assert_eq!((at, bytes.len()), (5 * UNIT, 512));
                bytes.fill(0);
            }
            Ok::<_, ()>(())
        }).unwrap();
        assert_eq!(calls, 2);
        for (i, bytes) in out.chunks(UNIT).enumerate() {
            assert!(index.matches((i + 1) * UNIT, bytes));
        }
        assert_eq!(index.read_sparse(UNIT, &mut out, |_, _| Err(7)), Err(7));
    }

    #[test]
    fn exact_position_length_and_contents() {
        let first = [1; UNIT];
        let tail = [2; 512];
        let mut table = [0; 64];
        table[..32].copy_from_slice(&Sha256::digest(first));
        table[32..].copy_from_slice(&Sha256::digest(tail));
        assert!(Index::open(&table[..63], UNIT + 512).is_none());
        assert!(Index::open(&table, UNIT).is_none());
        let index = Index::open(&table, UNIT + 512).unwrap();
        assert!(index.matches(0, &first));
        assert!(index.matches(UNIT, &tail));
        assert!(!index.matches(0, &tail));
        assert!(!index.matches(UNIT, &[1; 512]));
        assert!(!index.matches(UNIT + 512, &[]));
        assert!(!index.matches(usize::MAX, &tail));
    }
}
