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
