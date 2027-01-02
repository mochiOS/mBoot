//! 汎用 Linux VM 専用。署名を検証した一覧だけを IPM の審査に渡す。
use ed25519_dalek::SIGNATURE_LENGTH;
use sha2::{Digest, Sha256};

use super::boot::{verify_signature, BootAuthorizationError as Error};

const HEADER: usize = 56;
const PLACED_HEADER: usize = HEADER + 8;
const ROW: usize = 72;
const LIMIT: usize = 32;

pub struct Catalog<'a> {
    body: &'a [u8],
    region: Option<crate::memory::EffectGuestRange>,
}

impl<'a> Catalog<'a> {
    pub fn verify(
        file: &'a [u8], key: [u8; 32], owner: u32, kernel: [u8; 32], input: bool,
    ) -> Result<Self, Error> {
        if input || owner == 0 {
            return Err(Error::ModuleIdentity);
        }
        let header = match file.get(..16) {
            Some(b"mBoot-LinuxMod-1") => HEADER,
            Some(b"mBoot-LinuxMod-2") => PLACED_HEADER,
            _ => return Err(Error::Format),
        };
        if !(header + ROW + SIGNATURE_LENGTH..=header + ROW * LIMIT + SIGNATURE_LENGTH)
            .contains(&file.len())
        {
            return Err(Error::Format);
        }
        let (body, signature) = file.split_at(file.len() - SIGNATURE_LENGTH);
        verify_signature(key, body, signature)?;
        if body[16..20] != owner.to_le_bytes() || body[24..HEADER] != kernel {
            return Err(Error::ModuleIdentity);
        }

        let count = u32::from_le_bytes(body[20..24].try_into().unwrap()) as usize;
        if !(1..=LIMIT).contains(&count) || body.len() != header + ROW * count {
            return Err(Error::Format);
        }
        let region = if header == PLACED_HEADER {
            Some(signed_region(body)?)
        } else {
            None
        };
        Ok(Self { body, region })
    }

    /// 変更案の直前に配置し、Linux と IOMMU で共通の RAM 上限を使う。
    pub fn below_staging(&self, stage: u64) -> Result<u64, Error> {
        let region = self.region.ok_or(Error::Format)?;
        if region.start() + region.length() != stage {
            return Err(Error::ModuleIdentity);
        }
        Ok(region.start())
    }

    pub fn region(&self) -> Option<crate::memory::EffectGuestRange> {
        self.region
    }

    /// 署名済みの行番号から求める。申請者が指定したアドレスや長さは使わない。
    pub(crate) fn placement(&self, index: usize) -> Option<(crate::memory::EffectGuestRange, [u8; 32])> {
        let mut start = self.region?.start();
        for (slot, row) in self.body[PLACED_HEADER..].chunks_exact(ROW).enumerate() {
            let length = row_bytes(row);
            if slot == index {
                let range = crate::memory::EffectGuestRange::new(start, length).ok()?;
                return Some((range, row[32..64].try_into().ok()?));
            }
            start += length;
        }
        None
    }

    pub fn body(&self) -> &'a [u8] {
        self.body
    }
}

fn row_bytes(row: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes(row[64..68].try_into().unwrap())) * 4096
}

// 行順に隙間なく並べる。長さは署名したページ数だけで決まる。
fn signed_region(body: &[u8]) -> Result<crate::memory::EffectGuestRange, Error> {
    let start = u64::from_le_bytes(body[HEADER..PLACED_HEADER].try_into().unwrap());
    let mut length = 0;
    for row in body[PLACED_HEADER..].chunks_exact(ROW) {
        let bytes = row_bytes(row);
        if !(4096..=512 * 4096).contains(&bytes) {
            return Err(Error::Format);
        }
        length += bytes;
    }
    if start == 0 || start > (1 << 52) - length {
        return Err(Error::Format);
    }
    crate::memory::EffectGuestRange::new(start, length).map_err(|_| Error::Format)
}

/// 凍結済みの実行ページをゲスト物理アドレスの昇順で計測する。
/// 同じ命令列でも配置が異なれば同じ認可を使えない。
pub fn measure<'a>(
    pages: impl IntoIterator<Item = (u64, &'a [u8; 4096])>,
) -> Result<([u8; 32], u32), Error> {
    let mut hash = Sha256::new();
    let mut previous = 0;
    let mut count = 0;
    for (address, page) in pages {
        if address <= previous || address & 4095 != 0 || address >= 1 << 52 || count == 512 {
            return Err(Error::Format);
        }
        hash.update(address.to_le_bytes());
        hash.update(page);
        previous = address;
        count += 1;
    }
    if count == 0 {
        return Err(Error::Format);
    }
    Ok((hash.finalize().into(), count))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::vec::Vec;

    #[test]
    fn modules_require_an_owner_specific_signed_list_and_generic_driver() {
        let signer = SigningKey::from_bytes(&[3; 32]);
        let key = signer.verifying_key().to_bytes();
        let mut file = Vec::from(*b"mBoot-LinuxMod-1");
        file.extend(5u32.to_le_bytes());
        file.extend(1u32.to_le_bytes());
        file.extend([9; 32]);
        file.extend([7; 32]);
        file.extend(measure([(4096, &[4; 4096])]).unwrap().0);
        file.extend(1u32.to_le_bytes());
        file.extend(0u32.to_le_bytes());
        file.extend(signer.sign(&file).to_bytes());

        let list = Catalog::verify(&file, key, 5, [9; 32], false).unwrap();
        assert_eq!(list.body().len(), HEADER + ROW);
        assert_eq!(list.region(), None);
        assert!(list.below_staging(0x2000).is_err());
        assert!(Catalog::verify(&file, key, 5, [9; 32], true).is_err());
        assert!(Catalog::verify(&file, key, 6, [9; 32], false).is_err());
        assert!(Catalog::verify(&file, key, 5, [8; 32], false).is_err());
        assert!(Catalog::verify(&[], key, 5, [9; 32], false).is_err());
        for index in [HEADER, HEADER + 32, HEADER + 64, HEADER + 68, HEADER + ROW] {
            file[index] ^= 1;
            assert!(Catalog::verify(&file, key, 5, [9; 32], false).is_err());
            file[index] ^= 1;
        }
    }

    #[test]
    fn relocation_measurement_binds_every_page_and_address() {
        let page = &[1; 4096];
        let expected = measure([(4096, page), (8192, page)]).unwrap();
        assert_eq!(expected.1, 2);
        assert_ne!(expected, measure([(4096, page), (8192, &[2; 4096])]).unwrap());
        assert_ne!(expected, measure([(4096, page), (12288, page)]).unwrap());
        assert!(measure([(4096, page), (4096, page)]).is_err());
        assert!(measure([(8192, page), (4096, page)]).is_err());
        assert!(measure([(4097, page)]).is_err());
        assert!(measure([]).is_err());
    }
}
