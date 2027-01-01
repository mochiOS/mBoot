//! 汎用 Linux VM 専用。署名を検証した一覧だけを IPM の審査に渡す。
use ed25519_dalek::SIGNATURE_LENGTH;
use sha2::{Digest, Sha256};

use super::boot::{verify_signature, BootAuthorizationError as Error};

const HEADER: usize = 56;
const ROW: usize = 72;
const LIMIT: usize = 32;

pub struct Catalog<'a> {
    body: &'a [u8],
}

impl<'a> Catalog<'a> {
    pub fn verify(
        file: &'a [u8], key: [u8; 32], owner: u32, kernel: [u8; 32], input: bool,
    ) -> Result<Self, Error> {
        if input || owner == 0 {
            return Err(Error::ModuleIdentity);
        }
        if !(HEADER + ROW + SIGNATURE_LENGTH..=HEADER + ROW * LIMIT + SIGNATURE_LENGTH)
            .contains(&file.len()) || !file.starts_with(b"mBoot-LinuxMod-1")
        {
            return Err(Error::Format);
        }
        let (body, signature) = file.split_at(file.len() - SIGNATURE_LENGTH);
        verify_signature(key, body, signature)?;
        if body[16..20] != owner.to_le_bytes() || body[24..HEADER] != kernel {
            return Err(Error::ModuleIdentity);
        }

        let count = u32::from_le_bytes(body[20..24].try_into().unwrap()) as usize;
        if !(1..=LIMIT).contains(&count) || body.len() != HEADER + ROW * count {
            return Err(Error::Format);
        }
        Ok(Self { body })
    }

    pub fn body(&self) -> &'a [u8] {
        self.body
    }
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
