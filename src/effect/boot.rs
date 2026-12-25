use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use super::{cbor::Decoder, WireError};

const HEADER_LEN: usize = 128;
const SIGNATURE_LEN: usize = 64;
const MAX_MODULES: usize = 64;
const MAX_EAM_SIZE: usize = 16 * 1024 * 1024;
const DOMAIN: &[u8] = b"EA-EAM-1.0\0";

type Result<T> = core::result::Result<T, BootAuthorizationError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootAuthorizationError {
    CatalogDigest,
    CatalogOrder,
    MissingOrExtraModule,
    ModuleIdentity,
    ModuleDigest,
    ModuleSignature,
    Format,
    ScratchTooSmall,
}

impl From<WireError> for BootAuthorizationError {
    fn from(_: WireError) -> Self {
        Self::Format
    }
}

/// Authenticated EAM entries in sorted module-name order. The expected catalog
/// digest comes from the trusted launch configuration, as does the domain image
/// digest. An application certificate never supplies an EAM authorization.
pub struct ModuleCatalog<'a> {
    bytes: &'a [u8],
    count: u64,
}

#[derive(Clone, Copy)]
struct ModulePin<'a> {
    name: &'a str,
    version: [u16; 3],
    payload_digest: [u8; 32],
    public_key: [u8; 32],
}

/// The complete immutable module set, in catalog order. The IPM loader must
/// still resolve definitions, check bytecode and certify the initial state.
#[derive(Debug)]
pub struct VerifiedModules<'a> {
    files: &'a [&'a [u8]],
}

impl<'a> VerifiedModules<'a> {
    pub const fn files(&self) -> &'a [&'a [u8]] {
        self.files
    }
}

impl<'a> ModuleCatalog<'a> {
    /// Each entry is [moduleName, version, payloadSha256, rawEd25519PublicKey].
    pub fn authenticate(bytes: &'a [u8], trusted_digest: [u8; 32]) -> Result<Self> {
        if bytes.len() > MAX_EAM_SIZE {
            return Err(BootAuthorizationError::Format);
        }
        if sha256(bytes) != trusted_digest {
            return Err(BootAuthorizationError::CatalogDigest);
        }
        let catalog = Self::read_prefix(bytes)?;
        if catalog.bytes.len() != bytes.len() {
            return Err(BootAuthorizationError::Format);
        }
        Ok(catalog)
    }

    fn read_prefix(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Decoder::new(bytes);
        let count = reader.array()?;
        if count == 0 || count > MAX_MODULES as u64 {
            return Err(BootAuthorizationError::Format);
        }
        let mut preceding = None;
        for _ in 0..count {
            let pin = ModulePin::read(&mut reader)?;
            if preceding.is_some_and(|name| name >= pin.name) {
                return Err(BootAuthorizationError::CatalogOrder);
            }
            preceding = Some(pin.name);
        }
        Ok(Self {
            bytes: &bytes[..bytes.len() - reader.remaining_len()],
            count,
        })
    }

    /// The manifest pins the entire native boot module: the canonical catalog
    /// followed by signed EAM files in catalog order. No file paths are resolved.
    pub fn verify_boot_image(
        bytes: &'a [u8],
        trusted_digest: [u8; 32],
        scratch: &mut [u8],
    ) -> Result<usize> {
        if sha256(bytes) != trusted_digest {
            return Err(BootAuthorizationError::CatalogDigest);
        }
        let catalog = Self::read_prefix(bytes)?;
        let mut remaining = &bytes[catalog.bytes.len()..];
        if remaining.len() > 64 * 1024 * 1024 {
            return Err(BootAuthorizationError::Format);
        }
        let mut files: [&[u8]; MAX_MODULES] = [&[]; MAX_MODULES];
        let files = &mut files[..catalog.count as usize];
        for slot in files.iter_mut() {
            let length = remaining
                .get(16..24)
                .ok_or(BootAuthorizationError::MissingOrExtraModule)?;
            let payload = u64::from_le_bytes(length.try_into().unwrap());
            let size = usize::try_from(payload)
                .ok()
                .and_then(|len| len.checked_add(HEADER_LEN + SIGNATURE_LEN))
                .ok_or(BootAuthorizationError::Format)?;
            (*slot, remaining) = remaining
                .split_at_checked(size)
                .ok_or(BootAuthorizationError::Format)?;
        }
        if !remaining.is_empty() {
            return Err(BootAuthorizationError::MissingOrExtraModule);
        }
        catalog.verify_all(files, scratch)?;
        Ok(files.len())
    }

    /// Verify every file before exposing a set to the loader. The caller keeps
    /// the files in memory that guests cannot modify. Scratch is reusable
    /// storage for one signature message, at least file_size - 64 + 11 bytes.
    pub fn verify_all<'f>(
        &self,
        files: &'f [&'f [u8]],
        scratch: &mut [u8],
    ) -> Result<VerifiedModules<'f>> {
        if self.count != files.len() as u64 {
            return Err(BootAuthorizationError::MissingOrExtraModule);
        }
        let mut reader = Decoder::new(self.bytes);
        reader.array()?;
        for file in files {
            ModulePin::read(&mut reader)?.verify(file, scratch)?;
        }
        reader.finish()?;
        Ok(VerifiedModules { files })
    }
}

impl<'a> ModulePin<'a> {
    fn read(reader: &mut Decoder<'a>) -> Result<Self> {
        reader.fixed_array(4)?;
        let name = reader.text()?;
        if !valid_module_name(name) {
            return Err(BootAuthorizationError::Format);
        }
        let version = version(reader)?;
        let payload_digest = reader
            .bytes()?
            .try_into()
            .map_err(|_| BootAuthorizationError::Format)?;
        let public_key = reader
            .bytes()?
            .try_into()
            .map_err(|_| BootAuthorizationError::Format)?;
        Ok(Self {
            name,
            version,
            payload_digest,
            public_key,
        })
    }

    fn verify(self, file: &[u8], scratch: &mut [u8]) -> Result<()> {
        if !(HEADER_LEN + SIGNATURE_LEN..=MAX_EAM_SIZE).contains(&file.len()) {
            return Err(BootAuthorizationError::Format);
        }
        let (header, tail) = file
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(BootAuthorizationError::Format)?;
        if &header[..16] != b"EAM1\x01\0\0\0\x80\0\0\0\0\0\0\0"
            || header[88..92] != [1, 0, 64, 0]
            || header[92..] != [0; 36]
        {
            return Err(BootAuthorizationError::Format);
        }
        let payload_len = tail.len() - SIGNATURE_LEN;
        if u64::from_le_bytes(header[16..24].try_into().unwrap()) != payload_len as u64 {
            return Err(BootAuthorizationError::Format);
        }
        let (payload, signature) = tail.split_at(payload_len);
        let actual_digest = sha256(payload);
        if actual_digest != self.payload_digest || header[24..56] != actual_digest {
            return Err(BootAuthorizationError::ModuleDigest);
        }
        if header[56..88] != sha256(&self.public_key) {
            return Err(BootAuthorizationError::ModuleSignature);
        }
        let signed = &file[..file.len() - SIGNATURE_LEN];
        let message = scratch
            .get_mut(..DOMAIN.len() + signed.len())
            .ok_or(BootAuthorizationError::ScratchTooSmall)?;
        let (prefix, body) = message.split_at_mut(DOMAIN.len());
        prefix.copy_from_slice(DOMAIN);
        body.copy_from_slice(signed);
        verify_signature(self.public_key, message, signature)?;

        let mut reader = Decoder::new(payload);
        reader.fixed_array(9)?;
        if reader.text()? != self.name || version(&mut reader)? != self.version {
            return Err(BootAuthorizationError::ModuleIdentity);
        }
        for _ in 0..7 {
            reader.value()?;
        }
        reader.finish()?;
        Ok(())
    }
}

fn version(reader: &mut Decoder<'_>) -> Result<[u16; 3]> {
    reader.fixed_array(3)?;
    let mut version = [0; 3];
    for part in &mut version {
        *part = reader
            .uint()?
            .try_into()
            .map_err(|_| BootAuthorizationError::Format)?;
    }
    Ok(version)
}

fn valid_module_name(name: &str) -> bool {
    if name.len() > 255 || name == "::ea" || name.starts_with("::ea::") {
        return false;
    }
    name.strip_prefix("::").is_some_and(|qualified| {
        qualified.split("::").all(|part| {
            part.as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
    })
}

fn verify_signature(public_key: [u8; 32], message: &[u8], signature: &[u8]) -> Result<()> {
    let invalid = BootAuthorizationError::ModuleSignature;
    let key = VerifyingKey::from_bytes(&public_key).map_err(|_| invalid)?;
    if key.is_weak() || key.to_edwards().compress().to_bytes() != public_key {
        return Err(invalid);
    }
    let signature = Signature::from_slice(signature).map_err(|_| invalid)?;
    key.verify_strict(message, &signature).map_err(|_| invalid)
}

/// 変更規則専用の鍵は信頼済み起動設定から受け取る。ゲストが渡した鍵は使用しない。
/// 返した署名対象の内容と対象ページは IPM が照合する。
pub fn verify_code_rule(file: &[u8], pinned_key: [u8; 32]) -> Result<&[u8]> {
    const HEADER: usize = 96;
    const MAX_EDITS: usize = 256;
    const MAX_BODY: usize = HEADER + 4 * MAX_EDITS + 2 * 4096;
    if !(HEADER + 6 + SIGNATURE_LEN..=MAX_BODY + SIGNATURE_LEN).contains(&file.len())
        || !(file.starts_with(b"mBoot-CodeRule-1") || file.starts_with(b"mBoot-CodeList-1"))
    {
        return Err(BootAuthorizationError::Format);
    }

    let (body, signature) = file.split_at(file.len() - SIGNATURE_LEN);
    verify_signature(pinned_key, body, signature)?;
    Ok(body)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    extern crate std;

    use ed25519_dalek::{Signer, SigningKey};
    use std::{vec, vec::Vec};

    use super::*;

    #[test]
    fn code_rule_binds_context_and_edits_to_pinned_key() {
        let key = SigningKey::from_bytes(&[8; 32]);
        let pinned = key.verifying_key().to_bytes();
        let mut file = b"mBoot-CodeRule-1".to_vec();
        file.extend([1; 32]);
        file.extend([2; 32]);
        file.extend(0x1000000_u64.to_le_bytes());
        file.extend(5_u32.to_le_bytes());
        file.extend(1_u32.to_le_bytes());
        file.extend([12, 0, 1, 0, 0x90, 0xcc]);
        file.extend(key.sign(&file).to_bytes());
        assert_eq!(verify_code_rule(&file, pinned).unwrap(), &file[..102]);

        let other = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        assert!(verify_code_rule(&file, other).is_err());
        for index in [0, 16, 48, 80, 88, 92, 96, 100, 101, 102] {
            file[index] ^= 1;
            assert!(verify_code_rule(&file, pinned).is_err());
            file[index] ^= 1;
        }
        file.pop();
        assert!(verify_code_rule(&file, pinned).is_err());
    }

    const PAYLOAD: &[u8] = b"\x89\x66::demo\x83\x01\x00\x00\x80\x80\x80\x80\x80\x80\x80";

    fn signed(key: &SigningKey) -> Vec<u8> {
        signed_payload(key, PAYLOAD)
    }

    fn signed_payload(key: &SigningKey, payload: &[u8]) -> Vec<u8> {
        let mut file = vec![0; HEADER_LEN];
        file[..16].copy_from_slice(b"EAM1\x01\0\0\0\x80\0\0\0\0\0\0\0");
        file[16..24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        file[24..56].copy_from_slice(&sha256(payload));
        file[56..88].copy_from_slice(&sha256(key.verifying_key().as_bytes()));
        file[88..92].copy_from_slice(&[1, 0, 64, 0]);
        file.extend(payload);
        let message = [DOMAIN, &file].concat();
        file.extend(key.sign(&message).to_bytes());
        file
    }

    fn entry(key: &SigningKey, name: &[u8; 6]) -> Vec<u8> {
        pin(key, name, PAYLOAD)
    }

    fn pin(key: &SigningKey, name: &[u8; 6], payload: &[u8]) -> Vec<u8> {
        let mut entry = vec![0x84, 0x66];
        entry.extend(name);
        entry.extend([0x83, 1, 0, 0, 0x58, 32]);
        entry.extend(sha256(payload));
        entry.extend([0x58, 32]);
        entry.extend(key.verifying_key().as_bytes());
        entry
    }

    #[test]
    fn measured_catalog_requires_all_authorized_modules_and_the_exact_identity() {
        let key = SigningKey::from_bytes(&[8; 32]);
        let bytes = [vec![0x81], entry(&key, b"::demo")].concat();
        assert!(matches!(
            ModuleCatalog::authenticate(&bytes, [0; 32]),
            Err(BootAuthorizationError::CatalogDigest)
        ));
        let catalog = ModuleCatalog::authenticate(&bytes, sha256(&bytes)).unwrap();
        let file = signed(&key);
        let files = [file.as_slice()];
        let verified = catalog.verify_all(&files, &mut [0; 512]).unwrap();
        assert_eq!(verified.files(), files);
        assert!(matches!(
            catalog.verify_all(&[], &mut [0; 512]),
            Err(BootAuthorizationError::MissingOrExtraModule)
        ));
        assert!(matches!(
            catalog.verify_all(&files, &mut []),
            Err(BootAuthorizationError::ScratchTooSmall)
        ));

        let wrong = [vec![0x81], entry(&key, b"::else")].concat();
        let wrong = ModuleCatalog::authenticate(&wrong, sha256(&wrong)).unwrap();
        assert!(matches!(
            wrong.verify_all(&files, &mut [0; 512]),
            Err(BootAuthorizationError::ModuleIdentity)
        ));
    }

    #[test]
    fn invalid_second_module_rejects_the_entire_boot_set() {
        use BootAuthorizationError::{Format, ModuleDigest, ModuleSignature};

        let key = SigningKey::from_bytes(&[8; 32]);
        let mut payload = PAYLOAD.to_vec();
        payload[2..8].copy_from_slice(b"::next");
        let bytes = [
            vec![0x82],
            entry(&key, b"::demo"),
            pin(&key, b"::next", &payload),
        ]
        .concat();
        let catalog = ModuleCatalog::authenticate(&bytes, sha256(&bytes)).unwrap();
        let first = signed(&key);
        let mut second = signed_payload(&key, &payload);
        let mut scratch = [0; 512];
        let signature = second.len() - SIGNATURE_LEN;

        for (offset, expected) in [
            (0, Format),
            (4, Format),
            (8, Format),
            (12, Format),
            (16, Format),
            (24, ModuleDigest),
            (56, ModuleSignature),
            (88, Format),
            (90, Format),
            (92, Format),
            (HEADER_LEN - 1, Format),
            (HEADER_LEN, ModuleDigest),
            (signature, ModuleSignature),
        ] {
            second[offset] ^= 1;
            let files = [first.as_slice(), second.as_slice()];
            assert_eq!(catalog.verify_all(&files, &mut scratch).unwrap_err(), expected);
            second[offset] ^= 1;
        }

        let files = [first.as_slice(), second.as_slice()];
        assert_eq!(catalog.verify_all(&files, &mut scratch).unwrap().files(), files);

        let mut image = [bytes.as_slice(), &first, &second].concat();
        let verify = |data: &[u8]| ModuleCatalog::verify_boot_image(data, sha256(data), &mut [0; 512]);
        assert_eq!(verify(&image), Ok(2));
        assert_eq!(
            verify(&image[..bytes.len() + first.len()]),
            Err(BootAuthorizationError::MissingOrExtraModule)
        );
        let offset = bytes.len() + first.len() + signature;
        image[offset] ^= 1;
        assert_eq!(verify(&image), Err(ModuleSignature));
        image[offset] ^= 1;
        image.push(0);
        assert_eq!(verify(&image), Err(BootAuthorizationError::MissingOrExtraModule));
        image[bytes.len() + 16..bytes.len() + 24].fill(0xff);
        assert_eq!(verify(&image), Err(Format));
    }

    #[test]
    fn rejects_replaced_payload_or_signature_and_duplicate_catalog_entries() {
        let key = SigningKey::from_bytes(&[8; 32]);
        let catalog_bytes = [vec![0x81], entry(&key, b"::demo")].concat();
        let catalog = ModuleCatalog::authenticate(&catalog_bytes, sha256(&catalog_bytes)).unwrap();
        let unsigned_replacement = signed(&SigningKey::from_bytes(&[9; 32]));
        assert!(matches!(
            catalog.verify_all(&[&unsigned_replacement], &mut [0; 512]),
            Err(BootAuthorizationError::ModuleSignature)
        ));
        let mut file = signed(&key);
        file[HEADER_LEN] ^= 1;
        assert!(matches!(
            catalog.verify_all(&[&file], &mut [0; 512]),
            Err(BootAuthorizationError::ModuleDigest)
        ));
        let duplicate = [vec![0x82], entry(&key, b"::demo"), entry(&key, b"::demo")].concat();
        assert!(matches!(
            ModuleCatalog::authenticate(&duplicate, sha256(&duplicate)),
            Err(BootAuthorizationError::CatalogOrder)
        ));
    }
}
