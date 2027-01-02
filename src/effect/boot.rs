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
    Version,
    Limit,
    UntrustedKey,
}

impl BootAuthorizationError {
    /// 第28.6節。起動元に伝える分類にはモジュール名や内部の値を含めない。
    pub const fn loader_class(self) -> &'static str {
        match self {
            Self::Format | Self::CatalogOrder | Self::MissingOrExtraModule => "FORMAT",
            Self::Version => "VERSION",
            Self::Limit => "LIMIT",
            Self::CatalogDigest | Self::ModuleDigest => "HASH",
            Self::ModuleSignature => "SIGNATURE",
            Self::UntrustedKey | Self::ModuleIdentity => "TRUST",
            Self::ScratchTooSmall => "PLATFORM",
        }
    }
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
            return Err(BootAuthorizationError::Limit);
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
        if count > MAX_MODULES as u64 {
            return Err(BootAuthorizationError::Limit);
        }
        if count == 0 {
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
        Self::verify_boot_image_with(bytes, trusted_digest, |_| Some(scratch))
    }

    /// 一式の照合と全ファイルの境界検査を終えてから、最大の署名メッセージ用に一度だけ確保する。
    pub fn verify_boot_image_with<'s>(
        bytes: &'a [u8],
        trusted_digest: [u8; 32],
        reserve: impl FnOnce(usize) -> Option<&'s mut [u8]>,
    ) -> Result<usize> {
        if sha256(bytes) != trusted_digest {
            return Err(BootAuthorizationError::CatalogDigest);
        }
        let catalog = Self::read_prefix(bytes)?;
        let mut remaining = &bytes[catalog.bytes.len()..];
        if remaining.len() > 64 * 1024 * 1024 {
            return Err(BootAuthorizationError::Limit);
        }
        let mut files: [&[u8]; MAX_MODULES] = [&[]; MAX_MODULES];
        let files = &mut files[..catalog.count as usize];
        let mut largest = 0;
        for slot in files.iter_mut() {
            let length = remaining
                .get(16..24)
                .ok_or(BootAuthorizationError::MissingOrExtraModule)?;
            let payload = u64::from_le_bytes(length.try_into().unwrap());
            let size = usize::try_from(payload)
                .ok()
                .and_then(|len| len.checked_add(HEADER_LEN + SIGNATURE_LEN))
                .ok_or(BootAuthorizationError::Format)?;
            if size > MAX_EAM_SIZE {
                return Err(BootAuthorizationError::Limit);
            }
            largest = largest.max(size - SIGNATURE_LEN + DOMAIN.len());
            (*slot, remaining) = remaining
                .split_at_checked(size)
                .ok_or(BootAuthorizationError::Format)?;
        }
        if !remaining.is_empty() {
            return Err(BootAuthorizationError::MissingOrExtraModule);
        }
        let scratch = reserve(largest).ok_or(BootAuthorizationError::ScratchTooSmall)?;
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
        if file.len() > MAX_EAM_SIZE {
            return Err(BootAuthorizationError::Limit);
        }
        if file.len() < HEADER_LEN + SIGNATURE_LEN {
            return Err(BootAuthorizationError::Format);
        }
        let (header, tail) = file
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(BootAuthorizationError::Format)?;
        if &header[..4] != b"EAM1" {
            return Err(BootAuthorizationError::Format);
        }
        if header[4..8] != [1, 0, 0, 0] {
            return Err(BootAuthorizationError::Version);
        }
        if header[8..16] != [128, 0, 0, 0, 0, 0, 0, 0]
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
            return Err(BootAuthorizationError::UntrustedKey);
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

/// 起動時に固定した公開鍵で、領域移転の指定と全成果物のハッシュを一緒に検証する。
pub fn verify_transfer_manifest(key: &[u8], manifest: &[u8], signature: &[u8]) -> Result<()> {
    let prefix = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
    let raw = key.strip_prefix(&prefix).and_then(|bytes| bytes.try_into().ok())
        .ok_or(BootAuthorizationError::UntrustedKey)?;
    verify_signature(raw, manifest, signature)
}

pub(super) fn verify_signature(public_key: [u8; 32], message: &[u8], signature: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(&public_key).map_err(|_| BootAuthorizationError::UntrustedKey)?;
    if key.is_weak() || key.to_edwards().compress().to_bytes() != public_key {
        return Err(BootAuthorizationError::UntrustedKey);
    }

    let invalid = BootAuthorizationError::ModuleSignature;
    let signature = Signature::from_slice(signature).map_err(|_| invalid)?;
    key.verify_strict(message, &signature).map_err(|_| invalid)
}

/// 対象情報と規則を同じ制御ページに返す。規則が収まらなければ分割せず別途取得させる。
pub fn write_code_member(
    out: &mut [u8; 4096], domain: u32, page: u64, count: u32, rule: &[u8],
) -> usize {
    out[..4].copy_from_slice(&domain.to_le_bytes());
    out[4..12].copy_from_slice(&page.to_le_bytes());
    out[12..16].copy_from_slice(&count.to_le_bytes());

    if rule.len() > out.len() - 16 {
        return 16;
    }
    out[16..16 + rule.len()].copy_from_slice(rule);
    16 + rule.len()
}

pub fn extended_code_list(file: &[u8]) -> bool {
    file.starts_with(b"mBoot-CodeList-2") || file.starts_with(b"mBoot-CodeList-3")
}

/// 変更規則専用の鍵は信頼済み起動設定から受け取る。ゲストが渡した鍵は使用しない。
/// 返した署名対象の内容と対象ページは IPM が照合する。
pub fn verify_code_rule(file: &[u8], pinned_key: [u8; 32]) -> Result<&[u8]> {
    const HEADER: usize = 96;
    const MAX_EDITS: usize = 256;
    const MAX_BODY: usize = HEADER + 4 * MAX_EDITS + 2 * 4096;
    let valid = if extended_code_list(file) {
        (4097..=crate::memory::CodeStaging::LIST_SIZE as usize).contains(&file.len())
    } else {
        (HEADER + 6 + SIGNATURE_LEN..=MAX_BODY + SIGNATURE_LEN).contains(&file.len())
            && (file.starts_with(b"mBoot-CodeRule-1") || file.starts_with(b"mBoot-CodeList-1"))
    };
    if !valid {
        return Err(BootAuthorizationError::Format);
    }

    let (body, signature) = file.split_at(file.len() - SIGNATURE_LEN);
    verify_signature(pinned_key, body, signature)?;
    Ok(body)
}

/// System の読み取り範囲と、ゲストだけに見せる単一パーティションの GPT。
#[derive(Clone, Copy)]
pub struct SystemDisk<'a> {
    pub first: u64,
    pub sectors: u64,
    pub digest: [u8; 32],
    header: &'a [u8],
    entry: &'a [u8],
    pub adapter: Option<[u8; 32]>,
}

impl SystemDisk<'_> {
    pub const START: u64 = 2048 * 512;

    pub fn payload_offset(&self, offset: u64, len: usize) -> Option<usize> {
        let start = offset.checked_sub(Self::START)?;
        let end = start.checked_add(len as u64)?;
        (len > 0 && end <= self.sectors * 512).then_some(start as usize)
    }

    pub fn metadata(&self, offset: u64, bytes: &mut [u8]) -> bool {
        if bytes.is_empty() || offset >= 34 * 512 || bytes.len() as u64 > 34 * 512 - offset {
            return false;
        }
        bytes.fill(0);
        for (pos, data) in [(512usize, self.header), (1024, self.entry)] {
            let start = pos.max(offset as usize);
            let end = (pos + data.len()).min(offset as usize + bytes.len());
            if start < end {
                bytes[start - offset as usize..end - offset as usize]
                    .copy_from_slice(&data[start - pos..end - pos]);
            }
        }
        true
    }
}

fn has_catalog(file: &[u8]) -> bool {
    matches!(file.get(..16), Some(b"mBoot-ExecPage-3" | b"mBoot-ExecPage-4"))
}

fn exec_header(file: &[u8]) -> Result<usize> {
    let header = match file.get(..16) {
        Some(b"mBoot-ExecPage-1") => 88,
        Some(b"mBoot-ExecPage-2" | b"mBoot-ExecPage-3") => 88 + 48 + 92 + 128,
        Some(b"mBoot-ExecPage-4") => 88 + 48 + 92 + 256 + 32,
        _ => return Err(BootAuthorizationError::Format),
    };
    if file.len() < header + 40 + SIGNATURE_LEN {
        return Err(BootAuthorizationError::Format);
    }
    let count = u32::from_le_bytes(file[20..24].try_into().unwrap()) as usize;
    let minimum = header + count.min(512) * 40 + SIGNATURE_LEN;
    if !(1..=512).contains(&count) || file.len() < minimum
        || (file.len() != minimum && !has_catalog(file))
    {
        return Err(BootAuthorizationError::Format);
    }
    Ok(header)
}

/// 署名と範囲を確認してから、ファームウェアの読み取りを開始する。
pub fn system_disk(file: &[u8], key: [u8; 32]) -> Result<Option<SystemDisk<'_>>> {
    if exec_header(file)? == 88 {
        return Ok(None);
    }
    let (body, signature) = file.split_at(file.len() - SIGNATURE_LEN);
    verify_signature(key, body, signature)?;
    let first = u64::from_le_bytes(body[88..96].try_into().unwrap());
    let sectors = u64::from_le_bytes(body[96..104].try_into().unwrap());
    if body[16..20] != 1u32.to_le_bytes() || first < 34 || !(1..=4194304).contains(&sectors)
        || first.checked_add(sectors).is_none()
    {
        return Err(BootAuthorizationError::Format);
    }
    let data = body.starts_with(b"mBoot-ExecPage-4");
    if data {
        let start = SystemDisk::START / 512 + sectors;
        let end = start + super::data::SECTORS - 1;
        if body[260..268] != (SystemDisk::START / 512).to_le_bytes()
            || body[268..276] != (start - 1).to_le_bytes()
            || body[356..372] != *b"hcomOi\x00S\x80\x00mPart\x02"
            || body[388..396] != start.to_le_bytes() || body[396..404] != end.to_le_bytes()
        {
            return Err(BootAuthorizationError::Format);
        }
    }
    Ok(Some(SystemDisk {
        first, sectors,
        digest: body[104..136].try_into().unwrap(),
        header: &body[136..228],
        entry: &body[228..if data { 484 } else { 356 }],
        adapter: data.then(|| body[484..516].try_into().unwrap()),
    }))
}

/// 一覧の0番は初期プロセス専用。追加イメージの名前やパスは認可に使わない。
#[derive(Default)]
pub struct ExecCatalog<'a> {
    pub initial: &'a [u8],
    images: [&'a [u8]; 32],
}

impl<'a> ExecCatalog<'a> {
    pub fn additional(&self) -> bool {
        !self.images[0].is_empty()
    }

    pub fn lookup(&self, digest: &[u8]) -> Option<usize> {
        let index = self.images.iter().position(|image| image.get(..32) == Some(digest))?;
        Some(index + 1)
    }

    pub fn rows(&self, slot: usize) -> Option<&'a [u8]> {
        if slot == 0 {
            return Some(self.initial);
        }
        self.images.get(slot - 1)?.get(36..)
    }
}

fn check_rows(rows: &[u8]) -> Result<()> {
    let mut next = u64::from_le_bytes(rows[..8].try_into().unwrap());
    for entry in rows.chunks_exact(40) {
        let page = u64::from_le_bytes(entry[..8].try_into().unwrap());
        if page < 0x400000 || page & 4095 != 0 || page >= (1 << 47) || page != next {
            return Err(BootAuthorizationError::Format);
        }
        next += 4096;
    }
    Ok(())
}

fn additional_image(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let field = bytes.get(32..36).ok_or(BootAuthorizationError::Format)?;
    let count = u32::from_le_bytes(field.try_into().unwrap()) as usize;
    if !(1..=super::MAX_EXEC_PAGES).contains(&count) || bytes.len() < 36 + count * 40 {
        return Err(BootAuthorizationError::Format);
    }
    let (image, tail) = bytes.split_at(36 + count * 40);
    check_rows(&image[36..])?;
    Ok((image, tail))
}

/// カーネル、初期イメージ、System 領域、後続の実行ページを一つの署名で固定する。
pub fn verify_exec_catalog<'a>(
    file: &'a [u8], key: [u8; 32], system: [u8; 32], initial: &[u8],
) -> Result<ExecCatalog<'a>> {
    let header = exec_header(file)?;
    let (body, signature) = file.split_at(file.len() - SIGNATURE_LEN);
    verify_signature(key, body, signature)?;
    if body[16..20] != 1u32.to_le_bytes() || body[24..56] != system || body[56..88] != sha256(initial) {
        return Err(BootAuthorizationError::ModuleIdentity);
    }

    let count = u32::from_le_bytes(body[20..24].try_into().unwrap()) as usize;
    let (rows, extra) = body[header..].split_at(count * 40);
    check_rows(rows)?;
    let mut catalog = ExecCatalog { initial: rows, ..Default::default() };
    if !has_catalog(body) {
        return Ok(catalog);
    }

    let field = extra.get(..4).ok_or(BootAuthorizationError::Format)?;
    let size = u32::from_le_bytes(field.try_into().unwrap()) as usize;
    if !(1..=catalog.images.len()).contains(&size) {
        return Err(BootAuthorizationError::Format);
    }
    let mut remaining = &extra[4..];
    for slot in 0..size {
        let (image, tail) = additional_image(remaining)?;
        if image[..32] == body[56..88] || catalog.lookup(&image[..32]).is_some() {
            return Err(BootAuthorizationError::Format);
        }
        catalog.images[slot] = image;
        remaining = tail;
    }
    if !remaining.is_empty() {
        return Err(BootAuthorizationError::Format);
    }
    Ok(catalog)
}

pub struct LinuxExecCatalog<'a> {
    pub initial: &'a [u8],
    pub logger: Option<&'a [u8]>,
}

impl LinuxExecCatalog<'_> {
    pub fn pages(&self) -> usize {
        (self.initial.len() + self.logger.map_or(0, |rows| rows.len())) / 40
    }
}

/// Linux の起動アーカイブと実行ページを、専用の署名用途に固定する。
pub fn verify_linux_exec_catalog<'a>(
    file: &'a [u8], key: [u8; 32], owner: u32, kernel: [u8; 32], initramfs: &[u8],
) -> Result<LinuxExecCatalog<'a>> {
    let with_logger = file.starts_with(b"mBoot-LinuxExec3");
    let header = if file.starts_with(b"mBoot-LinuxExec1") {
        88
    } else if file.starts_with(b"mBoot-LinuxExec2") || with_logger {
        92
    } else {
        return Err(BootAuthorizationError::Format);
    };
    if file.len() < header + 40 + SIGNATURE_LEN {
        return Err(BootAuthorizationError::Format);
    }
    // 形式 3 は同じ 4 バイトに init とログ収集用のページ数を順に記録する。
    let initial = u16::from_le_bytes(file[20..22].try_into().unwrap()) as usize;
    let logger = u16::from_le_bytes(file[22..24].try_into().unwrap()) as usize;
    if initial == 0 || with_logger != (logger != 0) {
        return Err(BootAuthorizationError::Format);
    }
    let count = initial + logger;
    if file[16..20] != 1u32.to_le_bytes() || !(1..=512).contains(&count)
        || file.len() != header + count * 40 + SIGNATURE_LEN
    {
        return Err(BootAuthorizationError::Format);
    }
    let (body, signature) = file.split_at(file.len() - SIGNATURE_LEN);
    verify_signature(key, body, signature)?;
    let offset = if header == 92 {
        if file[24..28] != owner.to_le_bytes() {
            return Err(BootAuthorizationError::ModuleIdentity);
        }
        28
    } else {
        // 旧形式は単独の Driver 5 用。別の VM への転用は認めない。
        if owner != 5 {
            return Err(BootAuthorizationError::ModuleIdentity);
        }
        24
    };
    if body[offset..offset + 32] != kernel
        || body[offset + 32..offset + 64] != sha256(initramfs)
    {
        return Err(BootAuthorizationError::ModuleIdentity);
    }
    let (initial, extra) = body[header..].split_at(initial * 40);
    check_rows(initial)?;
    if with_logger {
        check_rows(extra)?;
    }
    Ok(LinuxExecCatalog { initial, logger: with_logger.then_some(extra) })
}

pub fn verify_linux_exec_pages<'a>(
    file: &'a [u8], key: [u8; 32], owner: u32, kernel: [u8; 32], initramfs: &[u8],
) -> Result<&'a [u8]> {
    let catalog = verify_linux_exec_catalog(file, key, owner, kernel, initramfs)?;
    if catalog.logger.is_some() {
        return Err(BootAuthorizationError::Format);
    }
    Ok(catalog.initial)
}

pub fn verify_exec_pages<'a>(
    file: &'a [u8], key: [u8; 32], system: [u8; 32], initial: &[u8],
) -> Result<&'a [u8]> {
    Ok(verify_exec_catalog(file, key, system, initial)?.initial)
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
    fn control_page_never_returns_a_partial_code_rule() {
        for size in [0, 102, 4080, 4081, 4096] {
            let mut out = [0xaa; 4096];
            let rule = vec![0x55; size];
            let length = write_code_member(&mut out, 5, 0x1_0000_1000, 405, &rule);
            assert_eq!(&out[..4], &5_u32.to_le_bytes());
            assert_eq!(&out[4..12], &0x1_0000_1000_u64.to_le_bytes());
            assert_eq!(&out[12..16], &405_u32.to_le_bytes());
            assert_eq!(length, if size <= 4080 { 16 + size } else { 16 });
            assert!(out[16..length].iter().all(|&byte| byte == 0x55));
            assert!(out[length..].iter().all(|&byte| byte == 0xaa));
        }
    }

    #[test]
    fn signed_pages_bind_each_address_and_both_images() {
        let key = SigningKey::from_bytes(&[3; 32]);
        let public = key.verifying_key().to_bytes();
        let mut body = b"mBoot-ExecPage-1".to_vec();
        body.extend(1u32.to_le_bytes());
        body.extend(2u32.to_le_bytes());
        body.extend([7; 32]);
        body.extend(sha256(b"init"));
        for page in [0x400000u64, 0x401000] {
            body.extend(page.to_le_bytes());
            body.extend([9; 32]);
        }
        let mut file = body.clone();
        file.extend(key.sign(&body).to_bytes());
        assert_eq!(verify_exec_pages(&file, public, [7; 32], b"init").unwrap(), &body[88..]);
        assert!(verify_exec_pages(&file, public, [8; 32], b"init").is_err());
        assert!(verify_exec_pages(&file, public, [7; 32], b"other").is_err());
        file[167] ^= 1;
        assert!(verify_exec_pages(&file, public, [7; 32], b"init").is_err());
        body[128..136].copy_from_slice(&0x400000u64.to_le_bytes());
        body.extend(key.sign(&body).to_bytes());
        assert!(verify_exec_pages(&body, public, [7; 32], b"init").is_err());
    }

    fn disk_file(first: u64, sectors: u64) -> (Vec<u8>, [u8; 32]) {
        let key = SigningKey::from_bytes(&[4; 32]);
        let mut body = b"mBoot-ExecPage-2".to_vec();
        body.extend(1u32.to_le_bytes());
        body.extend(1u32.to_le_bytes());
        body.extend([7; 32]);
        body.extend(sha256(b"init"));
        body.extend(first.to_le_bytes());
        body.extend(sectors.to_le_bytes());
        body.extend([8; 32]);
        body.extend([1; 92]);
        body.extend([2; 128]);
        body.extend(0x400000u64.to_le_bytes());
        body.extend([9; 32]);
        body.extend(key.sign(&body).to_bytes());
        (body, key.verifying_key().to_bytes())
    }

    #[test]
    fn system_snapshot_binds_extent_content_and_initial_image() {
        let (file, key) = disk_file(395264, 2486272);
        let disk = system_disk(&file, key).unwrap().unwrap();
        assert_eq!(disk.digest, [8; 32]);
        assert_eq!(verify_exec_pages(&file, key, [7; 32], b"init").unwrap().len(), 40);
        assert!(verify_exec_pages(&file, key, [7; 32], b"other").is_err());
        for index in [88, 96, 104, 136, 228, 356] {
            let mut changed = file.clone();
            changed[index] ^= 1;
            assert!(system_disk(&changed, key).is_err());
        }
    }

    #[test]
    fn system_snapshot_rejects_invalid_signed_extents() {
        for (start, count) in [(33, 1), (34, 0), (u64::MAX, 1), (34, 4194305)] {
            let (file, key) = disk_file(start, count);
            assert!(system_disk(&file, key).is_err());
        }
    }

    #[test]
    fn system_snapshot_limits_reads_to_virtual_gpt_and_payload() {
        let (file, key) = disk_file(395264, 8);
        let disk = system_disk(&file, key).unwrap().unwrap();
        let mut meta = [9; 1024];
        assert!(disk.metadata(500, &mut meta));
        assert_eq!(&meta[..12], &[0; 12]);
        assert_eq!(&meta[12..104], &[1; 92]);
        assert_eq!(&meta[104..524], &[0; 420]);
        assert_eq!(&meta[524..652], &[2; 128]);
        assert_eq!(&meta[652..], &[0; 372]);
        assert!(!disk.metadata(33 * 512, &mut meta));
        assert!(!disk.metadata(u64::MAX, &mut meta));
        let start = SystemDisk::START;
        assert_eq!(disk.payload_offset(start, 4096), Some(0));
        assert_eq!(disk.payload_offset(start + 4095, 1), Some(4095));
        assert_eq!(disk.payload_offset(start - 1, 1), None);
        assert_eq!(disk.payload_offset(start + 4095, 2), None);
        assert_eq!(disk.payload_offset(start, 0), None);
        assert_eq!(disk.payload_offset(u64::MAX, 4096), None);
    }

    fn catalog_file(ids: &[[u8; 32]], trailing: bool) -> (Vec<u8>, [u8; 32]) {
        let (mut body, public) = disk_file(395264, 8);
        body.truncate(body.len() - SIGNATURE_LEN);
        body[..16].copy_from_slice(b"mBoot-ExecPage-3");
        body.extend((ids.len() as u32).to_le_bytes());
        for id in ids {
            body.extend(id);
            body.extend(1u32.to_le_bytes());
            body.extend(0x400000u64.to_le_bytes());
            body.extend(sha256(id));
        }
        if trailing {
            body.push(0);
        }
        body.extend(SigningKey::from_bytes(&[4; 32]).sign(&body).to_bytes());
        (body, public)
    }

    #[test]
    fn data_volume_requires_a_signed_separate_extent_and_adapter() {
        let (mut body, public) = catalog_file(&[[1; 32]], false);
        body.truncate(body.len() - SIGNATURE_LEN);
        body[..16].copy_from_slice(b"mBoot-ExecPage-4");
        body[260..268].copy_from_slice(&2048u64.to_le_bytes());
        body[268..276].copy_from_slice(&2055u64.to_le_bytes());
        let mut extra = [0; 160];
        extra[..16].copy_from_slice(b"hcomOi\x00S\x80\x00mPart\x02");
        extra[32..40].copy_from_slice(&2056u64.to_le_bytes());
        extra[40..48].copy_from_slice(&(2055 + super::super::data::SECTORS).to_le_bytes());
        extra[128..].fill(7);
        body.splice(356..356, extra);
        let key = SigningKey::from_bytes(&[4; 32]);
        let mut file = body.clone();
        file.extend(key.sign(&body).to_bytes());
        let layout = system_disk(&file, public).unwrap().unwrap();
        assert_eq!(layout.adapter, Some([7; 32]));
        assert!(verify_exec_catalog(&file, public, [7; 32], b"init").unwrap().additional());
        assert!(layout.payload_offset(2056 * 512, 512).is_none());
        file[484] ^= 1;
        assert!(system_disk(&file, public).is_err());

        for index in [260, 268, 356, 388, 396] {
            let mut changed = body.clone();
            changed[index] ^= 1;
            changed.extend(key.sign(&changed).to_bytes());
            assert!(system_disk(&changed, public).is_err());
        }
    }

    #[test]
    fn executable_catalog_distinguishes_overlapping_virtual_addresses() {
        let (mut file, key) = catalog_file(&[[1; 32], [2; 32]], false);
        let catalog = verify_exec_catalog(&file, key, [7; 32], b"init").unwrap();
        assert_eq!(catalog.lookup(&[1; 32]), Some(1));
        assert_eq!(catalog.lookup(&[2; 32]), Some(2));
        assert_eq!(catalog.lookup(&[0; 32]), None);
        assert_eq!(catalog.lookup(&sha256(b"init")), None);
        assert_eq!(&catalog.rows(2).unwrap()[8..], &sha256(&[2; 32]));
        assert_eq!(catalog.rows(3), None);
        assert_eq!(catalog.rows(usize::MAX), None);
        let last = file.len() - SIGNATURE_LEN - 1;
        file[last] ^= 1;
        assert!(verify_exec_catalog(&file, key, [7; 32], b"init").is_err());
    }

    #[test]
    fn linux_executable_catalog_binds_kernel_archive_and_every_page() {
        let signer = SigningKey::from_bytes(&[4; 32]);
        let key = signer.verifying_key().to_bytes();
        let mut body = Vec::new();
        body.extend(b"mBoot-LinuxExec1");
        body.extend(1u32.to_le_bytes());
        body.extend(2u32.to_le_bytes());
        body.extend([7; 32]);
        body.extend(sha256(b"archive"));
        for (address, digest) in [(0x401000u64, [3; 32]), (0x402000, [5; 32])] {
            body.extend(address.to_le_bytes());
            body.extend(digest);
        }
        let mut file = body.clone();
        file.extend(signer.sign(&body).to_bytes());
        assert_eq!(verify_linux_exec_pages(&file, key, 5, [7; 32], b"archive").unwrap().len(), 80);
        assert!(verify_linux_exec_pages(&file, key, 6, [7; 32], b"archive").is_err());
        assert!(verify_linux_exec_pages(&file, key, 5, [8; 32], b"archive").is_err());
        assert!(verify_linux_exec_pages(&file, key, 5, [7; 32], b"changed").is_err());

        let mut tampered = file.clone();
        tampered[88 + 40 + 8] ^= 1;
        assert!(verify_linux_exec_pages(&tampered, key, 5, [7; 32], b"archive").is_err());

        let mut wrong_order = body;
        wrong_order[88 + 40..88 + 48].copy_from_slice(&0x403000u64.to_le_bytes());
        wrong_order.extend(signer.sign(&wrong_order).to_bytes());
        assert!(verify_linux_exec_pages(&wrong_order, key, 5, [7; 32], b"archive").is_err());

        let mut owner_body = Vec::new();
        owner_body.extend(b"mBoot-LinuxExec2");
        owner_body.extend(&file[16..24]);
        owner_body.extend(5u32.to_le_bytes());
        owner_body.extend(&file[24..file.len() - SIGNATURE_LEN]);
        let mut owner_file = owner_body.clone();
        owner_file.extend(signer.sign(&owner_body).to_bytes());
        assert_eq!(
            verify_linux_exec_pages(&owner_file, key, 5, [7; 32], b"archive").unwrap().len(),
            80,
        );
        assert!(verify_linux_exec_pages(&owner_file, key, 6, [7; 32], b"archive").is_err());
        assert!(verify_linux_exec_pages(&owner_file, key, 3, [7; 32], b"archive").is_err());
        owner_body[24..28].copy_from_slice(&3u32.to_le_bytes());
        let mut application = owner_body.clone();
        application.extend(signer.sign(&owner_body).to_bytes());
        assert!(verify_linux_exec_pages(&application, key, 3, [7; 32], b"archive").is_ok());
        for owner in [5, 6] {
            assert!(verify_linux_exec_pages(&application, key, owner, [7; 32], b"archive").is_err());
        }
        owner_file[24..28].copy_from_slice(&6u32.to_le_bytes());
        assert!(verify_linux_exec_pages(&owner_file, key, 6, [7; 32], b"archive").is_err());
    }

    #[test]
    fn signed_linux_programs_have_separate_page_lists() {
        let signer = SigningKey::from_bytes(&[4; 32]);
        let key = signer.verifying_key().to_bytes();
        let mut file = Vec::from(*b"mBoot-LinuxExec3");
        file.extend(1u32.to_le_bytes());
        file.extend(1u16.to_le_bytes());
        file.extend(2u16.to_le_bytes());
        file.extend(5u32.to_le_bytes());
        file.extend([7; 32]);
        file.extend(sha256(b"archive"));
        for (page, value) in [(0x401000u64, 1), (0x401000, 2), (0x402000, 3)] {
            file.extend(page.to_le_bytes());
            file.extend([value; 32]);
        }
        file.extend(signer.sign(&file).to_bytes());

        let catalog = verify_linux_exec_catalog(&file, key, 5, [7; 32], b"archive").unwrap();
        assert_eq!(catalog.pages(), 3);
        assert_eq!(catalog.initial[8], 1);
        assert_eq!(catalog.logger.unwrap()[8], 2);
        assert!(verify_linux_exec_catalog(&file, key, 6, [7; 32], b"archive").is_err());
        assert!(verify_linux_exec_pages(&file, key, 5, [7; 32], b"archive").is_err());

        file[92 + 40 + 8] ^= 1;
        assert!(verify_linux_exec_catalog(&file, key, 5, [7; 32], b"archive").is_err());
        file.truncate(file.len() - SIGNATURE_LEN);
        file[92 + 80..92 + 88].copy_from_slice(&0x404000u64.to_le_bytes());
        file.extend(signer.sign(&file).to_bytes());
        assert!(verify_linux_exec_catalog(&file, key, 5, [7; 32], b"archive").is_err());
    }

    #[test]
    fn executable_catalog_rejects_ambiguous_or_incomplete_sets() {
        for (file, key) in [
            catalog_file(&[], false),
            catalog_file(&[[1; 32], [1; 32]], false),
            catalog_file(&[sha256(b"init")], false),
            catalog_file(&[[1; 32]], true),
            catalog_file(&[[1; 32]; 33], false),
        ] {
            assert!(verify_exec_catalog(&file, key, [7; 32], b"init").is_err());
        }
    }

    #[test]
    fn extended_signature_covers_the_last_rule_and_version() {
        for version in [b"mBoot-CodeList-2", b"mBoot-CodeList-3"] {
            check_list_signature(version);
        }
    }

    fn check_list_signature(version: &[u8]) {
        let key = SigningKey::from_bytes(&[8; 32]);
        let pinned = key.verifying_key().to_bytes();
        let mut file = version.to_vec();
        file.extend(417_u32.to_le_bytes());
        file.resize(20 + 417 * 108, 0);
        let size = file.len();
        file.extend(key.sign(&file).to_bytes());
        assert_eq!(verify_code_rule(&file, pinned).unwrap(), &file[..size]);
        for index in [15, 16, 4095, 4096, size - 1, size] {
            file[index] ^= 1;
            assert!(verify_code_rule(&file, pinned).is_err());
            file[index] ^= 1;
        }
    }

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
    fn loader_reports_only_the_error_class_and_static_reason() {
        use BootAuthorizationError::*;

        for (error, class) in [
            (CatalogOrder, "FORMAT"),
            (MissingOrExtraModule, "FORMAT"),
            (Format, "FORMAT"),
            (Version, "VERSION"),
            (Limit, "LIMIT"),
            (ModuleDigest, "HASH"),
            (CatalogDigest, "HASH"),
            (ModuleSignature, "SIGNATURE"),
            (ModuleIdentity, "TRUST"),
            (UntrustedKey, "TRUST"),
            (ScratchTooSmall, "PLATFORM"),
        ] {
            assert_eq!(error.loader_class(), class);
        }
    }

    #[test]
    fn loader_distinguishes_an_unusable_key_from_a_rejected_signature() {
        let key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        let signature = [0; SIGNATURE_LEN];
        assert_eq!(
            verify_signature([0; 32], DOMAIN, &signature),
            Err(BootAuthorizationError::UntrustedKey)
        );
        assert_eq!(
            verify_signature(key, DOMAIN, &signature),
            Err(BootAuthorizationError::ModuleSignature)
        );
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
    fn reject_excess_modules_before_reserving_scratch() {
        let mut image = vec![0x98, MAX_MODULES as u8 + 1];
        assert_eq!(
            ModuleCatalog::verify_boot_image_with(&image, sha256(&image), |_| panic!()),
            Err(BootAuthorizationError::Format)
        );

        let key = SigningKey::from_bytes(&[8; 32]);
        for index in 0..=MAX_MODULES {
            let mut name = *b"::ea00";
            name[4] += (index / 10) as u8;
            name[5] += (index % 10) as u8;
            image.extend(entry(&key, &name));
        }
        assert_eq!(
            ModuleCatalog::verify_boot_image_with(&image, sha256(&image), |_| panic!()),
            Err(BootAuthorizationError::Limit)
        );
    }

    #[test]
    fn reserve_only_the_largest_message_after_checking_the_whole_set() {
        use BootAuthorizationError::{CatalogDigest, MissingOrExtraModule, ScratchTooSmall};

        let key = SigningKey::from_bytes(&[8; 32]);
        let mut payload = PAYLOAD.to_vec();
        payload[2..8].copy_from_slice(b"::next");
        payload.pop();
        payload.extend([0x81, 0]);
        let mut image = [vec![0x82], entry(&key, b"::demo"), pin(&key, b"::next", &payload),
                         signed(&key)].concat();
        let verify = ModuleCatalog::verify_boot_image_with;
        assert_eq!(verify(&image, sha256(&image), |_| panic!()), Err(MissingOrExtraModule));

        image.extend(signed_payload(&key, &payload));
        let digest = sha256(&image);
        let expected = DOMAIN.len() + HEADER_LEN + payload.len();
        let mut scratch = vec![0; expected];
        assert_eq!(ModuleCatalog::verify_boot_image_with(&image, digest, |size| {
            assert_eq!(size, expected);
            Some(scratch.as_mut_slice())
        }), Ok(2));
        assert_eq!(ModuleCatalog::verify_boot_image_with(&image, digest, |_| None), Err(ScratchTooSmall));
        scratch.pop();
        assert_eq!(ModuleCatalog::verify_boot_image(&image, digest, &mut scratch), Err(ScratchTooSmall));

        image.push(0);
        assert_eq!(ModuleCatalog::verify_boot_image_with(&image, digest, |_| panic!()), Err(CatalogDigest));
        assert_eq!(ModuleCatalog::verify_boot_image_with(&image, sha256(&image), |_| panic!()),
                   Err(MissingOrExtraModule));
    }

    #[test]
    fn invalid_second_module_rejects_the_entire_boot_set() {
        use BootAuthorizationError::{Format, ModuleDigest, ModuleSignature, UntrustedKey, Version};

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
            (4, Version),
            (6, Version),
            (8, Format),
            (12, Format),
            (16, Format),
            (24, ModuleDigest),
            (56, UntrustedKey),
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
            Err(BootAuthorizationError::UntrustedKey)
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
