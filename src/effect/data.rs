//! Data 専用 VM の同期入出力。要求元、機器、完了報告を同じ発行番号に結び付ける。

use sha2::{Digest, Sha256};

// 専用媒体の割り当てと再検査には、起動構成で固定した同じ PCI 機能を使う。
pub const REQUESTER: u16 = 0x18;
pub const SECTORS: u64 = 262144;
pub const DIRECTORY_SECTORS: u64 = 8;
pub const READ: u32 = 1;
pub const WRITE: u32 = 2;
pub const FLUSH: u32 = 4;
pub const FRAME_SIZE: usize = 56;

#[path = "data_format.rs"]
mod data_format;
use data_format::METADATA_RECORD;

/// 起動時に署名と媒体を照合する。範囲の妥当性と内容の判定は IPM が行う。
#[derive(Clone, Copy, Default)]
pub struct Metadata<'a> {
    rows: &'a [u8],
    rule: &'a [u8],
}

impl<'a> Metadata<'a> {
    pub fn authenticate(file: &'a [u8], key: [u8; 32]) -> Option<Self> {
        let (body, signature) = file.split_at(file.len().checked_sub(64)?);
        let (mut device, rows, rule) = data_format::split(body)?;
        for value in [u32::from(REQUESTER), 2, SECTORS as u32] {
            device = device.strip_prefix(&value.to_le_bytes())?;
        }
        super::boot::verify_signature(key, body, signature).ok()?;
        Some(Self { rows, rule })
    }

    pub fn rows(self) -> &'a [u8] {
        self.rows
    }

    pub fn directory_rule(self) -> &'a [u8] {
        self.rule
    }

    /// 専用 VM は媒体全体を扱う。System の通常入出力からは署名された末尾を除く。
    pub fn system_sectors(self) -> u64 {
        if self.rule.get(12).is_some_and(|flags| flags & data_format::BIND_FLAG != 0) {
            return SECTORS - 2 * DIRECTORY_SECTORS;
        }
        if self.rule.get(12).is_some_and(|flags| flags & data_format::RESERVED_FLAG != 0) {
            return SECTORS - DIRECTORY_SECTORS;
        }
        SECTORS
    }

    pub fn count(self) -> u64 {
        (self.rows.len() / METADATA_RECORD) as u64
    }

    pub fn matches(self, serial: u64, span: u64) -> bool {
        if serial == 0 || serial > self.count() {
            return false;
        }
        let start = (serial as usize - 1) * METADATA_RECORD;
        self.rows[start..start + 8] == span.to_le_bytes()
    }
}

/// 媒体の発行番号とは別に、拒否された申請と完了報告にも一度限りの通番を割り当てる。
pub struct Decisions {
    epoch: core::num::NonZeroU64,
    sequence: u64,
    pending: bool,
}

impl Decisions {
    pub fn new(epoch: core::num::NonZeroU64) -> Self {
        Self { epoch, sequence: 0, pending: false }
    }

    /// 同時発行は一件だけ。最後の通番を発行済み要求の完了報告に残す。
    pub fn can_submit(&self) -> bool {
        !self.pending && self.sequence <= u64::MAX - 2
    }

    pub fn begin(&mut self, body: [u8; 40]) -> Option<[u8; FRAME_SIZE]> {
        if self.pending || (body[1] != 2 && !self.can_submit()) {
            return None;
        }

        self.sequence = self.sequence.checked_add(1)?;
        self.pending = true;
        let mut frame = [0; FRAME_SIZE];
        frame[..40].copy_from_slice(&body);
        frame[40..48].copy_from_slice(&self.epoch.get().to_le_bytes());
        frame[48..].copy_from_slice(&self.sequence.to_le_bytes());
        Some(frame)
    }

    pub fn boot_epoch(&self) -> u64 {
        self.epoch.get()
    }

    /// 起動番号が異なる通知で、今回の発行を完了や失敗として確定しない。
    pub fn adapter_report(
        &self,
        channel: &mut Channel,
        epoch: u64,
        serial: u64,
        success: bool,
    ) -> Option<[u8; 40]> {
        if self.pending || self.sequence == 0 || epoch != self.boot_epoch() {
            channel.stop();
            return None;
        }
        channel.report(serial, success)
    }

    pub fn current(&self, epoch: u64, sequence: u64) -> bool {
        !self.pending && epoch == self.epoch.get() && sequence == self.sequence
    }

    pub fn matches(&self, epoch: u64, sequence: u64) -> bool {
        self.pending && epoch == self.epoch.get() && sequence == self.sequence
    }

    pub fn consume(&mut self, epoch: u64, sequence: u64) -> bool {
        if !self.matches(epoch, sequence) {
            return false;
        }
        self.pending = false;
        true
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub serial: u64,
    pub lba: u64,
    pub sectors: u32,
    pub operation: u32,
}

impl Request {
    pub fn bytes(self) -> usize {
        self.sectors as usize * 512
    }

    fn frame(self, report: Option<bool>) -> [u8; 40] {
        let mut frame = [0; 40];
        frame[0] = 2;
        frame[1] = if report.is_some() { 2 } else { 1 };
        frame[2] = u8::from(report == Some(true));
        // System は 1、専用 VM は 2。双方とも再起動なしの第 1 世代。
        frame[4] = frame[1];
        frame[8] = 1;
        frame[16..24].copy_from_slice(&self.serial.to_le_bytes());
        frame[24..32].copy_from_slice(&self.lba.to_le_bytes());
        frame[32..36].copy_from_slice(&self.sectors.to_le_bytes());
        frame[36..].copy_from_slice(&self.operation.to_le_bytes());
        frame
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Phase {
    #[default]
    Idle,
    Checking(Request),
    Running(Request),
    Confirming(Request),
    Stopped(Option<Request>),
}

/// 署名された長さの上位 8 ビットは、1 バイト内で照合するビットの指定。
/// 指定なしの範囲は従来どおり全バイトを照合する。
struct Measurement {
    range: core::ops::Range<usize>,
    mask: u8,
}

impl Measurement {
    fn new(start: usize, encoded: u32) -> Option<Self> {
        let size = (encoded & 0x00ff_ffff) as usize;
        let mask = (encoded >> 24) as u8;
        if size == 0 || mask != 0 && size != 1 {
            return None;
        }

        let end = start.checked_add(size)?;
        (end <= 4096).then_some(Self { range: start..end, mask })
    }

    fn digest(&self, bytes: &[u8]) -> Option<[u8; 32]> {
        let part = bytes.get(self.range.clone())?;
        if self.mask != 0 {
            return Some(Sha256::digest([part[0] & self.mask]).into());
        }
        Some(Sha256::digest(part).into())
    }
}

#[derive(Default)]
pub struct Channel {
    reserved_sectors: u64,
    phase: Phase,
    issued: u64,
    file: bool,
    file_read_delivered: bool,
    checked_write: Option<[u8; 32]>,
    deferred: Option<(Request, u64)>,
    metadata: Option<Measurement>,
}

impl Channel {
    // 初回照合が終わっても、通常入出力の境界は起動時のまま保持する。
    pub fn new(metadata: Metadata<'_>) -> Self {
        Self { reserved_sectors: SECTORS - metadata.system_sectors(), ..Self::default() }
    }

    /// 未発行の初回申請だけを保留する。元の判定番号は消費し、再審査には使わない。
    pub fn defer(&mut self, decisions: &mut Decisions, count: u64, epoch: u64, sequence: u64) -> bool {
        let Phase::Checking(request) = self.phase else { return false };
        if count == 0 || count > SECTORS * 512 || sequence != 1 || self.issued != 0
            || self.deferred.is_some() || self.checked_write.is_some() || !decisions.consume(epoch, sequence)
        {
            return false;
        }
        self.deferred = Some((request, count));
        self.phase = Phase::Idle;
        true
    }

    pub fn begin_metadata(
        &mut self,
        decisions: &Decisions,
        serial: u64,
        span: u64,
        exchange: u64,
    ) -> Option<Request> {
        let (_, count) = self.deferred?;
        let offset = u64::from(span as u32);
        let measurement = Measurement::new((offset % 512) as usize, (span >> 32) as u32)?;
        if self.issued >= count || self.metadata.is_some()
            || decisions.pending || decisions.sequence != exchange || serial != self.issued.checked_add(1)?
        {
            return None;
        }

        let sectors = measurement.range.end.div_ceil(512);
        self.queue(offset / 512, sectors as u32, READ)?;
        self.metadata = Some(measurement);
        self.file = true;
        self.authorize(true)
    }

    /// セクターの隣接項目は開示しない。照合対象のバイト列だけを測定する。
    pub fn metadata_digest(&self, bytes: &[u8]) -> Option<[u8; 32]> {
        let request = self.confirming()?;
        if !self.file || request.operation != READ || request.bytes() != bytes.len() {
            return None;
        }
        self.metadata.as_ref()?.digest(bytes)
    }

    pub fn deferred(&self) -> bool {
        self.deferred.is_some()
    }

    pub fn resume(&mut self, decisions: &Decisions, serial: u64, epoch: u64, exchange: u64) -> Option<[u8; 40]> {
        let (request, count) = self.deferred?;
        if serial != count || self.issued != count || !self.file_read_delivered
            || !decisions.current(epoch, exchange) || !decisions.can_submit()
        {
            return None;
        }
        let frame = self.queue(request.lba, request.sectors, request.operation)?;
        self.deferred = None;
        Some(frame)
    }

    /// IPM が確定した範囲だけを扱う。書き込みと同期の両方に発行番号を残す。
    pub fn begin_file(
        &mut self,
        decisions: &Decisions,
        serial: u64,
        extent: u64,
        exchange: u64,
    ) -> Option<Request> {
        if !decisions.can_submit() || decisions.sequence != exchange
            || self.issued > u64::MAX - 2 || serial != self.issued + 1
        {
            return None;
        }

        self.transfer(extent & 0xffff_ffff, (extent >> 32) as u32, WRITE)?;
        self.file = true;
        self.authorize(true)
    }

    /// 読み取りは完了報告一件だけを使う。結果を渡す相手は IPM に固定する。
    pub fn begin_file_read(
        &mut self,
        decisions: &Decisions,
        serial: u64,
        extent: u64,
        exchange: u64,
    ) -> Option<Request> {
        if decisions.pending || decisions.sequence != exchange || exchange == u64::MAX
            || serial != self.issued.checked_add(1)?
        {
            return None;
        }
        self.transfer(extent & 0xffff_ffff, (extent >> 32) as u32, READ)?;
        self.file = true;
        self.authorize(true)
    }

    /// 読み取り内容の拒否は、直前に IPM に渡した要求だけに結び付ける。
    pub fn reject_file_read(&mut self, serial: u64) -> bool {
        if self.phase != Phase::Idle || !self.file_read_delivered || self.issued != serial {
            return false;
        }
        self.stop();
        true
    }

    pub fn file_pending(&self) -> bool {
        self.file
    }

    /// 書き込み確認から同期発行まで通常の受付には戻らない。
    pub fn confirm_file(&mut self) -> Option<Option<Request>> {
        if !self.file {
            return None;
        }
        let request = self.confirming()?;
        match request.operation {
            WRITE => {
                let serial = self.issued.checked_add(1)?;
                let flush = Request { serial, lba: 0, sectors: 0, operation: FLUSH };
                self.issued = serial;
                self.phase = Phase::Running(flush);
                Some(Some(flush))
            }
            READ | FLUSH => {
                self.metadata = None;
                self.file_read_delivered = request.operation == READ;
                self.file = false;
                self.phase = Phase::Idle;
                Some(None)
            }
            _ => None,
        }
    }

    pub fn submit(&mut self, lba: u64, sectors: u32, operation: u32) -> Option<[u8; 40]> {
        if lba.checked_add(u64::from(sectors))? > SECTORS - self.reserved_sectors {
            return None;
        }
        self.transfer(lba, sectors, operation)
    }

    fn transfer(&mut self, lba: u64, sectors: u32, operation: u32) -> Option<[u8; 40]> {
        if self.deferred() {
            return None;
        }
        self.queue(lba, sectors, operation)
    }

    fn queue(&mut self, lba: u64, sectors: u32, operation: u32) -> Option<[u8; 40]> {
        if self.phase != Phase::Idle {
            return None;
        }
        match operation {
            FLUSH if lba == 0 && sectors == 0 => {}
            READ | WRITE if (1..=8).contains(&sectors) && lba <= SECTORS - u64::from(sectors) => {}
            _ => return None,
        }
        let request = Request {
            serial: self.issued.checked_add(1)?,
            lba,
            sectors,
            operation,
        };
        self.file_read_delivered = false;
        self.phase = Phase::Checking(request);
        Some(request.frame(None))
    }

    /// System の書き込みが判定待ちの間だけ、指定部分の照合値を IPM に返す。
    /// 一回の要求で複数箇所を検査しても、同じ書き込み全体に結び付ける。
    pub fn measure_write(
        &mut self,
        decisions: &Decisions,
        epoch: u64,
        sequence: u64,
        span: u64,
        page: &[u8],
    ) -> Option<[u8; 32]> {
        let Phase::Checking(request) = self.phase else { return None };
        if request.operation != WRITE || self.file || !decisions.matches(epoch, sequence) {
            return None;
        }
        let offset = (span as u32) as usize;
        let measurement = Measurement::new(offset, (span >> 32) as u32)?;
        let bytes = page.get(..request.bytes())?;
        if measurement.range.end > bytes.len() {
            return None;
        }

        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if self.checked_write.is_some_and(|saved| saved != digest) {
            return None;
        }
        self.checked_write = Some(digest);
        if measurement.range.len() == bytes.len() && measurement.mask == 0 {
            return Some(digest);
        }
        measurement.digest(bytes)
    }

    /// 停止中のアダプターにコピーした後、機器を再開する前に最終照合する。
    pub fn matches_write(&self, bytes: &[u8]) -> bool {
        let Some(expected) = self.checked_write else { return true };
        let Phase::Running(request) = self.phase else { return false };
        request.operation == WRITE && bytes.len() == request.bytes()
            && <[u8; 32]>::from(Sha256::digest(bytes)) == expected
    }

    pub fn authorize(&mut self, approved: bool) -> Option<Request> {
        let Phase::Checking(request) = self.phase else {
            return None;
        };
        if !approved {
            self.checked_write = None;
            self.phase = Phase::Idle;
            return None;
        }

        self.issued = request.serial;
        self.phase = Phase::Running(request);
        Some(request)
    }

    fn report(&mut self, serial: u64, success: bool) -> Option<[u8; 40]> {
        let Phase::Running(request) = self.phase else {
            return None;
        };
        let valid = success && serial == request.serial;
        self.checked_write = None;
        self.phase = if valid {
            Phase::Confirming(request)
        } else {
            Phase::Stopped(Some(request))
        };
        // 発行番号が違う報告を、処理中の要求に対する失敗報告に置き換えない。
        Some(Request { serial, ..request }.frame(Some(valid)))
    }

    /// 管理情報の照合や通常転送の途中で専用の受付を開始しない。
    pub fn directory_ready(&self) -> bool {
        [DIRECTORY_SECTORS, 2 * DIRECTORY_SECTORS].contains(&self.reserved_sectors) && self.phase == Phase::Idle
            && !self.deferred() && !self.file
    }

    pub fn running(&self) -> bool {
        matches!(self.phase, Phase::Running(_))
    }

    #[cfg(feature = "ea-data-replay-test")]
    pub fn in_flight(&self) -> Option<Request> {
        match self.phase {
            Phase::Running(request) => Some(request),
            _ => None,
        }
    }

    #[cfg(feature = "ea-data-replay-test")]
    pub fn checking(&self) -> Option<Request> {
        match self.phase {
            Phase::Checking(request) => Some(request),
            _ => None,
        }
    }

    pub fn confirming(&self) -> Option<Request> {
        match self.phase {
            Phase::Confirming(request) => Some(request),
            _ => None,
        }
    }

    /// 完了報告の承認後も、転送が成功するまでは発行時の範囲を保持する。
    pub fn deliver(&mut self, transfer: impl FnOnce(Request) -> Option<()>) -> Option<Request> {
        if self.file {
            return None;
        }
        let request = self.confirming()?;
        if transfer(request).is_none() {
            self.phase = Phase::Stopped(Some(request));
            return None;
        }

        self.phase = Phase::Idle;
        Some(request)
    }

    pub fn stopped(&self) -> bool {
        matches!(self.phase, Phase::Stopped(_))
    }

    // Data は起動中に一度だけ発行するグループ 1、第 1 世代。
    pub fn confirms_quarantine(&self, group: u64, generation: u64, sequence: u64) -> bool {
        self.stopped() && (group, generation, sequence) == (1, 1, 1)
    }

    /// 申請中の要求と発行済みの要求を区別し、重複した停止でも後者の範囲を残す。
    pub fn stop(&mut self) -> Option<Request> {
        let issued = match self.phase {
            Phase::Running(request) | Phase::Confirming(request) => Some(request),
            Phase::Stopped(previous) => previous,
            Phase::Idle | Phase::Checking(_) => None,
        };
        self.phase = Phase::Stopped(issued);
        issued
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use super::data_format::{METADATA_DOMAIN, DIRECTORY_DOMAIN};
    use ed25519_dalek::{Signer, SigningKey};
    use std::vec::Vec;

    fn signed_metadata(count: usize, change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut file = b"mBoot-Data-Metadata-1\0".to_vec();
        for value in [0x18u32, 2, 262144] {
            file.extend(value.to_le_bytes());
        }
        for index in 0..count {
            file.extend((index as u32 * 512).to_le_bytes());
            file.extend(256u32.to_le_bytes());
            file.extend([0xab; 32]);
        }
        change(&mut file);
        file.extend(SigningKey::from_bytes(&[8; 32]).sign(&file).to_bytes());
        file
    }

    #[test]
    fn signed_metadata_binds_the_adapter_and_each_read() {
        let key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        let file = signed_metadata(95, |_| {});
        let metadata = Metadata::authenticate(&file, key).unwrap();
        assert_eq!(metadata.count(), 95);
        assert_eq!(metadata.rows().len(), 3800);
        assert!(metadata.matches(1, 256 << 32));
        assert!(metadata.matches(95, (256 << 32) | (94 * 512)));
        assert!(!metadata.matches(2, 256 << 32));
        assert!(!metadata.matches(1, 257 << 32));
        assert!(!metadata.matches(0, 0));
        assert!(!metadata.matches(u64::MAX, 0));
        assert_eq!(Metadata::default().count(), 0);
    }

    #[test]
    fn directory_rule_and_ranges_share_one_signature() {
        let key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        let rule = [1, 0, 0, 0, 3, 0, 0, 0, 20, 0, 0, 0, 3, b'a'];
        let encode = |count, length: u16| signed_metadata(count, |body| {
            body[..METADATA_DOMAIN.len()].copy_from_slice(DIRECTORY_DOMAIN);
            body.extend(rule);
            body.extend(length.to_le_bytes());
        });

        let mut file = encode(94, 14);
        let metadata = Metadata::authenticate(&file, key).unwrap();
        assert_eq!(metadata.count(), 94);
        assert_eq!(metadata.directory_rule(), rule);
        assert!(!metadata.matches(95, 0));

        for offset in [0, 4, 8, 12, 13] {
            let index = file.len() - 64 - 2 - rule.len() + offset;
            file[index] ^= 1;
            assert!(Metadata::authenticate(&file, key).is_none());
            file[index] ^= 1;
        }
        assert!(Metadata::authenticate(&encode(95, 14), key).is_none());
        for length in [0, 13, 15, 54, u16::MAX] {
            assert!(Metadata::authenticate(&encode(1, length), key).is_none());
        }
    }

    #[test]
    fn directory_flags_are_specific_to_each_format() {
        use super::data_format::{CONTENT_DOMAIN, EXTENT_DOMAIN, RESERVED_DOMAIN};

        for (domain, allowed) in [
            (DIRECTORY_DOMAIN, 1..=3),
            (RESERVED_DOMAIN, 0x81..=0x83),
            (EXTENT_DOMAIN, 0xc1..=0xc1),
            (CONTENT_DOMAIN, 0xf1..=0xf1),
        ] {
            let mut body = domain.to_vec();
            body.extend([0; 12 + METADATA_RECORD]);
            body.extend([1, 0, 0, 0, 3, 0, 0, 0, 20, 0, 0, 0]);
            let index = body.len();
            body.extend([0, b'a', 14, 0]);

            for flags in 0..=u8::MAX {
                body[index] = flags;
                assert_eq!(data_format::split(&body).is_some(), allowed.contains(&flags));
            }
        }
    }

    #[test]
    fn reserved_directory_requires_its_own_signed_layout() {
        let key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        let encode = |domain: &[u8], flags: u8| signed_metadata(4, |body| {
            body[..METADATA_DOMAIN.len()].copy_from_slice(domain);
            body.extend([1, 0, 0, 0, 3, 0, 0, 0, 20, 0, 0, 0, flags, b'a']);
            body.extend(14u16.to_le_bytes());
        });

        let reserved = data_format::RESERVED_DOMAIN;
        assert!(Metadata::authenticate(&encode(DIRECTORY_DOMAIN, 0x04), key).is_none());
        assert!(Metadata::authenticate(&encode(reserved, 0x80), key).is_none());
        assert!(Metadata::authenticate(&encode(reserved, 0x89), key).is_none());

        let extent = data_format::EXTENT_DOMAIN;
        assert!(Metadata::authenticate(&encode(reserved, 0xc1), key).is_none());
        assert!(Metadata::authenticate(&encode(extent, 0x81), key).is_none());
        assert!(Metadata::authenticate(&encode(extent, 0xc3), key).is_none());
        let content = data_format::CONTENT_DOMAIN;
        assert!(Metadata::authenticate(&encode(extent, 0xf1), key).is_none());
        assert!(Metadata::authenticate(&encode(content, 0xc1), key).is_none());
        assert!(Metadata::authenticate(&encode(content, 0xe1), key).is_none());
        assert!(Metadata::authenticate(&encode(content, 0xf1), key).is_some());

        let bound = encode(extent, 0xc1);
        let policy = Metadata::authenticate(&bound, key).unwrap();
        assert_eq!(policy.system_sectors(), SECTORS - 16);
        let mut channel = Channel::new(policy);
        assert!(channel.directory_ready());
        assert!(channel.submit(SECTORS - 16, 1, READ).is_none());
        assert!(channel.submit(SECTORS - 17, 2, WRITE).is_none());

        let file = encode(reserved, 0x83);
        let policy = Metadata::authenticate(&file, key).unwrap();
        assert_eq!(policy.system_sectors(), SECTORS - 8);
        let mut channel = Channel::new(policy);
        assert!(channel.directory_ready());
        assert!(!Channel::default().directory_ready());
        let end = policy.system_sectors();
        assert!(channel.submit(end, 1, READ).is_none());
        assert!(channel.submit(end - 1, 2, WRITE).is_none());
        assert!(channel.submit(u64::MAX, 1, READ).is_none());
        assert!(channel.submit(end - 8, 8, WRITE).is_some());
        assert!(!channel.directory_ready());
        assert_eq!(Metadata::default().system_sectors(), SECTORS);
        assert!(Metadata::authenticate(&encode(DIRECTORY_DOMAIN, 0x83), key).is_none());
        assert!(Metadata::authenticate(&encode(reserved, 3), key).is_none());
    }

    #[test]
    fn metadata_rejects_wrong_target_size_or_signature() {
        let key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        for index in [0, METADATA_DOMAIN.len(), METADATA_DOMAIN.len() + 4, METADATA_DOMAIN.len() + 8] {
            let wrong = signed_metadata(1, |body| body[index] ^= 1);
            assert!(Metadata::authenticate(&wrong, key).is_none());
        }
        for count in [0, 96] {
            assert!(Metadata::authenticate(&signed_metadata(count, |_| {}), key).is_none());
        }
        let partial = signed_metadata(1, |body| body.push(0));
        assert!(Metadata::authenticate(&partial, key).is_none());
        assert!(Metadata::authenticate(&[], key).is_none());

        let mut file = signed_metadata(1, |_| {});
        let other = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        assert!(Metadata::authenticate(&file, other).is_none());
        file[METADATA_DOMAIN.len() + 20] ^= 1;
        assert!(Metadata::authenticate(&file, key).is_none());
    }

    #[test]
    fn first_request_waits_for_all_metadata_and_a_new_decision() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
        let original = channel.submit(20, 4, WRITE).unwrap();
        decisions.begin(original).unwrap();
        assert!(!channel.defer(&mut decisions, 2, 2, 1));
        assert!(channel.defer(&mut decisions, 2, 1, 1));
        assert!(!decisions.consume(1, 1));
        assert!(channel.submit(1, 1, READ).is_none());
        assert!(channel.begin_file(&decisions, 1, 1 << 32, 1).is_none());
        assert!(channel.begin_metadata(&decisions, 1, (4096 << 32) | 1, 1).is_none());
        for serial in 1..=2 {
            let span = (256 << 32) | 768;
            let request = channel.begin_metadata(&decisions, serial, span, serial).unwrap();
            assert_eq!((request.lba, request.sectors, request.operation), (1, 1, READ));
            decisions.begin(channel.report(serial, true).unwrap()).unwrap();
            assert!(decisions.consume(1, serial + 1));
            let mut page = [9; 512];
            page[..256].fill(0);
            assert_eq!(channel.metadata_digest(&page), Some(Sha256::digest([9; 256]).into()));
            assert_eq!(channel.confirm_file(), Some(None));
            assert!(channel.resume(&decisions, serial, 1, serial).is_none());
            assert!(channel.resume(&decisions, 2, 2, serial + 1).is_none());
            if serial == 1 {
                assert!(channel.resume(&decisions, 1, 1, 2).is_none());
            }
        }

        let frame = channel.resume(&decisions, 2, 1, 3).unwrap();
        assert_eq!(&frame[24..], &original[24..]);
        assert!(channel.resume(&decisions, 2, 1, 3).is_none());
        decisions.begin(frame).unwrap();
        assert!(decisions.consume(1, 4));
        assert_eq!(channel.authorize(true).unwrap().serial, 3);
    }

    #[test]
    fn a_rejected_metadata_read_cannot_resume_the_held_request() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
        decisions.begin(channel.submit(0, 1, READ).unwrap()).unwrap();
        assert!(channel.defer(&mut decisions, 1, 1, 1));
        let span = 512 << 32;
        assert!(channel.begin_metadata(&decisions, 1, span, 0).is_none());
        assert!(channel.begin_metadata(&decisions, 1, span, 1).is_some());
        decisions.begin(channel.report(1, true).unwrap()).unwrap();
        assert!(decisions.consume(1, 2));
        assert!(channel.metadata_digest(&[0; 512]).is_some());
        assert_eq!(channel.confirm_file(), Some(None));
        assert!(channel.reject_file_read(1));
        assert!(channel.resume(&decisions, 1, 1, 2).is_none());
        assert!(channel.stopped());
    }

    #[test]
    fn allocation_checks_select_bits_but_keep_the_entire_write_bound() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
        let mut page = [0u8; 512];
        let frame = channel.submit(10, 1, WRITE).unwrap();
        decisions.begin(frame).unwrap();

        let field = Measurement::new(511, 0x8100_0001).unwrap();
        let expected = Some(<[u8; 32]>::from(Sha256::digest([0x81])));
        page[511] = 0x81;
        assert_eq!(field.digest(&page), expected);
        page[511] = 0xff;
        assert_eq!(field.digest(&page), expected);
        page[511] = 0x7f;
        assert_ne!(field.digest(&page), expected);
        assert!(Measurement::new(0, 0x8100_0002).is_none());
        assert!(Measurement::new(0, 0x8100_0000).is_none());

        let span = (0x8100_0001u64 << 32) | 511;
        page[511] = 0x81;
        assert_eq!(channel.measure_write(&decisions, 1, 1, span, &page), expected);
        page[511] = 0xff;
        assert_eq!(channel.measure_write(&decisions, 1, 1, span, &page), None);
    }

    #[test]
    fn measured_writes_bind_the_checked_bytes_to_the_transfer() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
        let mut page = [0u8; 4096];
        page[255] = 9;
        let span = (256 << 32) | 128;
        let frame = channel.submit(10, 2, WRITE).unwrap();
        decisions.begin(frame).unwrap();
        for (epoch, seq, range) in [(2, 1, span), (1, 2, span), (1, 1, 1), (1, 1, (2 << 32) | 1023)] {
            assert_eq!(channel.measure_write(&decisions, epoch, seq, range, &page), None);
        }
        let expected = Sha256::digest(&page[128..384]).into();
        assert_eq!(channel.measure_write(&decisions, 1, 1, span, &page), Some(expected));
        page[1023] = 1;
        assert_eq!(channel.measure_write(&decisions, 1, 1, span, &page), None);
        assert!(decisions.consume(1, 1));
        channel.authorize(true).unwrap();
        assert!(!channel.matches_write(&page[..1024]));
        page[1023] = 0;
        assert!(channel.matches_write(&page[..1024]));
        assert!(!channel.matches_write(&page));
        assert_eq!(channel.measure_write(&decisions, 1, 1, span, &page), None);
    }

    #[test]
    fn rejecting_a_measured_write_does_not_restrict_the_next_request() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
        let page = [0u8; 512];
        decisions.begin(channel.submit(10, 1, READ).unwrap()).unwrap();
        assert!(channel.measure_write(&decisions, 1, 1, 512 << 32, &page).is_none());
        assert!(decisions.consume(1, 1));
        assert!(channel.authorize(false).is_none());
        decisions.begin(channel.submit(10, 1, WRITE).unwrap()).unwrap();
        assert!(channel.measure_write(&decisions, 1, 2, 512 << 32, &page).is_some());
        assert!(decisions.consume(1, 2));
        assert!(channel.authorize(false).is_none());
        channel.submit(12, 1, WRITE).unwrap();
        channel.authorize(true).unwrap();
        assert!(channel.matches_write(&[1; 512]));
    }

    #[test]
    fn file_write_and_flush_occupy_one_slot_until_both_reports_are_confirmed() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
        let extent = (8 << 32) | 21;
        assert!(channel.begin_file(&decisions, 2, extent, 0).is_none());
        assert!(channel.begin_file(&decisions, 1, extent, 1).is_none());
        assert!(channel.begin_file(&decisions, 1, 9 << 32, 0).is_none());
        let write = channel.begin_file(&decisions, 1, extent, 0).unwrap();
        assert_eq!(write, Request { serial: 1, lba: 21, sectors: 8, operation: WRITE });
        assert!(channel.confirm_file().is_none());
        decisions.begin(channel.report(1, true).unwrap()).unwrap();
        assert!(decisions.consume(1, 1));
        assert!(channel.deliver(|_| Some(())).is_none());
        let flush = channel.confirm_file().unwrap().unwrap();
        assert_eq!(flush, Request { serial: 2, lba: 0, sectors: 0, operation: FLUSH });
        assert!(channel.submit(0, 1, READ).is_none());
        decisions.begin(channel.report(2, true).unwrap()).unwrap();
        assert!(decisions.consume(1, 2));
        assert_eq!(channel.confirm_file(), Some(None));
        assert!(!channel.file_pending());
        channel.submit(0, 1, READ).unwrap();
        assert_eq!(channel.authorize(true).unwrap().serial, 3);
    }

    #[test]
    fn file_read_reserves_its_report_and_never_delivers_to_system() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
        let extent = (1 << 32) | (SECTORS - 1);
        decisions.sequence = u64::MAX - 1;
        assert!(channel.begin_file_read(&decisions, 1, extent, 0).is_none());
        assert!(channel.begin_file_read(&decisions, 2, extent, decisions.sequence).is_none());
        assert!(channel.begin_file_read(&decisions, 1, extent + 1, decisions.sequence).is_none());
        let read = channel.begin_file_read(&decisions, 1, extent, decisions.sequence).unwrap();
        assert_eq!(read.operation, READ);
        assert!(channel.submit(0, 1, WRITE).is_none());
        decisions.begin(channel.report(1, true).unwrap()).unwrap();
        assert!(decisions.consume(1, u64::MAX));
        assert!(channel.deliver(|_| panic!()).is_none());
        assert_eq!(channel.confirm_file(), Some(None));
        assert!(!channel.file_pending());
        assert!(channel.begin_file_read(&decisions, 2, extent, decisions.sequence).is_none());
    }

    #[test]
    fn only_the_latest_file_read_can_be_rejected() {
        let decisions = Decisions::new(core::num::NonZeroU64::MIN);
        let mut channel = Channel::default();
        assert!(!channel.reject_file_read(0));
        for serial in 1..=2 {
            channel.begin_file_read(&decisions, serial, 1 << 32, 0).unwrap();
            assert!(!channel.reject_file_read(serial));
            channel.report(serial, true).unwrap();
            assert_eq!(channel.confirm_file(), Some(None));
        }
        assert!(!channel.reject_file_read(1));
        assert!(channel.reject_file_read(2));
        assert!(channel.stopped());
        assert!(!channel.reject_file_read(2));
        assert!(channel.submit(0, 1, WRITE).is_none());
    }

    #[test]
    fn file_pair_requires_two_serials_and_two_reports() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
        channel.issued = u64::MAX - 1;
        assert!(channel.begin_file(&decisions, u64::MAX, 1 << 32, 0).is_none());
        channel.issued = 0;
        decisions.sequence = u64::MAX - 1;
        assert!(channel.begin_file(&decisions, 1, 1 << 32, decisions.sequence).is_none());
        decisions.sequence -= 1;
        channel.begin_file(&decisions, 1, 1 << 32, decisions.sequence).unwrap();
        channel.report(1, true).unwrap();
        let flush = channel.confirm_file().unwrap().unwrap();
        channel.report(1, true).unwrap();
        assert!(channel.confirm_file().is_none());
        assert_eq!(channel.stop(), Some(flush));
    }

    #[test]
    fn previous_adapter_reports_preserve_the_issued_range() {
        for operation in [READ, WRITE, FLUSH] {
            for (epoch, success) in [(0, true), (42, true), (42, false), (43, true)] {
                check_adapter_report(operation, epoch, success);
            }
        }
    }

    fn check_adapter_report(operation: u32, epoch: u64, success: bool) {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::new(43).unwrap());
        let (lba, count) = if operation == FLUSH { (0, 0) } else { (24, 8) };
        decisions.begin(channel.submit(lba, count, operation).unwrap()).unwrap();
        assert!(decisions.consume(43, 1));
        let issued = channel.authorize(true).unwrap();

        let report = decisions.adapter_report(&mut channel, epoch, issued.serial, success);
        if epoch == decisions.boot_epoch() {
            assert_eq!(report, Some(issued.frame(Some(true))));
            assert_eq!(channel.confirming(), Some(issued));
            return;
        }

        assert!(report.is_none() && channel.stopped());
        assert!(decisions.adapter_report(&mut channel, 43, issued.serial, true).is_none());
        assert_eq!(channel.stop(), Some(issued));
    }

    #[test]
    fn decisions_bind_each_round_trip_to_the_current_boot() {
        let mut channel = Channel::default();
        let mut decisions = Decisions::new(core::num::NonZeroU64::new(43).unwrap());
        let body = channel.submit(24, 8, WRITE).unwrap();
        let frame = decisions.begin(body).unwrap();
        assert_eq!(&frame[40..48], &43u64.to_le_bytes());
        assert_eq!(&frame[48..], &1u64.to_le_bytes());
        assert!(decisions.begin(body).is_none());
        assert!(!decisions.consume(42, 1));
        assert!(!decisions.consume(43, 2));
        assert!(decisions.consume(43, 1));
        assert!(!decisions.consume(43, 1));

        assert!(channel.authorize(false).is_none());
        let retry = channel.submit(24, 8, WRITE).unwrap();
        assert_eq!(retry, body);
        decisions.begin(retry).unwrap();
        assert!(!decisions.consume(43, 1));
        assert!(decisions.consume(43, 2));
        channel.authorize(true).unwrap();
        decisions.begin(channel.report(1, true).unwrap()).unwrap();
        assert!(!decisions.consume(43, 2));
        assert!(!decisions.consume(42, 3));
        assert!(decisions.consume(43, 3));

        decisions.sequence = u64::MAX;
        assert!(decisions.begin(body).is_none());
        assert!(!decisions.consume(43, 0));
    }

    #[test]
    fn final_exchange_is_reserved_for_the_adapter_report() {
        for operation in [READ, WRITE, FLUSH] {
            let mut channel = Channel::default();
            let mut decisions = Decisions::new(core::num::NonZeroU64::MIN);
            decisions.sequence = u64::MAX - 2;
            let sectors = u32::from(operation != FLUSH);
            assert!(decisions.can_submit());
            let body = channel.submit(0, sectors, operation).unwrap();
            decisions.begin(body).unwrap();
            assert!(decisions.consume(1, u64::MAX - 1));
            let request = channel.authorize(true).unwrap();

            assert!(!decisions.can_submit());
            assert!(decisions.begin(body).is_none());
            let report = channel.report(request.serial, true).unwrap();
            decisions.begin(report).unwrap();
            assert!(decisions.consume(1, u64::MAX));
            assert_eq!(channel.deliver(|_| Some(())), Some(request));
            assert!(!decisions.can_submit());
            assert!(decisions.begin(report).is_none());
        }
    }

    #[test]
    fn only_confirmed_operations_advance_the_channel() {
        let mut channel = Channel::default();
        let frame = channel.submit(SECTORS - 8, 8, WRITE).unwrap();
        assert_eq!(frame[..12], [2, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(frame[16], 1);
        assert_eq!(frame[24..32], (SECTORS - 8).to_le_bytes());
        assert_eq!(frame[32..], [8, 0, 0, 0, 2, 0, 0, 0]);
        assert!(channel.report(1, true).is_none());
        let request = channel.authorize(true).unwrap();
        assert_eq!(request.bytes(), 4096);
        assert!(channel.submit(0, 0, FLUSH).is_none());
        assert!(channel.deliver(|_| Some(())).is_none());
        let report = channel.report(1, true).unwrap();
        assert_eq!(report[..5], [2, 2, 1, 0, 2]);
        assert_eq!(report[16..], frame[16..]);
        assert!(channel.report(1, true).is_none());
        assert_eq!(channel.deliver(|_| Some(())), Some(request));
        assert!(channel.deliver(|_| Some(())).is_none());
        assert_eq!(channel.submit(0, 0, FLUSH).unwrap()[16], 2);
    }

    #[test]
    fn quarantine_requires_a_stopped_volume_and_the_current_lease() {
        let mut channel = Channel::default();
        assert!(!channel.confirms_quarantine(1, 1, 1));
        channel.submit(0, 1, WRITE).unwrap();
        channel.authorize(true).unwrap();
        channel.report(1, true).unwrap();
        assert!(channel.deliver(|_| None).is_none());
        assert!(channel.confirms_quarantine(1, 1, 1));
        assert!(!channel.confirms_quarantine(3, 1, 1));
        assert!(!channel.confirms_quarantine(1, 2, 1));
        assert!(!channel.confirms_quarantine(1, 1, 2));
        assert!(channel.submit(0, 1, WRITE).is_none());
    }

    #[test]
    fn stopping_before_delivery_retains_only_issued_io() {
        for operation in [READ, WRITE, FLUSH] {
            for stage in 0..=4 {
                check_interrupted_request(operation, stage);
            }
        }
    }

    fn check_interrupted_request(operation: u32, stage: u8) {
        let mut channel = Channel::default();
        let (lba, sectors) = if operation == FLUSH { (0, 0) } else { (SECTORS - 8, 8) };
        channel.submit(lba, sectors, operation).unwrap();
        let expected = (stage != 0).then(|| channel.authorize(true).unwrap());

        if stage >= 2 {
            channel.report(1, stage != 3).unwrap();
        }
        if stage == 4 {
            assert_eq!(channel.deliver(|_| None), None);
        }
        assert_eq!(channel.stop(), expected);
        assert!(channel.authorize(true).is_none());
        assert!(channel.report(1, true).is_none());
        assert!(channel.deliver(|_| Some(())).is_none());
        assert!(channel.submit(0, 1, READ).is_none());
        assert_eq!(channel.stop(), expected);
    }

    #[test]
    fn failed_delivery_retains_the_range_until_quarantine() {
        let mut channel = Channel::default();
        channel.submit(SECTORS - 8, 8, READ).unwrap();
        let issued = channel.authorize(true).unwrap();
        assert!(channel.running());
        assert!(channel.deliver(|_| unreachable!()).is_none());
        channel.report(issued.serial, true).unwrap();
        assert!(!channel.running());
        assert_eq!(channel.confirming(), Some(issued));

        assert_eq!(channel.deliver(|request| {
            assert_eq!(request, issued);
            None
        }), None);
        assert!(channel.stopped());
        assert!(channel.confirming().is_none());
        assert!(channel.deliver(|_| unreachable!()).is_none());
        assert_eq!(channel.stop(), Some(issued));
        assert!(channel.submit(0, 1, WRITE).is_none());
        assert_eq!(channel.stop(), Some(issued));
    }

    #[test]
    fn uncertain_completion_keeps_the_volume_closed() {
        for (serial, success) in [(0, true), (1, false), (2, true)] {
            let mut channel = Channel::default();
            channel.submit(0, 1, READ).unwrap();
            channel.authorize(true).unwrap();
            let report = channel.report(serial, success).unwrap();
            assert_eq!(report[2], 0);
            assert_eq!(u64::from_le_bytes(report[16..24].try_into().unwrap()), serial);
            assert_eq!(channel.stop().unwrap().serial, 1);
            assert!(channel.deliver(|_| Some(())).is_none());
            assert!(channel.submit(0, 1, WRITE).is_none());
        }
    }

    #[test]
    fn rejection_does_not_spend_a_serial_or_allow_out_of_range_io() {
        let mut channel = Channel::default();
        assert!(channel.submit(u64::MAX, 2, WRITE).is_none());
        assert!(channel.submit(SECTORS - 1, 2, READ).is_none());
        assert!(channel.submit(1, 0, FLUSH).is_none());
        assert!(channel.submit(0, 1, READ | WRITE).is_none());
        channel.submit(0, 1, WRITE).unwrap();
        assert!(channel.authorize(false).is_none());
        assert_eq!(channel.submit(0, 1, READ).unwrap()[16], 1);
        channel.stop();
        assert!(channel.authorize(true).is_none());
    }
}
