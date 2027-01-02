use mnu_abi::hypervisor::{DOMAIN_CAPABILITY_DEVICE_CLAIM, DOMAIN_CAPABILITY_DEVICE_QUERY};
use sha2::{Digest, Sha256};

use crate::Error;

pub const MANIFEST_MAGIC: &[u8; 8] = b"MBLHV1\0\0";
pub const MANIFEST_VERSION: u16 = 6;
const ISOLATED_VERSION: u16 = 7;
const DISPLAY_VERSION: u16 = 8;
const INPUT_VERSION: u16 = 9;
const LIVE_INPUT_VERSION: u16 = 10;
const INPUT_PAIR_VERSION: u16 = 11;
pub const ISOLATED_DMA_BYTES: u64 = 512 * 1024 * 1024;
pub const DEVICE_WINDOW_BYTES: u64 = 256 * 1024;
const ISOLATED_COMMAND: &str =
    "rdinit=/init pci=off acpi=off maxcpus=0 panic=-1 mboot.isolated_pci=1";
const APPLICATION_COMMAND: &str = "rdinit=/init pci=off acpi=off maxcpus=0 panic=-1";
pub const MANIFEST_HEADER_SIZE: usize = 32;
pub const DOMAIN_ENTRY_SIZE: usize = 384;
pub const EVENT_CHANNEL_ENTRY_SIZE: usize = 32;
pub const DEVICE_ENTRY_SIZE: usize = 64;
pub const MAX_DOMAIN_COUNT: usize = 8;
pub const MAX_EVENT_CHANNEL_COUNT: usize = 64;
pub const MAX_DEVICE_COUNT: usize = 64;

pub const DOMAIN_FLAG_AUTO_START: u16 = 1 << 0;
pub const DOMAIN_FLAG_REQUIRED: u16 = 1 << 1;
const DOMAIN_FLAGS_KNOWN: u16 = DOMAIN_FLAG_AUTO_START | DOMAIN_FLAG_REQUIRED;
pub const DEVICE_FLAG_REQUIRED: u16 = 1 << 0;
pub const DEVICE_FLAG_EPHEMERAL: u16 = 1 << 1;
pub const DEVICE_FLAG_READ_ONLY: u16 = 1 << 2;
pub const DEVICE_FLAG_PARTITIONED: u16 = 1 << 3;
pub const DEVICE_FLAG_WRITABLE: u16 = 1 << 4;
const DEVICE_FLAG_ISOLATED: u16 = 1 << 5;
const DEVICE_FLAG_PHYSICAL: u16 = 1 << 6;
const DEVICE_FLAGS_KNOWN: u16 =
    DEVICE_FLAG_REQUIRED
        | DEVICE_FLAG_EPHEMERAL
        | DEVICE_FLAG_READ_ONLY
        | DEVICE_FLAG_PARTITIONED
        | DEVICE_FLAG_WRITABLE;
pub const AUTO_REQUESTER: u16 = u16::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum ManifestDomainRole {
    System = 1,
    Hardware = 2,
    Application = 3,
    Ipm = 4,
    Driver = 5,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ManifestRestartPolicy {
    Never = 0,
    OnFailure = 1,
    Always = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ManifestImageFormat {
    NativeElf = 0,
    LinuxPvh = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum ManifestDeviceKind {
    Other = 0,
    Display = 1,
    Block = 2,
    Network = 3,
    Usb = 4,
    Audio = 5,
    Nvme = 6,
    Vmd = 7,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManifestDomain<'a> {
    pub id: u32,
    pub role: ManifestDomainRole,
    pub flags: u16,
    pub memory_size: u64,
    pub vcpu_count: u16,
    pub restart_policy: ManifestRestartPolicy,
    pub max_restarts: u8,
    pub image_format: ManifestImageFormat,
    pub capabilities: u64,
    pub image_sha256: [u8; 32],
    pub image_path: &'a str,
    pub initramfs_sha256: [u8; 32],
    pub initramfs_path: Option<&'a str>,
    pub command_line: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManifestEventChannel {
    pub domain_a: u32,
    pub port_a: u32,
    pub domain_b: u32,
    pub port_b: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManifestDevice {
    pub segment: u16,
    pub requester: u16,
    pub physical_id: Option<u32>,
    pub kind: ManifestDeviceKind,
    pub flags: u16,
    pub domain_id: u32,
    pub storage_disk_guid: [u8; 16],
    pub storage_partition_type_guid: [u8; 16],
    pub storage_partition_guid: [u8; 16],
}

impl ManifestDevice {
    const fn valid_placement(self) -> bool {
        match self.physical_id {
            Some(id) => !matches!(id as u16, 0 | 0xffff)
                && !matches!(self.requester, 0 | AUTO_REQUESTER),
            None => self.segment == 0 && crate::effect::isolated::valid_requester(self.requester),
        }
    }

    pub fn matches_physical(self, segment: u16, requester: u16, id: u32, class: u32) -> bool {
        if self.segment != segment || self.requester != requester || self.physical_id != Some(id) {
            return false;
        }
        match self.kind {
            ManifestDeviceKind::Usb => class == 0x0c0330,
            ManifestDeviceKind::Display => class >> 16 == 3,
            ManifestDeviceKind::Nvme => class == 0x010802,
            _ => false,
        }
    }

    pub const fn is_isolated_display(self) -> bool {
        self.valid_placement()
            && self.domain_id == crate::effect::isolated::DRIVER
            && matches!(self.kind, ManifestDeviceKind::Display)
            && self.flags == (DEVICE_FLAG_ISOLATED | DEVICE_FLAG_REQUIRED)
    }

    pub const fn is_isolated_input(self) -> bool {
        (self.valid_placement() || (self.requester == AUTO_REQUESTER && self.physical_id.is_none()
            && self.segment == 0))
            && (self.domain_id == crate::effect::isolated::DRIVER || self.domain_id == crate::effect::isolated::DRIVER + 1)
            && matches!(self.kind, ManifestDeviceKind::Usb)
            && self.flags == (DEVICE_FLAG_ISOLATED | DEVICE_FLAG_REQUIRED)
    }

    pub const fn is_isolated_nvme(self) -> bool {
        self.valid_placement()
            && self.domain_id >= crate::effect::isolated::DRIVER
            && matches!(self.kind, ManifestDeviceKind::Nvme)
            && self.flags == (DEVICE_FLAG_ISOLATED | DEVICE_FLAG_EPHEMERAL | DEVICE_FLAG_REQUIRED)
    }

    pub const fn is_required(self) -> bool {
        self.flags & DEVICE_FLAG_REQUIRED != 0
    }

    pub const fn is_ephemeral(self) -> bool {
        self.flags & DEVICE_FLAG_EPHEMERAL != 0
    }

    pub const fn is_read_only(self) -> bool {
        self.flags & DEVICE_FLAG_READ_ONLY != 0
    }

    pub const fn is_partitioned(self) -> bool {
        self.flags & DEVICE_FLAG_PARTITIONED != 0
    }

    pub const fn is_writable(self) -> bool {
        self.flags & DEVICE_FLAG_WRITABLE != 0
    }
}

// 変更案のページ群と機器窓を同じ 2 MiB 境界に配置する。
pub fn valid_driver_memory(bytes: u64) -> bool {
    (40 * 1024 * 1024..=ISOLATED_DMA_BYTES).contains(&bytes) && bytes % (2 * 1024 * 1024) == 0
}

impl ManifestDomain<'_> {
    pub fn same_driver_images(&self, other: &Self) -> bool {
        self.role == ManifestDomainRole::Driver
            && other.role == ManifestDomainRole::Driver
            && self.image_format == ManifestImageFormat::LinuxPvh
            && other.image_format == ManifestImageFormat::LinuxPvh
            && self.image_path == other.image_path
            && self.image_sha256 == other.image_sha256
            && self.initramfs_path.is_some()
            && self.initramfs_path == other.initramfs_path
            && self.initramfs_sha256 == other.initramfs_sha256
    }

    pub const fn auto_starts(self) -> bool {
        self.flags & DOMAIN_FLAG_AUTO_START != 0
    }

    pub const fn is_required(self) -> bool {
        self.flags & DOMAIN_FLAG_REQUIRED != 0
    }

    pub fn verify_image(self, image: &[u8]) -> Result<(), Error> {
        let actual: [u8; 32] = Sha256::digest(image).into();
        if actual == self.image_sha256 {
            Ok(())
        } else {
            Err(Error::ImageDigestMismatch)
        }
    }

    pub fn verify_initramfs(self, image: &[u8]) -> Result<(), Error> {
        if self.initramfs_path.is_none() {
            return Err(Error::InvalidManifest);
        }
        let actual: [u8; 32] = Sha256::digest(image).into();
        if actual == self.initramfs_sha256 {
            Ok(())
        } else {
            Err(Error::ImageDigestMismatch)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaunchManifest<'a> {
    bytes: &'a [u8],
    domain_count: usize,
    event_channel_count: usize,
    device_count: usize,
}

impl<'a> LaunchManifest<'a> {
    /// The measured image selects the profile. A missing IPM must never
    /// silently downgrade a protected boot to an ordinary launch.
    pub fn ipm_index(&self, protected: bool) -> Result<Option<usize>, Error> {
        for index in 0..self.domain_count {
            if self.domain(index)?.role == ManifestDomainRole::Ipm {
                return if protected { Ok(Some(index)) } else { Err(Error::InvalidManifest) };
            }
        }
        if protected { Err(Error::InvalidManifest) } else { Ok(None) }
    }

    pub fn parse(bytes: &'a [u8], expected_sha256: [u8; 32]) -> Result<Self, Error> {
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if actual != expected_sha256 {
            return Err(Error::ManifestDigestMismatch);
        }
        if bytes.get(..8) != Some(MANIFEST_MAGIC.as_slice())
            || !matches!(read_u16(bytes, 8)?, MANIFEST_VERSION | ISOLATED_VERSION | DISPLAY_VERSION | INPUT_VERSION | LIVE_INPUT_VERSION | INPUT_PAIR_VERSION)
            || usize::from(read_u16(bytes, 10)?) != MANIFEST_HEADER_SIZE
            || usize::from(read_u16(bytes, 12)?) != DOMAIN_ENTRY_SIZE
        {
            return Err(Error::InvalidManifest);
        }
        let domain_count = usize::from(read_u16(bytes, 14)?);
        let event_channel_count = usize::from(read_u16(bytes, 20)?);
        let device_count = usize::from(read_u16(bytes, 24)?);
        let isolated = read_u16(bytes, 8)? == ISOLATED_VERSION;
        let input = read_u16(bytes, 8)? == INPUT_VERSION;
        let pair = read_u16(bytes, 8)? == INPUT_PAIR_VERSION;
        let hid = pair || read_u16(bytes, 8)? == LIVE_INPUT_VERSION;
        if hid && (domain_count != 2 + device_count || device_count != 1 + usize::from(pair) || event_channel_count != 0) {
            return Err(Error::InvalidManifest);
        }
        let display = input || read_u16(bytes, 8)? == DISPLAY_VERSION;
        if display && (device_count != 2 + usize::from(input)
            || domain_count != 4 + usize::from(input) || event_channel_count != 0)
        {
            return Err(Error::InvalidManifest);
        }
        if isolated && (device_count == 0 || domain_count != 2 + device_count || event_channel_count != 0) {
            return Err(Error::InvalidManifest);
        }
        if domain_count == 0
            || domain_count > MAX_DOMAIN_COUNT
            || event_channel_count > MAX_EVENT_CHANNEL_COUNT
            || usize::from(read_u16(bytes, 22)?) != EVENT_CHANNEL_ENTRY_SIZE
            || device_count > MAX_DEVICE_COUNT
            || usize::from(read_u16(bytes, 26)?) != DEVICE_ENTRY_SIZE
        {
            return Err(Error::InvalidManifest);
        }
        let expected_size = MANIFEST_HEADER_SIZE
            .checked_add(
                domain_count
                    .checked_mul(DOMAIN_ENTRY_SIZE)
                    .ok_or(Error::InvalidManifest)?,
            )
            .and_then(|size| {
                event_channel_count
                    .checked_mul(EVENT_CHANNEL_ENTRY_SIZE)
                    .and_then(|channel_bytes| size.checked_add(channel_bytes))
            })
            .and_then(|size| {
                device_count
                    .checked_mul(DEVICE_ENTRY_SIZE)
                    .and_then(|device_bytes| size.checked_add(device_bytes))
            })
            .ok_or(Error::InvalidManifest)?;
        if read_u32(bytes, 16)? as usize != expected_size
            || bytes.len() != expected_size
            || !matches!((read_u16(bytes, 28)?, bytes[30], bytes[31]),
                (0..=2 | 0x100 | 0x200 | 0xc00 | 0x1c00 | 0x3c00 | 0x8000, 0, 0) | (0x1c00 | 0x7c00, 1.., 1..))
        {
            return Err(Error::InvalidManifest);
        }
        let manifest = Self {
            bytes,
            domain_count,
            event_channel_count,
            device_count,
        };
        let mut ipm = None;
        for index in 0..domain_count {
            let domain = manifest.domain(index)?;
            if hid && (!domain.is_required() || !domain.auto_starts() || domain.capabilities != 0
                || domain.vcpu_count != 1 || domain.restart_policy != ManifestRestartPolicy::Never
                || !(pair && (domain.id, domain.role) == (5, ManifestDomainRole::Driver))
                    && !matches!((domain.id, domain.role), (1, ManifestDomainRole::System)
                    | (4, ManifestDomainRole::Ipm) | (6, ManifestDomainRole::Driver))
                || domain.id == 1 && domain.initramfs_path.is_none())
            {
                return Err(Error::InvalidManifest);
            }
            if display && (!domain.is_required() || !domain.auto_starts()
                || domain.vcpu_count != 1 || domain.restart_policy != ManifestRestartPolicy::Never
                || !(input && (domain.id, domain.role, domain.capabilities) == (6, ManifestDomainRole::Driver, 0))
                    && !matches!((domain.id, domain.role, domain.capabilities),
                    (1, ManifestDomainRole::System, 0) | (2, ManifestDomainRole::Hardware, 3)
                    | (4, ManifestDomainRole::Ipm, 0) | (5, ManifestDomainRole::Driver, 0))
                || domain.id == 1 && domain.initramfs_path.is_none())
            {
                return Err(Error::InvalidManifest);
            }
            if isolated
                && (!domain.is_required()
                    || !domain.auto_starts()
                    || domain.restart_policy != ManifestRestartPolicy::Never
                    || domain.capabilities != 0
                    || !matches!(
                        (domain.id, domain.role),
                        (1, ManifestDomainRole::System)
                            | (4, ManifestDomainRole::Ipm)
                    ) && !(domain.role == ManifestDomainRole::Driver
                        && (5..5 + device_count as u32).contains(&domain.id)))
            {
                return Err(Error::InvalidManifest);
            }
            if domain.role == ManifestDomainRole::Ipm
                && (ipm.replace(index).is_some()
                    || !domain.auto_starts()
                    || !domain.is_required()
                    || domain.restart_policy != ManifestRestartPolicy::Never
                    || domain.image_format != ManifestImageFormat::NativeElf
                    || domain.vcpu_count != 1)
            {
                return Err(Error::InvalidManifest);
            }
            for previous in 0..index {
                if manifest.domain(previous)?.id == domain.id {
                    return Err(Error::InvalidManifest);
                }
            }
        }
        for index in 0..event_channel_count {
            let channel = manifest.event_channel(index)?;
            if !manifest.has_domain(channel.domain_a) || !manifest.has_domain(channel.domain_b) {
                return Err(Error::InvalidManifest);
            }
            for previous in 0..index {
                let other = manifest.event_channel(previous)?;
                if endpoint_matches(channel.domain_a, channel.port_a, other)
                    || endpoint_matches(channel.domain_b, channel.port_b, other)
                {
                    return Err(Error::InvalidManifest);
                }
            }
        }
        for index in 0..device_count {
            let device = manifest.device(index)?;
            let owner = manifest
                .domain_by_id(device.domain_id)
                .ok_or(Error::InvalidManifest)?;
            if hid {
                let expected = if pair { 5 + index as u32 } else { 6 };
                if !device.is_isolated_input() || device.domain_id != expected || !valid_driver_memory(owner.memory_size) {
                    return Err(Error::InvalidManifest);
                }
            } else if display {
                let data = index == 0 && device.domain_id == 2 && device.segment == 0
                    && device.requester == 0x18 && device.kind == ManifestDeviceKind::Block
                    && device.is_writable() && device.is_required();
                let output = index == 1 && device.is_isolated_display()
                    && valid_driver_memory(owner.memory_size);
                let controller = input && index == 2 && device.domain_id == 6 && device.is_isolated_input()
                    && valid_driver_memory(owner.memory_size);
                if !data && !output && !controller {
                    return Err(Error::InvalidManifest);
                }
            } else if isolated {
                if !device.is_isolated_nvme()
                    || device.domain_id != crate::effect::isolated::DRIVER + index as u32
                    || owner.role != ManifestDomainRole::Driver
                    || owner.memory_size != ISOLATED_DMA_BYTES
                {
                    return Err(Error::InvalidManifest);
                }
            } else if owner.role != ManifestDomainRole::Hardware
                || owner.capabilities & DOMAIN_CAPABILITY_DEVICE_CLAIM == 0
            {
                return Err(Error::InvalidManifest);
            }
            for previous in 0..index {
                let other = manifest.device(previous)?;
                if pair && (other.requester == AUTO_REQUESTER || device.requester == AUTO_REQUESTER) {
                    if other.requester != device.requester { return Err(Error::InvalidManifest); }
                    // Two signed driver slots, no PCI identity until both are measured.
                    continue;
                }
                if other.segment == device.segment
                    && other.requester == device.requester
                    && (device.requester != AUTO_REQUESTER || other.kind == device.kind)
                {
                    return Err(Error::InvalidManifest);
                }
            }
        }
        if manifest.private_application() {
            manifest.check_private_application()?;
        }
        if manifest.process_create() {
            manifest.check_process_template()?;
        }
        let recovery = manifest.recovery_port()?;
        if manifest.memory_allocate() && !manifest.system_window_only() {
            return Err(Error::InvalidManifest);
        }
        if manifest.signed_window() {
            let monitor = manifest.domain_by_id(4).ok_or(Error::InvalidManifest)?;
            if isolated || display || recovery.is_some() || device_count != 0
                || monitor.initramfs_path != Some(r"\EFI\MBOOT\IPM.EAM")
            {
                return Err(Error::InvalidManifest);
            }
        }
        if manifest.mapping_limit() > 1 || manifest.signed_window() {
            let mut connected = false;
            for index in 0..event_channel_count {
                let channel = manifest.event_channel(index)?;
                connected |= endpoint_matches(1, 11, channel) && endpoint_matches(4, 11, channel);
            }
            if !connected || isolated || ipm.is_none()
                || manifest.domain_by_id(1).map(|entry| entry.role) != Some(ManifestDomainRole::System)
                || manifest.domain_by_id(4).map(|entry| entry.role) != Some(ManifestDomainRole::Ipm)
            {
                return Err(Error::InvalidManifest);
            }
        }
        if recovery.is_some() && ipm.is_none() {
            return Err(Error::InvalidManifest);
        }
        Ok(manifest)
    }

    /// ヘッダー末尾には追加枠数を格納する。従来のゼロは一件のまま。
    pub fn mapping_limit(self) -> usize {
        usize::from(self.bytes[28]) + 1
    }

    pub fn private_application(self) -> bool {
        self.bytes[29] == 0x80
    }

    fn check_private_application(self) -> Result<(), Error> {
        if read_u16(self.bytes, 8)? != MANIFEST_VERSION || self.domain_count != 3
            || self.device_count != 0 || self.event_channel_count != 1 {
            return Err(Error::InvalidManifest);
        }
        let channel = self.event_channel(0)?;
        if (channel.domain_a, channel.port_a, channel.domain_b, channel.port_b) != (1, 17, 4, 17) {
            return Err(Error::InvalidManifest);
        }
        for index in 0..self.domain_count {
            let domain = self.domain(index)?;
            if domain.vcpu_count != 1 || domain.capabilities != 0 || !domain.is_required()
                || !domain.auto_starts() || domain.restart_policy != ManifestRestartPolicy::Never
                || domain.image_format != ManifestImageFormat::NativeElf || domain.image_sha256 == [0; 32] {
                return Err(Error::InvalidManifest);
            }
            match (domain.id, domain.role) {
                (1, ManifestDomainRole::System) if domain.initramfs_path.is_some() => {}
                (4, ManifestDomainRole::Ipm) if domain.initramfs_path == Some(r"\EFI\MBOOT\IPM.EAM") => {}
                (5, ManifestDomainRole::Application) if domain.image_path == r"\EFI\MBOOT\PRIVATE.ELF"
                    && domain.memory_size == 40 * 1024 * 1024 && domain.initramfs_path.is_none() => {}
                _ => return Err(Error::InvalidManifest),
            }
        }
        Ok(())
    }

    pub fn process_create(self) -> bool {
        self.bytes[29] == 0x0c || self.process_control()
    }

    pub fn process_control(self) -> bool {
        self.bytes[29] == 0x1c || self.application_share()
    }

    /// 共有の申請とメッセージ送信は別の契約。送信予算を共有に流用しない。
    pub fn application_share(self) -> bool {
        self.bytes[29] == 0x3c || self.separate_application_channels()
    }

    pub fn separate_application_channels(self) -> bool {
        self.bytes[29] == 0x7c
    }

    pub fn application_channel(self) -> bool {
        self.application_share() || self.application_budget().is_some()
    }

    pub fn application_budget(self) -> Option<(u8, u8)> {
        (self.bytes[30] != 0).then_some((self.bytes[30], self.bytes[31]))
    }

    // 制御用の端点と、共有または送受信用の端点だけを IPM に接続する。
    fn check_process_template(self) -> Result<(), Error> {
        if read_u16(self.bytes, 8)? != MANIFEST_VERSION || self.domain_count != 3
            || self.device_count != 0
        {
            return Err(Error::InvalidManifest);
        }
        let endpoints: &[(u32, u32)] = if self.separate_application_channels() {
            &[(1, 20), (1, 11), (3, 12), (1, 31), (3, 32)]
        } else if self.application_channel() {
            &[(1, 20), (1, 11), (3, 12)]
        } else {
            &[(1, 20)]
        };
        if self.event_channel_count != endpoints.len() {
            return Err(Error::InvalidManifest);
        }
        for &(domain, port) in endpoints {
            let mut found = false;
            for index in 0..self.event_channel_count {
                let channel = self.event_channel(index)?;
                found |= endpoint_matches(domain, port, channel) && endpoint_matches(4, port, channel);
            }
            if !found {
                return Err(Error::InvalidManifest);
            }
        }

        for index in 0..self.domain_count {
            let domain = self.domain(index)?;
            if domain.capabilities != 0 || domain.vcpu_count != 1 || !domain.is_required()
                || domain.restart_policy != ManifestRestartPolicy::Never
                || domain.id != 3 && domain.image_format != ManifestImageFormat::NativeElf
                || domain.image_sha256 == [0; 32] || domain.auto_starts() == (domain.id == 3)
            {
                return Err(Error::InvalidManifest);
            }
            match (domain.id, domain.role) {
                (1, ManifestDomainRole::System) if domain.initramfs_path.is_some() => {}
                (4, ManifestDomainRole::Ipm) if domain.initramfs_path == Some(r"\EFI\MBOOT\IPM.EAM") => {}
                (3, ManifestDomainRole::Application) if domain.image_format == ManifestImageFormat::LinuxPvh => {}
                (3, ManifestDomainRole::Application) if domain.image_path == r"\EFI\MBOOT\APP.ELF"
                    && domain.memory_size == 40 * 1024 * 1024 && domain.initramfs_path.is_none() => {}
                _ => return Err(Error::InvalidManifest),
            }
        }
        Ok(())
    }

    pub fn signed_window(self) -> bool {
        self.memory_transfer() || self.memory_allocate()
    }

    pub fn memory_allocate(self) -> bool {
        self.bytes[29] == 2
    }

    pub fn memory_transfer(self) -> bool {
        self.bytes[29] == 1
    }

    /// メモリ再発行の申請経路。論理停止の通知では有効にしない。
    pub fn recovery_channel(self) -> Result<bool, Error> {
        Ok(self.recovery_port()? == Some(18))
    }

    /// 復旧専用の非特権ゲストは IPM とだけ通信する。
    fn recovery_port(self) -> Result<Option<u32>, Error> {
        let mut connections = 0;
        let mut port = None;
        let mut operations = false;
        for index in 0..self.event_channel_count {
            let channel = self.event_channel(index)?;
            if channel.domain_a == 6 || channel.domain_b == 6 {
                connections += 1;
            }
            operations |= endpoint_matches(1, 17, channel) && endpoint_matches(4, 17, channel);
            if let Some(value) = [18, 19].into_iter().find(|&p| endpoint_matches(4, p, channel)) {
                if !endpoint_matches(6, value, channel) {
                    return Err(Error::InvalidManifest);
                }
                port = Some(value);
            }
        }
        let Some(port) = port else { return Ok(None) };

        let guest = self.domain_by_id(6).ok_or(Error::InvalidManifest)?;
        let monitor = self.domain_by_id(4).ok_or(Error::InvalidManifest)?;
        if connections != 1 || self.device_count != 0
            || monitor.role != ManifestDomainRole::Ipm
            || monitor.initramfs_path.is_some_and(|path| path != "\\EFI\\MBOOT\\IPM.EAM")
            || self.domain_by_id(1).is_some_and(|system| system.initramfs_path.is_some())
            || guest.role != ManifestDomainRole::Application || guest.capabilities != 0
            || guest.image_path != "\\EFI\\MBOOT\\RECOVERY.ELF"
            || guest.image_format != ManifestImageFormat::NativeElf || guest.initramfs_path.is_some()
            || !guest.is_required() || !guest.auto_starts() || guest.vcpu_count != 1
            || guest.restart_policy != ManifestRestartPolicy::Never
        {
            return Err(Error::InvalidManifest);
        }
        if port == 19 && (!operations || monitor.initramfs_path.is_none()
            || self.domain_by_id(1).map(|entry| entry.role) != Some(ManifestDomainRole::System))
        {
            return Err(Error::InvalidManifest);
        }
        Ok(Some(port))
    }

    pub const fn domain_count(self) -> usize {
        self.domain_count
    }

    pub const fn event_channel_count(self) -> usize {
        self.event_channel_count
    }

    pub const fn device_count(self) -> usize {
        self.device_count
    }

    pub fn domain(self, index: usize) -> Result<ManifestDomain<'a>, Error> {
        if index >= self.domain_count {
            return Err(Error::InvalidManifest);
        }
        let offset = MANIFEST_HEADER_SIZE + index * DOMAIN_ENTRY_SIZE;
        let entry = &self.bytes[offset..offset + DOMAIN_ENTRY_SIZE];
        let id = read_u32(entry, 0)?;
        let role = match read_u16(entry, 4)? {
            1 => ManifestDomainRole::System,
            2 => ManifestDomainRole::Hardware,
            3 => ManifestDomainRole::Application,
            4 => ManifestDomainRole::Ipm,
            5 => ManifestDomainRole::Driver,
            _ => return Err(Error::InvalidManifest),
        };
        let flags = read_u16(entry, 6)?;
        let memory_size = read_u64(entry, 8)?;
        let vcpu_count = read_u16(entry, 16)?;
        let restart_policy = match entry[18] {
            0 => ManifestRestartPolicy::Never,
            1 => ManifestRestartPolicy::OnFailure,
            2 => ManifestRestartPolicy::Always,
            _ => return Err(Error::InvalidManifest),
        };
        let max_restarts = entry[19];
        let image_format = match entry[20] {
            0 => ManifestImageFormat::NativeElf,
            1 => ManifestImageFormat::LinuxPvh,
            _ => return Err(Error::InvalidManifest),
        };
        if id == 0
            || flags & !DOMAIN_FLAGS_KNOWN != 0
            || memory_size == 0
            || memory_size & 0xfff != 0
            || vcpu_count == 0
            || restart_policy == ManifestRestartPolicy::Never && max_restarts != 0
            || restart_policy != ManifestRestartPolicy::Never && max_restarts == 0
            || entry[21..32].iter().any(|byte| *byte != 0)
            || entry[78..80].iter().any(|byte| *byte != 0)
        {
            return Err(Error::InvalidManifest);
        }
        let capabilities = read_u64(entry, 32)?;
        let known_capabilities = DOMAIN_CAPABILITY_DEVICE_QUERY | DOMAIN_CAPABILITY_DEVICE_CLAIM;
        if capabilities & !known_capabilities != 0
            || role != ManifestDomainRole::Hardware && capabilities != 0
        {
            return Err(Error::InvalidManifest);
        }
        let image_sha256 = entry[40..72]
            .try_into()
            .map_err(|_| Error::InvalidManifest)?;
        let path_len = usize::from(read_u16(entry, 72)?);
        let initramfs_path_len = usize::from(read_u16(entry, 74)?);
        let command_line_len = usize::from(read_u16(entry, 76)?);
        let initramfs_sha256 = entry[80..112]
            .try_into()
            .map_err(|_| Error::InvalidManifest)?;
        let path_bytes = entry
            .get(112..112 + path_len)
            .ok_or(Error::InvalidManifest)?;
        let initramfs_path_bytes = entry
            .get(192..192 + initramfs_path_len)
            .ok_or(Error::InvalidManifest)?;
        let command_line_bytes = entry
            .get(272..272 + command_line_len)
            .ok_or(Error::InvalidManifest)?;
        if path_len == 0
            || path_len > 80
            || initramfs_path_len > 80
            || command_line_len > 96
            || entry[112 + path_len..192].iter().any(|byte| *byte != 0)
            || entry[192 + initramfs_path_len..272]
                .iter()
                .any(|byte| *byte != 0)
            || entry[272 + command_line_len..]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(Error::InvalidManifest);
        }
        let image_path = core::str::from_utf8(path_bytes).map_err(|_| Error::InvalidManifest)?;
        let initramfs_path = if initramfs_path_len == 0 {
            None
        } else {
            Some(core::str::from_utf8(initramfs_path_bytes).map_err(|_| Error::InvalidManifest)?)
        };
        let command_line =
            core::str::from_utf8(command_line_bytes).map_err(|_| Error::InvalidManifest)?;
        if !valid_uefi_path(image_path)
            || initramfs_path.is_some_and(|path| !valid_uefi_path(path))
            || !command_line.is_ascii()
            || image_format == ManifestImageFormat::NativeElf
                && (role != ManifestDomainRole::System && initramfs_path.is_some()
                    && !(role == ManifestDomainRole::Ipm
                        && initramfs_path == Some("\\EFI\\MBOOT\\IPM.EAM"))
                    || !command_line.is_empty())
            || image_format == ManifestImageFormat::LinuxPvh
                && role != ManifestDomainRole::Driver
                && !(role == ManifestDomainRole::Application && id == 3
                    && self.process_control() && self.application_budget().is_some()
                    && !self.application_share() && command_line == APPLICATION_COMMAND
                    && image_path == r"\EFI\MBOOT\LINUX.ELF"
                    && initramfs_path == Some(r"\EFI\MBOOT\LINUX.CPIO")
                    && initramfs_sha256 != [0; 32] && initramfs_sha256 != image_sha256
                    && (128..=512).contains(&(memory_size >> 20))
                    && memory_size % (2 << 20) == 0)
            || role == ManifestDomainRole::Driver
                && (image_format != ManifestImageFormat::LinuxPvh
                    || initramfs_path.is_none()
                    || if matches!(read_u16(self.bytes, 8)?, ISOLATED_VERSION | DISPLAY_VERSION | INPUT_VERSION | LIVE_INPUT_VERSION | INPUT_PAIR_VERSION) {
                        command_line != ISOLATED_COMMAND
                    } else {
                        !valid_driver_command_line(command_line)
                    })
            || initramfs_path.is_none() && initramfs_sha256 != [0; 32]
        {
            return Err(Error::InvalidManifest);
        }
        Ok(ManifestDomain {
            id,
            role,
            flags,
            memory_size,
            vcpu_count,
            restart_policy,
            max_restarts,
            image_format,
            capabilities,
            image_sha256,
            image_path,
            initramfs_sha256,
            initramfs_path,
            command_line,
        })
    }

    /// 通常の System と IPM の間に照会専用の経路だけがある構成を識別する。
    pub fn system_query_only(self) -> bool {
        !self.signed_window() && self.system_channel_only(17)
    }

    pub fn system_window_only(self) -> bool {
        self.signed_window() && self.system_channel_only(11)
    }

    fn system_channel_only(self, port: u32) -> bool {
        if self.domain_count != 2 || self.event_channel_count != 1 || self.device_count != 0 {
            return false;
        }
        let Ok(channel) = self.event_channel(0) else { return false };
        if (channel.domain_a, channel.port_a, channel.domain_b, channel.port_b) != (1, port, 4, port) {
            return false;
        }

        let Ok(Some(ipm)) = self.ipm_index(true) else { return false };
        let (Ok(monitor), Ok(system)) = (self.domain(ipm), self.domain(1 - ipm)) else {
            return false;
        };
        monitor.id == 4 && monitor.initramfs_path == Some("\\EFI\\MBOOT\\IPM.EAM")
            && system.id == 1 && system.role == ManifestDomainRole::System
            && system.initramfs_path.is_some()
    }

    pub fn event_channel(self, index: usize) -> Result<ManifestEventChannel, Error> {
        if index >= self.event_channel_count {
            return Err(Error::InvalidManifest);
        }
        let offset = MANIFEST_HEADER_SIZE
            + self.domain_count * DOMAIN_ENTRY_SIZE
            + index * EVENT_CHANNEL_ENTRY_SIZE;
        let entry = &self.bytes[offset..offset + EVENT_CHANNEL_ENTRY_SIZE];
        let channel = ManifestEventChannel {
            domain_a: read_u32(entry, 0)?,
            port_a: read_u32(entry, 4)?,
            domain_b: read_u32(entry, 8)?,
            port_b: read_u32(entry, 12)?,
        };
        if channel.domain_a == 0
            || channel.domain_b == 0
            || channel.domain_a == channel.domain_b
            || channel.port_a == 0
            || channel.port_b == 0
            || entry[16..].iter().any(|byte| *byte != 0)
        {
            return Err(Error::InvalidManifest);
        }
        Ok(channel)
    }

    pub fn device(self, index: usize) -> Result<ManifestDevice, Error> {
        if index >= self.device_count {
            return Err(Error::InvalidManifest);
        }
        let offset = MANIFEST_HEADER_SIZE
            + self.domain_count * DOMAIN_ENTRY_SIZE
            + self.event_channel_count * EVENT_CHANNEL_ENTRY_SIZE
            + index * DEVICE_ENTRY_SIZE;
        let entry = &self.bytes[offset..offset + DEVICE_ENTRY_SIZE];
        let kind = match read_u16(entry, 4)? {
            0 => ManifestDeviceKind::Other,
            1 => ManifestDeviceKind::Display,
            2 => ManifestDeviceKind::Block,
            3 => ManifestDeviceKind::Network,
            4 => ManifestDeviceKind::Usb,
            5 => ManifestDeviceKind::Audio,
            6 => ManifestDeviceKind::Nvme,
            7 => ManifestDeviceKind::Vmd,
            _ => return Err(Error::InvalidManifest),
        };
        // 既存の形式では末尾 4 バイトは予約済み。実機指定時だけ PCI ID を格納する。
        let flags = read_u16(entry, 6)?;
        let identity = read_u32(entry, 60)?;
        let physical_id = if flags & DEVICE_FLAG_PHYSICAL != 0 {
            if flags & DEVICE_FLAG_ISOLATED == 0 {
                return Err(Error::InvalidManifest);
            }
            Some(identity)
        } else {
            if identity != 0 {
                return Err(Error::InvalidManifest);
            }
            None
        };
        let device = ManifestDevice {
            segment: read_u16(entry, 0)?,
            requester: read_u16(entry, 2)?,
            physical_id,
            kind,
            flags: flags & !DEVICE_FLAG_PHYSICAL,
            domain_id: read_u32(entry, 8)?,
            storage_disk_guid: read_guid(entry, 12)?,
            storage_partition_type_guid: read_guid(entry, 28)?,
            storage_partition_guid: read_guid(entry, 44)?,
        };
        let block_device = matches!(
            device.kind,
            ManifestDeviceKind::Block | ManifestDeviceKind::Nvme | ManifestDeviceKind::Vmd
        );
        if device.requester == 0
            || (device.requester == AUTO_REQUESTER && device.is_isolated_input()
                && !matches!(read_u16(self.bytes, 8)?, LIVE_INPUT_VERSION | INPUT_PAIR_VERSION))
            || (device.flags & !DEVICE_FLAGS_KNOWN != 0
                && !(read_u16(self.bytes, 8)? == ISOLATED_VERSION && device.is_isolated_nvme())
                && !(matches!(read_u16(self.bytes, 8)?, DISPLAY_VERSION | INPUT_VERSION)
                    && device.is_isolated_display())
                && !(device.is_isolated_input() && match read_u16(self.bytes, 8)? {
                    INPUT_VERSION | LIVE_INPUT_VERSION => device.domain_id == 6,
                    INPUT_PAIR_VERSION => device.domain_id == 5 + index as u32,
                    _ => false,
                }))
            || device.domain_id == 0
            || (device.requester == AUTO_REQUESTER
                && (device.segment != 0
                    || !matches!(
                        device.kind,
                        ManifestDeviceKind::Display
                            | ManifestDeviceKind::Nvme
                            | ManifestDeviceKind::Vmd
                            | ManifestDeviceKind::Usb
                            | ManifestDeviceKind::Network
                    )))
            || (block_device
                && usize::from(device.is_ephemeral())
                    + usize::from(device.is_read_only())
                    + usize::from(device.is_partitioned())
                    + usize::from(device.is_writable())
                    != 1)
            || (!block_device
                && (device.is_ephemeral()
                    || device.is_read_only()
                    || device.is_partitioned()
                    || device.is_writable()))
            || (device.is_partitioned()
                && (device.storage_disk_guid == [0; 16]
                    || device.storage_partition_type_guid == [0; 16]
                    || device.storage_partition_guid == [0; 16]))
            || (!device.is_partitioned()
                && (device.storage_disk_guid != [0; 16]
                    || device.storage_partition_type_guid != [0; 16]
                    || device.storage_partition_guid != [0; 16]))
        {
            return Err(Error::InvalidManifest);
        }
        Ok(device)
    }

    fn has_domain(self, id: u32) -> bool {
        (0..self.domain_count).any(|index| self.domain(index).is_ok_and(|domain| domain.id == id))
    }

    pub fn domain_by_id(self, id: u32) -> Option<ManifestDomain<'a>> {
        (0..self.domain_count)
            .find_map(|index| self.domain(index).ok().filter(|domain| domain.id == id))
    }
}

fn endpoint_matches(domain: u32, port: u32, channel: ManifestEventChannel) -> bool {
    (channel.domain_a == domain && channel.port_a == port)
        || (channel.domain_b == domain && channel.port_b == port)
}

fn valid_driver_command_line(command_line: &str) -> bool {
    // Only unquoted kernel arguments can select the protected storage profile.
    if command_line.contains(['"', '\0']) {
        return false;
    }

    let mut protected = false;
    let mut pci_off = false;
    for argument in command_line.split_ascii_whitespace() {
        let key = argument.split('=').next().unwrap_or_default();
        match key {
            "--" => break,
            "mboot.isolated_pci" | "mboot.isolated-pci" => return false,
            "mboot.protected_block" | "mboot.protected-block" => {
                if protected || argument != "mboot.protected_block=1" {
                    return false;
                }
                protected = true;
            }
            "pci" => {
                if pci_off || argument != "pci=off" {
                    return false;
                }
                pci_off = true;
            }
            _ => {}
        }
    }
    protected && pci_off
}

fn valid_uefi_path(path: &str) -> bool {
    path.len() > 1
        && path.starts_with('\\')
        && !path.contains('\0')
        && !path.contains('/')
        && !path.chars().any(char::is_control)
        && !path.split('\\').any(|component| component == "..")
}

fn read_guid(bytes: &[u8], offset: usize) -> Result<[u8; 16], Error> {
    bytes
        .get(offset..offset + 16)
        .and_then(|value| value.try_into().ok())
        .ok_or(Error::InvalidManifest)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or(Error::InvalidManifest)?
        .try_into()
        .map_err(|_| Error::InvalidManifest)?;
    Ok(u16::from_le_bytes(value))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or(Error::InvalidManifest)?
        .try_into()
        .map_err(|_| Error::InvalidManifest)?;
    Ok(u32::from_le_bytes(value))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    let value = bytes
        .get(offset..offset + 8)
        .ok_or(Error::InvalidManifest)?
        .try_into()
        .map_err(|_| Error::InvalidManifest)?;
    Ok(u64::from_le_bytes(value))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::{vec, vec::Vec};

    fn manifest() -> [u8; MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE] {
        let mut bytes = [0; MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE];
        let total_size = bytes.len() as u32;
        bytes[..8].copy_from_slice(MANIFEST_MAGIC);
        bytes[8..10].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
        bytes[10..12].copy_from_slice(&(MANIFEST_HEADER_SIZE as u16).to_le_bytes());
        bytes[12..14].copy_from_slice(&(DOMAIN_ENTRY_SIZE as u16).to_le_bytes());
        bytes[14..16].copy_from_slice(&1_u16.to_le_bytes());
        bytes[16..20].copy_from_slice(&total_size.to_le_bytes());
        bytes[22..24].copy_from_slice(&(EVENT_CHANNEL_ENTRY_SIZE as u16).to_le_bytes());
        bytes[26..28].copy_from_slice(&(DEVICE_ENTRY_SIZE as u16).to_le_bytes());
        let entry = &mut bytes[MANIFEST_HEADER_SIZE..];
        entry[..4].copy_from_slice(&1_u32.to_le_bytes());
        entry[4..6].copy_from_slice(&(ManifestDomainRole::System as u16).to_le_bytes());
        entry[6..8].copy_from_slice(&(DOMAIN_FLAG_AUTO_START | DOMAIN_FLAG_REQUIRED).to_le_bytes());
        entry[8..16].copy_from_slice(&(2_u64 * 1024 * 1024).to_le_bytes());
        entry[16..18].copy_from_slice(&1_u16.to_le_bytes());
        entry[18] = ManifestRestartPolicy::Never as u8;
        let path = b"\\EFI\\MBOOT\\MNU.ELF";
        entry[72..74].copy_from_slice(&(path.len() as u16).to_le_bytes());
        entry[112..112 + path.len()].copy_from_slice(path);
        bytes
    }

    fn manifest_with_device() -> Vec<u8> {
        let base = manifest();
        let mut bytes = vec![0; MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE + DEVICE_ENTRY_SIZE];
        bytes[..MANIFEST_HEADER_SIZE].copy_from_slice(&base[..MANIFEST_HEADER_SIZE]);
        bytes[MANIFEST_HEADER_SIZE..MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE]
            .copy_from_slice(&base[MANIFEST_HEADER_SIZE..]);
        let hardware = MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE;
        bytes[hardware..hardware + DOMAIN_ENTRY_SIZE]
            .copy_from_slice(&base[MANIFEST_HEADER_SIZE..]);
        bytes[hardware..hardware + 4].copy_from_slice(&2_u32.to_le_bytes());
        bytes[hardware + 4..hardware + 6]
            .copy_from_slice(&(ManifestDomainRole::Hardware as u16).to_le_bytes());
        bytes[hardware + 32..hardware + 40].copy_from_slice(
            &(DOMAIN_CAPABILITY_DEVICE_QUERY | DOMAIN_CAPABILITY_DEVICE_CLAIM).to_le_bytes(),
        );
        let device = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;
        bytes[device + 2..device + 4].copy_from_slice(&0x0010_u16.to_le_bytes());
        bytes[device + 4..device + 6]
            .copy_from_slice(&(ManifestDeviceKind::Block as u16).to_le_bytes());
        bytes[device + 6..device + 8]
            .copy_from_slice(&(DEVICE_FLAG_REQUIRED | DEVICE_FLAG_EPHEMERAL).to_le_bytes());
        bytes[device + 8..device + 12].copy_from_slice(&2_u32.to_le_bytes());
        bytes[14..16].copy_from_slice(&2_u16.to_le_bytes());
        let total_size = bytes.len() as u32;
        bytes[16..20].copy_from_slice(&total_size.to_le_bytes());
        bytes[24..26].copy_from_slice(&1_u16.to_le_bytes());
        bytes
    }

    fn process_manifest() -> Vec<u8> {
        let mut bytes = manifest().to_vec();
        let system = MANIFEST_HEADER_SIZE;
        let ipm = system + DOMAIN_ENTRY_SIZE;
        let app = ipm + DOMAIN_ENTRY_SIZE;
        let channels = app + DOMAIN_ENTRY_SIZE;
        bytes[system + 40] = 1;
        bytes.extend_from_within(system..ipm);
        bytes.extend_from_within(system..ipm);

        bytes[ipm] = 4;
        bytes[ipm + 4] = ManifestDomainRole::Ipm as u8;
        bytes[app] = 3;
        bytes[app + 4] = ManifestDomainRole::Application as u8;
        bytes[app + 6..app + 8].copy_from_slice(&DOMAIN_FLAG_REQUIRED.to_le_bytes());
        bytes[app + 8..app + 16].copy_from_slice(&(40_u64 * 1024 * 1024).to_le_bytes());
        let path = br"\EFI\MBOOT\APP.ELF";
        bytes[app + 112..app + 112 + path.len()].copy_from_slice(path);

        for (offset, module) in [(system, r"\EFI\MBOOT\INITFS.IMG"), (ipm, r"\EFI\MBOOT\IPM.EAM")] {
            bytes[offset + 74] = module.len() as u8;
            bytes[offset + 80] = 1;
            bytes[offset + 192..offset + 192 + module.len()].copy_from_slice(module.as_bytes());
        }
        bytes.resize(channels + 3 * EVENT_CHANNEL_ENTRY_SIZE, 0);
        let size = bytes.len() as u32;
        bytes[14] = 3;
        bytes[16..20].copy_from_slice(&size.to_le_bytes());
        bytes[20] = 3;
        bytes[29..32].copy_from_slice(&[28, 1, 8]);
        for (index, (owner, port)) in [(1, 20), (1, 11), (3, 12)].into_iter().enumerate() {
            let at = channels + index * EVENT_CHANNEL_ENTRY_SIZE;
            bytes[at] = owner;
            bytes[at + 4] = port;
            bytes[at + 8] = 4;
            bytes[at + 12] = port;
        }
        bytes
    }

    #[test]
    fn application_linux_is_stopped_device_free_and_bound_to_an_ipm_channel() {
        let mut bytes = process_manifest();
        let app = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;
        bytes[app + 8..app + 16].copy_from_slice(&(256_u64 << 20).to_le_bytes());
        bytes[app + 20] = ManifestImageFormat::LinuxPvh as u8;
        bytes[app + 80] = 2;
        for (field, start, value) in [(72, 112, r"\EFI\MBOOT\LINUX.ELF"),
            (74, 192, r"\EFI\MBOOT\LINUX.CPIO"), (76, 272, APPLICATION_COMMAND)] {
            bytes[app + field] = value.len() as u8;
            bytes[app + start..app + start + value.len()].copy_from_slice(value.as_bytes());
        }
        let valid = |data: &[u8]| LaunchManifest::parse(data, Sha256::digest(data).into()).is_ok();
        assert!(valid(&bytes));
        for (offset, value) in [(29, 12), (29, 60), (30, 0), (app + 4, 5),
            (app + 6, 3), (app + 32, 1), (app + 40, 0), (app + 80, 0),
            (app + 80, 1), (app + 272, b'x'), (app + 20, 0), (app + 10, 16),
            (app + DOMAIN_ENTRY_SIZE + 2 * EVENT_CHANNEL_ENTRY_SIZE + 8, 1)] {
            let mut bad = bytes.clone();
            bad[offset] = value;
            assert!(!valid(&bad), "offset {offset}");
        }
    }

    #[test]
    fn process_budgets_require_the_exact_application_and_monitor_endpoints() {
        let bytes = process_manifest();
        let parse = |data: &[u8]| {
            LaunchManifest::parse(data, Sha256::digest(data).into()).map(|m| m.application_budget())
        };
        assert_eq!(parse(&bytes), Ok(Some((1, 8))));
        let app = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;
        let port = app + DOMAIN_ENTRY_SIZE + 2 * EVENT_CHANNEL_ENTRY_SIZE;
        // 再署名しても部分的な予算や別の通信先、先行起動を受け入れない。
        for (index, value) in [
            (29, 12), (30, 0), (31, 0), (port, 1), (port + 4, 13),
            (port + 8, 1), (port + 12, 13), (app + 40, 0),
            (app + 6, (DOMAIN_FLAG_REQUIRED | DOMAIN_FLAG_AUTO_START) as u8),
        ] {
            let mut changed = bytes.clone();
            changed[index] = value;
            assert_eq!(parse(&changed), Err(Error::InvalidManifest), "offset {index}");
        }
    }

    #[test]
    fn application_share_is_exclusive_and_only_connects_through_ipm() {
        let mut bytes = process_manifest();
        let parse = |data: &[u8]| {
            LaunchManifest::parse(data, Sha256::digest(data).into()).map(|m| {
                (m.process_create(), m.process_control(), m.application_share(), m.application_budget())
            })
        };
        bytes[29] = 0x3c;
        assert_eq!(parse(&bytes), Err(Error::InvalidManifest));
        bytes[30..32].fill(0);
        assert_eq!(parse(&bytes), Ok((true, true, true, None)));

        let port = MANIFEST_HEADER_SIZE + 3 * DOMAIN_ENTRY_SIZE + 2 * EVENT_CHANNEL_ENTRY_SIZE;
        for (index, value) in [(29, 0x1c), (29, 0x2c), (port, 1), (port + 8, 1), (port + 12, 13)] {
            let mut changed = bytes.clone();
            changed[index] = value;
            assert_eq!(parse(&changed), Err(Error::InvalidManifest), "offset {index}");
        }
    }

    #[test]
    fn combined_contract_requires_distinct_signed_endpoints_and_budgets() {
        let mut bytes = process_manifest();
        let parse = |data: &[u8]| LaunchManifest::parse(data, Sha256::digest(data).into())
            .map(|m| (m.application_share(), m.application_budget()));
        bytes[29] = 0x7c;
        assert_eq!(parse(&bytes), Err(Error::InvalidManifest));

        let start = bytes.len();
        bytes.resize(start + 2 * EVENT_CHANNEL_ENTRY_SIZE, 0);
        let size = bytes.len() as u32;
        bytes[16..20].copy_from_slice(&size.to_le_bytes());
        bytes[20] = 5;
        for (at, owner, port) in [(start, 1, 31), (start + EVENT_CHANNEL_ENTRY_SIZE, 3, 32)] {
            bytes[at] = owner;
            bytes[at + 4] = port;
            bytes[at + 8] = 4;
            bytes[at + 12] = port;
        }
        assert_eq!(parse(&bytes), Ok((true, Some((1, 8)))));
        for (index, value) in [(29, 0x3c), (29, 0x1c), (30, 0), (31, 0), (start, 3),
                               (start + 4, 11), (start + 8, 3), (start + 12, 12)] {
            let mut changed = bytes.clone();
            changed[index] = value;
            assert_eq!(parse(&changed), Err(Error::InvalidManifest));
        }
    }

    #[test]
    fn recovery_requires_a_dedicated_image_and_peer() {
        let mut bytes = manifest().to_vec();
        bytes.extend_from_within(MANIFEST_HEADER_SIZE..);
        let port = bytes.len();
        bytes.resize(port + EVENT_CHANNEL_ENTRY_SIZE, 0);
        let size = bytes.len() as u32;
        bytes[14..16].copy_from_slice(&2u16.to_le_bytes());
        bytes[16..20].copy_from_slice(&size.to_le_bytes());
        bytes[20..22].copy_from_slice(&1u16.to_le_bytes());
        let guest = MANIFEST_HEADER_SIZE;
        let ipm = guest + DOMAIN_ENTRY_SIZE;
        bytes[ipm] = 4;
        bytes[ipm + 4] = ManifestDomainRole::Ipm as u8;
        bytes[guest] = 6;
        bytes[guest + 4] = ManifestDomainRole::Application as u8;
        let path = b"\\EFI\\MBOOT\\RECOVERY.ELF";
        bytes[guest + 72] = path.len() as u8;
        bytes[guest + 112..guest + 112 + path.len()].copy_from_slice(path);
        for (index, value) in [6, 18, 4, 18].iter().enumerate() {
            bytes[port + index * 4] = *value;
        }

        let parse = |data: &[u8]| {
            LaunchManifest::parse(data, Sha256::digest(data).into()).and_then(|m| m.recovery_channel())
        };
        assert_eq!(parse(&bytes), Ok(true));
        // 入力 VM と同じ番号でも、ドライバーに復旧用の通信路を与えない。
        bytes[guest + 4] = ManifestDomainRole::Driver as u8;
        assert_eq!(parse(&bytes), Err(Error::InvalidManifest));
        bytes[guest + 4] = ManifestDomainRole::Application as u8;

        for offset in [guest + 4, guest + 124, port + 4] {
            bytes[offset] ^= 1;
            assert_eq!(parse(&bytes), Err(Error::InvalidManifest));
            bytes[offset] ^= 1;
        }
    }

    #[test]
    fn logical_notice_needs_signed_operations_and_never_enables_mapping_recovery() {
        let mut bytes = manifest().to_vec();
        bytes.extend_from_within(MANIFEST_HEADER_SIZE..);
        bytes.extend_from_within(MANIFEST_HEADER_SIZE..MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE);
        let ipm = MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE;
        let guest = ipm + DOMAIN_ENTRY_SIZE;
        bytes[ipm] = 4;
        bytes[ipm + 4] = ManifestDomainRole::Ipm as u8;
        bytes[guest] = 6;
        bytes[guest + 4] = ManifestDomainRole::Application as u8;
        let path = br"\EFI\MBOOT\RECOVERY.ELF";
        bytes[guest + 72] = path.len() as u8;
        bytes[guest + 112..guest + 112 + path.len()].copy_from_slice(path);

        let port = bytes.len();
        bytes.resize(port + 2 * EVENT_CHANNEL_ENTRY_SIZE, 0);
        let size = bytes.len() as u32;
        bytes[14] = 3;
        bytes[16..20].copy_from_slice(&size.to_le_bytes());
        bytes[20] = 2;
        for (index, value) in [6, 19, 4, 19].iter().enumerate() {
            bytes[port + index * 4] = *value;
        }
        for (index, value) in [1, 17, 4, 17].iter().enumerate() {
            bytes[port + EVENT_CHANNEL_ENTRY_SIZE + index * 4] = *value;
        }

        let parse = |data: &[u8]| {
            LaunchManifest::parse(data, Sha256::digest(data).into()).and_then(|m| m.recovery_channel())
        };
        assert_eq!(parse(&bytes), Err(Error::InvalidManifest));
        let eam = br"\EFI\MBOOT\IPM.EAM";
        bytes[ipm + 74] = eam.len() as u8;
        bytes[ipm + 192..ipm + 192 + eam.len()].copy_from_slice(eam);
        assert_eq!(parse(&bytes), Ok(false));
        for offset in [port + 4, port + 12, port + EVENT_CHANNEL_ENTRY_SIZE + 4] {
            bytes[offset] ^= 1;
            assert_eq!(parse(&bytes), Err(Error::InvalidManifest));
            bytes[offset] ^= 1;
        }
    }

    #[test]
    fn additional_mappings_require_a_measured_system_ipm_channel() {
        let parse = |data: &[u8]| {
            LaunchManifest::parse(data, Sha256::digest(data).into()).map(|m| m.mapping_limit())
        };
        let mut bytes = manifest().to_vec();
        assert_eq!(parse(&bytes), Ok(1));
        bytes[28] = 1;
        assert_eq!(parse(&bytes), Err(Error::InvalidManifest));

        bytes.extend_from_within(MANIFEST_HEADER_SIZE..);
        let ipm = MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE;
        bytes[ipm] = 4;
        bytes[ipm + 4] = ManifestDomainRole::Ipm as u8;
        let port = bytes.len();
        bytes.resize(port + EVENT_CHANNEL_ENTRY_SIZE, 0);
        for (index, value) in [1, 11, 4, 11].iter().enumerate() {
            bytes[port + index * 4] = *value;
        }
        let size = bytes.len() as u32;
        bytes[14] = 2;
        bytes[16..20].copy_from_slice(&size.to_le_bytes());
        bytes[20] = 1;
        assert_eq!(parse(&bytes), Ok(2));

        // 移転と追加枠は排他。移転には IPM の規則も必要。
        let mut transfer = bytes.clone();
        transfer[29] = 1;
        assert_eq!(parse(&transfer), Err(Error::InvalidManifest));
        transfer[28] = 0;
        assert_eq!(parse(&transfer), Err(Error::InvalidManifest));
        let eam = br"\EFI\MBOOT\IPM.EAM";
        transfer[ipm + 74] = eam.len() as u8;
        transfer[ipm + 192..ipm + 192 + eam.len()].copy_from_slice(eam);
        assert_eq!(parse(&transfer), Ok(1));
        transfer[port + 4] = 12;
        assert_eq!(parse(&transfer), Err(Error::InvalidManifest));

        let digest = Sha256::digest(&bytes).into();
        bytes[28] = 2;
        assert!(matches!(LaunchManifest::parse(&bytes, digest), Err(Error::ManifestDigestMismatch)));
        assert_eq!(parse(&bytes), Ok(3));
        for offset in [28, 29, 30, 31, port + 4, port + 12] {
            bytes[offset] ^= 1;
            assert_eq!(parse(&bytes), Err(Error::InvalidManifest));
            bytes[offset] ^= 1;
        }
    }

    #[test]
    fn query_channel_requires_the_measured_pair_and_modules() {
        let mut bytes = manifest().to_vec();
        bytes.extend_from_within(MANIFEST_HEADER_SIZE..);
        let port = bytes.len();
        bytes.resize(port + EVENT_CHANNEL_ENTRY_SIZE, 0);
        let size = bytes.len() as u32;
        bytes[14..16].copy_from_slice(&2u16.to_le_bytes());
        bytes[16..20].copy_from_slice(&size.to_le_bytes());
        bytes[20..22].copy_from_slice(&1u16.to_le_bytes());
        let ipm = MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE;
        bytes[ipm] = 4;
        bytes[ipm + 4] = ManifestDomainRole::Ipm as u8;
        for (entry, path) in [(MANIFEST_HEADER_SIZE, "\\EFI\\MBOOT\\INITFS.IMG"), (ipm, "\\EFI\\MBOOT\\IPM.EAM")] {
            bytes[entry + 74] = path.len() as u8;
            bytes[entry + 192..entry + 192 + path.len()].copy_from_slice(path.as_bytes());
        }
        for (index, value) in [1, 17, 4, 17].iter().enumerate() {
            bytes[port + index * 4] = *value;
        }

        let allowed = |data: &[u8]| {
            LaunchManifest::parse(data, Sha256::digest(data).into()).unwrap().system_query_only()
        };
        assert!(allowed(&bytes));
        for offset in [port + 4, port + 12] {
            bytes[offset] = 11;
            assert!(!allowed(&bytes));
            bytes[offset] = 17;
        }
        let mut memory = bytes.clone();
        memory[port + 4] = 11;
        memory[port + 12] = 11;
        let transfer = |data: &[u8]| {
            LaunchManifest::parse(data, Sha256::digest(data).into()).unwrap().system_window_only()
        };
        assert!(!transfer(&memory));
        memory[29] = 1;
        assert!(transfer(&memory));
        assert!(!allowed(&memory));

        memory[29] = 2;
        let parse = |data: &[u8]| {
            LaunchManifest::parse(data, Sha256::digest(data).into()).map(|entry| entry.memory_allocate())
        };
        assert_eq!(parse(&memory), Ok(true));
        memory[29] = 3;
        assert_eq!(parse(&memory), Err(Error::InvalidManifest));
        memory[29] = 2;
        memory[28] = 1;
        assert_eq!(parse(&memory), Err(Error::InvalidManifest));
        memory[28] = 0;
        memory[port + 4] = 17;
        assert_eq!(parse(&memory), Err(Error::InvalidManifest));

        bytes[ipm + 74] = 0;
        bytes[ipm + 192..ipm + 272].fill(0);
        assert!(!allowed(&bytes));
    }

    #[test]
    fn protected_boot_requires_one_permanent_ipm() {
        let mut bytes = manifest();
        let parse = |data: &[u8], protected| {
            LaunchManifest::parse(data, Sha256::digest(data).into())?.ipm_index(protected)
        };
        assert_eq!(parse(&bytes, false), Ok(None));
        assert_eq!(parse(&bytes, true), Err(Error::InvalidManifest));
        bytes[MANIFEST_HEADER_SIZE + 4] = ManifestDomainRole::Ipm as u8;
        assert_eq!(parse(&bytes, true), Ok(Some(0)));
        assert_eq!(parse(&bytes, false), Err(Error::InvalidManifest));
        for (offset, value) in [(6, 1), (6, 2), (16, 2), (32, 1)] {
            let mut invalid = bytes.clone();
            invalid[MANIFEST_HEADER_SIZE + offset] = value;
            assert_eq!(parse(&invalid, true), Err(Error::InvalidManifest));
        }
        let mut restarted = bytes.clone();
        restarted[MANIFEST_HEADER_SIZE + 18] = ManifestRestartPolicy::OnFailure as u8;
        restarted[MANIFEST_HEADER_SIZE + 19] = 1;
        assert_eq!(parse(&restarted, true), Err(Error::InvalidManifest));

        let mut duplicate = bytes.to_vec();
        duplicate.extend_from_slice(&bytes[MANIFEST_HEADER_SIZE..]);
        duplicate[14..16].copy_from_slice(&2u16.to_le_bytes());
        let length = duplicate.len() as u32;
        duplicate[16..20].copy_from_slice(&length.to_le_bytes());
        duplicate[MANIFEST_HEADER_SIZE + DOMAIN_ENTRY_SIZE] = 4;
        assert_eq!(parse(&duplicate, true), Err(Error::InvalidManifest));
    }

    #[test]
    fn parses_a_fixed_domain_entry() {
        let bytes = manifest();
        let digest = Sha256::digest(bytes).into();
        let manifest = LaunchManifest::parse(&bytes, digest).unwrap();
        let domain = manifest.domain(0).unwrap();
        assert_eq!(manifest.domain_count(), 1);
        assert_eq!(domain.id, 1);
        assert_eq!(domain.role, ManifestDomainRole::System);
        assert_eq!(domain.memory_size, 2 * 1024 * 1024);
        assert_eq!(domain.restart_policy, ManifestRestartPolicy::Never);
        assert_eq!(domain.image_format, ManifestImageFormat::NativeElf);
        assert_eq!(domain.image_path, "\\EFI\\MBOOT\\MNU.ELF");
        assert!(domain.auto_starts());
        assert!(domain.is_required());
    }

    #[test]
    fn rejects_a_changed_manifest() {
        let mut bytes = manifest();
        let digest = Sha256::digest(bytes).into();
        bytes[MANIFEST_HEADER_SIZE] = 9;
        assert_eq!(
            LaunchManifest::parse(&bytes, digest),
            Err(Error::ManifestDigestMismatch)
        );
    }

    #[test]
    fn rejects_parent_directory_paths() {
        let mut bytes = manifest();
        let path = b"\\EFI\\..\\MNU.ELF";
        bytes[MANIFEST_HEADER_SIZE + 72..MANIFEST_HEADER_SIZE + 74]
            .copy_from_slice(&(path.len() as u16).to_le_bytes());
        bytes[MANIFEST_HEADER_SIZE + 112..192].fill(0);
        bytes[MANIFEST_HEADER_SIZE + 112..MANIFEST_HEADER_SIZE + 112 + path.len()]
            .copy_from_slice(path);
        let digest = Sha256::digest(bytes).into();
        assert_eq!(
            LaunchManifest::parse(&bytes, digest),
            Err(Error::InvalidManifest)
        );
    }

    #[test]
    fn device_query_capability_belongs_only_to_hardware_domains() {
        let mut bytes = manifest();
        bytes[MANIFEST_HEADER_SIZE + 32..MANIFEST_HEADER_SIZE + 40]
            .copy_from_slice(&DOMAIN_CAPABILITY_DEVICE_QUERY.to_le_bytes());
        let digest = Sha256::digest(bytes).into();
        assert_eq!(
            LaunchManifest::parse(&bytes, digest),
            Err(Error::InvalidManifest)
        );

        bytes[MANIFEST_HEADER_SIZE + 4..MANIFEST_HEADER_SIZE + 6]
            .copy_from_slice(&(ManifestDomainRole::Hardware as u16).to_le_bytes());
        let digest = Sha256::digest(bytes).into();
        assert!(LaunchManifest::parse(&bytes, digest).is_ok());
    }

    #[test]
    fn parses_a_device_policy_for_a_capable_hardware_domain() {
        let bytes = manifest_with_device();
        let digest = Sha256::digest(&bytes).into();
        let manifest = LaunchManifest::parse(&bytes, digest).unwrap();
        assert_eq!(manifest.device_count(), 1);
        assert_eq!(
            manifest.device(0).unwrap(),
            ManifestDevice {
                segment: 0,
                requester: 0x0010,
                physical_id: None,
                kind: ManifestDeviceKind::Block,
                flags: DEVICE_FLAG_REQUIRED | DEVICE_FLAG_EPHEMERAL,
                domain_id: 2,
                storage_disk_guid: [0; 16],
                storage_partition_type_guid: [0; 16],
                storage_partition_guid: [0; 16],
            }
        );
        assert!(manifest.device(0).unwrap().is_ephemeral());
    }

    #[test]
    fn parses_an_automatic_read_only_nvme_policy() {
        let mut bytes = manifest_with_device();
        let device = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;
        bytes[device + 2..device + 4].copy_from_slice(&AUTO_REQUESTER.to_le_bytes());
        bytes[device + 4..device + 6]
            .copy_from_slice(&(ManifestDeviceKind::Nvme as u16).to_le_bytes());
        bytes[device + 6..device + 8]
            .copy_from_slice(&(DEVICE_FLAG_REQUIRED | DEVICE_FLAG_READ_ONLY).to_le_bytes());

        let digest = Sha256::digest(&bytes).into();
        let manifest = LaunchManifest::parse(&bytes, digest).unwrap();
        let device = manifest.device(0).unwrap();
        assert_eq!(device.requester, AUTO_REQUESTER);
        assert_eq!(device.kind, ManifestDeviceKind::Nvme);
        assert!(device.is_read_only());
        assert!(!device.is_ephemeral());
    }

    #[test]
    fn parses_an_automatic_display_policy() {
        let mut bytes = manifest_with_device();
        let device = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;
        bytes[device + 2..device + 4].copy_from_slice(&AUTO_REQUESTER.to_le_bytes());
        bytes[device + 4..device + 6]
            .copy_from_slice(&(ManifestDeviceKind::Display as u16).to_le_bytes());
        bytes[device + 6..device + 8].copy_from_slice(&DEVICE_FLAG_REQUIRED.to_le_bytes());

        let digest = Sha256::digest(&bytes).into();
        let manifest = LaunchManifest::parse(&bytes, digest).unwrap();
        let device = manifest.device(0).unwrap();
        assert_eq!(device.requester, AUTO_REQUESTER);
        assert_eq!(device.kind, ManifestDeviceKind::Display);
        assert!(device.is_required());
    }

    #[test]
    fn parses_an_automatic_network_policy() {
        let mut bytes = manifest_with_device();
        let offset = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;
        bytes[offset + 2..offset + 4].copy_from_slice(&AUTO_REQUESTER.to_le_bytes());
        bytes[offset + 4..offset + 6]
            .copy_from_slice(&(ManifestDeviceKind::Network as u16).to_le_bytes());
        bytes[offset + 6..offset + 8].copy_from_slice(&DEVICE_FLAG_REQUIRED.to_le_bytes());
        let digest = Sha256::digest(&bytes).into();
        let manifest = LaunchManifest::parse(&bytes, digest).unwrap();
        assert_eq!(manifest.device(0).unwrap().kind, ManifestDeviceKind::Network);
    }

    #[test]
    fn parses_an_enrolled_partition_policy() {
        let mut bytes = manifest_with_device();
        let offset = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;
        bytes[offset + 6..offset + 8]
            .copy_from_slice(&(DEVICE_FLAG_REQUIRED | DEVICE_FLAG_PARTITIONED).to_le_bytes());
        bytes[offset + 12..offset + 28].copy_from_slice(&[1; 16]);
        bytes[offset + 28..offset + 44].copy_from_slice(&[2; 16]);
        bytes[offset + 44..offset + 60].copy_from_slice(&[3; 16]);

        let digest = Sha256::digest(&bytes).into();
        let device = LaunchManifest::parse(&bytes, digest)
            .unwrap()
            .device(0)
            .unwrap();
        assert!(device.is_partitioned());
        assert_eq!(device.storage_disk_guid, [1; 16]);
        assert_eq!(device.storage_partition_type_guid, [2; 16]);
        assert_eq!(device.storage_partition_guid, [3; 16]);
    }

    #[test]
    fn physical_device_requires_exact_signed_location_and_identity() {
        let mut bytes = manifest_with_device();
        bytes[8..10].copy_from_slice(&LIVE_INPUT_VERSION.to_le_bytes());
        let offset = bytes.len() - DEVICE_ENTRY_SIZE;
        let entry = &mut bytes[offset..];
        entry.fill(0);
        entry[..2].copy_from_slice(&1u16.to_le_bytes());
        entry[2..4].copy_from_slice(&0x023bu16.to_le_bytes());
        entry[4..6].copy_from_slice(&(ManifestDeviceKind::Usb as u16).to_le_bytes());
        let flags = DEVICE_FLAG_PHYSICAL | DEVICE_FLAG_ISOLATED | DEVICE_FLAG_REQUIRED;
        entry[6..8].copy_from_slice(&flags.to_le_bytes());
        entry[8..12].copy_from_slice(&6u32.to_le_bytes());
        entry[60..].copy_from_slice(&0x56781234u32.to_le_bytes());

        let decode = |bytes: &[u8]| LaunchManifest {
            bytes, domain_count: 2, event_channel_count: 0, device_count: 1,
        }.device(0);
        let device = decode(&bytes).unwrap();
        assert!(device.matches_physical(1, 0x023b, 0x56781234, 0x0c0330));
        assert!(!device.matches_physical(0, 0x023b, 0x56781234, 0x0c0330));
        assert!(!device.matches_physical(1, 0x0238, 0x56781234, 0x0c0330));
        assert!(!device.matches_physical(1, 0x023b, 0x56781235, 0x0c0330));
        assert!(!device.matches_physical(1, 0x023b, 0x56781234, 0x010802));

        bytes[offset + 6] &= !(DEVICE_FLAG_PHYSICAL as u8);
        assert_eq!(decode(&bytes), Err(Error::InvalidManifest));
        bytes[offset + 60..].fill(0);
        assert_eq!(decode(&bytes), Err(Error::InvalidManifest));
    }

    #[test]
    fn rejects_unrecognized_device_authority_in_version_six() {
        let mut bytes = manifest_with_device();
        let device = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;

        for offset in [7, 60, 61, 62, 63] {
            bytes[device + offset] = 1;
            let digest = Sha256::digest(&bytes).into();
            assert_eq!(
                LaunchManifest::parse(&bytes, digest),
                Err(Error::InvalidManifest)
            );
            bytes[device + offset] = 0;
        }
    }

    #[test]
    fn rejects_a_block_policy_with_read_only_and_ephemeral_modes() {
        let mut bytes = manifest_with_device();
        let device = MANIFEST_HEADER_SIZE + 2 * DOMAIN_ENTRY_SIZE;
        bytes[device + 6..device + 8].copy_from_slice(
            &(DEVICE_FLAG_REQUIRED | DEVICE_FLAG_EPHEMERAL | DEVICE_FLAG_READ_ONLY).to_le_bytes(),
        );

        let digest = Sha256::digest(&bytes).into();
        assert_eq!(
            LaunchManifest::parse(&bytes, digest),
            Err(Error::InvalidManifest)
        );
    }

    #[test]
    fn verifies_the_domain_image_digest() {
        let mut bytes = manifest();
        let image = b"mnu image";
        bytes[MANIFEST_HEADER_SIZE + 40..MANIFEST_HEADER_SIZE + 72]
            .copy_from_slice(&Sha256::digest(image));
        let digest = Sha256::digest(bytes).into();
        let domain = LaunchManifest::parse(&bytes, digest)
            .unwrap()
            .domain(0)
            .unwrap();
        assert_eq!(domain.verify_image(image), Ok(()));
        assert_eq!(
            domain.verify_image(b"changed image"),
            Err(Error::ImageDigestMismatch)
        );
    }

    #[test]
    fn driver_memory_keeps_the_staging_boundary_aligned() {
        for mib in [40, 256, 384, 512] {
            assert!(valid_driver_memory(mib << 20));
        }
        for bytes in [0, 38 << 20, 383 << 20, (384 << 20) + 4096, 514 << 20, u64::MAX] {
            assert!(!valid_driver_memory(bytes));
        }
    }

    #[test]
    fn driver_requires_linux_and_initramfs() {
        let mut bytes = manifest();
        bytes[MANIFEST_HEADER_SIZE + 4..MANIFEST_HEADER_SIZE + 6]
            .copy_from_slice(&(ManifestDomainRole::Driver as u16).to_le_bytes());

        for format in [ManifestImageFormat::NativeElf, ManifestImageFormat::LinuxPvh] {
            bytes[MANIFEST_HEADER_SIZE + 20] = format as u8;
            let digest = Sha256::digest(bytes).into();
            assert!(matches!(
                LaunchManifest::parse(&bytes, digest),
                Err(Error::InvalidManifest)
            ));
        }
    }

    #[test]
    fn driver_requires_unambiguous_kernel_options() {
        assert!(valid_driver_command_line("rdinit=/init pci=off mboot.protected_block=1"));
        for line in [
            "pci=off -- mboot.protected_block=1",
            "pci=off mboot.protected_block=1 mboot.isolated_pci=1",
            "pci=off mboot.protected_block=1 mboot.isolated-pci=1",
            "pci=off mboot.protected_block=1 mboot.protected-block=0",
            "pci=off mboot.protected_block=1 pci=on",
            "mboot.protected_block=1",
            "pci=off\0 mboot.protected_block=1",
            "pci=off other=\" mboot.protected_block=1 \"",
        ] {
            assert!(!valid_driver_command_line(line), "{line}");
        }
    }

    #[test]
    fn parses_linux_pvh_boot_assets() {
        let mut bytes = manifest();
        let entry = &mut bytes[MANIFEST_HEADER_SIZE..];
        entry[4..6].copy_from_slice(&(ManifestDomainRole::Hardware as u16).to_le_bytes());
        entry[20] = ManifestImageFormat::LinuxPvh as u8;
        let initramfs = br"\EFI\MBOOT\DRIVER.CPIO";
        let command_line = b"console=ttyS0 init=/init";
        entry[74..76].copy_from_slice(&(initramfs.len() as u16).to_le_bytes());
        entry[76..78].copy_from_slice(&(command_line.len() as u16).to_le_bytes());
        entry[80..112].copy_from_slice(&Sha256::digest(b"initramfs"));
        entry[192..192 + initramfs.len()].copy_from_slice(initramfs);
        entry[272..272 + command_line.len()].copy_from_slice(command_line);
        let digest = Sha256::digest(bytes).into();
        assert!(matches!(
            LaunchManifest::parse(&bytes, digest),
            Err(Error::InvalidManifest)
        ));

        bytes[MANIFEST_HEADER_SIZE + 4..MANIFEST_HEADER_SIZE + 6]
            .copy_from_slice(&(ManifestDomainRole::Driver as u16).to_le_bytes());
        let digest = Sha256::digest(bytes).into();
        assert!(matches!(
            LaunchManifest::parse(&bytes, digest),
            Err(Error::InvalidManifest)
        ));

        let command_line = b"pci=off mboot.protected_block=1";
        let entry = &mut bytes[MANIFEST_HEADER_SIZE..];
        entry[76..78].copy_from_slice(&(command_line.len() as u16).to_le_bytes());
        entry[272..272 + command_line.len()].copy_from_slice(command_line);
        let digest = Sha256::digest(bytes).into();
        let driver = LaunchManifest::parse(&bytes, digest)
            .unwrap()
            .domain(0)
            .unwrap();
        assert_eq!(driver.role, ManifestDomainRole::Driver);
        assert_eq!(driver.image_format, ManifestImageFormat::LinuxPvh);
        assert_eq!(driver.initramfs_path, Some("\\EFI\\MBOOT\\DRIVER.CPIO"));
        assert_eq!(driver.command_line, "pci=off mboot.protected_block=1");
        assert_eq!(driver.verify_initramfs(b"initramfs"), Ok(()));

        bytes[MANIFEST_HEADER_SIZE + 32..MANIFEST_HEADER_SIZE + 40]
            .copy_from_slice(&DOMAIN_CAPABILITY_DEVICE_CLAIM.to_le_bytes());
        let digest = Sha256::digest(bytes).into();
        assert!(matches!(
            LaunchManifest::parse(&bytes, digest),
            Err(Error::InvalidManifest)
        ));
    }
}
