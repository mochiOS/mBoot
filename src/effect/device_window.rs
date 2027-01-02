//! 署名済みの PCI 資源窓。機器の操作方法はドライバーだけが扱う。

use super::boot::verify_signature;
use super::isolated::{Access, Assignment, OFFER_BYTES};
use crate::manifest::{DEVICE_WINDOW_BYTES, ISOLATED_DMA_BYTES};
use crate::pci::RequesterGroups;

pub const DISPLAY_PROFILE: u8 = 4;
pub const INPUT_PROFILE: u8 = 5;
// 下位 4 ビットは構成員数。上位は DMA 別名なし、機能単位リセットの確認。
const PHYSICAL_GROUP: u8 = 1 | (1 << 4) | (1 << 5);
const SINGLE_MSI: u8 = 1 << 6;
#[derive(Debug, PartialEq, Eq)]
pub enum InputSelectionError {
    Invalid,
    NoMatch,
    Ambiguous(u16, u16),
}

const TAG: &[u8] = b"mBoot-PCI-Window-1";
const RECORD: usize = TAG.len() + OFFER_BYTES + 64;

pub const MAX_OBSERVATION: usize = OFFER_BYTES + 32;
pub const BAR_BYTES: usize = 12;

fn record_size(file: &[u8]) -> Option<usize> {
    let policy = file.get(TAG.len()..TAG.len() + OFFER_BYTES)?;
    let count = if matches!(policy[0], 7 | 8) { usize::from(policy[40]) } else { 0 };
    Some(RECORD + count * BAR_BYTES)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Regions {
    pub rows: [[u8; BAR_BYTES]; 6],
    pub count: usize,
    pub digest: [u8; 32],
}

impl Regions {
    fn decode(bytes: &[u8], access: Access) -> Option<Self> {
        use sha2::{Digest, Sha256};

        let count = usize::from(access.bar);
        if !(2..=6).contains(&count) || bytes.len() != count * BAR_BYTES || access.mmio_offset != 0 {
            return None;
        }

        let mut rows = [[0; BAR_BYTES]; 6];
        let mut next = 0;
        let mut total = 0u64;
        for (row, source) in rows.iter_mut().zip(bytes.chunks_exact(BAR_BYTES)) {
            row.copy_from_slice(source);
            if row[0] < next || row[0] > 5 || !matches!(row[1], 32 | 64)
                || row[2] != 1 || !matches!(row[3], 1 | 2) {
                return None;
            }
            next = row[0] + row[1] / 32;
            let offset = u32::from_le_bytes(row[4..8].try_into().ok()?);
            let length = u32::from_le_bytes(row[8..].try_into().ok()?);
            if next > 6 || length == 0 || (offset | length) & 4095 != 0
                || u64::from(offset) + u64::from(length) > 1 << 32 {
                return None;
            }
            total += u64::from(length);
        }
        (total == access.mmio_bytes).then(|| Self { rows, count, digest: Sha256::digest(bytes).into() })
    }
}

pub struct Window {
    pub(crate) regions: Option<Regions>,
    policy: [u8; OFFER_BYTES],
    requester: u16,
    lifetime_ms: u32,
    access: Access,
}

/// 初回の予約と更新で、署名の原本・測定値・共有設定を同じ順序で渡す。
pub fn encode_windows(
    out: &mut [u8],
    windows: &[Window],
    measured: &[[u8; MAX_OBSERVATION]],
    plans: &[[u8; 24]],
) -> Option<usize> {
    if windows.len() != measured.len() || windows.len() > 2
        || windows.len() != plans.len()
    {
        return None;
    }

    let end = windows.iter().map(|window| 2 * window.span()).sum::<usize>();
    let size = end + plans.as_flattened().len();
    let (records, mappings) = out.get_mut(..size)?.split_at_mut(end);
    let mut cursor = 0;
    for (window, observed) in windows.iter().zip(measured) {
        let span = window.span();
        let (policy, frame) = records[cursor..cursor + 2 * span].split_at_mut(span);
        policy[..OFFER_BYTES].copy_from_slice(window.policy());
        if let Some(regions) = &window.regions {
            policy[OFFER_BYTES..].copy_from_slice(&regions.digest);
        }
        frame.copy_from_slice(&observed[..span]);
        cursor += 2 * span;
    }
    mappings.copy_from_slice(plans.as_flattened());
    Some(size)
}

impl Window {
    pub fn span(&self) -> usize {
        if self.regions.is_some() { MAX_OBSERVATION } else { OFFER_BYTES }
    }

    pub fn authenticate(file: &[u8], key: [u8; 32]) -> Result<Self, crate::Error> {
        Self::authenticate_for(file, key, DISPLAY_PROFILE)
    }

    pub fn authenticate_pair(file: &[u8], key: [u8; 32]) -> Result<(Self, Self), crate::Error> {
        Self::authenticate_endpoints(file, key, DISPLAY_PROFILE)
    }

    pub fn authenticate_inputs(file: &[u8], key: [u8; 32]) -> Result<(Self, Self), crate::Error> {
        if let Some([a, b]) = Self::input_pair_records(file) {
            let first = Self::authenticate_input(&a[..RECORD], key)?;
            let second = Self::authenticate_input(&b[..RECORD], key)?;
            if !first.discovers_input() || !second.discovers_input()
                || !first.matches_owner(INPUT_PROFILE, 5, u16::MAX)
                || !second.matches_owner(INPUT_PROFILE, 6, u16::MAX)
                || first.lifetime_ms != second.lifetime_ms || first.policy[6..8] == second.policy[6..8]
            {
                return Err(crate::Error::InvalidManifest);
            }
            // Each MSI alternative is authenticated by input_profiles before assignment.
            return Ok((first, second));
        }
        Self::authenticate_endpoints(file, key, INPUT_PROFILE)
    }

    pub fn input_pair_records(file: &[u8]) -> Option<[&[u8]; 2]> {
        if file.len() != 4 * RECORD { return None; }
        let (a, b) = file.split_at(2 * RECORD);
        Some([a, b])
    }

    fn authenticate_endpoints(
        file: &[u8], key: [u8; 32], first_profile: u8,
    ) -> Result<(Self, Self), crate::Error> {
        let first = record_size(file).ok_or(crate::Error::InvalidManifest)?;
        if first >= file.len() {
            return Err(crate::Error::InvalidManifest);
        }

        let (first, input) = file.split_at(first);
        let output = Self::authenticate_for(first, key, first_profile)?;
        let controller = Self::authenticate_input(input, key)?;
        if output.lifetime_ms != controller.lifetime_ms
            || output.requester == controller.requester
            || output.policy[6..8] == controller.policy[6..8]
            || output.policy[12..16] == controller.policy[12..16]
        {
            return Err(crate::Error::InvalidManifest);
        }
        Ok((output, controller))
    }

    // A live image may carry several independently signed placements of
    // the same input window. Never infer permissions from a PCI class.
    pub fn input_records(file: &[u8]) -> impl Iterator<Item = &[u8]> {
        file.chunks(record_size(file).unwrap_or(RECORD))
    }

    pub fn select_input(file: &[u8], key: [u8; 32], devices: &[crate::pci::PciFunction])
        -> Option<Self>
    {
        Self::select_input_checked(file, key, devices, None).ok()
    }

    pub fn select_input_checked(
        file: &[u8], key: [u8; 32], devices: &[crate::pci::PciFunction],
        chosen: Option<(u16, u32)>,
    )
        -> Result<Self, InputSelectionError>
    {
        Self::input_profiles(file, key, devices, chosen).map(|(primary, _)| primary)
    }

    // Alternatives belong to the immediately preceding placement. Only
    // BAR0 length and the interrupt contract may differ from its policy.
    pub fn input_profiles(
        file: &[u8], key: [u8; 32], devices: &[crate::pci::PciFunction],
        chosen: Option<(u16, u32)>,
    ) -> Result<(Self, [Option<Self>; 2]), InputSelectionError> {
        use InputSelectionError::*;
        let mut records = Self::input_records(file);
        let first = Self::authenticate_input(records.next().ok_or(Invalid)?, key).map_err(|_| Invalid)?;
        if first.discovers_input() {
            // Exactly two independently signed modes, with identical bounds.
            let mut msi = Self::authenticate_input(records.next().ok_or(Invalid)?, key).map_err(|_| Invalid)?;
            let mut expected = first.policy;
            expected[3] |= SINGLE_MSI;
            expected[41] = 1;
            if first.single_msi() || msi.policy != expected || records.next().is_some() {
                return Err(Invalid);
            }
            let mut found = None;
            for d in devices {
                let id = u32::from(d.vendor) | (u32::from(d.device) << 16);
                if matches!(d.requester, 0 | u16::MAX) || matches!(d.vendor, 0 | u16::MAX)
                    || (d.class, d.subclass, d.programming_interface) != (0x0c, 3, first.policy[2])
                    || chosen.is_some_and(|pair| pair != (d.requester, id)) { continue; }
                if let Some(other) = found { return Err(Ambiguous(other, d.requester)); }
                found = Some(d.requester);
            }
            let mut primary = first;
            primary.requester = found.ok_or(NoMatch)?;
            msi.requester = primary.requester;
            return Ok((primary, [Some(msi), None]));
        }
        let template = first.policy;
        let first_regions = first.regions;
        let mut selected: Option<Self> = None;
        let mut slots = 0u32;
        let mut alternatives = [None, None];
        let mut placement = None;
        let mut count = 0;
        let mut last_size = 0;
        for candidate in core::iter::once(Ok(first)).chain(records.map(|r| Self::authenticate_input(r, key))) {
            let window = candidate.map_err(|_| Invalid)?;
            if window.is_physical() { return Err(Invalid); }
            if template[3] == 1 && window.single_msi() {
                let policy = &window.policy;
                let size = window.access.mmio_bytes;
                if count >= alternatives.len() || size <= last_size || !size.is_power_of_two()
                    || placement != Some(window.requester) || first_regions.is_some()
                    || policy[..3] != template[..3] || policy[8..32] != template[8..32]
                    || policy[40] != 0 || template[40] != 0 || policy[42..] != template[42..]
                    || window.access.mmio_offset != 0 || window.access.interrupts != 1
                {
                    return Err(Invalid);
                }
                if selected.as_ref().is_some_and(|w| w.requester == window.requester) {
                    alternatives[count] = Some(window);
                }
                count += 1;
                last_size = size;
                continue;
            }
            placement = Some(window.requester);
            count = 0;
            last_size = 0;
            let bit = 1u32.checked_shl(u32::from(window.requester >> 3)).ok_or(Invalid)?;
            if slots & bit != 0 || window.policy[..4] != template[..4]
                || window.policy[8..] != template[8..] || window.regions != first_regions {
                return Err(Invalid);
            }
            slots |= bit;
            if devices.iter().any(|d| d.requester == window.requester
                && (d.class, d.subclass, d.programming_interface) == (0x0c, 3, 0x30)
                && chosen.is_none_or(|pair| pair == (d.requester, u32::from(d.vendor) | (u32::from(d.device) << 16)))) {
                if let Some(other) = selected {
                    return Err(Ambiguous(other.requester, window.requester));
                }
                selected = Some(window);
            }
        }
        selected.map(|primary| (primary, alternatives)).ok_or(NoMatch)
    }

    pub fn authenticate_input(file: &[u8], key: [u8; 32]) -> Result<Self, crate::Error> {
        Self::authenticate_for(file, key, INPUT_PROFILE)
    }

    // 必要な用途は署名ファイルを読む前に呼び出し側が決める。
    fn authenticate_for(file: &[u8], key: [u8; 32], expected: u8) -> Result<Self, crate::Error> {
        use crate::Error::{InvalidManifest, UnsupportedDomainConfig};

        if record_size(file) != Some(file.len()) || !file.starts_with(TAG) {
            return Err(InvalidManifest);
        }
        let (message, signature) = file.split_at(file.len() - 64);
        verify_signature(key, message, signature).map_err(|_| InvalidManifest)?;
        let policy: [u8; OFFER_BYTES] = message[TAG.len()..TAG.len() + OFFER_BYTES].try_into().map_err(|_| InvalidManifest)?;

        // 署名者は登録済みの方式を選べるが、新しい方式を追加することはできない。
        if policy[1] != expected {
            return Err(UnsupportedDomainConfig);
        }
        Self::decode_regions(policy, &message[TAG.len() + OFFER_BYTES..]).ok_or(InvalidManifest)
    }

    #[cfg(test)]
    fn decode(policy: [u8; OFFER_BYTES]) -> Option<Self> {
        Self::decode_regions(policy, &[])
    }

    fn decode_regions(policy: [u8; OFFER_BYTES], bytes: &[u8]) -> Option<Self> {
        let requester = u16::from_le_bytes(policy[4..6].try_into().ok()?);
        let group = u16::from_le_bytes(policy[6..8].try_into().ok()?);
        let lifetime_ms = u32::from_le_bytes(policy[8..12].try_into().ok()?);

        let owner = u32::from_le_bytes(policy[12..16].try_into().ok()?);
        // Version 5 with PI 0x30 and AUTO_REQUESTER is restricted to the
        // isolated xHCI input VMs. Fixed records retain their old ABI.
        let discovery = policy[0] == 5 && policy[1] == INPUT_PROFILE && policy[2] == 0x30
            && requester == u16::MAX && matches!(owner, 5 | 6) && (2..=256).contains(&group)
            && policy[40] == 0 && policy[44..] == [0; 4]
            && policy[41] == if policy[3] & SINGLE_MSI != 0 { 1 } else { 2 };
        let assignment = match policy[0] {
            5 if discovery => Assignment::pending_input(owner),
            5 | 7 => Assignment::new(owner, requester)?,
            6 | 8 => Assignment::physical(owner, requester, group)?,
            _ => return None,
        };
        if (!discovery && policy[2] != 0) || policy[3] & !SINGLE_MSI != 1
            || (policy[3] & SINGLE_MSI != 0 && policy[41] != 1)
            || (!discovery && assignment.group() != u64::from(group))
            || !(1..=86_400_000).contains(&lifetime_ms)
            || policy[16..24] != 1u64.to_le_bytes()
            || policy[42..44] != [3, 0]
        {
            return None;
        }

        let access = Access {
            dma_bytes: u64::from_le_bytes(policy[24..32].try_into().ok()?),
            mmio_bytes: u64::from_le_bytes(policy[32..40].try_into().ok()?),
            bar: policy[40],
            interrupts: policy[41],
            mmio_offset: u32::from_le_bytes(policy[44..48].try_into().ok()?),
        };
        if !(1..=ISOLATED_DMA_BYTES).contains(&access.dma_bytes)
            || access.mmio_bytes == 0
            || access.mmio_bytes > DEVICE_WINDOW_BYTES.checked_sub(u64::from(access.mmio_offset))?
            || (policy[0] < 7 && access.bar >= 6)
            || !(1..=mnu_abi::hypervisor::PCI_DEVICE_INTERRUPT_COUNT)
                .contains(&usize::from(access.interrupts))
            || (access.dma_bytes | access.mmio_bytes | u64::from(access.mmio_offset)) & 4095 != 0
        {
            return None;
        }
        let regions = if policy[0] >= 7 {
            let regions = Regions::decode(bytes, access)?;
            if policy[1] == INPUT_PROFILE && regions.rows[0][0] != 0 {
                return None;
            }
            Some(regions)
        } else {
            None
        };
        Some(Self {
            regions,
            policy,
            requester,
            lifetime_ms,
            access,
        })
    }

    /// 実行中の別の機器への付け替えを認めない。
    pub fn matches_owner(&self, profile: u8, owner: u32, requester: u16) -> bool {
        self.policy[1] == profile && self.requester == requester
            && self.policy[12..16] == owner.to_le_bytes()
    }

    pub fn discovers_input(&self) -> bool { self.policy[2] == 0x30 }

    pub(crate) fn narrow_input(&mut self, bytes: u64, interrupts: u8) -> Option<()> {
        if !self.discovers_input() || self.requester == u16::MAX || bytes == 0 || bytes & 4095 != 0
            || bytes > self.access.mmio_bytes || interrupts == 0 || interrupts > self.access.interrupts {
            return None;
        }
        self.access.mmio_bytes = bytes;
        self.access.interrupts = interrupts;
        Some(())
    }

    pub fn single_msi(&self) -> bool {
        self.policy[3] & SINGLE_MSI != 0
    }

    pub fn is_physical(&self) -> bool {
        matches!(self.policy[0], 6 | 8)
    }

    pub fn assignment(&self) -> Option<Assignment> {
        let owner = u32::from_le_bytes(self.policy[12..16].try_into().ok()?);
        let group = u16::from_le_bytes(self.policy[6..8].try_into().ok()?);
        if self.discovers_input() && self.requester == u16::MAX {
            Some(Assignment::pending_input(owner))
        } else if self.is_physical() || self.discovers_input() {
            Assignment::physical(owner, self.requester, group)
        } else {
            Assignment::new(owner, self.requester)
        }
    }

    pub fn requester(&self) -> u16 {
        self.requester
    }

    /// 起動時を基準にした署名済みの利用期限。再割り当てでも延長しない。
    pub fn lifetime_ms(&self) -> u32 {
        self.lifetime_ms
    }

    pub fn access(&self) -> Access {
        self.access
    }

    pub fn policy(&self) -> &[u8; OFFER_BYTES] {
        &self.policy
    }

    /// 所有者とグループは mBoot の割当表と IOMMU の確認結果から取得する。
    pub fn observe(
        &self,
        groups: &RequesterGroups<'_>,
        group: u16,
        owner: u32,
        access: Access,
    ) -> Option<[u8; OFFER_BYTES]> {
        let index = groups.isolated_index(self.requester)?;
        self.frame(index, group, owner, access)
    }

    fn frame(
        &self,
        index: u8,
        group: u16,
        owner: u32,
        access: Access,
    ) -> Option<[u8; OFFER_BYTES]> {
        if self.requester == u16::MAX || access != self.access
            || self.policy[6..8] != group.to_le_bytes()
            || self.policy[12..16] != owner.to_le_bytes()
        {
            return None;
        }

        let mut frame = [0; OFFER_BYTES];
        let scope = self.policy[3] | if self.is_physical() { PHYSICAL_GROUP } else if self.discovers_input() { 0x10 } else { 0 };
        frame[..4].copy_from_slice(&[self.policy[0], self.policy[1], index, scope]);
        frame[4..6].copy_from_slice(&self.requester.to_le_bytes());
        frame[6..8].copy_from_slice(&group.to_le_bytes());
        frame[8..12].copy_from_slice(&self.lifetime_ms.to_le_bytes());
        frame[12..16].copy_from_slice(&owner.to_le_bytes());
        frame[16..24].copy_from_slice(&1u64.to_le_bytes());
        access.encode(&mut frame, false);
        Some(frame)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed(profile: u8, bar: u8) -> ([u8; RECORD], [u8; 32]) {
        signed_for(profile, bar, 3_600_000)
    }

    fn signed_for(profile: u8, bar: u8, lifetime_ms: u32) -> ([u8; RECORD], [u8; 32]) {
        let mut file = [0; TAG.len() + OFFER_BYTES + 64];
        let (message, signature) = file.split_at_mut(TAG.len() + OFFER_BYTES);
        message[..TAG.len()].copy_from_slice(TAG);
        let policy = &mut message[TAG.len()..];
        policy[..8].copy_from_slice(&[5, profile, 0, 1, 0x38, 0, 5, 0]);
        policy[8..12].copy_from_slice(&lifetime_ms.to_le_bytes());
        policy[12] = 6;
        policy[16] = 1;
        policy[27] = 0x10;
        policy[33] = 0x80;
        policy[40..43].copy_from_slice(&[bar, 2, 3]);
        let key = SigningKey::from_bytes(&[8; 32]);
        signature.copy_from_slice(&key.sign(message).to_bytes());
        (file, key.verifying_key().to_bytes())
    }

    pub(crate) fn signed_regions() -> ([u8; RECORD + 24], [u8; 32]) {
        let mut file = [0; RECORD + 24];
        let (message, signature) = file.split_at_mut(RECORD + 24 - 64);
        let (header, rows) = message.split_at_mut(RECORD - 64);
        header.copy_from_slice(&signed(DISPLAY_PROFILE, 2).0[..RECORD - 64]);
        header[TAG.len()] = 7;
        header[TAG.len() + 33] = 0x30;
        rows.copy_from_slice(&[
            0, 32, 1, 1, 0, 0, 0, 0, 0, 16, 0, 0,
            2, 64, 1, 2, 0, 16, 0, 0, 0, 32, 0, 0,
        ]);

        let key = SigningKey::from_bytes(&[8; 32]);
        signature.copy_from_slice(&key.sign(message).to_bytes());
        (file, key.verifying_key().to_bytes())
    }

    #[test]
    fn msi_requires_a_signed_single_vector() {
        let (mut file, key) = signed(DISPLAY_PROFILE, 2);
        assert!(!Window::authenticate(&file, key).unwrap().single_msi());
        file[TAG.len() + 3] |= SINGLE_MSI;
        assert!(Window::authenticate(&file, key).is_err());

        let signer = SigningKey::from_bytes(&[8; 32]);
        let sign = |file: &mut [u8]| {
            let (message, signature) = file.split_at_mut(RECORD - 64);
            signature.copy_from_slice(&signer.sign(message).to_bytes());
        };
        sign(&mut file);
        assert!(Window::authenticate(&file, key).is_err());
        file[TAG.len() + 41] = 1;
        sign(&mut file);
        let window = Window::authenticate(&file, key).unwrap();
        assert!(window.single_msi());
        assert_eq!(window.frame(1, 5, 6, window.access()).unwrap()[3], 0x41);
    }

    #[test]
    fn signed_windows_bind_the_entire_bar_list() {
        let (mut file, key) = signed_regions();
        let display = Window::authenticate(&file, key).unwrap();
        let access = display.access();
        let start = RECORD - 64;
        let rows = &file[start..start + 24];
        for (index, value) in [(1, 16), (2, 2), (12, 0), (12, 5), (21, 16)] {
            let mut corrupt = [0; 24];
            corrupt.copy_from_slice(rows);
            corrupt[index] = value;
            assert!(Regions::decode(&corrupt, access).is_none());
        }

        let (usb, _) = signed(INPUT_PROFILE, 4);
        let input = Window::authenticate_input(&usb, key).unwrap();
        let digest = display.regions.unwrap().digest;
        let mut out = [0; 304];
        let measured = [[0; MAX_OBSERVATION]; 2];
        let windows = [display, input];
        assert_eq!(encode_windows(&mut out, &windows, &measured, &[[0; 24]; 2]), Some(304));
        assert_eq!(out[48..80], digest);
        assert_eq!(out[160..208], *windows[1].policy());
        assert!(Window::authenticate(&file[..file.len() - 1], key).is_err());
        file[start + 17] ^= 16;
        assert!(Window::authenticate(&file, key).is_err());
    }

    #[test]
    fn window_records_preserve_plans_and_check_capacity_before_writing() {
        let (file, key) = signed(DISPLAY_PROFILE, 2);
        let (usb, _) = signed(INPUT_PROFILE, 4);
        let devices = [Window::authenticate(&file, key).unwrap(), Window::authenticate_input(&usb, key).unwrap()];
        let measured = [[7; MAX_OBSERVATION], [8; MAX_OBSERVATION]];
        let plans = [[1; 24], [2; 24]];
        let mut out = [0; 240];
        assert_eq!(encode_windows(&mut out[..239], &devices, &measured, &plans), None);
        assert_eq!(encode_windows(&mut out, &devices, &measured, &plans[..1]), None);
        assert_eq!(encode_windows(&mut out, &devices, &measured[..1], &plans), None);
        assert_eq!(out, [0; 240]);

        assert_eq!(encode_windows(&mut out, &devices, &measured, &plans), Some(240));
        assert_eq!(&out[..48], devices[0].policy());
        assert_eq!(out[48..96], measured[0][..48]);
        assert_eq!(&out[96..144], devices[1].policy());
        assert_eq!(out[144..192], measured[1][..48]);
        assert_eq!(out[192..216], plans[0]);
        assert_eq!(out[216..], plans[1]);

        let mut single = [0; 120];
        let display = &devices[..1];
        let observed = &measured[..1];
        assert_eq!(encode_windows(&mut single, display, observed, &[]), None);
        assert_eq!(encode_windows(&mut single, display, observed, &plans), None);
        assert_eq!(encode_windows(&mut single[..119], display, observed, &plans[..1]), None);
        assert_eq!(single, [0; 120]);
        assert_eq!(encode_windows(&mut single, display, observed, &plans[..1]), Some(120));
        assert_eq!(single[..96], out[..96]);
        assert_eq!(single[96..], plans[0]);
        assert_eq!(encode_windows(&mut out, &[], &[], &[]), Some(0));
    }

    #[test]
    fn refuses_invalid_or_modified_contracts() {
        let (mut file, key) = signed(DISPLAY_PROFILE, 2);
        assert!(Window::authenticate(&file[1..], key).is_err());
        file[TAG.len() + 40] ^= 1;
        assert!(Window::authenticate(&file, key).is_err());
        assert!(Window::authenticate(&signed(DISPLAY_PROFILE, 6).0, key).is_err());
    }

    #[test]
    fn device_windows_fit_the_reserved_pages() {
        for profile in [DISPLAY_PROFILE, INPUT_PROFILE] {
            let (file, _) = signed(profile, 2);
            let mut policy = [0; OFFER_BYTES];
            policy.copy_from_slice(&file[TAG.len()..TAG.len() + OFFER_BYTES]);
            policy[24..32].copy_from_slice(&ISOLATED_DMA_BYTES.to_le_bytes());
            policy[32..40].copy_from_slice(&DEVICE_WINDOW_BYTES.to_le_bytes());
            assert!(Window::decode(policy).is_some());

            let mut oversized = policy;
            oversized[24..32].copy_from_slice(&(ISOLATED_DMA_BYTES + 4096).to_le_bytes());
            assert!(Window::decode(oversized).is_none());
            policy[44..48].copy_from_slice(&4096u32.to_le_bytes());
            assert!(Window::decode(policy).is_none());
            policy[32..40].copy_from_slice(&(DEVICE_WINDOW_BYTES - 4096).to_le_bytes());
            assert!(Window::decode(policy).is_some());
            policy[44..48].copy_from_slice(&0xffff_f000u32.to_le_bytes());
            assert!(Window::decode(policy).is_none());
            policy[44..48].fill(0);
            policy[32..40].copy_from_slice(&(DEVICE_WINDOW_BYTES + 4096).to_le_bytes());
            assert!(Window::decode(policy).is_none());
        }
    }

    #[test]
    fn requires_a_signed_lifetime_within_one_day() {
        for ms in [1, 86_400_000] {
            let (mut file, key) = signed_for(DISPLAY_PROFILE, 2, ms);
            let window = Window::authenticate(&file, key).unwrap();
            assert_eq!(window.lifetime_ms(), ms);

            file[TAG.len() + 8] ^= 2;
            assert!(Window::authenticate(&file, key).is_err());
        }

        for ms in [0, 86_400_001, u32::MAX] {
            let (file, key) = signed_for(DISPLAY_PROFILE, 2, ms);
            assert!(Window::authenticate(&file, key).is_err());
        }
    }

    #[test]
    fn selection_only_narrows_signed_usb_candidates() {
        let (first, key) = signed(INPUT_PROFILE, 0);
        let mut second = first;
        let (body, signature) = second.split_at_mut(TAG.len() + OFFER_BYTES);
        body[TAG.len() + 4] = 0x68;
        body[TAG.len() + 6] = 11;
        signature.copy_from_slice(&SigningKey::from_bytes(&[8; 32]).sign(body).to_bytes());
        let mut records = [first, second].concat();
        let devices = [0x38, 0x68, 0x70].map(|requester| crate::pci::PciFunction {
            requester, vendor: 1, device: 2, class: 12, subclass: 3, programming_interface: 48,
            ..Default::default()
        });
        let choose = |id| Window::select_input_checked(&records, key, &devices, id);
        assert!(matches!(choose(None), Err(InputSelectionError::Ambiguous(0x38, 0x68))));
        assert_eq!(choose(Some((0x68, 0x20001))).unwrap().requester(), 0x68);
        assert!(choose(Some((0x68, 0x20002))).is_err());
        assert!(choose(Some((0x70, 0x20001))).is_err());
        records[RECORD] ^= 1;
        assert!(Window::select_input_checked(&records, key, &devices, Some((0x38, 0x20001))).is_err());
    }

    #[test]
    fn discovered_input_requires_a_signed_pair_and_an_exact_isolated_device() {
        let (mut primary, key) = signed(INPUT_PROFILE, 0);
        let sign = |record: &mut [u8; RECORD]| {
            let (body, signature) = record.split_at_mut(TAG.len() + OFFER_BYTES);
            signature.copy_from_slice(&SigningKey::from_bytes(&[8; 32]).sign(body).to_bytes());
        };
        primary[TAG.len()+2..TAG.len()+6].copy_from_slice(&[0x30, 1, 255, 255]);
        sign(&mut primary);
        let mut msi = primary;
        msi[TAG.len()+3] |= SINGLE_MSI;
        msi[TAG.len()+41] = 1;
        sign(&mut msi);
        let input = |requester| crate::pci::PciFunction {
            requester, vendor: 1, device: 2, class: 12, subclass: 3, programming_interface: 48,
            ..Default::default()
        };
        let devices = [input(0x18), input(0x203)];
        let mut peer = primary;
        peer[TAG.len()+6] = 4;
        peer[TAG.len()+12] = 5;
        sign(&mut peer);
        let mut peer_msi = peer;
        peer_msi[TAG.len()+3] |= SINGLE_MSI;
        peer_msi[TAG.len()+41] = 1;
        sign(&mut peer_msi);
        let pair = [peer, peer_msi, primary, msi].concat();
        let (left, right) = Window::authenticate_inputs(&pair, key).unwrap();
        assert_eq!(left.assignment().unwrap().owner(), 5);
        assert_eq!(right.assignment().unwrap().owner(), 6);
        assert!(Window::authenticate_inputs(&[peer, peer_msi, peer, peer_msi].concat(), key).is_err());
        let records = [primary, msi].concat();
        assert!(Window::input_profiles(&primary, key, &devices[..1], None).is_err());
        assert!(Window::input_profiles(&records, key, &devices, None).is_err());
        assert!(Window::input_profiles(&records, key, &devices, Some((0x18, 1))).is_err());
        let mut disk = input(0x18);
        disk.class = 1;
        assert!(Window::input_profiles(&records, key, &[disk], None).is_err());
        let (mut window, other) = Window::input_profiles(&records, key, &devices, Some((0x203, 0x20001))).unwrap();
        assert_eq!(window.assignment().unwrap().requester(), 0x203);
        assert_eq!(other[0].as_ref().unwrap().requester(), 0x203);
        assert!(window.narrow_input(65536, 1).is_none());
        assert!(window.narrow_input(4096, 3).is_none());
        assert!(window.narrow_input(12288, 1).is_some());
        assert!(window.narrow_input(16384, 1).is_none());
        msi[TAG.len()+8] ^= 1;
        sign(&mut msi);
        assert!(Window::input_profiles(&[primary, msi].concat(), key, &devices[..1], None).is_err());
    }

    #[test]
    fn msi_alternatives_are_bound_to_the_same_signed_slot_and_dma_contract() {
        let (base, key) = signed(INPUT_PROFILE, 0);
        let devices = [crate::pci::PciFunction {
            requester: 0x38, class: 12, subclass: 3, programming_interface: 48,
            ..Default::default()
        }];
        let variant = |bytes: u64, field: usize| {
            let mut record = base;
            let (body, signature) = record.split_at_mut(TAG.len() + OFFER_BYTES);
            let policy = &mut body[TAG.len()..];
            policy[3] |= SINGLE_MSI;
            policy[32..40].copy_from_slice(&bytes.to_le_bytes());
            policy[41] = 1;
            if field != 0 { policy[field] ^= 1; }
            signature.copy_from_slice(&SigningKey::from_bytes(&[8; 32]).sign(body).to_bytes());
            record
        };
        let small = variant(16384, 0);
        let large = variant(65536, 0);
        let select = |records: &[[u8; RECORD]]| Window::input_profiles(&records.concat(), key, &devices, None);
        let (primary, [a, b]) = select(&[base, small, large]).unwrap();
        assert!(!primary.single_msi());
        assert_eq!(a.unwrap().access().mmio_bytes, 16384);
        assert_eq!(b.unwrap().access().mmio_bytes, 65536);
        assert!(select(&[base, small, small]).is_err());
        assert!(select(&[base, large, small]).is_err());
        for field in [4, 6, 9, 12, 26, 40, 45] {
            assert!(select(&[base, variant(16384, field)]).is_err());
        }
        let mut corrupt = small;
        corrupt[RECORD - 1] ^= 1;
        assert!(select(&[base, corrupt]).is_err());
    }

    #[test]
    fn signed_physical_group_is_not_a_q35_slot() {
        let (mut file, public) = signed(INPUT_PROFILE, 0);
        let key = SigningKey::from_bytes(&[8; 32]);
        for group in [0u16, 1, 2, 211, 256, 257] {
            let (body, signature) = file.split_at_mut(TAG.len() + OFFER_BYTES);
            let policy = &mut body[TAG.len()..];
            policy[0] = 6;
            policy[4..6].copy_from_slice(&0x023bu16.to_le_bytes());
            policy[6..8].copy_from_slice(&group.to_le_bytes());
            signature.copy_from_slice(&key.sign(body).to_bytes());
            let result = Window::authenticate_input(&file, public);
            if !(2..=256).contains(&group) {
                assert!(result.is_err());
                continue;
            }
            let window = result.unwrap();
            let binding = window.assignment().unwrap();
            assert_eq!(binding.requester(), 0x023b);
            assert_eq!(binding.group(), u64::from(group));
            assert_eq!(&window.frame(7, group, 6, window.access()).unwrap()[..4], &[6, INPUT_PROFILE, 7, PHYSICAL_GROUP]);
            assert!(Window::select_input(&file, public, &[]).is_none());
        }
    }

    #[test]
    fn signed_group_must_match_the_slot_used_for_retirement() {
        let signer = SigningKey::from_bytes(&[8; 32]);
        for profile in [DISPLAY_PROFILE, INPUT_PROFILE] {
            let (mut file, key) = signed(profile, 2);
            for (requester, group) in [(0x38, 4), (0x39, 5), (0x10, 1), (0xf8, 29)] {
                let (body, signature) = file.split_at_mut(RECORD - 64);
                body[TAG.len() + 4] = requester;
                body[TAG.len() + 6] = group;
                signature.copy_from_slice(&signer.sign(body).to_bytes());
                let result = if profile == DISPLAY_PROFILE {
                    Window::authenticate(&file, key)
                } else {
                    Window::authenticate_input(&file, key)
                };
                assert!(matches!(result, Err(crate::Error::InvalidManifest)));
            }
        }
    }

    #[test]
    fn valid_signature_does_not_register_a_profile() {
        for profile in [0, 1, 2, 3, 5, u8::MAX] {
            let (file, key) = signed(profile, 2);
            assert!(matches!(
                Window::authenticate(&file, key),
                Err(crate::Error::UnsupportedDomainConfig)
            ));
        }
    }

    #[test]
    fn two_input_contracts_require_distinct_controllers_groups_and_owners() {
        let (mut first, key) = signed(INPUT_PROFILE, 0);
        let (second, _) = signed(INPUT_PROFILE, 0);
        let signing = SigningKey::from_bytes(&[8; 32]);
        let mut pair = [0u8; 2 * RECORD];
        pair[RECORD..].copy_from_slice(&second);
        for (offset, value) in [(4, 0x30), (6, 4), (12, 5)] {
            pair[..RECORD].copy_from_slice(&first);
            assert!(Window::authenticate_inputs(&pair, key).is_err());
            let (body, signature) = first.split_at_mut(RECORD - 64);
            body[TAG.len() + offset] = value;
            signature.copy_from_slice(&signing.sign(body).to_bytes());
        }
        pair[..RECORD].copy_from_slice(&first);
        assert!(Window::authenticate_pair(&pair, key).is_err());
        let (a, b) = Window::authenticate_inputs(&pair, key).unwrap();
        assert!(a.matches_owner(INPUT_PROFILE, 5, 0x30));
        assert!(b.matches_owner(INPUT_PROFILE, 6, 0x38));
        pair[RECORD * 2 - 1] ^= 1;
        assert!(Window::authenticate_inputs(&pair, key).is_err());
    }

    #[test]
    fn signed_input_and_display_contracts_are_not_interchangeable() {
        let (display, key) = signed(DISPLAY_PROFILE, 4);
        let (input, _) = signed(INPUT_PROFILE, 4);
        assert!(Window::authenticate_input(&display, key).is_err());
        assert!(Window::authenticate(&input, key).is_err());
        let window = Window::authenticate_input(&input, key).unwrap();
        assert!(window.matches_owner(INPUT_PROFILE, 6, 0x38));
        assert!(!window.matches_owner(DISPLAY_PROFILE, 6, 0x38));
        assert!(!window.matches_owner(INPUT_PROFILE, 5, 0x38));
        assert!(!window.matches_owner(INPUT_PROFILE, 6, 0x30));
    }

    #[test]
    fn signed_pair_requires_distinct_resources_and_both_signatures() {
        let (mut display, key) = signed(DISPLAY_PROFILE, 4);
        let (input, _) = signed(INPUT_PROFILE, 0);
        let mut pair = [0; 2 * RECORD];
        pair[RECORD..].copy_from_slice(&input);
        let signing = SigningKey::from_bytes(&[8; 32]);
        for offset in [4, 6, 12] {
            assert!(Window::authenticate_pair(&pair, key).is_err());
            let (body, signature) = display.split_at_mut(RECORD - 64);
            body[TAG.len() + offset] -= if offset == 4 { 8 } else { 1 };
            signature.copy_from_slice(&signing.sign(body).to_bytes());
            pair[..RECORD].copy_from_slice(&display);
        }
        assert!(Window::authenticate_pair(&pair, key).is_ok());
        assert!(Window::authenticate_pair(&pair[..RECORD], key).is_err());
        let (short, _) = signed_for(INPUT_PROFILE, 0, 1);
        pair[RECORD..].copy_from_slice(&short);
        assert!(Window::authenticate_pair(&pair, key).is_err());

        pair[RECORD..].copy_from_slice(&input);
        pair[2 * RECORD - 1] ^= 1;
        assert!(Window::authenticate_pair(&pair, key).is_err());
    }

    #[test]
    fn matches_only_the_assigned_resources() {
        let (file, key) = signed(DISPLAY_PROFILE, 2);
        let window = Window::authenticate(&file, key).unwrap();
        let access = window.access();
        let observed = window.frame(1, 5, 6, access).unwrap();
        assert_eq!(observed[2], 1);
        assert_eq!(observed[3..], window.policy()[3..]);
        assert!(window.frame(1, 3, 6, access).is_none());
        assert!(window.frame(1, 5, 7, access).is_none());
        assert!(window.frame(1, 5, 6, Access { bar: 1, ..access }).is_none());
    }
}
