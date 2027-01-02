//! A dedicated untrusted PCI owner has no legacy hardware capability.
//! Only the authenticated IPM boot transaction can open this gate.

#[cfg(any(test, feature = "qemu-nvme-test"))]
use crate::manifest::ISOLATED_DMA_BYTES;
#[cfg(any(test, feature = "qemu-nvme-test"))]
use crate::pci::PciFunction;

pub const DRIVER: u32 = 5;
pub const LEASE_MS: u16 = 10_000;
pub const OFFER_BYTES: usize = 48;

// Every group is bound once per boot. No owner can restart.
pub const SEQUENCE: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Access {
    pub dma_bytes: u64,
    pub mmio_bytes: u64,
    pub bar: u8,
    pub interrupts: u8,
    pub mmio_offset: u32,
}

#[cfg(any(test, feature = "qemu-nvme-test"))]
pub const NVME: Access = Access {
    dma_bytes: ISOLATED_DMA_BYTES,
    mmio_bytes: 2 * 4096,
    bar: 0,
    interrupts: 2,
    mmio_offset: 0,
};

impl Access {
    pub(super) fn encode(self, frame: &mut [u8; OFFER_BYTES], reset: bool) {
        const DMA_READ_WRITE: u8 = 3;

        frame[24..32].copy_from_slice(&self.dma_bytes.to_le_bytes());
        frame[32..40].copy_from_slice(&self.mmio_bytes.to_le_bytes());
        frame[40] = self.bar;
        frame[41] = self.interrupts;
        frame[42] = DMA_READ_WRITE;
        frame[43] = u8::from(reset);
        frame[44..].copy_from_slice(&self.mmio_offset.to_le_bytes());
    }
}

#[derive(Clone, Copy)]
pub struct Deadline {
    start: u64,
    ticks: u64,
    elapsed: u64,
}

impl Deadline {
    pub fn new(start: u64, ticks_per_ms: u64) -> Option<Self> {
        let ticks = ticks_per_ms.checked_mul(u64::from(LEASE_MS))?;
        (ticks != 0).then_some(Self { start, ticks, elapsed: 0 })
    }

    pub fn expired(self, now: u64) -> bool {
        let elapsed = now.wrapping_sub(self.start);
        elapsed < self.elapsed || elapsed >= self.ticks
    }

    // 起点からの経過時間で比較し、TSC の周回と観測後の逆行を区別する。
    fn observe(&mut self, now: u64) -> bool {
        if self.expired(now) {
            self.elapsed = self.ticks;
            return false;
        }
        self.elapsed = now.wrapping_sub(self.start);
        true
    }

    /// TSC の周回をまたぐ場合は、周回の手前で一度起こして再計算する。
    fn wake_at(self, now: u64) -> u64 {
        if self.expired(now) {
            return now;
        }
        now.saturating_add(self.ticks - now.wrapping_sub(self.start))
    }
}

/// 最後の NVMe を返却した後は、隔離を記録する IPM の実行を妨げない。
pub fn access_expired(
    assignments: &[Assignment],
    lease: Option<&mut super::lease::Lease>,
    deadline: Option<&mut Deadline>,
    now: u64,
) -> bool {
    let expired = lease.is_some_and(|limit| !limit.observe(now))
        || deadline.is_some_and(|limit| !limit.observe(now));
    expired && assignments.iter().any(|assignment| assignment.live())
}

/// 直接割り当ての DMA 開始には、その構成に対応する有効な期限が必要。
pub fn may_start_dma(
    lease: Option<&mut super::lease::Lease>,
    deadline: Option<&mut Deadline>,
    now: u64,
) -> bool {
    match (lease, deadline) {
        (Some(window), None) => window.observe(now),
        (None, Some(nvme)) => nvme.observe(now),
        _ => false,
    }
}

/// 共有端点の操作は起動時の世代だけに限る。相手と操作の向きは各端点で照合する。
pub fn shared_endpoint_ready(
    role: crate::domain::DomainRole,
    caller: u32,
    restarts: u32,
    ready: bool,
    assignment: Option<Assignment>,
) -> bool {
    use crate::domain::DomainRole;

    if !ready {
        return false;
    }
    match (role, assignment) {
        (DomainRole::System, None) => restarts == 0,
        (DomainRole::Driver, Some(access)) => access.active_owner(caller, restarts),
        _ => false,
    }
}

/// PCI の有効化を待つ予約も期限の対象に含める。返却済みの割り当てでは待たない。
pub fn idle_wakeup(
    assignments: &[Assignment],
    lease: Option<&super::lease::Lease>,
    deadline: Option<Deadline>,
    now: u64,
    data_inspection: Option<u64>,
) -> Option<u64> {
    // Data の専用 VM は直接割り当ての一覧に含まれない。
    if !assignments.iter().any(|assignment| assignment.live()) {
        return data_inspection;
    }

    let review = lease.map(|limit| limit.wake_at());
    let expiry = deadline.map(|limit| limit.wake_at(now));
    review.into_iter().chain(expiry).chain(data_inspection).min()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Assignment {
    owner: u32,
    requester: u16,
    group: u16,
    phase: Phase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Pending,
    Offered,
    Reserved,
    Claimed,
    Active,
    Retired,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum StopReason {
    Expired,
    DriverStopped,
    DriverCrashed,
    PeerStopped,
    IommuFault,
    DataDeviceChanged,
    ActivationFailed,
}

impl StopReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::ActivationFailed => "PCI quarantine lost before activation",
            Self::Expired => "lease expired",
            Self::DriverStopped => "driver stopped",
            Self::DriverCrashed => "driver crashed",
            Self::PeerStopped => "peer stopped",
            Self::DataDeviceChanged => "Data PCI slot changed or unreadable",
            Self::IommuFault => "IOMMU event or monitoring failure",
        }
    }
}

/// DMA と共有の解除後、IPM が隔離を記録するまでの待機。機器の利用期間は延長しない。
pub struct PendingQuarantine {
    reviewed: Option<(u64, u64, u64)>,
    pub stop_reason: Option<StopReason>,
    additional: u8,
    last: u64,
    until: u64,
}

impl PendingQuarantine {
    pub fn new(reason: StopReason, revoked: u64, ticks_per_ms: u64) -> Option<Self> {
        Self::begin(Some(reason), revoked, ticks_per_ms)
    }

    /// 正常返却時は最後の割り当てを回収してから全件をまとめて確認する。
    pub fn after_return(
        assignments: &[Assignment],
        revoked: u64,
        ticks_per_ms: u64,
    ) -> Result<Option<Self>, crate::Error> {
        if assignments.is_empty() || assignments.iter().any(|a| !a.live() && a.phase != Phase::Retired) {
            return Err(crate::Error::InvalidState);
        }
        if assignments.iter().any(|a| a.live()) {
            return Ok(None);
        }
        Self::begin(None, revoked, ticks_per_ms).map(Some).ok_or(crate::Error::InvalidState)
    }

    fn begin(stop_reason: Option<StopReason>, revoked: u64, ticks_per_ms: u64) -> Option<Self> {
        const CONFIRM_MS: u64 = 5_000;
        let until = revoked.checked_add(ticks_per_ms.checked_mul(CONFIRM_MS)?)?;
        (until > revoked).then_some(Self { reviewed: None, stop_reason, additional: 0, last: revoked, until })
    }

    /// 全機器の停止後、登録順の先頭だけを照合する。Data は直接割り当ての後に扱う。
    pub fn review(
        &mut self, assignments: &[Assignment], receipt: (u64, u64, u64), data_matches: bool,
    ) -> bool {
        if self.reviewed.is_some() || assignments.iter().any(|a| !matches!(a.phase, Phase::Retired | Phase::Quarantined)) {
            return false;
        }
        let expected = assignments.iter().find(|a| a.phase == Phase::Retired);
        if !expected.map_or(data_matches, |a| receipt == (a.group(), 1, SEQUENCE)) {
            return false;
        }

        self.reviewed = Some(receipt);
        true
    }

    pub fn consume_review(&mut self, receipt: (u64, u64, u64)) -> bool {
        if self.reviewed != Some(receipt) {
            return false;
        }
        self.reviewed = None;
        true
    }

    /// 同じ一括停止の原因だけを追加する。先行する遮断と確認期限は動かさない。
    pub fn record(&mut self, reason: StopReason) -> bool {
        let first = *self.stop_reason.get_or_insert(reason);
        let bit = 1u8 << reason as u8;
        if first == reason || self.additional & bit != 0 {
            return false;
        }
        self.additional |= bit;
        true
    }

    pub fn additional_reasons(&self) -> impl Iterator<Item = StopReason> + '_ {
        use StopReason::*;
        [Expired, DriverStopped, DriverCrashed, PeerStopped, IommuFault, DataDeviceChanged, ActivationFailed]
            .into_iter()
            .filter(|cause| self.additional & (1u8 << *cause as u8) != 0)
    }

    /// 正常返却後でも、隔離確認中に検出した異常があれば成功を通知しない。
    pub fn confirmed_reason(&mut self, iommu_fault: bool) -> Option<StopReason> {
        if iommu_fault {
            self.record(StopReason::IommuFault);
        }
        self.stop_reason
    }

    pub fn expired(&mut self, now: u64) -> bool {
        if now < self.last {
            self.until = 0;
        }
        self.last = now;
        now >= self.until
    }
}

/// Q35 root bus, function zero. Reserve slots 0–2 for the platform and
/// boot disk, and slot 31 for the chipset. Never select a device by class.
pub const fn valid_requester(requester: u16) -> bool {
    requester >= 0x18 && requester <= 0xf0 && requester & 7 == 0
}

impl Assignment {
    pub fn new(owner: u32, requester: u16) -> Option<Self> {
        let limit = DRIVER + crate::manifest::MAX_DOMAIN_COUNT as u32 - 2;
        if !(DRIVER..limit).contains(&owner) {
            return None;
        }
        if !valid_requester(requester) {
            return None;
        }
        Some(Self { owner, requester, group: (requester >> 3) - 2, phase: Phase::Pending })
    }

    // Used only for sizing the owner VM before PCI quarantine. No valid group
    // or requester exists until the signed selection is bound.
    pub(super) fn pending_input() -> Self {
        Self { owner: DRIVER + 1, requester: u16::MAX, group: 0, phase: Phase::Pending }
    }

    pub(super) fn physical(owner: u32, requester: u16, group: u16) -> Option<Self> {
        let limit = DRIVER + crate::manifest::MAX_DOMAIN_COUNT as u32 - 2;
        if !(DRIVER..limit).contains(&owner) || matches!(requester, 0 | 0xffff)
            || !(2..=256).contains(&group)
        {
            return None;
        }
        Some(Self { owner, requester, group, phase: Phase::Pending })
    }

    pub fn owner(self) -> u32 {
        self.owner
    }

    pub fn requester(self) -> u16 {
        self.requester
    }

    pub fn phase(self) -> Phase {
        self.phase
    }

    // 失効時も承認されたグループ番号を保持し、列挙位置から再計算しない。
    pub(super) fn group(self) -> u64 {
        u64::from(self.group)
    }


    /// A stopped driver stays stopped while IPM confirms quarantine. Never
    /// start another revocation on an exit from the monitor itself.
    pub fn stop_reason(self, driver: crate::domain::DomainState, expired: bool) -> Option<StopReason> {
        use crate::domain::DomainState;

        if matches!(self.phase, Phase::Retired | Phase::Quarantined) {
            return None;
        }
        match driver {
            DomainState::Crashed => Some(StopReason::DriverCrashed),
            DomainState::Stopped => Some(StopReason::DriverStopped),
            _ if expired => Some(StopReason::Expired),
            _ => None,
        }
    }

    #[cfg(any(test, feature = "qemu-nvme-test"))]
    pub fn offer(
        &mut self,
        inventory: &[PciFunction],
        private_bytes: u64,
    ) -> Option<[u8; OFFER_BYTES]> {
        if self.phase != Phase::Pending || inventory.len() > 256 || private_bytes != NVME.dma_bytes {
            return None;
        }
        let mut matches = inventory
            .iter()
            .enumerate()
            .filter(|(_, f)| f.requester == self.requester);
        let (index, function) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        if (function.vendor, function.device, function.class, function.subclass)
            != (0x1b36, 0x0010, 1, 8)
        {
            return None;
        }

        let mut frame = [0; OFFER_BYTES];
        frame[..4].copy_from_slice(&[3, 2, index as u8, 1]);
        frame[4..6].copy_from_slice(&self.requester.to_le_bytes());
        frame[6..8].copy_from_slice(&function.vendor.to_le_bytes());
        frame[8..10].copy_from_slice(&function.device.to_le_bytes());
        frame[10..12].copy_from_slice(&LEASE_MS.to_le_bytes());
        frame[12..16].copy_from_slice(&self.owner.to_le_bytes());
        frame[16..24].copy_from_slice(&1_u64.to_le_bytes());
        NVME.encode(&mut frame, true);
        self.phase = Phase::Offered;
        Some(frame)
    }

    /// 機器の停止中に、署名済みの資源窓と実際の割り当てを照合する。
    pub fn offer_window(
        &mut self,
        policy: &super::device_window::Window,
        groups: &crate::pci::RequesterGroups<'_>,
        access: Access,
    ) -> Option<[u8; OFFER_BYTES]> {
        if self.phase != Phase::Pending || self.requester != policy.requester() {
            return None;
        }
        let observed = policy.observe(groups, self.group() as u16, self.owner, access)?;
        self.phase = Phase::Offered;
        Some(observed)
    }

    fn live(self) -> bool {
        matches!(self.phase, Phase::Reserved | Phase::Claimed | Phase::Active)
    }

    pub fn permits_owner(self, owner: u32) -> bool {
        owner == self.owner && self.live()
    }

    // 現行の署名済み契約は初回起動に限る。再起動で同じ ID を再利用しても継承しない。
    pub fn permits_runtime(self, owner: u32, restarts: u32) -> bool {
        restarts == 0 && self.permits_owner(owner)
    }

    fn active_owner(self, owner: u32, restarts: u32) -> bool {
        self.phase == Phase::Active && self.permits_runtime(owner, restarts)
    }

    pub fn accepts_ready(self, owner: u32, restarts: u32, ready: bool, args: [u64; 3]) -> bool {
        self.active_owner(owner, restarts) && !ready && args == [0; 3]
    }

    pub fn permits(self, owner: u32, requester: u16) -> bool {
        self.permits_owner(owner) && requester == self.requester
    }

    pub fn acknowledge(&mut self, group: u64, generation: u64, sequence: u64) -> bool {
        if self.phase != Phase::Retired || (group, generation, sequence) != (self.group(), 1, SEQUENCE) {
            return false;
        }
        self.phase = Phase::Quarantined;
        true
    }

    pub fn advance(&mut self, next: Phase) -> bool {
        if !matches!(
            (self.phase, next),
            (Phase::Offered, Phase::Reserved)
                | (Phase::Reserved, Phase::Claimed)
                | (Phase::Claimed, Phase::Active)
                | (Phase::Reserved | Phase::Claimed | Phase::Active, Phase::Retired)
        ) {
            return false;
        }
        self.phase = next;
        true
    }
}

#[cfg(any(test, feature = "qemu-nvme-test"))]
pub const MAX_OFFER_BYTES: usize = (crate::manifest::MAX_DOMAIN_COUNT - 2) * OFFER_BYTES;

#[cfg(any(test, feature = "qemu-nvme-test"))]
pub fn offer_all<'a>(
    assignments: &mut [Assignment],
    inventory: &[PciFunction],
    storage: &'a mut [u8; MAX_OFFER_BYTES],
) -> Option<&'a [u8]> {
    let bytes = storage.get_mut(..assignments.len().checked_mul(OFFER_BYTES)?)?;
    for (index, chunk) in bytes.chunks_exact_mut(OFFER_BYTES).enumerate() {
        let mut access = assignments[index];
        if access.owner() != DRIVER + index as u32
            || assignments[..index].iter().any(|other| other.requester == access.requester)
        {
            return None;
        }
        chunk.copy_from_slice(&access.offer(inventory, NVME.dma_bytes)?);
    }
    for access in assignments {
        access.phase = Phase::Offered;
    }
    Some(bytes)
}

/// 隔離記録を進める前に起動番号を照合し、世代と連番を分離する。
pub fn quarantine_receipt(
    epoch: core::num::NonZeroU64, group: u64, ticket: u64, received: u64,
) -> Option<(u64, u64, u64)> {
    let generation = ticket >> 32;
    let sequence = ticket & u64::from(u32::MAX);
    if received != epoch.get() || group == 0 || generation == 0 || sequence == 0 {
        return None;
    }
    Some((group, generation, sequence))
}

pub fn acknowledge_next(
    assignments: &mut [Assignment],
    group: u64,
    generation: u64,
    sequence: u64,
) -> bool {
    if assignments.iter().any(|a| !matches!(a.phase, Phase::Retired | Phase::Quarantined)) {
        return false;
    }
    assignments.iter_mut().find(|a| a.phase == Phase::Retired)
        .is_some_and(|a| a.acknowledge(group, generation, sequence))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUESTER: u16 = 0x18;

    #[test]
    fn ready_requires_the_active_owner_in_its_original_generation() {
        let mut assignment = Assignment::new(DRIVER, REQUESTER).unwrap();
        for phase in [Phase::Pending, Phase::Offered, Phase::Reserved, Phase::Claimed,
                      Phase::Active, Phase::Retired, Phase::Quarantined] {
            assignment.phase = phase;
            assert_eq!(assignment.accepts_ready(DRIVER, 0, false, [0; 3]), phase == Phase::Active);
            assert!(!assignment.accepts_ready(DRIVER + 1, 0, false, [0; 3]));
            assert!(!assignment.accepts_ready(DRIVER, 1, false, [0; 3]));
            assert!(!assignment.accepts_ready(DRIVER, 0, true, [0; 3]));
            assert!(!assignment.permits_runtime(DRIVER, u32::MAX));
        }

        assignment.phase = Phase::Active;
        for args in [[1, 0, 0], [0, 1, 0], [0, 0, 1]] {
            assert!(!assignment.accepts_ready(DRIVER, 0, false, args));
        }
    }

    #[test]
    fn shared_endpoints_reject_stale_ready_state_after_restart_or_retirement() {
        use crate::domain::DomainRole::{Application, Driver, Hardware, Ipm, System};

        let mut access = Assignment::new(DRIVER, REQUESTER).unwrap();
        for phase in [Phase::Pending, Phase::Offered, Phase::Reserved, Phase::Claimed,
                      Phase::Active, Phase::Retired, Phase::Quarantined] {
            access.phase = phase;
            let allowed = |id, restarts, ready| shared_endpoint_ready(Driver, id, restarts, ready, Some(access));
            assert_eq!(allowed(DRIVER, 0, true), phase == Phase::Active);
            assert!(!allowed(DRIVER, 0, false));
            assert!(!allowed(DRIVER, 1, true));
            assert!(!allowed(DRIVER + 1, 0, true));
        }

        assert!(shared_endpoint_ready(System, 1, 0, true, None));
        assert!(!shared_endpoint_ready(System, 1, 0, false, None));
        assert!(!shared_endpoint_ready(System, 1, 1, true, None));
        for role in [Application, Hardware, Ipm, Driver] {
            assert!(!shared_endpoint_ready(role, DRIVER, 0, true, None));
        }
    }

    #[test]
    fn loss_of_a_driver_revokes_once_even_at_the_deadline() {
        use crate::domain::DomainState::{Crashed, Running, Stopped};

        for phase in [Phase::Reserved, Phase::Claimed, Phase::Active] {
            let mut state = Assignment { owner: DRIVER, requester: REQUESTER, group: 1, phase };
            assert_eq!(state.stop_reason(Running, false), None);
            assert_eq!(state.stop_reason(Running, true), Some(StopReason::Expired));
            assert_eq!(state.stop_reason(Stopped, false), Some(StopReason::DriverStopped));
            assert_eq!(state.stop_reason(Crashed, true), Some(StopReason::DriverCrashed));
            assert!(state.advance(Phase::Retired));
            assert_eq!(state.stop_reason(Crashed, true), None);
            assert!(state.acknowledge(1, 1, SEQUENCE));
            assert_eq!(state.stop_reason(Stopped, false), None);
        }
    }

    #[test]
    fn quarantine_receipt_requires_the_current_boot_and_both_counters() {
        let epoch = core::num::NonZeroU64::new(u64::MAX).unwrap();
        let ticket = (2u64 << 32) | 3;
        assert_eq!(quarantine_receipt(epoch, 4, ticket, epoch.get()), Some((4, 2, 3)));
        assert_eq!(quarantine_receipt(epoch, 4, ticket, u64::from(u32::MAX)), None);
        assert_eq!(quarantine_receipt(epoch, 4, 1, epoch.get()), None);
        assert_eq!(quarantine_receipt(epoch, 4, 1 << 32, epoch.get()), None);
        assert_eq!(quarantine_receipt(epoch, 0, ticket, epoch.get()), None);
    }

    #[test]
    fn review_precedes_each_record_without_extending_the_deadline() {
        let mut wait = PendingQuarantine::new(StopReason::Expired, 100, 2).unwrap();
        let mut owners = [Assignment::new(5, 0x28).unwrap(), Assignment::new(6, 0x38).unwrap()];
        let first = (3, 1, 1);
        let second = (5, 1, 1);
        let data = (1, 1, 1);

        owners[0].phase = Phase::Retired;
        assert!(!wait.review(&owners, first, false));
        owners[1].phase = Phase::Retired;
        assert!(!wait.consume_review(first));
        assert!(!wait.review(&owners, data, true));
        assert!(!wait.review(&owners, second, false));
        assert!(!wait.review(&owners, (3, 2, 1), false));
        assert!(!wait.review(&owners, (3, 1, 2), false));
        assert!(wait.review(&owners, first, false));
        assert!(!wait.review(&owners, first, false));
        assert!(!wait.consume_review(second));
        assert!(wait.consume_review(first));
        assert!(!wait.consume_review(first));
        assert!(acknowledge_next(&mut owners, 3, 1, 1));

        assert!(!wait.review(&owners, first, false));
        assert!(wait.review(&owners, second, false));
        assert!(wait.consume_review(second));
        assert!(acknowledge_next(&mut owners, 5, 1, 1));
        assert!(!wait.review(&owners, data, false));
        assert!(wait.review(&owners, data, true));
        assert!(wait.consume_review(data));
        assert!(wait.expired(10_100));
    }

    #[test]
    fn quarantine_wait_uses_a_single_deadline_and_rejects_clock_rollback() {
        let reason = StopReason::Expired;
        assert!(PendingQuarantine::new(reason, 0, 0).is_none());
        assert!(PendingQuarantine::new(reason, 0, u64::MAX).is_none());
        assert!(PendingQuarantine::new(reason, u64::MAX, 1).is_none());

        let mut pending = PendingQuarantine::new(reason, 99, 2).unwrap();
        assert!(!pending.expired(10_098));
        assert!(pending.expired(10_099));

        let mut pending = PendingQuarantine::new(reason, 99, 2).unwrap();
        assert!(!pending.expired(200));
        assert!(pending.expired(199));
        assert!(pending.expired(201));
    }

    #[test]
    fn quarantine_cleanup_and_group_replies_share_the_original_budget() {
        let revoked = 1_000;
        let mut stop = PendingQuarantine::new(StopReason::PeerStopped, revoked, 2).unwrap();
        assert!(!stop.expired(revoked + 9_998));
        assert!(!stop.expired(revoked + 9_999));
        assert!(stop.expired(revoked + 10_000));

        // 最初の再入場までに後処理だけで期限に達した場合も待機を延長しない。
        let mut delayed = PendingQuarantine::new(StopReason::Expired, revoked, 2).unwrap();
        assert!(delayed.expired(revoked + 10_000));
    }

    #[test]
    fn normal_return_waits_for_all_owners_without_restarting_the_clock() {
        let mut owners = [Assignment::new(5, 0x18).unwrap(), Assignment::new(6, 0x28).unwrap()];
        owners[0].phase = Phase::Active;
        owners[1].phase = Phase::Retired;
        assert!(PendingQuarantine::after_return(&owners, 10, 2).unwrap().is_none());
        assert!(owners[0].advance(Phase::Retired));

        let mut pending = PendingQuarantine::after_return(&owners, 100, 2).unwrap().unwrap();
        assert_eq!(pending.stop_reason, None);
        assert!(!pending.expired(10_098));
        assert!(acknowledge_next(&mut owners, 1, 1, SEQUENCE));
        assert!(PendingQuarantine::after_return(&owners, 10_098, 2).is_err());
        assert!(!pending.expired(10_099));
        assert!(pending.expired(10_100));
    }

    #[test]
    fn late_dma_fault_cancels_success_but_preserves_the_first_stop_reason() {
        let mut owner = Assignment::new(5, 0x18).unwrap();
        owner.phase = Phase::Retired;
        let returned = || PendingQuarantine::after_return(&[owner], 30, 1).unwrap().unwrap();
        assert_eq!(returned().confirmed_reason(false), None);
        assert_eq!(returned().confirmed_reason(true), Some(StopReason::IommuFault));

        let mut stop = PendingQuarantine::new(StopReason::Expired, 30, 1).unwrap();
        assert_eq!(stop.confirmed_reason(true), Some(StopReason::Expired));
        assert!(stop.additional_reasons().eq([StopReason::IommuFault]));
        assert_eq!(stop.confirmed_reason(false), Some(StopReason::Expired));
    }

    #[test]
    fn overlapping_stops_retain_one_receipt_and_the_original_deadline() {
        let mut owner = Assignment::new(5, 0x18).unwrap();
        owner.phase = Phase::Retired;
        let receipt = (owner.group(), 1, SEQUENCE);
        let mut wait = PendingQuarantine::new(StopReason::DriverCrashed, 100, 2).unwrap();
        assert!(wait.review(&[owner], receipt, false));

        assert!(wait.record(StopReason::Expired));
        assert!(wait.record(StopReason::DataDeviceChanged));
        assert!(wait.record(StopReason::IommuFault));
        assert!(!wait.record(StopReason::Expired));
        assert!(!wait.record(StopReason::DriverCrashed));
        assert!(!wait.record(StopReason::IommuFault));
        assert!(wait.additional_reasons().eq([
            StopReason::Expired, StopReason::IommuFault, StopReason::DataDeviceChanged,
        ]));
        assert!(!wait.review(&[owner], receipt, false));
        assert!(wait.consume_review(receipt));
        assert!(!wait.consume_review(receipt));
        assert!(!wait.expired(10_099));
        assert!(wait.expired(10_100));
        assert_eq!(wait.confirmed_reason(true), Some(StopReason::DriverCrashed));
    }

    #[test]
    fn normal_return_needs_a_clock_and_a_retired_owner() {
        let mut owner = Assignment::new(5, 0x18).unwrap();
        assert!(PendingQuarantine::after_return(&[], 1, 1).is_err());
        assert!(PendingQuarantine::after_return(&[owner], 1, 1).is_err());
        owner.phase = Phase::Retired;
        assert!(PendingQuarantine::after_return(&[owner], 1, 0).is_err());
        assert!(PendingQuarantine::after_return(&[owner], u64::MAX, 1).is_err());
        let mut pending = PendingQuarantine::after_return(&[owner], 30, 1).unwrap().unwrap();
        assert!(pending.expired(29));
        assert!(pending.expired(31));
        let stop = PendingQuarantine::new(StopReason::Expired, 30, 1).unwrap();
        assert_eq!(stop.stop_reason, Some(StopReason::Expired));
    }

    #[test]
    fn idle_tracks_data_without_postponing_a_window_review() {
        let lease = crate::effect::lease::Lease::new(43, 1, 2, 60_000).unwrap();
        assert_eq!(idle_wakeup(&[], None, None, 10, Some(80)), Some(80));
        assert_eq!(idle_wakeup(&[], None, None, 10, None), None);

        let mut owner = Assignment::new(5, 0x28).unwrap();
        owner.phase = Phase::Active;
        let wake = |at| idle_wakeup(&[owner], Some(&lease), None, 10, Some(at));
        assert_eq!(wake(10), Some(10));
        assert_eq!(wake(90), Some(90));
        assert_eq!(wake(12_000), Some(10_001));
    }

    #[test]
    fn idle_tracks_reservations_until_the_last_owner_retires() {
        let lease = crate::effect::lease::Lease::new(43, 1, 2, 60_000).unwrap();
        let deadline = Deadline::new(2, 2).unwrap();
        let mut owners = [
            Assignment::new(5, 0x18).unwrap(),
            Assignment::new(6, 0x28).unwrap(),
        ];
        owners[0].phase = Phase::Retired;
        for phase in [Phase::Reserved, Phase::Claimed, Phase::Active] {
            owners[1].phase = phase;
            assert_eq!(idle_wakeup(&owners, Some(&lease), None, 10, None), Some(10_001));
            assert_eq!(idle_wakeup(&owners, None, Some(deadline), 10, None), Some(20_002));
        }
        for phase in [Phase::Pending, Phase::Offered, Phase::Retired, Phase::Quarantined] {
            owners[1].phase = phase;
            assert_eq!(idle_wakeup(&owners, Some(&lease), None, 10, None), None);
            assert_eq!(idle_wakeup(&owners, None, Some(deadline), 10, None), None);
        }
    }

    #[test]
    fn lease_requires_a_clock_and_expires_across_counter_wrap() {
        assert!(Deadline::new(0, 0).is_none());
        assert!(Deadline::new(0, u64::MAX).is_none());
        let deadline = Deadline::new(u64::MAX - 999, 2).unwrap();
        assert_eq!(deadline.wake_at(u64::MAX - 500), u64::MAX);
        assert_eq!(deadline.wake_at(0), 19_000);
        assert_eq!(deadline.wake_at(19_001), 19_001);
        assert!(!deadline.expired(18_999));
        assert!(deadline.expired(19_000));
    }

    #[test]
    fn nvme_expiry_survives_rollback_and_stops_only_live_owners() {
        let mut owners = [Assignment::new(5, 0x18).unwrap(), Assignment::new(6, 0x28).unwrap()];
        owners[0].phase = Phase::Retired;
        let mut limit = Deadline::new(u64::MAX - 999, 2).unwrap();
        assert!(limit.observe(u64::MAX));
        assert!(limit.observe(0));
        assert!(limit.observe(18_999));
        assert!(!limit.observe(18_998));
        assert_eq!(limit.wake_at(18_999), 18_999);
        for phase in [Phase::Reserved, Phase::Claimed, Phase::Active] {
            owners[1].phase = phase;
            assert!(access_expired(&owners, None, Some(&mut limit), 18_999));
        }
        owners[1].phase = Phase::Retired;
        assert!(!access_expired(&owners, None, Some(&mut limit), 19_000));
    }

    #[test]
    fn expiry_during_entry_preparation_stops_the_pair_until_retirement() {
        let mut owners = [Assignment::new(5, 0x18).unwrap(), Assignment::new(6, 0x28).unwrap()];
        owners[0].phase = Phase::Active;
        owners[1].phase = Phase::Claimed;

        let mut window = super::super::lease::Lease::new(43, 1, 1, 20_000).unwrap();
        assert_eq!(window.begin(5_001), Some((1, 5_000)));
        assert!(!access_expired(&owners, Some(&mut window), None, 10_000));
        assert!(access_expired(&owners, Some(&mut window), None, 10_001));
        assert!(!window.decide(10_001, 43, 1, true));

        let mut nvme = Deadline::new(1, 1).unwrap();
        assert!(!access_expired(&owners, None, Some(&mut nvme), 10_000));
        assert!(access_expired(&owners, None, Some(&mut nvme), 10_001));

        owners[0].phase = Phase::Retired;
        assert!(access_expired(&owners, Some(&mut window), None, 10_000));
        assert!(access_expired(&owners, None, Some(&mut nvme), 10_000));
        owners[1].phase = Phase::Retired;
        assert!(!access_expired(&owners, Some(&mut window), None, 10_002));
        assert!(!access_expired(&owners, None, Some(&mut nvme), 10_002));
    }

    #[test]
    fn dma_requires_a_current_deadline_after_interrupt_setup() {
        let mut nvme = Deadline::new(1, 1).unwrap();
        let mut window = super::super::lease::Lease::new(43, 1, 1, 500).unwrap();
        assert!(!may_start_dma(None, None, 1));
        assert!(!may_start_dma(Some(&mut window), Some(&mut nvme), 1));
        assert!(may_start_dma(Some(&mut window), None, 500));
        assert!(!may_start_dma(Some(&mut window), None, 501));
        assert!(may_start_dma(None, Some(&mut nvme), 10_000));
        assert!(!may_start_dma(None, Some(&mut nvme), 10_001));
        assert!(!may_start_dma(None, Some(&mut nvme), 10_000));
    }

    #[test]
    fn reserve_and_confirm_a_complete_set_of_distinct_owners() {
        let first = PciFunction {
            requester: 0x18,
            vendor: 0x1b36,
            device: 0x10,
            class: 1,
            subclass: 8,
            ..PciFunction::default()
        };
        let second = PciFunction { requester: 0x28, ..first };
        let mut frames = [0; MAX_OFFER_BYTES];
        let mut owners = [
            Assignment::new(5, 0x18).unwrap(),
            Assignment::new(6, 0x28).unwrap(),
        ];
        let mut duplicate = [owners[0], Assignment::new(6, 0x18).unwrap()];
        assert!(offer_all(&mut duplicate, &[first, second], &mut frames).is_none());
        assert!(offer_all(&mut owners, &[first], &mut frames).is_none());
        assert!(owners.iter().all(|owner| owner.phase() == Phase::Pending));

        let offer = offer_all(&mut owners, &[second, first], &mut frames).unwrap();
        assert_eq!(offer.len(), 2 * OFFER_BYTES);
        assert_eq!((offer[2], offer[12]), (1, 5));
        assert_eq!((offer[OFFER_BYTES + 2], offer[OFFER_BYTES + 12]), (0, 6));
        for owner in &mut owners {
            assert!(owner.advance(Phase::Reserved));
        }
        assert!(!owners[0].permits(6, 0x18));
        assert!(!owners[1].permits(6, 0x18));
        assert!(owners[1].permits(6, 0x28));

        assert!(owners[1].advance(Phase::Retired));
        assert!(!acknowledge_next(&mut owners, 3, 1, 1));
        assert!(owners[0].advance(Phase::Retired));
        assert!(!acknowledge_next(&mut owners, 3, 1, 1));
        assert!(acknowledge_next(&mut owners, 1, 1, 1));
        assert!(!acknowledge_next(&mut owners, 1, 1, 1));
        assert!(acknowledge_next(&mut owners, 3, 1, 1));
        assert!(!acknowledge_next(&mut owners, 3, 1, 1));
    }

    #[test]
    fn relocated_controller_keeps_its_identity_until_quarantine() {
        for invalid in [0, 8, 0x10, 0x19, 0xf8, 0x118, u16::MAX] {
            assert!(Assignment::new(DRIVER, invalid).is_none());
        }

        let mut state = Assignment::new(DRIVER, 0x28).unwrap();
        let disk = PciFunction {
            requester: 0x28,
            vendor: 0x1b36,
            device: 0x10,
            class: 1,
            subclass: 8,
            ..PciFunction::default()
        };
        let other = PciFunction { requester: REQUESTER, ..disk };
        assert!(state.offer(&[other], ISOLATED_DMA_BYTES).is_none());
        assert!(state.offer(&[disk, disk], ISOLATED_DMA_BYTES).is_none());
        let frame = state.offer(&[other, disk], ISOLATED_DMA_BYTES).unwrap();
        assert_eq!(&frame[2..6], &[1, 1, 0x28, 0]);
        assert!(state.advance(Phase::Reserved));
        assert!(!state.permits(DRIVER, REQUESTER));
        assert!(state.permits(DRIVER, 0x28));
        assert!(state.advance(Phase::Retired));
        assert!(!state.acknowledge(1, 1, SEQUENCE));
        assert!(state.acknowledge(3, 1, SEQUENCE));
    }

    #[test]
    fn only_the_reserved_owner_can_use_the_endpoint_until_retirement() {
        let mut state = Assignment::new(DRIVER, REQUESTER).unwrap();
        assert!(!state.advance(Phase::Reserved));
        let mut disk = PciFunction {
            requester: REQUESTER,
            class: 1,
            subclass: 8,
            ..PciFunction::default()
        };
        assert!(state.offer(&[disk], ISOLATED_DMA_BYTES).is_none());
        disk.vendor = 0x1b36;
        disk.device = 0x10;
        assert!(state.offer(&[disk], ISOLATED_DMA_BYTES - 4096).is_none());
        let frame = state.offer(&[disk], ISOLATED_DMA_BYTES).unwrap();
        assert_eq!(&frame[24..32], &ISOLATED_DMA_BYTES.to_le_bytes());
        assert_eq!(&frame[32..40], &8192_u64.to_le_bytes());
        assert_eq!(&frame[40..], &[0, 2, 3, 1, 0, 0, 0, 0]);
        assert_eq!(&frame[..12], &[3, 2, 0, 1, 24, 0, 0x36, 0x1b, 16, 0, 0x10, 0x27]);
        assert!(!state.permits(DRIVER, REQUESTER));
        assert!(state.advance(Phase::Reserved));
        assert!(!state.permits(2, REQUESTER));
        assert!(!state.permits(DRIVER, 0x10));
        assert!(!state.advance(Phase::Active));
        assert!(state.advance(Phase::Claimed));
        assert!(state.advance(Phase::Active));
        assert!(state.permits(DRIVER, REQUESTER));
        assert!(!state.acknowledge(1, 1, 1));
        assert!(state.advance(Phase::Retired));
        assert!(!state.acknowledge(2, 1, 1));
        assert!(!state.acknowledge(1, 2, 1));
        assert!(!state.acknowledge(1, 1, 2));
        assert!(state.acknowledge(1, 1, 1));
        assert!(!state.acknowledge(1, 1, 1));
        assert!(!state.permits(DRIVER, REQUESTER));
        assert!(state.offer(&[disk], ISOLATED_DMA_BYTES).is_none());
    }
}
