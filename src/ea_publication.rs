//! Platform adapter for the diagnostic memory contract.
use core::num::NonZeroU64;

use mboot::domain::DomainId;
use mboot::memory::{EffectGuestRange, MappingBacking};
use mboot::effect::{
    ControlBackend, ControlEndpoint, ControlRequest, ControlScope, DomainGeneration,
    EndpointIdentity, FrozenCandidate, Handoff, MappingProfile, MappingStop, PermitState, Plan, PlanKey,
    Reference, ResourceRef, ScopeBinding, ScopePhase, SealedMapping, StopPhase, TimedBoundary, ValidatedPlan,
};
use sha2::{Digest, Sha256};

pub const IPM_DOMAIN: u32 = 4;
pub const RELEASE_MAPPING: u64 = 0x4541_0141;
pub const CLEAR_MAPPING: u64 = 0x4541_0142;
pub const ALLOCATE_WINDOW: u64 = 0x4541_0144;
pub const TRANSFER_READY: u64 = 0x4541_0143;
pub const CONTROL: u64 = 0x4541_0102;
pub const SEAL: u64 = 0x4541_0103;
pub const STATUS_EXCHANGE: u64 = 0x4541_0105;
pub const READ_VIEW: u64 = 0x4541_0107;
pub const READ_VIEW_PLAN: u64 = 0x4541_012a;
pub const LOGICAL_STOP: u64 = 0x4541_012b;
pub const CHECK_LOGICAL_RESUME: u64 = 0x4541_012c;
pub const SEAL_LOGICAL_RESUME: u64 = 0x4541_012d;
pub const LOGICAL_STATUS: u64 = 0x4541_012e;
pub const VERIFY_LOGICAL_RESUME: u64 = 0x4541_012f;
pub const LOGICAL_PUBLISH: u64 = 0x4541_0130;
pub const MEASURE: u64 = 0x4541_0108;
pub const DEVICE_INVENTORY: u64 = 0x4541_010b;
pub const DEVICE_QUARANTINED: u64 = 0x4541_010c;
pub const CHECK_REVOCATION: u64 = 0x4541_0131;
pub const VERIFY_CODE_RULE: u64 = 0x4541_010f;
pub const READ_CODE_IMAGE: u64 = 0x4541_0110;
pub const BOOT_CODE_DECIDE: u64 = 0x4541_011c;
pub const RECOVERY_SEAL: u64 = 0x4541_0117;
pub const RECOVERY_CHECK: u64 = 0x4541_0116;
pub const PAGE: u64 = 0x31000;
pub const MAPPING_PAGE: u64 = 0x32000;
pub const MAPPING_WINDOW: u64 = 3 * 4096;
pub const MAPPING_DOMAIN: u32 = 1;
pub const FRAME_LIMIT: usize = 256;
pub const SEAL_LIMIT: usize = 3 * FRAME_LIMIT;
pub const STATUS_PREFIX: usize = 16;

const fn reference(id: u64) -> Reference {
    Reference {
        id: NonZeroU64::new(id).unwrap(),
        generation: NonZeroU64::MIN,
    }
}

fn mapping_key(epoch: NonZeroU64) -> PlanKey {
    PlanKey {
        operation: Reference { generation: epoch, ..reference(7) },
        step: 1,
    }
}

struct Registration {
    candidate: FrozenCandidate,
    mapping: SealedMapping<SEAL_LIMIT>,
    previous: Option<FrozenCandidate>,
    count: usize,
}

pub enum Invalidation {
    Synchronous,
    OnEntry(Option<u32>),
}

pub struct Publication {
    endpoint: ControlEndpoint,
    binding: ScopeBinding,
    scope: ControlScope<3, 96>,
    retired: Option<ControlScope<3, 96>>,
    recovery: bool,
    mapping_limit: usize,
    sealed: Option<Registration>,
    backing: Option<MappingBacking>,
    backing_lost: bool,
    transfer: bool,
    allocate: bool,
    cleared: bool,
    #[cfg(feature = "ea-recovery-backing-test")]
    pub(crate) recovery_observed: bool,
    inspected_boot_state: bool,
    logical: mboot::effect::LogicalSlot,
    logical_endpoint: ControlEndpoint,
}

fn logical_channel(boot: NonZeroU64) -> NonZeroU64 {
    boot.checked_add(1).unwrap_or(NonZeroU64::MIN)
}

impl Publication {
    pub(crate) fn boot_epoch(entropy: &[u8; 32]) -> NonZeroU64 {
        let digest = Sha256::new()
            .chain_update(b"EA boot epoch")
            .chain_update(entropy)
            .finalize();
        let epoch = u64::from_le_bytes(digest[..8].try_into().unwrap());
        NonZeroU64::new(epoch).expect("invalid EA boot epoch")
    }

    pub fn new(entropy: &[u8; 32], recovery: bool, mapping_limit: usize, transfer: bool, allocate: bool) -> Self {
        let boot_epoch = Self::boot_epoch(entropy);
        #[cfg(feature = "ea-boot-replay-test")]
        let boot_epoch = {
            crate::serial::print(format_args!("[mBoot] EA current epoch {}\n", boot_epoch));
            match option_env!("MBOOT_TEST_PRIOR_EPOCH") {
                Some(value) => {
                    let old = value.parse::<NonZeroU64>().expect("invalid test epoch");
                    assert_ne!(old, boot_epoch);
                    crate::serial::print(format_args!("[mBoot] EA prior epoch {}\n", old));
                    old
                }
                None => boot_epoch,
            }
        };

        // CONTROL は呼出し番号。認証済み要求と読取り枠は起動ごとの通信路に束縛する。
        let endpoint = EndpointIdentity {
            ipm: DomainGeneration {
                domain: DomainId::new(IPM_DOMAIN),
                generation: NonZeroU64::MIN,
            },
            channel: boot_epoch,
        };
        let binding = ScopeBinding {
            boot_epoch,
            endpoint,
            target: reference(2),
            control: reference(9),
            stop_reservation: reference(9),
            issue_epoch: NonZeroU64::MIN,
        };
        #[cfg(feature = "ea-last-revision-test")]
        let initial = NonZeroU64::new(u64::MAX - 1).unwrap();
        #[cfg(not(feature = "ea-last-revision-test"))]
        let initial = NonZeroU64::MIN;
        let scope = ControlScope::new(binding, initial);
        // 状態照会の通番と直前の公開記録をメモリ契約から分離する。
        let logical = EndpointIdentity {
            channel: logical_channel(boot_epoch),
            ..endpoint
        };
        Self {
            endpoint: ControlEndpoint::new(endpoint.ipm, endpoint.channel),
            binding,
            scope,
            retired: None,
            recovery,
            mapping_limit,
            sealed: None,
            backing: None,
            backing_lost: false,
            transfer,
            allocate,
            cleared: false,
            #[cfg(feature = "ea-recovery-backing-test")]
            recovery_observed: false,
            inspected_boot_state: false,
            logical: mboot::effect::LogicalSlot::new(boot_epoch, logical),
            logical_endpoint: ControlEndpoint::new(logical.ipm, logical.channel),
        }
    }

    pub fn logical_control(&mut self, owner: DomainGeneration, operation: u64, frame: &mut [u8], size: usize)
        -> Option<usize>
    {
        if !self.inspected_boot_state {
            return None;
        }
        let channel = logical_channel(self.binding.boot_epoch);
        let request = self.logical_endpoint.receive(owner, channel, frame.get(..size)?).ok()?;
        let epoch = (self.scope.phase() != ScopePhase::Blocked).then_some(self.binding.issue_epoch);
        let reply = match (operation, request.request()) {
            (LOGICAL_STATUS, _) => self.logical.status(request, epoch).ok()?,
            (LOGICAL_PUBLISH, ControlRequest::Close { .. }) => self.logical.close_reply(request),
            // 時刻の保証がない環境では期限付きの公開を拒否する。
            (LOGICAL_PUBLISH, ControlRequest::Publish(_)) if self.scope.phase() == ScopePhase::Ready => {
                self.logical.publish_from_ipm(request, epoch?, crate::ea_clock::boundary)
            }
            (LOGICAL_PUBLISH, ControlRequest::Publish(_)) => self.logical.status(request, None).ok()?,
            _ => return None,
        };
        let bytes = reply.as_bytes();
        frame.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(bytes.len())
    }

    pub fn record_logical_stop(&mut self, owner: DomainGeneration, bytes: &[u8]) -> Option<[u8; 32]> {
        if owner != self.binding.endpoint.ipm || !self.inspected_boot_state {
            return None;
        }
        self.logical.record(bytes).ok()
    }

    pub fn check_logical_resume(&self, owner: DomainGeneration, bytes: &[u8]) -> bool {
        owner == self.binding.endpoint.ipm && self.inspected_boot_state
            && self.scope.phase() != ScopePhase::Blocked
            && self.logical.check(self.binding.issue_epoch, bytes)
    }

    pub fn logical_descriptor(&mut self, owner: DomainGeneration, operation: u64, projection: &[u8], state: &[u8])
        -> Option<FrozenCandidate>
    {
        if owner != self.binding.endpoint.ipm || !self.inspected_boot_state {
            return None;
        }
        if self.scope.phase() == ScopePhase::Blocked {
            return None;
        }
        match operation {
            SEAL_LOGICAL_RESUME => self.logical.seal(self.binding.issue_epoch, projection, state),
            VERIFY_LOGICAL_RESUME => self.logical.verify_published(self.binding.issue_epoch, projection, state),
            _ => None,
        }
    }

    pub fn backing(&self) -> Option<MappingBacking> {
        self.backing.filter(|_| !self.backing_lost)
    }

    pub fn active_window(&self) -> Option<(MappingBacking, impl Iterator<Item = EffectGuestRange> + Clone + '_)> {
        let backing = self.backing()?;
        if !self.gate_open() {
            return None;
        }
        let ranges = self.scope.live_mappings();
        ranges.clone().next()?;
        Some((backing, ranges))
    }

    pub fn successor_pending(&self) -> bool {
        self.sealed.as_ref().is_some_and(|row| row.candidate.reference.generation != self.binding.issue_epoch)
            && self.retired.is_none()
    }

    // 初回だけ両側の実体を固定する。訂正や観測不能を同一世代の再登録で消さない。
    pub fn check_backing(&mut self, current: Option<MappingBacking>, initial: bool) -> bool {
        if self.backing_lost {
            return false;
        }
        if initial && self.backing.is_none() && self.sealed.is_none() && self.gate_open() {
            self.backing = current;
        }
        if current.is_some() && self.backing == current {
            return true;
        }

        self.backing_lost = true;
        self.close();
        false
    }

    fn recovery_target(&self, owner: DomainGeneration, target: u64, generation: u64) -> bool {
        self.recovery && owner == self.binding.endpoint.ipm
            && target == self.binding.target.id.get()
            && generation == self.binding.target.generation.get()
    }

    // 再照会でも元の照会者と対象だけに実体不明を返す。停止証拠は再発行しない。
    pub fn recovery_backing_lost(&self, owner: DomainGeneration, target: u64, generation: u64) -> bool {
        self.backing_lost && self.backing.is_some() && self.stopped()
            && self.recovery_target(owner, target, generation)
    }

    fn recovery_stop(&mut self, owner: DomainGeneration, target: u64, generation: u64)
        -> Option<(ScopeBinding, MappingStop)>
    {
        if self.backing_lost || !self.recovery_target(owner, target, generation) {
            return None;
        }

        self.scope.mapping_stop(self.binding).ok()
    }

    pub fn recovery_evidence(&mut self, owner: DomainGeneration, target: u64, generation: u64)
        -> Option<(u64, [u8; 32])>
    {
        let (next, stop) = self.recovery_stop(owner, target, generation)?;
        Some((next.issue_epoch.get(), stop.digest()))
    }

    pub fn activate(&mut self, has_clients: bool) -> bool {
        self.inspected_boot_state && (!has_clients || self.scope.activate_initialized().is_ok())
    }

    pub fn seal(&mut self, owner: DomainGeneration, source: &[u8]) -> Option<&FrozenCandidate> {
        if owner.domain != DomainId::new(IPM_DOMAIN)
            || owner.generation != NonZeroU64::MIN
            || self.allocate || !self.gate_open()
            || self.retired.is_some()
            || self.sealed.as_ref().is_some_and(|old| old.count >= self.mapping_limit)
        {
            return None;
        }

        let current = self.scope.published();
        if let Some(old) = &self.sealed {
            let mut key = mapping_key(self.binding.issue_epoch);
            key.operation.id = key.operation.id.checked_add((old.count - 1) as u64)?;
            if current.candidate != Some(old.candidate)
                || self.scope.status(key) != Some(PermitState::HandedOff)
                || self.scope.live_mappings().count() != old.count
            {
                return None;
            }
        }
        let sealed = Self::registration(
            self.binding, current.generation, source, self.mapping_limit, self.sealed.as_ref(),
        )?;
        Some(&self.sealed.insert(sealed).candidate)
    }

    pub fn seal_successor(&mut self, owner: DomainGeneration, source: &[u8]) -> Option<&FrozenCandidate> {
        let target = self.binding.target;
        let (binding, stop) = self.recovery_stop(owner, target.id.get(), target.generation.get())?;
        if self.retired.is_some() || binding.issue_epoch.get() != 2 {
            return None;
        }

        let revision = self.scope.published().generation;
        let previous = self.scope.published().candidate?;
        let old = self.sealed.as_ref()?;
        if old.candidate != previous || (old.count >= self.mapping_limit && self.mapping_limit > 1) {
            return None;
        }
        let mapping = Self::profile(binding)
            .seal_retry(source, &old.mapping, stop).ok()?;
        let sealed = Self::describe(binding, revision, mapping, None);

        // この時点では候補だけを固定する。停止記録と閉鎖中の世代は公開まで維持する。
        #[cfg(feature = "ea-resume-close-test")]
        if !self.gate_open() && self.binding.issue_epoch != sealed.candidate.reference.generation {
            crate::serial::print(format_args!("[mBoot] EA recovery: SEALED_WHILE_CLOSED\n"));
        }
        Some(&self.sealed.insert(sealed).candidate)
    }

    fn registration(
        binding: ScopeBinding,
        revision: NonZeroU64,
        source: &[u8],
        limit: usize,
        previous: Option<&Registration>,
    ) -> Option<Registration> {
        let mapping = Self::profile(binding)
            .seal_next(source, limit, previous.map(|old| &old.mapping)).ok()?;
        Some(Self::describe(binding, revision, mapping, previous))
    }

    fn profile(binding: ScopeBinding) -> MappingProfile<'static> {
        // 親と子のどちらを遮断しても、同じ窓内の全行を停止する。
        const GATES: &[(Reference, u8)] = &[
            (reference(11), 0),
            (reference(12), 1),
            (reference(13), 2),
            (reference(14), 2),
            (reference(15), 3),
            (reference(16), 4),
            (reference(17), 5),
            (reference(18), 6),
        ];
        const AUTHORITIES: &[(Reference, NonZeroU64)] = &[
            (reference(8), NonZeroU64::MIN),
            (reference(10), NonZeroU64::new(2).unwrap()),
        ];

        MappingProfile {
            key: mapping_key(binding.issue_epoch),
            issue_epoch: binding.issue_epoch,
            principal: reference(u64::from(MAPPING_DOMAIN)),
            space: reference(3),
            region: binding.target,
            resource: ResourceRef {
                id: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            },
            resource_start: 0,
            offset: 0,
            length: MAPPING_WINDOW,
            gpa: MAPPING_PAGE,
            reservation: binding.stop_reservation,
            gates: GATES,
            authorities: AUTHORITIES,
        }
    }

    fn describe(
        binding: ScopeBinding,
        revision: NonZeroU64,
        mapping: SealedMapping<SEAL_LIMIT>,
        previous: Option<&Registration>,
    ) -> Registration {
        let count = previous.map_or(1, |old| old.count + 1);
        let id = 2 * count as u64 - 1;
        let (digest, projection_digest) = mapping.digests();
        let candidate = FrozenCandidate {
            expected_generation: revision,
            reference: Reference { generation: binding.issue_epoch, ..reference(id) },
            digest,
            projection: Reference { generation: binding.issue_epoch, ..reference(id + 1) },
            projection_digest,
        };
        Registration { candidate, mapping, count, previous: previous.map(|old| old.candidate) }
    }

    pub fn close(&mut self) {
        self.scope.block();
    }

    pub fn reserve_window(&mut self, backing: MappingBacking) {
        self.backing = Some(backing);
    }

    // 予約窓は割り当て専用。公開表への登録や共有を一度も許可しない。
    pub fn take_reserved_window(
        &mut self, owner: DomainGeneration, boot: u64, resource: u64, generation: u64,
        current: Option<MappingBacking>,
    ) -> Option<MappingBacking> {
        if !self.allocate || self.transfer || self.cleared || self.recovery || self.mapping_limit != 1
            || owner != self.binding.endpoint.ipm || boot != self.binding.boot_epoch.get()
            || (resource, generation) != (1, 1) || !self.gate_open() || self.sealed.is_some()
            || self.scope.live_mappings().next().is_some() || !self.check_backing(current, false)
        {
            return None;
        }
        self.cleared = true;
        current
    }

    pub fn transfer_ready(&self, owner: DomainGeneration, boot: u64) -> bool {
        self.transfer && !self.cleared && !self.recovery && self.mapping_limit == 1
            && self.binding.endpoint.ipm == owner && self.binding.boot_epoch.get() == boot
    }

    pub fn take_stopped_window(
        &mut self, owner: DomainGeneration, boot: u64, target: u64, generation: u64,
        current: Option<MappingBacking>,
    ) -> Option<MappingBacking> {
        if !self.transfer_ready(owner, boot) || !self.stopped()
            || target != self.binding.target.id.get() || generation != self.binding.target.generation.get()
            || self.sealed.is_none() || self.scope.live_mappings().next().is_some()
        {
            return None;
        }

        // 停止後も、両側の全ページが登録時の私有領域に戻った場合だけ一度使える。
        if !self.check_backing(current, false) {
            return None;
        }
        self.cleared = true;
        current
    }

    // IPM は発行順の位置のみ指定する。実ページと解除範囲は発行時の記録から取得する。
    pub fn release_mapping(
        &mut self,
        owner: DomainGeneration,
        index: u64,
        boot: u64,
        epoch: u64,
        confirm: impl FnOnce(MappingBacking, EffectGuestRange) -> bool,
    ) -> Option<()> {
        if owner != self.binding.endpoint.ipm || boot != self.binding.boot_epoch.get()
            || epoch != self.binding.issue_epoch.get() || self.backing_lost || self.retired.is_some()
            || self.mapping_limit < 2 || index >= self.mapping_limit as u64
            || index >= self.sealed.as_ref()?.count as u64
        {
            return None;
        }
        let backing = self.backing?;
        let mut key = mapping_key(self.binding.issue_epoch);
        key.operation.id = key.operation.id.checked_add(index)?;
        let range = self.scope.live_mapping(key)?;
        self.scope.release_mapping(self.binding, key, range, |range| confirm(backing, range)).ok()
    }

    pub fn revoke_mappings(
        &mut self,
        invalidation: &Invalidation,
        mut restore: impl FnMut(MappingBacking, EffectGuestRange),
    ) -> bool {
        if self.scope.stop_phase() != Some(StopPhase::Blocked) || self.scope.flush_pending() {
            return false;
        }
        // 全件を個別解除した後の親停止では、復元済みのページを再び外さない。
        if self.scope.live_mappings().next().is_none() {
            self.scope.record_stopped(self.binding.target, self.binding.issue_epoch)
                .expect("mapping stop without residual pages");
            return false;
        }
        // 再発行が禁止されていても、旧割当の解除には発行時の実体を使う。
        let backing = self.backing;
        let mut revoke = |range| restore(backing.expect("missing issued mapping backing"), range);
        if let Invalidation::OnEntry(cpu) = invalidation {
            return self.scope.defer_mapping_flush(self.binding.target, self.binding.issue_epoch, *cpu, revoke)
                .expect("mapping restoration before gate closure") != 0;
        }

        let count = self.scope
            .revoke_residual_mappings(self.binding.target, self.binding.issue_epoch, |_, range| {
                // 実ページ復元や変換無効化に失敗した場合、ホストはここへ戻らない。
                revoke(range);
                true
            })
            .expect("mapping revoked before gate closure");
        count != 0
    }

    pub fn flush_ticket(&self, cpu: Option<u32>) -> Option<mboot::effect::FlushTicket> {
        self.scope.flush_ticket(cpu)
    }

    pub fn complete_flush(
        &mut self,
        cpu: Option<u32>,
        ticket: mboot::effect::FlushTicket,
        mut confirm: impl FnMut(MappingBacking, EffectGuestRange) -> bool,
    ) -> bool {
        let backing = self.backing;
        let verified = |range| backing.is_some_and(|original| confirm(original, range));

        // 試験時も復元を読み戻す。確認結果だけを失い、停止証拠を発行できない場合を再現する。
        #[cfg(feature = "ea-stop-proof-loss-test")]
        let mut check = verified;
        #[cfg(feature = "ea-stop-proof-loss-test")]
        let verified = |range| {
            if check(range) {
                crate::serial::print(format_args!("[mBoot] EA mapping confirmation lost\n"));
            }
            false
        };

        self.scope.complete_mapping_flush(cpu, ticket, verified).is_ok() && self.stopped()
    }

    pub fn stopped(&self) -> bool {
        self.scope.stop_phase() == Some(StopPhase::Stopped)
    }

    pub fn gate_open(&self) -> bool {
        self.scope.phase() == ScopePhase::Ready
    }

    pub fn control(
        &mut self,
        owner: DomainGeneration,
        frame: &mut [u8; FRAME_LIMIT],
        size: usize,
        map: Option<impl FnMut(EffectGuestRange) -> Handoff>,
    ) -> Option<usize> {
        let channel = self.binding.endpoint.channel;
        let request = self
            .endpoint
            .receive(owner, channel, frame.get(..size)?)
            .ok()?;
        if map.is_none()
            && !matches!(
                request.request(),
                ControlRequest::StateStatus | ControlRequest::Status { .. }
            )
        {
            return None;
        }

        if self.scope.phase() == ScopePhase::Preparing {
            if !matches!(request.request(), ControlRequest::StateStatus) {
                return None;
            }
            self.inspected_boot_state = true;
        }
        #[cfg(feature = "ea-register-failure-test")]
        if self.retired.is_none() && matches!(request.request(), ControlRequest::Register(_))
            && (self.mapping_limit == 1 || self.sealed.as_ref().is_some_and(|row| row.count == 2))
        {
            return None;
        }

        #[cfg(feature = "ea-execute-loss-test")]
        let lose_status = match request.request() {
            ControlRequest::Status { reference, step: Some(step) } => {
                let key = PlanKey { operation: *reference, step: *step };
                let selected = self.mapping_limit == 1 || self.retired.is_some() || key.operation.id.get() == 8;
                selected && self.scope.status(key) == Some(PermitState::HandedOff)
            }
            _ => false,
        };

        let mut backend = MappingBackend {
            sealed: self.sealed.as_ref(),
            map,
        };
        #[cfg(feature = "ea-boot-replay-test")]
        let closing = matches!(request.request(), ControlRequest::Close { .. });
        #[cfg(feature = "ea-prepare-close-test")]
        let prepared_key = match request.request() {
            ControlRequest::Execute(execute) => Some(execute.key),
            _ => None,
        };
        // 旧世代への拒否応答は喪失させず、IPM が拒否理由を検査できるようにする。
        #[cfg(feature = "ea-execute-recovery-test")]
        let replay = self.retired.as_ref().filter(|old| {
            let generation = match request.request() {
                ControlRequest::Register(plan) => plan.key.operation.generation,
                ControlRequest::Execute(execute) => execute.key.operation.generation,
                ControlRequest::Close { control, .. } => control.generation,
                _ => return false,
            };
            generation == old.current_binding().issue_epoch
        }).map(|old| old.cutoff_sequence().expect("旧世代の停止境界がない"));

        #[cfg(feature = "ea-reply-loss-test")]
        let probe = match request.request() {
            #[cfg(feature = "ea-execute-recovery-test")]
            _ if replay.is_some() => None,
            ControlRequest::Publish(_) => Some(("PUBLISH", true)),
            ControlRequest::Register(_) => Some(("PLAN_REGISTER", true)),
            ControlRequest::Execute(_) => Some(("EXECUTE", true)),
            ControlRequest::StateStatus => Some(("STATE_STATUS", false)),
            ControlRequest::Status { step: Some(_), .. } => Some(("STATUS", false)),
            _ => None,
        };

        // 最後の版を停止が先に使う場合も、通常の公開処理で候補を検査する。
        #[cfg(all(feature = "ea-last-revision-test", not(feature = "ea-publish-close-test")))]
        if matches!(request.request(), ControlRequest::Publish(_)) {
            self.scope.block();
        }
        #[cfg(feature = "ea-publish-close-test")]
        let close_after_publish = matches!(request.request(), ControlRequest::Publish(_));
        let successor = self.sealed.as_ref().filter(|sealed| {
            sealed.candidate.reference.generation != self.binding.issue_epoch
                && matches!(request.request(), ControlRequest::Publish(_))
        });
        #[cfg(feature = "ea-resume-close-test")]
        let closing_successor = successor.is_some();

        let reply = if let Some(sealed) = successor {
            if self.backing_lost {
                return None;
            }
            let reply = self.scope.publish_mapping_retry(request, sealed.candidate, &sealed.mapping, &mut self.retired);
            self.binding = self.scope.current_binding();
            reply
        } else {
            self.scope.dispatch(request, &mut backend)
        };

        #[cfg(feature = "ea-publish-close-test")]
        if close_after_publish {
            self.scope.block();
        }

        #[cfg(feature = "ea-resume-close-test")]
        if closing_successor && self.retired.is_some() {
            self.scope.block();
            crate::serial::print(format_args!("[mBoot] EA recovery: SUCCESSOR_CLOSED\n"));
        }

        // 発行済みの行が一つでもあれば、全範囲の復元を待つ。
        if self.scope.phase() == ScopePhase::Blocked && self.scope.cutoff_sequence().is_none() {
            self.scope
                .record_stopped(self.binding.target, self.binding.issue_epoch)
                .expect("cancelled plan has a live mapping");
        }
        // 遮断を受理した時点の境界と、先頭の共有が停止待ちかどうかを記録する。
        #[cfg(feature = "ea-boot-replay-test")]
        if closing {
            let first = mapping_key(self.binding.issue_epoch);
            crate::serial::print(format_args!(
                "[mBoot] EA cutoff: {} {} {} {} {}\n",
                self.scope.stop_causes(),
                self.scope.cutoff_sequence().map_or(0, NonZeroU64::get),
                self.scope.published().generation,
                self.scope.residual_mapping(first).is_some(),
                self.stopped(),
            ));
        }

        #[cfg(feature = "ea-execute-recovery-test")]
        if let Some(cutoff) = replay {
            let old = self.retired.as_ref().unwrap();
            let mut key = mapping_key(old.current_binding().issue_epoch);
            assert_eq!(old.cutoff_sequence(), Some(cutoff));
            for _ in 0..self.mapping_limit.min(2) {
                assert_eq!(old.status(key), Some(PermitState::HandedOff));
                assert!(old.residual_mapping(key).is_none());
                key.operation.id = key.operation.id.checked_add(1).unwrap();
            }
            crate::serial::print(format_args!("[mBoot] EA recovery: retired handoff retained
"));
        }

        // Suppress delivery only after dispatch and all host-side effects.
        #[cfg(feature = "ea-reply-loss-test")]
        if let Some((kind, discard)) = probe {
            crate::serial::print(format_args!("[mBoot] EA recovery: {}\n", kind));
            #[cfg(feature = "ea-prepare-close-test")]
            if let Some(key) = prepared_key.filter(|_| self.scope.phase() == ScopePhase::Blocked) {
                let first = mapping_key(self.binding.issue_epoch);
                let prior = cfg!(feature = "ea-prepare-second-test");
                assert_eq!(self.scope.status(key), Some(PermitState::Cancelled));
                assert!(self.scope.residual_mapping(key).is_none());
                assert_eq!(self.scope.cutoff_sequence().is_some(), prior);
                assert_eq!(self.scope.residual_mapping(first).is_some(), prior);
                crate::serial::print(format_args!("[mBoot] EA recovery: CANCELLED_BEFORE_HANDOFF\n"));
            }
            // 実行済みの照会応答だけを落とし、登録時の照会と停止経路は残す。
            #[cfg(feature = "ea-execute-loss-test")]
            if lose_status {
                // 初回の応答を失った後、停止済みの旧記録だけを再び照会可能にする。
                #[cfg(feature = "ea-execute-recovery-test")]
                if self.scope.stop_phase().is_some() || self.retired.is_some() {
                    let bytes = reply.as_bytes();
                    frame[..bytes.len()].copy_from_slice(bytes);
                    crate::serial::print(format_args!("[mBoot] EA recovery: HANDOFF_STATUS_RESTORED\n"));
                    return Some(bytes.len());
                }
                crate::serial::print(format_args!("[mBoot] EA recovery: LOST_HANDOFF_STATUS\n"));
                return Some(0);
            }
            if discard {
                return Some(0);
            }
        }

        let bytes = reply.as_bytes();
        frame[..bytes.len()].copy_from_slice(bytes);
        Some(bytes.len())
    }

    // 固定した版から指定した登録順の計画だけをコピーする。従来の照会は先頭を読む。
    pub fn read_view(
        &self,
        owner: DomainGeneration,
        id: u64,
        generation: u64,
        index: u64,
        out: &mut [u8; FRAME_LIMIT],
    ) -> Option<usize> {
        let endpoint = EndpointIdentity { ipm: owner, channel: self.binding.endpoint.channel };
        let slot = Reference {
            id: NonZeroU64::new(id)?,
            generation: NonZeroU64::new(generation)?,
        };
        let view = self.scope.view(endpoint, slot)?;
        let binding = view.binding();
        let state = view.published();
        if index >= self.mapping_limit as u64 {
            return None;
        }
        let mut key = mapping_key(binding.issue_epoch);
        key.operation.id = key.operation.id.checked_add(index)?;
        let plan = view.plan(key);
        let issue = plan.as_ref().and_then(|row| row.issue_sequence);

        // Fixed-width little-endian header. Zero denotes an absent reference
        // or issue sequence. The descriptor's digests follow the header.
        let fields = [
            binding.boot_epoch.get(),
            state.generation.get(),
            binding.issue_epoch.get(),
            state.candidate.map_or(0, |c| c.reference.id.get()),
            state.candidate.map_or(0, |c| c.reference.generation.get()),
            state.candidate.map_or(0, |c| c.projection.id.get()),
            state.candidate.map_or(0, |c| c.projection.generation.get()),
            issue.map_or(0, NonZeroU64::get),
        ];
        let mut end = 0;
        for value in fields {
            out[end..end + 8].copy_from_slice(&value.to_le_bytes());
            end += 8;
        }
        if let Some(candidate) = state.candidate {
            out[end..end + 32].copy_from_slice(&candidate.digest);
            out[end + 32..end + 64].copy_from_slice(&candidate.projection_digest);
        } else {
            out[end..end + 64].fill(0);
        }
        end += 64;
        out[end] = u8::from(view.phase() != ScopePhase::Ready);
        out[end + 1] = view.stop_phase().map_or(0xff, |phase| phase as u8);
        out[end + 2] = plan.as_ref().map_or(0xff, |row| row.state as u8);
        end += 3;
        if let Some(row) = plan {
            if row.encoded.len() > out.len() - end - 24 {
                return None;
            }
            out[end..end + row.encoded.len()].copy_from_slice(row.encoded);
            end += row.encoded.len();

            // Optional plan trailer: pinned cutoff, live GPA and byte count.
            let values = [
                view.cutoff_sequence().map_or(0, NonZeroU64::get),
                row.live_mapping.map_or(0, EffectGuestRange::start),
                row.live_mapping.map_or(0, EffectGuestRange::length),
            ];
            for value in values {
                out[end..end + 8].copy_from_slice(&value.to_le_bytes());
                end += 8;
            }
        }
        Some(end)
    }

    pub fn exchange_status(
        &mut self,
        owner: DomainGeneration,
        frame: &mut [u8; FRAME_LIMIT],
        size: usize,
    ) -> Option<usize> {
        self.control(owner, frame, size, None::<fn(EffectGuestRange) -> Handoff>)
    }
}

struct MappingBackend<'a, F> {
    sealed: Option<&'a Registration>,
    map: Option<F>,
}

impl<F: FnMut(EffectGuestRange) -> Handoff> ControlBackend for MappingBackend<'_, F> {
    fn validate_contract(
        &mut self,
        candidate: FrozenCandidate,
        plan: &Plan<'_>,
    ) -> Option<ValidatedPlan> {
        let sealed = self.sealed?;
        if candidate != sealed.candidate {
            return None;
        }
        sealed.mapping.validate(plan)
    }

    fn preserved_candidate(&self) -> Option<FrozenCandidate> {
        self.sealed?.previous
    }

    fn frozen_candidate(&mut self, reference: Reference) -> Option<FrozenCandidate> {
        let sealed = self.sealed?;
        (sealed.candidate.reference == reference).then_some(sealed.candidate)
    }

    fn handoff(&mut self, _: &[u8]) -> Handoff {
        Handoff::NotIssued
    }

    fn handoff_mapping(&mut self, _: &[u8], range: EffectGuestRange) -> Handoff {
        let result = self.map.as_mut().map_or(Handoff::NotIssued, |map| map(range));
        #[cfg(feature = "ea-boot-replay-test")]
        if matches!(result, Handoff::HandedOff) {
            crate::serial::print(format_args!("[mBoot] EA mapping issued\n"));
        }
        result
    }

    fn issue_timing(&mut self) -> Option<TimedBoundary> {
        crate::ea_clock::boundary()
    }

    fn publication_timing(&mut self) -> Option<TimedBoundary> {
        crate::ea_clock::boundary()
    }
}
