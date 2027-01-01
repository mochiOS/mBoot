//! System と専用 Linux VM の初回コード変更。各 VM に一つだけ、再利用しない予約を持つ。

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::num::NonZeroU64;
use uefi::Status;
use mboot::domain::DomainState;
use mboot::memory::{CodeStaging, PublishedCode};

use super::{
    Assignment, BootImages, BOOT_CODE_RULE, CODE_RULE_KEY, DomainRole, HYPERCALL_SUCCESS, NestedPageTable,
    Phase, PreparedDomain, RuntimeDomain, driver_stage_start, ea_control_page, halt_with_error, serial,
};
use mboot::{BackendKind, Error, VmExit, effect::verify_code_rule, image, memory::CodeTarget};

const OFFER: u64 = 0x4541_0111;
const FREEZE: u64 = 0x4541_0112;
const SUBMIT: u64 = 0x4541_0113;
const FETCH: u64 = 0x4541_0114;
const DECIDE: u64 = 0x4541_0115;

enum State {
    Initial,
    Offered,
    Frozen,
    Checking,
    Denied,
    Published(PublishedCode),
}

pub struct Change {
    stage: u64,
    page: u64,
    reservation: Reservation,
    state: State,
}

impl Change {
    pub fn stage(&self) -> u64 {
        self.stage
    }

    pub fn original<'a>(&self, images: &'a Arc<BootImages>, page: u64) -> Option<&'a [u8]> {
        let reservation = &self.reservation;
        if !Arc::ptr_eq(images, &reservation.images) {
            return None;
        }
        images.image.get(reservation.source.range(page)?)
    }
}

pub fn handles(call: u64) -> bool {
    (OFFER..=DECIDE).contains(&call)
}

pub fn review_rule(domains: &[RuntimeDomain]) -> Option<&'static [u8]> {
    let mut checking = domains.iter().filter_map(|domain| {
        domain.change.as_ref().filter(|change| matches!(change.state, State::Checking))
    });
    let file = checking.next()?.reservation.file;
    checking.next().is_none().then_some(file)
}

#[derive(Default)]
pub struct Turn {
    current: Option<usize>,
    parked: [bool; mboot::manifest::MAX_DOMAIN_COUNT],
}

pub struct Reservation {
    images: Arc<BootImages>,
    source: image::OriginalCodeSpan,
    pub pages: Vec<u64>,
    pub tables: Vec<u64>,
    targets: Vec<CodeTarget>,
    rules: Vec<&'static [u8]>,
    file: &'static [u8],
}

impl Reservation {
    pub fn file(&self) -> &'static [u8] {
        self.file
    }
}

const SET_MAGIC: &[u8; 16] = b"mBoot-CodeSet-1\0";

fn signed_rule(id: u32, backend: BackendKind) -> Result<Option<&'static [u8]>, Status> {
    if BOOT_CODE_RULE.is_empty() {
        return Ok(None);
    }
    let rule = match backend {
        BackendKind::AmdSvm => BOOT_CODE_RULE,
        BackendKind::IntelVmx if !super::BOOT_VMX_CODE_RULE.is_empty() => super::BOOT_VMX_CODE_RULE,
        BackendKind::IntelVmx => return Err(Status::SECURITY_VIOLATION),
    };
    if !rule.starts_with(SET_MAGIC) {
        return Ok(Some(rule));
    }

    let key = CODE_RULE_KEY.ok_or(Status::SECURITY_VIOLATION)?;
    let (header, mut rest) = rule.split_at_checked(20)
        .ok_or(Status::SECURITY_VIOLATION)?;
    let count = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    if !(2..=mboot::manifest::MAX_DOMAIN_COUNT).contains(&count) {
        return Err(Status::SECURITY_VIOLATION);
    }
    let mut seen = [0_u32; mboot::manifest::MAX_DOMAIN_COUNT];
    let mut selected = None;
    for slot in 0..count {
        let (entry, tail) = rest.split_at_checked(8).ok_or(Status::SECURITY_VIOLATION)?;
        let owner = u32::from_le_bytes(entry[..4].try_into().unwrap());
        let size = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as usize;
        let (file, tail) = tail.split_at_checked(size).ok_or(Status::SECURITY_VIOLATION)?;
        rest = tail;
        if owner == 0 || seen[..slot].contains(&owner) || size > CodeStaging::LIST_SIZE as usize {
            return Err(Status::SECURITY_VIOLATION);
        }
        seen[slot] = owner;
        let body = verify_code_rule(file, key).map_err(|_| Status::SECURITY_VIOLATION)?;
        let first = if body.starts_with(b"mBoot-CodeRule-1") {
            body
        } else {
            let (length, tail) = body.get(20..).and_then(|rest| rest.split_at_checked(4))
                .ok_or(Status::SECURITY_VIOLATION)?;
            let size = u32::from_le_bytes(length.try_into().unwrap()) as usize;
            tail.get(..size).ok_or(Status::SECURITY_VIOLATION)?
        };
        if first.len() < 92 || u32::from_le_bytes(first[88..92].try_into().unwrap()) != owner {
            return Err(Status::SECURITY_VIOLATION);
        }
        if owner == id {
            selected = Some(file);
        }
    }
    if !rest.is_empty() {
        return Err(Status::SECURITY_VIOLATION);
    }
    Ok(selected)
}

// 起動サービスの終了前に署名と全対象を確認し、必要な変換表だけを確保する。
pub fn reserve(id: u32, images: &Arc<BootImages>, backend: BackendKind, bytes: u64) -> Result<Option<Reservation>, Status> {
    let Some(file) = signed_rule(id, backend)? else {
        return Ok(None);
    };
    let key = CODE_RULE_KEY.ok_or(Status::SECURITY_VIOLATION)?;
    let body = verify_code_rule(file, key).map_err(|_| Status::SECURITY_VIOLATION)?;
    let extended = mboot::effect::extended_code_list(body);
    let capacity = if extended {
        CodeStaging::list_capacity(body.len(), body.starts_with(b"mBoot-CodeList-3"))
            .map_err(|_| Status::SECURITY_VIOLATION)?
    } else {
        CodeStaging::CAPACITY
    };
    let batch = extended || body.starts_with(b"mBoot-CodeList-1");
    let mut rest = body;
    let count = if batch {
        rest = &body[20..];
        let count = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
        if !(2..=capacity).contains(&count) {
            return Err(Status::SECURITY_VIOLATION);
        }
        count
    } else {
        1
    };

    let mut source: Option<image::OriginalCodeSpan> = None;
    let mut pages = super::reserve_vec(count)?;
    let mut rules = super::reserve_vec(if extended { count } else { 0 })?;
    for _ in 0..count {
        let rule = take_rule(&mut rest, batch).map_err(|_| Status::SECURITY_VIOLATION)?;
        if u32::from_le_bytes(rule[88..92].try_into().unwrap()) != id {
            return Ok(None);
        }
        let page = u64::from_le_bytes(rule[80..88].try_into().unwrap());
        if page >> 21 >= driver_stage_start(bytes) >> 21 || rule[16..48] != images.image_digest
            || pages.last().is_some_and(|last| page <= *last)
        {
            return Err(Status::SECURITY_VIOLATION);
        }
        // 同じ実行区間内では全プログラムヘッダーを読み直さない。
        match &source {
            None => {
                source = Some(image::OriginalCodeSpan::new(&images.image, page)
                    .map_err(|_| Status::SECURITY_VIOLATION)?);
            }
            Some(span) if span.range(page).is_none() => {
                image::original_code_page(&images.image, page).map_err(|_| Status::SECURITY_VIOLATION)?;
            }
            Some(_) => {}
        }
        if extended {
            rules.push(rule);
        }
        pages.push(page);
    }
    if !rest.is_empty() {
        return Err(Status::SECURITY_VIOLATION);
    }
    Ok(Some(Reservation {
        images: Arc::clone(images),
        source: source.ok_or(Status::SECURITY_VIOLATION)?,
        pages,
        tables: Vec::new(),
        targets: super::reserve_vec(count)?,
        rules,
        file,
    }))
}

fn take_rule<'a>(rest: &mut &'a [u8], batch: bool) -> Result<&'a [u8], Error> {
    let size = if batch {
        let (length, tail) = rest.split_at_checked(4).ok_or(Error::InvalidImage)?;
        *rest = tail;
        u32::from_le_bytes(length.try_into().unwrap()) as usize
    } else {
        rest.len()
    };
    let (rule, tail) = rest.split_at_checked(size).ok_or(Error::InvalidImage)?;
    if !(102..=4096).contains(&rule.len()) || !rule.starts_with(b"mBoot-CodeRule-1") {
        return Err(Error::InvalidImage);
    }
    *rest = tail;
    Ok(rule)
}

pub unsafe fn bind(
    prepared: &mut PreparedDomain, memory: &mut NestedPageTable, staging: Option<CodeStaging>,
    image_end: u64, module: u64,
) -> Result<(Option<CodeStaging>, Option<Change>), Error> {
    let (stage, staging) = match prepared.role {
        DomainRole::System if staging.is_none() => {
            // 初期ファイルシステム直前の整列済み32ページを通常 RAM から除く。
            let start = module.checked_sub(CodeStaging::SIZE).ok_or(Error::InvalidPage)?
                & !(CodeStaging::SIZE - 1);
            if start < image_end {
                return Err(Error::InvalidPage);
            }
            (start, unsafe { CodeStaging::install(memory, start, 0)? })
        }
        DomainRole::Driver => (driver_stage_start(memory.guest_memory_size()), staging.ok_or(Error::InvalidState)?),
        _ => return Err(Error::InvalidState),
    };

    let mut reservation = prepared.code_reservation.take().ok_or(Error::InvalidState)?;
    let targets = &mut reservation.targets;
    let mut tables = reservation.tables.iter();
    for (index, &page) in reservation.pages.iter().enumerate() {
        let target = if index > 0 && reservation.pages[index - 1] >> 21 == page >> 21 {
            unsafe { targets[index - 1].next_in_table(memory, page)? }
        } else {
            unsafe { CodeTarget::install(memory, page, tables.next().copied().unwrap_or(0))? }
        };
        targets.push(target);
    }
    let page = reservation.pages[0];
    let file = reservation.file;
    let rule = &file[..file.len() - 64];
    let length = 8 + rule.len();
    let address = memory.guest_host_address(stage + 4096, length as u64).ok_or(Error::InvalidPage)?;
    let output = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, length) };
    output[..8].copy_from_slice(&(rule.len() as u64).to_le_bytes());
    output[8..8 + rule.len()].copy_from_slice(rule);
    let change = Change { stage, page, reservation, state: State::Initial };
    Ok((Some(staging), Some(change)))
}

fn flush(runtime: &mut RuntimeDomain) {
    let root = runtime.domain.nested_pages().hardware_root();
    // この vCPU は退出済み。次回の VMRUN より前に NPT 変更を反映する。
    if let Err(error) = unsafe { runtime.virtualization.flush_nested(root) } {
        halt_with_error("driver code flush", error);
    }
}

fn fetch(driver: &RuntimeDomain, monitor: &RuntimeDomain, selector: u64, index: u64) -> Option<u64> {
    let address = ea_control_page(monitor, 4096)?;
    let change = driver.change.as_ref()?;
    if !matches!(change.state, State::Checking) {
        return None;
    }
    // IPM と申請元はともに停止中。書き込み停止後に一度 VMRUN が完了している。
    let out = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, 4096) };
    let index = usize::try_from(index).ok()?;
    let target = change.reservation.targets.get(index)?;
    match selector {
        0 | 4 => {
            let rule = if selector == 4 { *change.reservation.rules.get(index)? } else { &[] };
            let page = target.guest_page(driver.domain.nested_pages());
            let count = change.reservation.targets.len() as u32;
            let size = mboot::effect::write_code_member(
                out.try_into().ok()?, driver.domain.id().get(), page, count, rule,
            );
            Some(size as u64)
        }
        1 => {
            let address = unsafe { driver.staging.as_ref()?.candidate(index).ok()? };
            let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, 4096) };
            out.copy_from_slice(bytes);
            Some(4096)
        }
        2 if index == 0 && !change.reservation.rules.is_empty() => {
            let file = change.reservation.file;
            out[..20].copy_from_slice(&file[..20]);
            out[20..84].copy_from_slice(&file[file.len() - 64..]);
            Some(84)
        }
        3 => {
            let rule = change.reservation.rules.get(index)?;
            out[..rule.len()].copy_from_slice(rule);
            Some(rule.len() as u64)
        }
        2 if change.reservation.file.len() <= out.len() => {
            let file = change.reservation.file;
            out[..file.len()].copy_from_slice(file);
            Some(file.len() as u64)
        }
        _ => None,
    }
}

fn decide(driver: &mut RuntimeDomain, result: u64) -> Option<u64> {
    if result > 1 || !matches!(driver.change.as_ref()?.state, State::Checking) {
        return None;
    }
    let change = driver.change.as_mut()?;
    let count = change.reservation.targets.len();
    let page = change.page;
    if result == 0 {
        let stage = driver.staging.as_ref().unwrap_or_else(|| {
            halt_with_error("driver staging unavailable", Error::InvalidState)
        });
        if let Err(error) = unsafe {
            stage.verify_pending(driver.domain.nested_pages(), &change.reservation.targets)
        } {
            halt_with_error("driver original pages", error);
        }
        change.state = State::Denied;
        serial::print(format_args!(
            "[mBoot] IPM denied code change; {} original pages intact, first={:#x}\n",
            count, page
        ));
        return Some(super::HYPERCALL_INVALID_ARGUMENT);
    }
    let stage = driver.staging.take()?;
    // 一度限りの許可を消費し、旧ページも候補の別名も書き込み禁止のまま保持する。
    let published = unsafe { CodeTarget::publish_batch(&change.reservation.targets, stage) }
        .unwrap_or_else(|error| halt_with_error("driver code publication", error));
    change.state = State::Published(published);
    flush(driver);
    serial::print(format_args!(
        "[mBoot] IPM approved code page {:#x} for {:?} {} count={}\n",
        page, driver.domain.role(), driver.domain.id().get(), count
    ));
    Some(HYPERCALL_SUCCESS)
}

// 再開後の機器取得時に、実行側と候補側の両方の権限を再確認する。
pub fn before_claim(driver: &RuntimeDomain) -> bool {
    let Some(change) = &driver.change else {
        return true;
    };
    let targets = &change.reservation.targets;
    let checked = match &change.state {
        State::Published(published) => unsafe { published.verify(targets) },
        State::Denied => unsafe {
            driver.staging.as_ref().ok_or(Error::InvalidState)
                .and_then(|stage| stage.verify_pending(driver.domain.nested_pages(), targets))
        },
        _ => return false,
    };
    if let Err(error) = checked {
        halt_with_error("driver code before claim", error);
    }
    let event = if driver.domain.role() == DomainRole::System { "ready" } else { "claim" };
    serial::print(format_args!("[mBoot] code mappings verified before {} count={}\n", event, targets.len()));
    true
}

pub fn dispatch(
    domains: &mut [RuntimeDomain], runnable: &mut [bool], caller: usize,
    ipm: Option<usize>, assignments: &[Assignment], system_channel: bool,
    mediated: bool, turn: &mut Turn, epoch: NonZeroU64, exit: VmExit,
) -> Option<u64> {
    let ipm = ipm?;
    // 申請は VM ごとに一回。IPM の取得と判定を停止中の一件に限定する。
    if caller == ipm && exit.arg2 != epoch.get() {
        serial::print(format_args!("[mBoot] rejected code review epoch for call {:#x}\n", exit.hypercall_number));
        return None;
    }
    if !domains[ipm].ready || (caller != ipm && exit.arg2 != 0) {
        return None;
    }
    let driver = if caller == ipm { turn.current? } else { caller };
    let change = domains.get(driver)?.change.as_ref()?;
    if caller == ipm && !matches!(change.state, State::Checking) {
        return None;
    }
    let id = domains[driver].domain.id().get();
    let system = domains[driver].domain.role() == DomainRole::System;
    let eligible = match domains[driver].domain.role() {
        DomainRole::System => id == 1 && assignments.is_empty() && !domains[driver].ready,
        DomainRole::Driver if mediated => id == 5 && assignments.is_empty() && !domains[driver].ready,
        DomainRole::Driver => assignments.iter().any(|item| item.owner() == id && item.phase() == Phase::Reserved),
        _ => false,
    };
    if !eligible || domains[driver].restart_count != 0 {
        return None;
    }
    if caller == ipm {
        match exit.hypercall_number {
            FETCH => return fetch(&domains[driver], &domains[ipm], exit.arg0, exit.arg1),
            DECIDE if exit.arg1 == 0 => {
                let result = decide(&mut domains[driver], exit.arg0)?;
                // 仲介方式では起動コードが確定するまで I/O 要求を受け付けない。
                if mediated && (result != HYPERCALL_SUCCESS || !before_claim(&domains[driver])) {
                    halt_with_error("mediated Linux code admission", Error::InvalidState);
                }
                domains[driver].pending_result = result;
                runnable[driver] = domains[driver].domain.state() == DomainState::Running;
                runnable[ipm] = mediated || (system && system_channel);
                turn.current = None;
                for (index, parked) in turn.parked.iter_mut().take(domains.len()).enumerate() {
                    if !core::mem::take(parked)
                        || domains[index].domain.state() != DomainState::Running
                    {
                        continue;
                    }
                    let owner = domains[index].domain.id().get();
                    runnable[index] = assignments.iter().any(|entry| {
                        entry.owner() == owner
                            && matches!(entry.phase(), Phase::Reserved | Phase::Active)
                    });
                }
                return Some(0);
            }
            _ => return None,
        }
    }
    if runnable[ipm] || turn.current.is_some() {
        return None;
    }

    let runtime = &mut domains[driver];
    let change = runtime.change.as_mut()?;
    if exit.hypercall_number == OFFER && matches!(change.state, State::Initial)
        && exit.arg0 == 0 && exit.arg1 == 0
    {
        change.state = State::Offered;
        return Some(change.stage);
    }
    if exit.arg0 != change.stage || exit.arg1 != change.page {
        return None;
    }
    match exit.hypercall_number {
        FREEZE if matches!(change.state, State::Offered) => {
            // DMA は割り当て前から禁止。次の退出まで IPM に通知しない。
            unsafe { runtime.staging.as_mut()?.freeze().ok()? };
            change.state = State::Frozen;
            flush(runtime);
        }
        SUBMIT if matches!(change.state, State::Frozen) => {
            let stage = runtime.staging.as_ref()?;
            unsafe { stage.verify_pending(runtime.domain.nested_pages(), &change.reservation.targets).ok()? };
            change.state = State::Checking;
            runnable[driver] = false;
            domains[ipm].pending_result = SUBMIT;
            runnable[ipm] = true;
            turn.current = Some(driver);
            for (index, parked) in turn.parked.iter_mut().take(domains.len()).enumerate() {
                if index != driver && runnable[index]
                    && domains[index].domain.role() == DomainRole::Driver
                {
                    *parked = true;
                    runnable[index] = false;
                }
            }
        }
        _ => return None,
    }
    Some(HYPERCALL_SUCCESS)
}
