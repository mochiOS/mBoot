//! Linux VM の実行候補を、機器から書き込めない状態で IPM に提示する。

use alloc::vec::Vec;
use core::num::NonZeroU64;
use mboot::domain::DomainState;
use mboot::effect::{read_exec_list, ExecReview, ExecState};
use mboot::iommu::DmaRemapper;
use mboot::memory::{EffectGuestRange, LinuxExecMemory};
use mboot::pci::AssignmentTable;
use mboot::{Error, VmExit};
use sha2::{Digest, Sha256};

use super::{
    ea_control_page, halt_with_error, serial, DomainRole, ManifestImageFormat, RuntimeDomain,
    BOOT_LINUX_EXEC, CODE_RULE_KEY, HYPERCALL_INVALID_ARGUMENT, HYPERCALL_SUCCESS,
    HYPERCALL_UNSUPPORTED,
};

const INFO: u64 = 0x4541_015f;
const SUBMIT: u64 = 0x4541_0160;
const READ: u64 = 0x4541_0161;
const DECIDE: u64 = 0x4541_0162;
const ROW: usize = 40;
const BATCH: usize = 50;
const _: () = assert!(ExecReview::HEADER + BATCH * 80 <= 4096);
const SET_MAGIC: &[u8; 16] = b"mBoot-ExecSet-1\0";

pub fn signed_catalog(id: u32) -> Result<Option<&'static [u8]>, Error> {
    if BOOT_LINUX_EXEC.is_empty() {
        return Ok(None);
    }
    if !BOOT_LINUX_EXEC.starts_with(SET_MAGIC) {
        return Ok(Some(BOOT_LINUX_EXEC));
    }

    let (header, mut rest) = BOOT_LINUX_EXEC.split_at_checked(20).ok_or(Error::InvalidImage)?;
    let count = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    if !(2..=mboot::manifest::MAX_DOMAIN_COUNT).contains(&count) {
        return Err(Error::InvalidImage);
    }
    let mut seen = [0_u32; mboot::manifest::MAX_DOMAIN_COUNT];
    let mut selected = None;
    for slot in 0..count {
        let (entry, tail) = rest.split_at_checked(8).ok_or(Error::InvalidImage)?;
        let owner = u32::from_le_bytes(entry[..4].try_into().unwrap());
        let size = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as usize;
        let (file, tail) = tail.split_at_checked(size).ok_or(Error::InvalidImage)?;
        rest = tail;
        if owner == 0 || seen[..slot].contains(&owner)
            || !(196..=20636).contains(&size)
            || !(file.starts_with(b"mBoot-LinuxExec2") || file.starts_with(b"mBoot-LinuxExec3"))
        {
            return Err(Error::InvalidImage);
        }
        seen[slot] = owner;
        if owner == id {
            selected = Some(file);
        }
    }
    if !rest.is_empty() {
        return Err(Error::InvalidImage);
    }
    Ok(selected)
}

pub fn catalog_count() -> Option<usize> {
    BOOT_LINUX_EXEC.starts_with(SET_MAGIC).then(|| {
        u32::from_le_bytes(BOOT_LINUX_EXEC[16..20].try_into().unwrap()) as usize
    })
}

pub fn program_call(number: u64) -> bool {
    matches!(number, INFO | SUBMIT)
}

pub fn handles(number: u64) -> bool {
    (INFO..=DECIDE).contains(&number)
}

#[derive(Clone, Copy)]
struct PendingLogger {
    rows: &'static [u8],
    memory: LinuxExecMemory,
}

pub struct Admission {
    loggers: [Option<PendingLogger>; mboot::manifest::MAX_DOMAIN_COUNT],
    private: [Option<LinuxExecMemory>; mboot::manifest::MAX_DOMAIN_COUNT],
    linux_guests: [bool; mboot::manifest::MAX_DOMAIN_COUNT],
    states: [ExecState; mboot::manifest::MAX_DOMAIN_COUNT],
    current: Option<usize>,
    parked: [bool; mboot::manifest::MAX_DOMAIN_COUNT],
    rows: [Option<&'static [u8]>; mboot::manifest::MAX_DOMAIN_COUNT],
    pages: Vec<u64>,
    sorted: Vec<u64>,
    review: ExecReview,
}

impl Admission {
    pub fn new(
        domains: &[RuntimeDomain],
        mut pages: Vec<u64>,
        mut sorted: Vec<u64>,
        mut private: [Option<LinuxExecMemory>; mboot::manifest::MAX_DOMAIN_COUNT],
        epoch: NonZeroU64,
    ) -> Result<Option<Self>, Error> {
        if BOOT_LINUX_EXEC.is_empty() {
            return Ok(None);
        }
        let mut linux_guests = [false; mboot::manifest::MAX_DOMAIN_COUNT];
        let mut rows = [None; mboot::manifest::MAX_DOMAIN_COUNT];
        let mut loggers = [None; mboot::manifest::MAX_DOMAIN_COUNT];
        let mut maximum = 0;
        let key = CODE_RULE_KEY.ok_or(Error::InvalidState)?;
        for (index, domain) in domains.iter().enumerate() {
            if !matches!(domain.domain.role(), DomainRole::Driver | DomainRole::Application)
                || domain.image_format != ManifestImageFormat::LinuxPvh
            {
                continue;
            }
            let archive = domain.images.initramfs.as_deref().ok_or(Error::InvalidImage)?;
            let file = signed_catalog(domain.domain.id().get())?.ok_or(Error::InvalidImage)?;
            let verified = mboot::effect::verify_linux_exec_catalog(
                file, key, domain.domain.id().get(), domain.images.image_digest, archive,
            )
            .map_err(|_| Error::InvalidImage)?;
            *linux_guests.get_mut(index).ok_or(Error::InvalidState)? = true;
            maximum = maximum.max(verified.initial.len() / ROW);
            rows[index] = Some(verified.initial);

            if let Some(extra) = verified.logger {
                let memory = private[index].ok_or(Error::InvalidState)?;
                let (initial, logger) = memory.split_at(verified.initial.len() / ROW)?;
                private[index] = Some(initial);
                loggers[index] = Some(PendingLogger { rows: extra, memory: logger });
                maximum = maximum.max(extra.len() / ROW);
            }
        }
        if maximum == 0 || pages.capacity() < maximum || sorted.capacity() < maximum {
            return Err(Error::InvalidState);
        }
        pages.resize(maximum, 0);
        sorted.resize(maximum, 0);
        Ok(Some(Self {
            loggers,
            private,
            linux_guests,
            states: [ExecState::Idle; mboot::manifest::MAX_DOMAIN_COUNT],
            current: None,
            parked: [false; mboot::manifest::MAX_DOMAIN_COUNT],
            rows,
            pages,
            sorted,
            review: ExecReview::new(epoch),
        }))
    }

    fn rows(&self, index: usize) -> Option<&'static [u8]> {
        self.rows.get(index).copied().flatten()
    }

    fn count(&self, index: usize) -> usize {
        self.rows(index).map_or(0, |rows| rows.len() / ROW)
    }

    fn start(&self, index: usize) -> Option<u64> {
        let rows = self.rows(index)?;
        Some(u64::from_le_bytes(rows[..8].try_into().ok()?))
    }

    fn freeze(
        &mut self,
        driver: &mut RuntimeDomain,
        index: usize,
        scratch: u64,
        pci: &AssignmentTable,
        assignments: &[mboot::effect::isolated::Assignment],
        mediated: bool,
        exit: VmExit,
    ) -> Option<()> {
        let page_count = self.count(index);
        if self.current.is_some() || self.states[index] != ExecState::Idle
            || driver.restart_count != 0
            || Some(exit.arg1) != self.start(index) || exit.arg2 != page_count as u64
        {
            return None;
        }
        let review = self.review.next_request()?;
        self.states[index] = ExecState::Cancelled;
        let id = driver.domain.id().get();

        let private = self.private[index];
        let mut owned = pci.assigned_devices().filter(|&(_, owner)| owner == id).peekable();
        if driver.domain.role() == DomainRole::Application {
            if id != 3 || mediated || private.is_some() || !assignments.is_empty()
                || pci.assigned_devices().next().is_some() || !driver.started
            {
                return None;
            }
        } else if mediated {
            if private.is_some() || id != 5 || !assignments.is_empty() || owned.peek().is_some() {
                return None;
            }
        } else if private.is_none() || owned.peek().is_none() || !owned.all(|(requester, _)| {
            assignments.iter().any(|entry| entry.permits(id, requester)
                && entry.phase() == mboot::effect::isolated::Phase::Active)
        }) {
            return None;
        }

        let memory = driver.domain.nested_pages();
        let limit = memory.guest_memory_size();
        let valid = read_exec_list(exit.arg0, &mut self.pages[..page_count], |address, target| {
            let range = EffectGuestRange::new(address, 4096).ok()?;
            let host = unsafe { memory.verified_private_range(range).ok()? };
            for (slot, word) in target.iter_mut().enumerate() {
                *word = unsafe { (host as *const u64).add(slot).read_volatile() };
            }
            Some(())
        }).is_some();
        if !valid || self.pages[..page_count].iter().any(|&page| page == 0 || page >= limit) {
            return None;
        }
        let sorted = &mut self.sorted[..page_count];
        sorted.copy_from_slice(&self.pages[..page_count]);
        sorted.sort_unstable();
        if let Err(error) = unsafe { memory.validate_linux_runtime_code(sorted, limit) } {
            serial::print(format_args!("[mBoot] Linux page validation failed: {error:?}\n"));
            return None;
        }

        unsafe {
            memory.freeze_linux_pages(sorted, limit, private)
                .unwrap_or_else(|error| halt_with_error("Linux executable freeze", error));
            driver.virtualization.drain_nested(scratch, driver.guest)
                .unwrap_or_else(|error| halt_with_error("Linux executable drain", error));
        }
        self.review = review;
        self.states[index] = ExecState::Checking(0);
        self.current = Some(index);
        serial::print(format_args!(
            "[mBoot] Linux executable pages frozen count={} {:?} {}\n",
            page_count, driver.domain.role(), id
        ));
        Some(())
    }

    fn read(&mut self, driver: &RuntimeDomain, ipm: &RuntimeDomain, cursor: usize) -> Option<u64> {
        let index = self.current?;
        let count = self.count(index);
        let rows = self.rows(index)?;
        if self.states[index].cursor()? != cursor || cursor >= count {
            return None;
        }
        let address = ea_control_page(ipm, 4096)?;
        let out = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, 4096) };
        let end = count.min(cursor + BATCH);
        out[..ExecReview::HEADER].copy_from_slice(&self.review.header(count, cursor));
        let memory = driver.domain.nested_pages();
        let limit = memory.guest_memory_size();
        let private = self.private[index];
        for index in cursor..end {
            let row = &mut out[ExecReview::HEADER + (index - cursor) * 80..][..80];
            let page = self.pages[index];
            let target = match private {
                Some(memory) => Some(memory.address(self.sorted[..count].binary_search(&page).ok()?)?),
                None => None,
            };
            let host = unsafe { memory.verify_linux_page(page, limit, target).ok()? };
            let bytes = unsafe { core::slice::from_raw_parts(host as *const u8, 4096) };
            row[..ROW].copy_from_slice(&rows[index * ROW..][..ROW]);
            row[40..48].copy_from_slice(&self.pages[index].to_le_bytes());
            row[48..].copy_from_slice(&Sha256::digest(bytes));
        }
        self.states[index].advance(cursor, end)?;
        Some((end - cursor) as u64)
    }

    fn decide(&mut self, driver: &mut RuntimeDomain, index: usize, exit: VmExit, active: bool) -> u64 {
        let count = self.count(index);
        let approved = active && self.review.matches(exit.arg1, exit.arg2)
            && self.states[index].approved(count, exit.arg0);
        self.states[index] = if approved { ExecState::Published } else { ExecState::Cancelled };
        if !approved {
            serial::print(format_args!("[mBoot] Linux executable pages denied; NX retained\n"));
            return HYPERCALL_INVALID_ARGUMENT;
        }

        let memory = driver.domain.nested_pages();
        unsafe {
            memory.publish_linux_pages(&self.sorted[..count], memory.guest_memory_size(), self.private[index])
                .unwrap_or_else(|error| halt_with_error("Linux executable publication", error));
            driver.virtualization.flush_nested(memory.hardware_root())
                .unwrap_or_else(|error| halt_with_error("Linux executable flush", error));
        }
        serial::print(format_args!(
            "[mBoot] IPM approved Linux executable pages count={} {:?} {}\n",
            count, driver.domain.role(), driver.domain.id().get()
        ));
        HYPERCALL_SUCCESS
    }

    pub fn dispatch(
        &mut self,
        domains: &mut [RuntimeDomain],
        runnable: &mut [bool],
        caller: usize,
        monitor: Option<usize>,
        scratch: u64,
        pci: &AssignmentTable,
        dma: Option<&mut DmaRemapper>,
        assignments: &[mboot::effect::isolated::Assignment],
        active: bool,
        mediated: bool,
        exit: VmExit,
    ) -> Option<u64> {
        let ipm = monitor?;
        if !domains[ipm].ready {
            return None;
        }
        if caller == ipm {
            let driver = self.current?;
            if runnable[driver] || !self.review.matches(exit.arg1, exit.arg2) {
                return None;
            }
            return match exit.hypercall_number {
                READ => self.read(&domains[driver], &domains[ipm], exit.arg0 as usize),
                DECIDE if matches!(self.states[driver], ExecState::Checking(_)) => {
                    let id = domains[driver].domain.id().get();
                    let application = domains[driver].domain.role() == DomainRole::Application;
                    let ownership = if application {
                        id == 3 && !mediated && assignments.is_empty()
                            && pci.assigned_devices().next().is_none()
                    } else if mediated {
                        id == 5 && assignments.is_empty()
                            && !pci.assigned_devices().any(|(_, owner)| owner == id)
                    } else {
                        let mut assigned = assignments.iter().filter(|entry| entry.owner() == id);
                        pci.has_active_for_domain(id)
                            && assigned.clone().next().is_some()
                            && assigned.all(|entry| entry.phase() == mboot::effect::isolated::Phase::Active)
                    };
                    let allowed = active && ownership && dma.as_ref().is_some_and(|remapper| {
                        remapper.check_revocation().is_ok()
                            && !unsafe { remapper.device_fault(true) }
                    });
                    let result = self.decide(&mut domains[driver], driver, exit, allowed);
                    domains[driver].pending_result = result;
                    runnable[driver] = active && domains[driver].domain.state() == DomainState::Running;
                    runnable[ipm] = mediated || application;
                    self.current = None;
                    for (index, parked) in self.parked.iter_mut().take(domains.len()).enumerate() {
                        if !core::mem::take(parked) || !active
                            || domains[index].domain.state() != DomainState::Running
                        {
                            continue;
                        }
                        let id = domains[index].domain.id().get();
                        runnable[index] = pci.can_resume_driver(id, assignments);
                    }
                    Some(HYPERCALL_SUCCESS)
                }
                _ => None,
            };
        }
        if !self.linux_guests.get(caller).copied().unwrap_or(false)
            || runnable[ipm] || !active {
            return None;
        }
        match exit.hypercall_number {
            INFO if self.states[caller] == ExecState::Idle && exit.arg0 | exit.arg1 | exit.arg2 == 0 => {
                Some(self.start(caller)? | self.count(caller) as u64)
            }
            // init の公開後に限り、署名された次の候補に一度だけ切り替える。
            INFO if self.states[caller] == ExecState::Published && exit.arg0 == 1
                && exit.arg1 | exit.arg2 == 0 && domains[caller].restart_count == 0 => {
                let Some(logger) = self.loggers[caller].take() else {
                    return Some(HYPERCALL_UNSUPPORTED);
                };
                serial::print(format_args!(
                    "[mBoot] Linux logger requested count={} Driver {}\n",
                    logger.rows.len() / ROW, domains[caller].domain.id().get()
                ));
                self.rows[caller] = Some(logger.rows);
                self.private[caller] = Some(logger.memory);
                self.states[caller] = ExecState::Idle;
                Some(self.start(caller)? | self.count(caller) as u64)
            }
            SUBMIT => {
                dma?;
                if self.freeze(&mut domains[caller], caller, scratch, pci, assignments, mediated, exit).is_none() {
                    serial::print(format_args!(
                        "[mBoot] Linux executable freeze refused count={} {:?} {}\n",
                        exit.arg2, domains[caller].domain.role(), domains[caller].domain.id().get()
                    ));
                    return None;
                }
                domains[ipm].waiting = mboot::scheduler::WaitState::Running;
                domains[ipm].pending_result = SUBMIT;
                runnable[caller] = false;
                runnable[ipm] = true;
                for (index, parked) in self.parked.iter_mut().take(domains.len()).enumerate() {
                    if index != caller && self.linux_guests[index] && runnable[index] {
                        *parked = true;
                        runnable[index] = false;
                    }
                }
                Some(HYPERCALL_SUCCESS)
            }
            _ => Some(HYPERCALL_UNSUPPORTED),
        }
    }
}
