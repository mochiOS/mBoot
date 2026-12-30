//! Linux VM の実行候補を、DMA と CPU の書き込みを止めてから IPM に提示する。

use alloc::vec::Vec;
use core::num::NonZeroU64;
use mboot::effect::{read_exec_list, ExecReview, ExecState};
use mboot::iommu::DmaRemapper;
use mboot::memory::EffectGuestRange;
use mboot::pci::{AssignmentTable, PausedDma};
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

pub fn handles(number: u64) -> bool {
    (INFO..=DECIDE).contains(&number)
}

fn resume_all(pci: &AssignmentTable, paused: &mut [Option<PausedDma>]) {
    for token in paused.iter_mut().filter_map(Option::take) {
        unsafe { pci.resume_dma(token) }
            .unwrap_or_else(|_| halt_with_error("Linux executable DMA resume", Error::InvalidState));
    }
}

pub struct Admission {
    driver: usize,
    rows: &'static [u8],
    pages: Vec<u64>,
    sorted: Vec<u64>,
    review: ExecReview,
    state: ExecState,
}

impl Admission {
    pub fn new(
        domains: &[RuntimeDomain],
        mut pages: Vec<u64>,
        mut sorted: Vec<u64>,
        epoch: NonZeroU64,
    ) -> Result<Option<Self>, Error> {
        if BOOT_LINUX_EXEC.is_empty() {
            return Ok(None);
        }
        let mut drivers = domains.iter().enumerate().filter(|(_, domain)| {
            domain.domain.role() == DomainRole::Driver
                && domain.image_format == ManifestImageFormat::LinuxPvh
        });
        let (driver, domain) = drivers.next().ok_or(Error::InvalidState)?;
        if drivers.next().is_some() {
            return Err(Error::InvalidState);
        }
        let archive = domain.images.initramfs.as_deref().ok_or(Error::InvalidImage)?;
        let key = CODE_RULE_KEY.ok_or(Error::InvalidState)?;
        let rows = mboot::effect::verify_linux_exec_pages(
            BOOT_LINUX_EXEC, key, domain.images.image_digest, archive,
        )
        .map_err(|_| Error::InvalidImage)?;
        let count = rows.len() / ROW;
        if pages.capacity() < count || sorted.capacity() < count {
            return Err(Error::InvalidState);
        }
        pages.resize(count, 0);
        sorted.resize(count, 0);
        Ok(Some(Self {
            driver,
            rows,
            pages,
            sorted,
            review: ExecReview::new(epoch),
            state: ExecState::Idle,
        }))
    }

    fn count(&self) -> usize {
        self.pages.len()
    }

    fn start(&self) -> u64 {
        u64::from_le_bytes(self.rows[..8].try_into().unwrap())
    }

    fn freeze(
        &mut self,
        driver: &mut RuntimeDomain,
        scratch: u64,
        pci: &AssignmentTable,
        dma: &mut DmaRemapper,
        assignments: &[mboot::effect::isolated::Assignment],
        exit: VmExit,
    ) -> Option<()> {
        if self.state != ExecState::Idle || driver.restart_count != 0
            || exit.arg1 != self.start() || exit.arg2 != self.count() as u64
        {
            return None;
        }
        let review = self.review.next_request()?;
        self.review = review;
        self.state = ExecState::Cancelled;
        let id = driver.domain.id().get();

        // 全機器を止めてから一覧と NPT を読む。無効な候補は公開せずに拒否する。
        let mut paused: [Option<PausedDma>; mboot::manifest::MAX_DEVICE_COUNT] =
            core::array::from_fn(|_| None);
        let mut requesters = [0_u16; mboot::manifest::MAX_DEVICE_COUNT];
        let mut count = 0;
        for (requester, owner) in pci.assigned_devices() {
            if owner != id {
                continue;
            }
            if count == paused.len() || !assignments.iter().any(|entry| {
                entry.permits(id, requester)
                    && entry.phase() == mboot::effect::isolated::Phase::Active
            }) {
                return None;
            }
            requesters[count] = requester;
            count += 1;
        }
        if count == 0 {
            return None;
        }
        for (slot, &requester) in requesters[..count].iter().enumerate() {
            paused[slot] = Some(unsafe { pci.pause_dma(id, requester) }
                .unwrap_or_else(|_| halt_with_error("Linux executable DMA pause", Error::InvalidState)));
        }

        let memory = driver.domain.nested_pages();
        let limit = memory.guest_memory_size();
        let valid = read_exec_list(exit.arg0, &mut self.pages, |address, target| {
            let range = EffectGuestRange::new(address, 4096).ok()?;
            let host = unsafe { memory.verified_private_range(range).ok()? };
            let input = unsafe { core::slice::from_raw_parts(host as *const u64, target.len()) };
            target.copy_from_slice(input);
            Some(())
        }).is_some();
        if !valid || self.pages.iter().any(|&page| page == 0 || page >= limit) {
            resume_all(pci, &mut paused[..count]);
            return None;
        }
        self.sorted.copy_from_slice(&self.pages);
        self.sorted.sort_unstable();
        if self.sorted.windows(2).any(|pair| pair[0] == pair[1])
            || unsafe { memory.validate_linux_runtime_code(&self.sorted, limit) }.is_err()
        {
            resume_all(pci, &mut paused[..count]);
            return None;
        }

        unsafe {
            memory.freeze_linux_runtime_code(&self.sorted, limit)
                .unwrap_or_else(|error| halt_with_error("Linux executable freeze", error));
            driver.virtualization.drain_nested(scratch, driver.guest)
                .unwrap_or_else(|error| halt_with_error("Linux executable drain", error));
        }
        for &requester in &requesters[..count] {
            unsafe { dma.exclude_dma_pages(0, requester, id, &self.sorted) }
                .unwrap_or_else(|_| halt_with_error("Linux executable DMA exclusion", Error::InvalidState));
        }
        resume_all(pci, &mut paused[..count]);

        self.state = ExecState::Checking(0);
        serial::print(format_args!(
            "[mBoot] Linux executable pages frozen count={}\n", self.count()
        ));
        Some(())
    }

    fn read(&mut self, driver: &RuntimeDomain, ipm: &RuntimeDomain, cursor: usize) -> Option<u64> {
        if self.state.cursor()? != cursor || cursor >= self.count() {
            return None;
        }
        let address = ea_control_page(ipm, 4096)?;
        let out = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, 4096) };
        let end = self.count().min(cursor + BATCH);
        out[..ExecReview::HEADER].copy_from_slice(&self.review.header(self.count(), cursor));
        let memory = driver.domain.nested_pages();
        let limit = memory.guest_memory_size();
        for index in cursor..end {
            let row = &mut out[ExecReview::HEADER + (index - cursor) * 80..][..80];
            let host = unsafe { memory.frozen_linux_runtime_page(self.pages[index], limit).ok()? };
            let bytes = unsafe { core::slice::from_raw_parts(host as *const u8, 4096) };
            row[..ROW].copy_from_slice(&self.rows[index * ROW..][..ROW]);
            row[40..48].copy_from_slice(&self.pages[index].to_le_bytes());
            row[48..].copy_from_slice(&Sha256::digest(bytes));
        }
        self.state.advance(cursor, end)?;
        Some((end - cursor) as u64)
    }

    fn decide(&mut self, driver: &mut RuntimeDomain, exit: VmExit, active: bool) -> u64 {
        let approved = active && self.review.matches(exit.arg1, exit.arg2)
            && self.state.approved(self.count(), exit.arg0);
        self.state = if approved { ExecState::Published } else { ExecState::Cancelled };
        if !approved {
            serial::print(format_args!("[mBoot] Linux executable pages denied; NX retained\n"));
            return HYPERCALL_INVALID_ARGUMENT;
        }

        let memory = driver.domain.nested_pages();
        unsafe {
            memory.publish_linux_runtime_code(&self.sorted, memory.guest_memory_size())
                .unwrap_or_else(|error| halt_with_error("Linux executable publication", error));
            driver.virtualization.flush_nested(memory.hardware_root())
                .unwrap_or_else(|error| halt_with_error("Linux executable flush", error));
        }
        serial::print(format_args!(
            "[mBoot] IPM approved Linux executable pages count={}\n", self.count()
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
        exit: VmExit,
    ) -> Option<u64> {
        let ipm = monitor?;
        if !domains[ipm].ready {
            return None;
        }
        if caller == ipm {
            if runnable[self.driver] || !self.review.matches(exit.arg1, exit.arg2) {
                return None;
            }
            return match exit.hypercall_number {
                READ => self.read(&domains[self.driver], &domains[ipm], exit.arg0 as usize),
                DECIDE if matches!(self.state, ExecState::Checking(_)) => {
                    let id = domains[self.driver].domain.id().get();
                    let assigned = assignments.iter().filter(|entry| entry.owner() == id);
                    let allowed = active && pci.has_active_for_domain(id)
                        && assigned.clone().count() != 0
                        && assigned.into_iter().all(|entry| {
                            entry.phase() == mboot::effect::isolated::Phase::Active
                        })
                        && dma.as_ref().is_some_and(|remapper| {
                            remapper.check_revocation().is_ok()
                                && !unsafe { remapper.device_fault(true) }
                        });
                    let result = self.decide(&mut domains[self.driver], exit, allowed);
                    domains[self.driver].pending_result = result;
                    runnable[self.driver] = true;
                    runnable[ipm] = false;
                    Some(HYPERCALL_SUCCESS)
                }
                _ => None,
            };
        }
        if caller != self.driver || runnable[ipm] || !active {
            return None;
        }
        match exit.hypercall_number {
            INFO if self.state == ExecState::Idle && exit.arg0 | exit.arg1 | exit.arg2 == 0 => {
                Some(self.start() | self.count() as u64)
            }
            SUBMIT => {
                let dma = dma?;
                self.freeze(&mut domains[self.driver], scratch, pci, dma, assignments, exit)?;
                domains[ipm].waiting = mboot::scheduler::WaitState::Running;
                domains[ipm].pending_result = SUBMIT;
                runnable[self.driver] = false;
                runnable[ipm] = true;
                Some(HYPERCALL_SUCCESS)
            }
            _ => Some(HYPERCALL_UNSUPPORTED),
        }
    }
}
