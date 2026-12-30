//! Copy-only Application endpoint. The scheduler disables paired entry in
//! this profile. Only the IPM can approve execution or publish a result.
use super::{
    ea_clock, ea_control_page, DomainRole, DomainState, RuntimeDomain, WaitState,
    HYPERCALL_INVALID_ARGUMENT, HYPERCALL_UNSUPPORTED,
};
use mboot::{protected::*, VmExit};

pub struct Connection {
    system: usize,
    monitor: usize,
    guest: usize,
    boot: u64,
    clock: u64,
    gate: Gate,
    waiting: bool,
    decision_pending: bool,
    flush_pages: u64,
    retired: bool,
}

fn route(
    domains: &[RuntimeDomain],
    boot: u64,
    system: usize,
    monitor: usize,
    guest: usize,
) -> Route {
    let generation = |index: usize| u64::from(domains[index].restart_count) + 1;
    Route {
        boot,
        system: generation(system),
        guest: generation(guest),
        monitor: generation(monitor),
        image: domains[guest].images.image_digest,
    }
}

fn address(vm: &RuntimeDomain, page: u64) -> Option<u64> {
    if page == 0
        || page & 4095 != 0
        || (vm.domain.role() == DomainRole::System && !vm.boot_ram.contains(&page))
    {
        return None;
    }
    // SAFETY: no guest is running. Fixed code and reserved ranges are excluded.
    unsafe {
        vm.domain
            .nested_pages()
            .output_address(page, 4096, &vm.excluded)
    }
}

impl Connection {
    pub fn new(domains: &[RuntimeDomain], boot: u64, flush_pages: u64) -> Option<Self> {
        let find = |id, role| {
            domains.iter().position(|vm| {
                vm.domain.id().get() == id
                    && vm.domain.role() == role
                    && vm.restart_count == 0
                    && vm.domain.capabilities() == 0
            })
        };
        let (system, monitor, guest) = (
            find(1, DomainRole::System)?,
            find(4, DomainRole::Ipm)?,
            find(5, DomainRole::Application)?,
        );
        // A raw TSC cannot bound the delay to a publication or include suspend.
        let boundary = ea_clock::boundary()?;
        let clock = boundary.sample.epoch.get();
        let now = Self::latest(clock, boundary)?;
        let expires = boundary.sample.earliest.checked_add(60_000_000_000)?;
        let gate = Gate::new(route(domains, boot, system, monitor, guest), now, expires).ok()?;
        Some(Self {
            system,
            monitor,
            guest,
            boot,
            clock,
            gate,
            waiting: false,
            decision_pending: false,
            flush_pages,
            retired: false,
        })
    }

    fn latest(epoch: u64, boundary: mboot::effect::TimedBoundary) -> Option<u64> {
        let sample = boundary.sample;
        if sample.epoch.get() != epoch || sample.earliest > sample.latest {
            return None;
        }
        sample.latest.checked_add(boundary.max_delay)
    }

    fn now(&self) -> u64 {
        ea_clock::boundary()
            .and_then(|boundary| Self::latest(self.clock, boundary))
            .unwrap_or(u64::MAX)
    }

    pub fn take_retired(&mut self) -> bool {
        core::mem::take(&mut self.retired)
    }

    pub fn park(&self, runnable: &mut [bool]) {
        runnable[self.guest] = false;
    }

    pub fn is_guest(&self, index: usize) -> bool {
        self.guest == index
    }
    pub fn abort(&mut self) {
        self.gate.block();
    }

    pub fn handles(&self, caller: usize, number: u64) -> bool {
        caller == self.guest || (EXCHANGE..=REVOKE).contains(&number)
    }

    fn current(&self, domains: &[RuntimeDomain]) -> Route {
        route(domains, self.boot, self.system, self.monitor, self.guest)
    }

    pub fn poll(&mut self, domains: &mut [RuntimeDomain], runnable: &mut [bool], monitor: bool) {
        let app = &mut domains[self.guest];
        if matches!(self.gate.phase(), Phase::Quarantined | Phase::Erased) {
            runnable[self.guest] = false;
            return;
        }
        if !monitor
            || app.domain.state() != DomainState::Running
            || domains[self.system].domain.state() != DomainState::Running
        {
            self.gate.block();
        }
        if self.gate.live(self.current(domains), self.now()) {
            return;
        }
        runnable[self.guest] = false;
        if monitor && self.decision_pending {
            domains[self.monitor].pending_result = HYPERCALL_INVALID_ARGUMENT;
            runnable[self.monitor] = true;
            self.decision_pending = false;
        }
        if self.waiting {
            domains[self.system].pending_result = HYPERCALL_INVALID_ARGUMENT;
            runnable[self.system] = domains[self.system].domain.state() == DomainState::Running;
            self.waiting = false;
        }
        let app = &mut domains[self.guest];
        let memory = app.domain.nested_pages();
        let (base, len, root) = (
            memory.guest_base(),
            memory.guest_memory_size(),
            memory.hardware_root(),
        );
        let stopped = app.domain.stop().is_ok();
        let started = app.started;
        let vcpu = &mut app.virtualization;
        self.retired = self.gate.retire(
            || stopped,
            || {
                // SAFETY: all entries have joined. The VM never restarts or lends its pages.
                !started
                    || unsafe {
                        vcpu.flush_nested(root).is_ok()
                            && (app.domain.backend() != mboot::BackendKind::AmdSvm
                                || vcpu.drain_nested(self.flush_pages, app.guest).is_ok())
                            && vcpu.reset_vcpu().is_ok()
                    }
            },
            || {
                // SAFETY: the signed Application has contiguous, exclusively owned RAM.
                unsafe { core::ptr::write_bytes(base as *mut u8, 0, len as usize) };
                true
            },
        );
        if self.retired
            && monitor
            && !runnable[self.monitor]
            && matches!(domains[self.monitor].waiting, WaitState::Mailbox { .. })
        {
            domains[self.monitor].pending_result = RETIRED;
            domains[self.monitor].waiting = WaitState::Running;
            runnable[self.monitor] = true;
            self.retired = false;
        }
    }

    pub fn dispatch(
        &mut self,
        domains: &mut [RuntimeDomain],
        runnable: &mut [bool],
        caller: usize,
        exit: VmExit,
        published: bool,
    ) {
        if matches!(
            self.gate.phase(),
            Phase::Blocked | Phase::Quarantined | Phase::Erased
        ) {
            domains[caller].pending_result = HYPERCALL_UNSUPPORTED;
            return;
        }
        if self
            .step(domains, runnable, caller, exit, published)
            .is_none()
        {
            domains[caller].pending_result = HYPERCALL_INVALID_ARGUMENT;
            if caller != self.system {
                self.gate.block();
            }
        }
    }

    fn step(
        &mut self,
        domains: &mut [RuntimeDomain],
        run: &mut [bool],
        caller: usize,
        exit: VmExit,
        published: bool,
    ) -> Option<()> {
        let (sys, ipm, app) = (self.system, self.monitor, self.guest);
        let (a, b, c) = (exit.arg0, exit.arg1, exit.arg2);
        let route = self.current(domains);
        if !self.gate.live(route, self.now()) {
            return None;
        }
        let mut result = 0;
        match exit.hypercall_number {
            EXCHANGE if caller == sys && published && a == 0 => {
                if b | c == 0 {
                    domains[sys].pending_result = 1;
                    return Some(());
                }
                let len = (c >> 32) as usize;
                if !(24..=MAXIMUM).contains(&len) {
                    return None;
                }
                let page = address(&domains[sys], b)?;
                if run[ipm] || !matches!(domains[ipm].waiting, WaitState::Mailbox { .. }) {
                    // No snapshot or permit exists yet. Return an in-band Busy.
                    // SAFETY: the checked System page is exclusively held for this exit.
                    let output = unsafe { core::slice::from_raw_parts_mut(page as *mut u8, len) };
                    output[20..].fill(0);
                    output[22] = 7;
                    domains[sys].pending_result = 0;
                    return Some(());
                }
                // SAFETY: one checked private page, no guest entry until copied.
                let input = unsafe { core::slice::from_raw_parts(page as *const u8, len) };
                self.gate.submit(b, c as u32, input)?;
                self.waiting = true;
                run[sys] = false;
                run[app] = true;
            }
            RECEIVE if caller == app => {
                let page = address(&domains[app], a)?;
                let op = self.gate.operation();
                let frame = self.gate.receive()?;
                // SAFETY: checked private output, never a System alias.
                unsafe {
                    core::ptr::copy_nonoverlapping(frame.as_ptr(), page as *mut u8, frame.len())
                };
                result = op as u64 | (frame.len() as u64) << 32;
            }
            ACCEPT if caller == app => {
                self.gate.review()?;
                domains[ipm].pending_result = ACCEPT;
                domains[ipm].waiting = WaitState::Running;
                run[app] = false;
                run[ipm] = true;
            }
            INSPECT
                if caller == ipm
                    && matches!(self.gate.phase(), Phase::Reviewing | Phase::Releasing) =>
            {
                let page = ea_control_page(&domains[ipm], 4096)?;
                // SAFETY: exclusively bound to the stopped IPM.
                let out = unsafe { &mut *(page as *mut [u8; 4096]) };
                out.fill(0);
                if a == 0 {
                    let fields = [
                        self.boot,
                        self.gate.deadline(),
                        self.now(),
                        self.gate.ticket(),
                        self.gate.operation() as u64,
                        self.gate.frame().len() as u64,
                    ];
                    for (chunk, field) in out.chunks_exact_mut(8).zip(fields) {
                        chunk.copy_from_slice(&field.to_le_bytes());
                    }
                    out[48..80].copy_from_slice(&route.image);
                    // Physical ownership is disclosed only on the IPM control page.
                    for (slot, (vm, generation)) in out[80..152].chunks_exact_mut(24).zip([
                        (sys, route.system),
                        (ipm, route.monitor),
                        (app, route.guest),
                    ]) {
                        let memory = domains[vm].domain.nested_pages();
                        slot[..8].copy_from_slice(&generation.to_le_bytes());
                        slot[8..16].copy_from_slice(&memory.guest_base().to_le_bytes());
                        slot[16..].copy_from_slice(&memory.guest_memory_size().to_le_bytes());
                    }
                } else if a == 1 {
                    out[..self.gate.frame().len()].copy_from_slice(self.gate.frame());
                } else {
                    return None;
                }
            }
            DECIDE if caller == ipm => {
                self.gate.decide(a, u16::try_from(b).ok()?)?;
                if b == 0 && (c == 0 || c > i64::MAX as u64) {
                    return None;
                }
                domains[app].pending_result = if b == 0 { c } else { (1 << 63) | b };
                run[app] = true;
                run[ipm] = false;
                self.decision_pending = true;
            }
            REPLY if caller == app => {
                let page = address(&domains[app], a)?;
                // SAFETY: reply is copied into monitor storage before IPM sees it.
                let reply = unsafe {
                    core::slice::from_raw_parts(page as *const u8, self.gate.frame().len())
                };
                let reviewed = self.gate.phase() == Phase::Executing;
                let approved = self.gate.reply(reply)?;
                run[app] = false;
                if reviewed {
                    self.decision_pending = false;
                    domains[ipm].pending_result = u64::from(approved);
                    run[ipm] = true;
                }
                if !approved {
                    self.publish(domains, run, self.gate.ticket())?;
                }
            }
            PUBLISH if caller == ipm => self.publish(domains, run, a)?,
            REVOKE if caller == ipm => self.gate.block(),
            _ => return None,
        }
        domains[caller].pending_result = result;
        Some(())
    }

    fn publish(
        &mut self,
        domains: &mut [RuntimeDomain],
        run: &mut [bool],
        ticket: u64,
    ) -> Option<()> {
        if !self.waiting || run[self.system] {
            return None;
        }
        let target = self.gate.destination();
        let addr = address(&domains[self.system], target)?;
        // SAFETY: the System is stopped through the final check and copy.
        let out =
            unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, self.gate.frame().len()) };
        self.gate
            .publish(self.current(domains), self.now(), ticket, target, out)?;
        domains[self.system].pending_result = 0;
        run[self.system] = true;
        self.waiting = false;
        Some(())
    }
}
