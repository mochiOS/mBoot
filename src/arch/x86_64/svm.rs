use core::arch::global_asm;
use core::ptr::write_bytes;

use crate::arch::x86_64::{cpu, read_msr, write_msr};
use crate::{BackendKind, CpuidResult, Error, GuestBootMode, GuestConfig, VmExit, VmExitReason};

const EFER: u32 = 0xc000_0080;
const VM_CR: u32 = 0xc001_0114;
const VM_HSAVE_PA: u32 = 0xc001_0117;
const EFER_SVME: u64 = 1 << 12;
const EFER_SCE: u64 = 1 << 0;
const EFER_LME: u64 = 1 << 8;
const EFER_NXE: u64 = 1 << 11;
const CR0_PAGING: u64 = 1 << 31;
const VM_CR_SVMDIS: u64 = 1 << 4;

const VMCB_INTERCEPT_MISC1: usize = 0x00c;
const VMCB_INTERCEPT_MISC2: usize = 0x010;
const VMCB_IOPM_BASE_PA: usize = 0x040;
const VMCB_MSRPM_BASE_PA: usize = 0x048;
const VMCB_GUEST_ASID: usize = 0x058;
const VMCB_TLB_CONTROL: usize = 0x05c;
const VMCB_INTERRUPT_CONTROL: usize = 0x060;
const VMCB_INTERRUPT_VECTOR: usize = 0x064;
const VMCB_EXIT_CODE: usize = 0x070;
const VMCB_EXIT_INFO1: usize = 0x078;
const VMCB_EXIT_INFO2: usize = 0x080;
const VMCB_NP_ENABLE: usize = 0x090;
const VMCB_EVENT_INJECTION: usize = 0x0a8;
const VMCB_NCR3: usize = 0x0b0;
const VMCB_ES: usize = 0x400;
const VMCB_CS: usize = 0x410;
const VMCB_SS: usize = 0x420;
const VMCB_DS: usize = 0x430;
const VMCB_FS: usize = 0x440;
const VMCB_GS: usize = 0x450;
const VMCB_GDTR: usize = 0x460;
const VMCB_LDTR: usize = 0x470;
const VMCB_IDTR: usize = 0x480;
const VMCB_TR: usize = 0x490;
const VMCB_CPL: usize = 0x4cb;
const VMCB_EFER: usize = 0x4d0;
const VMCB_CR4: usize = 0x548;
const VMCB_CR3: usize = 0x550;
const VMCB_CR0: usize = 0x558;
const VMCB_DR7: usize = 0x560;
const VMCB_DR6: usize = 0x568;
const VMCB_RFLAGS: usize = 0x570;
const VMCB_RIP: usize = 0x578;
const VMCB_RSP: usize = 0x5d8;
const VMCB_RAX: usize = 0x5f8;

const INTERCEPT_HLT: u32 = 1 << 24;
const INTERCEPT_CPUID: u32 = 1 << 18;
const INTERCEPT_IOIO_PROT: u32 = 1 << 27;
const INTERCEPT_MSR_PROT: u32 = 1 << 28;
const INTERCEPT_SHUTDOWN: u32 = 1 << 31;
const INTERCEPT_VMRUN: u32 = 1;
const INTERCEPT_VMMCALL: u32 = 1 << 1;
const TLB_CONTROL_FLUSH_ALL: u8 = 1;
const SVM_EXIT_HLT: u64 = 0x78;
const SVM_EXIT_VMMCALL: u64 = 0x81;
const SVM_EXIT_IOIO: u64 = 0x7b;
const SVM_EXIT_MSR: u64 = 0x7c;
const SVM_EXIT_INTR: u64 = 0x60;
const SVM_EXIT_CPUID: u64 = 0x72;
const SVM_EXIT_NPF: u64 = 0x400;
const INTERCEPT_INTR: u32 = 1;
const V_INTR_MASKING: u64 = 1 << 24;
const V_IRQ: u64 = 1 << 8;
const V_INTR_PRIORITY: u64 = 0x4 << 16;
const V_IGNORE_TPR: u64 = 1 << 20;
const SEGMENT_CODE_LONG_MODE: u16 = 0x0a9b;
const SEGMENT_DATA_LONG_MODE: u16 = 0x0c93;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct SvmRunContext {
    rax: u64,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    rbx: u64,
    rbp: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rcx: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    guest_fx: super::FxState,
    host_fx: super::FxState,
}

global_asm!(
    ".global mboot_svm_enter",
    "mboot_svm_enter:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rdi",
    "push rsi",
    "push rdx",
    // Keep interrupts blocked while guest extension state is installed.
    "clgi",
    "fxsave64 [rsi + {host_fx}]",
    "fxrstor64 [rsi + {guest_fx}]",
    // VMRUN does not switch the complete syscall/segment MSR set. Save the
    // host extension state, then load the state belonging to this vCPU.
    "mov rax, rdx",
    "vmsave rax",
    "mov rax, rdi",
    "vmload rax",
    "mov rax, [rsp + 8]",
    "mov rbx, [rax + {rbx}]",
    "mov rbp, [rax + {rbp}]",
    "mov r12, [rax + {r12}]",
    "mov r13, [rax + {r13}]",
    "mov r14, [rax + {r14}]",
    "mov r15, [rax + {r15}]",
    "mov rdi, [rax + {rdi}]",
    "mov rsi, [rax + {rsi}]",
    "mov rdx, [rax + {rdx}]",
    "mov rcx, [rax + {rcx}]",
    "mov r8, [rax + {r8}]",
    "mov r9, [rax + {r9}]",
    "mov r10, [rax + {r10}]",
    "mov r11, [rax + {r11}]",
    "mov rax, [rsp + 16]",
    "sti",
    "vmrun rax",
    // VMEXIT saved guest RAX in the VMCB and restored the host stack.
    // Use RAX to save the remaining registers directly into this vCPU's
    // context while GIF is clear. No guest register supplies an address.
    "mov rax, [rsp + 8]",
    "mov [rax + {rdi}], rdi",
    "mov [rax + {rsi}], rsi",
    "mov [rax + {rdx}], rdx",
    "mov [rax + {rbx}], rbx",
    "mov [rax + {rbp}], rbp",
    "mov [rax + {r12}], r12",
    "mov [rax + {r13}], r13",
    "mov [rax + {r14}], r14",
    "mov [rax + {r15}], r15",
    "mov [rax + {rcx}], rcx",
    "mov [rax + {r8}], r8",
    "mov [rax + {r9}], r9",
    "mov [rax + {r10}], r10",
    "mov [rax + {r11}], r11",
    // Persist this vCPU's syscall/segment MSRs and restore mBoot's values
    // before a host interrupt handler can run.
    "mov rax, [rsp + 16]",
    "vmsave rax",
    "mov rax, [rsp]",
    "vmload rax",
    // VMEXIT clears GIF. Restore it after host extension state so pending
    // interrupts run and the host can subsequently wait for another IPI.
    // Return with IF clear, not GIF clear: host idle paths use STI/HLT.
    "mov rax, [rsp + 8]",
    "fxsave64 [rax + {guest_fx}]",
    "fxrstor64 [rax + {host_fx}]",
    "stgi",
    "nop",
    "cli",
    "add rsp, 24",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
    rdi = const core::mem::offset_of!(SvmRunContext, rdi),
    rsi = const core::mem::offset_of!(SvmRunContext, rsi),
    rdx = const core::mem::offset_of!(SvmRunContext, rdx),
    rbx = const core::mem::offset_of!(SvmRunContext, rbx),
    rbp = const core::mem::offset_of!(SvmRunContext, rbp),
    r12 = const core::mem::offset_of!(SvmRunContext, r12),
    r13 = const core::mem::offset_of!(SvmRunContext, r13),
    r14 = const core::mem::offset_of!(SvmRunContext, r14),
    r15 = const core::mem::offset_of!(SvmRunContext, r15),
    rcx = const core::mem::offset_of!(SvmRunContext, rcx),
    r8 = const core::mem::offset_of!(SvmRunContext, r8),
    r9 = const core::mem::offset_of!(SvmRunContext, r9),
    r10 = const core::mem::offset_of!(SvmRunContext, r10),
    r11 = const core::mem::offset_of!(SvmRunContext, r11),
    guest_fx = const core::mem::offset_of!(SvmRunContext, guest_fx),
    host_fx = const core::mem::offset_of!(SvmRunContext, host_fx),
);

unsafe extern "sysv64" {
    fn mboot_svm_enter(vmcb: u64, context: *mut SvmRunContext, host_save: u64);
}

pub struct Svm {
    hsave_phys: u64,
    vmcb_phys: u64,
    guest_asid: u32,
    active: bool,
    owns_svm_operation: bool,
    started: bool,
    run_context: SvmRunContext,
}

impl Svm {
    /// Enables AMD SVM and assigns host-save and VMCB pages.
    ///
    /// # Safety
    /// Both pages must be writable, page-aligned physical addresses exclusively
    /// owned by mBoot. This function must run at CPL0 on a pinned logical CPU.
    pub unsafe fn enable(hsave_phys: u64, vmcb_phys: u64) -> Result<Self, Error> {
        validate_page(hsave_phys)?;
        validate_page(vmcb_phys)?;

        let features = cpu::detect();
        if features.backend != Some(BackendKind::AmdSvm) {
            return Err(Error::UnsupportedCpu);
        }
        if features.nested_paging != Some(true) {
            return Err(Error::NestedPagingUnavailable);
        }
        if !valid_guest_asid(1, features.address_space_ids) {
            return Err(Error::AddressSpaceIdUnavailable);
        }
        // SAFETY: CPUID confirmed AMD SVM and the caller guarantees CPL0.
        if unsafe { read_msr(VM_CR) } & VM_CR_SVMDIS != 0 {
            return Err(Error::VirtualizationDisabled);
        }

        // SAFETY: The page ownership and CPL0 requirements are in the contract.
        unsafe {
            write_bytes(hsave_phys as *mut u8, 0, 4096);
            write_bytes(vmcb_phys as *mut u8, 0, 4096);
            write_msr(VM_HSAVE_PA, hsave_phys);
            write_msr(EFER, read_msr(EFER) | EFER_SVME);
        }

        Ok(Self {
            hsave_phys,
            vmcb_phys,
            guest_asid: 1,
            active: true,
            owns_svm_operation: true,
            started: false,
            run_context: SvmRunContext::default(),
        })
    }

    /// Creates another vCPU while SVM is already active on this CPU.
    ///
    /// # Safety
    /// `vmcb_phys` must be a writable, page-aligned physical page exclusively
    /// owned by mBoot. `guest_asid` must be unused by every other live Domain on
    /// this CPU. `self` must belong to the current logical CPU.
    pub unsafe fn create_vcpu(&self, vmcb_phys: u64, guest_asid: u32) -> Result<Self, Error> {
        validate_page(vmcb_phys)?;
        if !self.active {
            return Err(Error::InvalidState);
        }
        if !valid_guest_asid(guest_asid, cpu::detect().address_space_ids) {
            return Err(Error::AddressSpaceIdUnavailable);
        }
        // SAFETY: The new VMCB page is exclusively owned and writable.
        unsafe { write_bytes(vmcb_phys as *mut u8, 0, 4096) };
        Ok(Self {
            hsave_phys: self.hsave_phys,
            vmcb_phys,
            guest_asid,
            active: true,
            owns_svm_operation: false,
            started: false,
            run_context: SvmRunContext::default(),
        })
    }

    pub const fn hsave_phys(&self) -> u64 {
        self.hsave_phys
    }

    pub const fn vmcb_phys(&self) -> u64 {
        self.vmcb_phys
    }

    pub unsafe fn reset(&mut self) -> Result<(), Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        unsafe { write_bytes(self.vmcb_phys as *mut u8, 0, 4096) };
        self.run_context = SvmRunContext::default();
        self.started = false;
        Ok(())
    }

    /// Runs a 64-bit guest until its first intercepted exit.
    ///
    /// # Safety
    /// `nested_root` and the VMCB must remain exclusively owned and physically
    /// accessible. The caller must execute on the CPU that called `enable`.
    pub unsafe fn run(&mut self, config: GuestConfig) -> Result<VmExit, Error> {
        validate_page(config.nested_root)?;
        validate_page(config.io_permission_map)?;
        validate_page(config.msr_permission_map)?;
        if !self.active {
            return Err(Error::InvalidState);
        }

        // SAFETY: `enable` established exclusive ownership of this mapped VMCB.
        unsafe { initialize_guest(self.vmcb_phys, self.guest_asid, config) };
        self.check_flush_request()?;

        self.run_context = SvmRunContext {
            rdi: if config.boot_mode == GuestBootMode::Long64 {
                config.boot_info
            } else {
                0
            },
            rbx: if config.boot_mode == GuestBootMode::LinuxPvh32 {
                config.boot_info
            } else {
                0
            },
            ..SvmRunContext::default()
        };
        self.started = true;
        // SAFETY: The VMCB and initial register state were just initialized.
        unsafe { self.enter() }
    }

    /// Resumes the vCPU after a VMMCALL exit.
    ///
    /// # Safety
    /// The previous exit must have been the VMMCALL returned by `run`/`resume`.
    pub unsafe fn resume(&mut self, result: u64) -> Result<VmExit, Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        // SAFETY: The stopped vCPU owns the VMCB state-save area.
        let rip = unsafe { read_u64(self.vmcb_phys, VMCB_RIP) };
        // SAFETY: VMMCALL is three bytes and the next RIP remains in guest code.
        unsafe { write_u64(self.vmcb_phys, VMCB_RIP, rip + 3) };
        self.run_context.rax = result;
        // SAFETY: The VMCB still describes the stopped vCPU.
        unsafe { self.enter() }
    }

    pub unsafe fn resume_preempted(&mut self) -> Result<VmExit, Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        unsafe { self.enter() }
    }

    pub unsafe fn resume_halted(&mut self) -> Result<VmExit, Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        let rip = unsafe { read_u64(self.vmcb_phys, VMCB_RIP) };
        // SAFETY: HLT is a one-byte instruction and this vCPU is stopped on it.
        unsafe { write_u64(self.vmcb_phys, VMCB_RIP, rip + 1) };
        unsafe { self.enter() }
    }

    pub unsafe fn resume_msr_read(&mut self, value: u64) -> Result<VmExit, Error> {
        self.run_context.rax = u64::from(value as u32);
        self.run_context.rdx = u64::from((value >> 32) as u32);
        unsafe { self.resume_instruction() }
    }

    pub unsafe fn resume_msr_write(&mut self) -> Result<VmExit, Error> {
        unsafe { self.resume_instruction() }
    }

    pub unsafe fn resume_cpuid(&mut self, result: CpuidResult) -> Result<VmExit, Error> {
        self.run_context.rax = u64::from(result.eax);
        self.run_context.rbx = u64::from(result.ebx);
        self.run_context.rcx = u64::from(result.ecx);
        self.run_context.rdx = u64::from(result.edx);
        unsafe { self.resume_instruction() }
    }

    unsafe fn resume_instruction(&mut self) -> Result<VmExit, Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        let rip = unsafe { read_u64(self.vmcb_phys, VMCB_RIP) };
        // RDMSR and WRMSR are both two-byte instructions.
        unsafe { write_u64(self.vmcb_phys, VMCB_RIP, rip + 2) };
        unsafe { self.enter() }
    }

    pub unsafe fn inject_interrupt(&mut self, vector: u8) -> Result<(), Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        unsafe {
            write_u64(
                self.vmcb_phys,
                VMCB_INTERRUPT_CONTROL,
                V_INTR_MASKING | V_IRQ | V_INTR_PRIORITY | V_IGNORE_TPR,
            );
            write_u8(self.vmcb_phys, VMCB_INTERRUPT_VECTOR, vector);
        }
        Ok(())
    }

    pub unsafe fn inject_general_protection(&mut self) -> Result<(), Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        unsafe {
            write_u64(
                self.vmcb_phys,
                VMCB_EVENT_INJECTION,
                (1 << 31) | (1 << 11) | (3 << 8) | 13,
            )
        };
        Ok(())
    }

    pub unsafe fn can_inject_interrupt(&mut self) -> Result<bool, Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        // V_IRQ remains set until IF, GIF and the interrupt shadow permit the
        // guest to accept it. Reusing the injection slot before then would
        // replace the pending vector and lose an interrupt from another device.
        Ok(unsafe { read_u64(self.vmcb_phys, VMCB_INTERRUPT_CONTROL) } & V_IRQ == 0)
    }

    /// Requests an ASID translation flush before the next VMRUN.
    ///
    /// # Safety
    /// The associated vCPU must be stopped and the VMCB must remain writable.
    pub unsafe fn flush_nested(&mut self) -> Result<(), Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        unsafe { write_u8(self.vmcb_phys, VMCB_TLB_CONTROL, TLB_CONTROL_FLUSH_ALL) };
        self.check_flush_request()
    }

    fn check_flush_request(&self) -> Result<(), Error> {
        // VMCB の設定確認だけでは完了にならない。成功した入場の結果を別に確認する。
        let field = (self.vmcb_phys + VMCB_TLB_CONTROL as u64) as *const u8;
        if unsafe { field.read_volatile() } != TLB_CONTROL_FLUSH_ALL {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    /// 待機中の vCPU を再開せず、その CPU 上で変換を失効させる。
    ///
    /// # Safety
    /// 所有 CPU で全 vCPU を停止し、連続する専用の2ページを排他的に保持する。
    /// config の I/O・MSR 許可表は mBoot 管理下にあること。
    pub unsafe fn drain_nested(&mut self, scratch: u64, mut config: GuestConfig) -> Result<(), Error> {
        validate_page(scratch)?;
        scratch.checked_add(8192).ok_or(Error::InvalidPage)?;
        let root = scratch + 4096;
        if !self.active || !self.started || [scratch, root].contains(&self.vmcb_phys)
            || [scratch, root].contains(&self.hsave_phys)
        {
            return Err(Error::InvalidState);
        }

        // 元の VMCB とレジスタを触らず、対象 ASID を排他的に使う。
        // 空の NPT では最初のページ表読取りで停止し、命令には到達しない。
        config.boot_mode = GuestBootMode::Long64;
        config.nested_root = root;
        config.page_table_root = 0;
        config.entry = 0;
        config.stack = 0;
        config.boot_info = 0;
        unsafe { write_bytes(root as *mut u8, 0, 4096) };
        let mut drain = Self {
            hsave_phys: self.hsave_phys,
            vmcb_phys: scratch,
            guest_asid: self.guest_asid,
            active: true,
            owns_svm_operation: false,
            started: false,
            run_context: SvmRunContext::default(),
        };

        // 割込みで先に戻った場合は停止の証拠にせず、失効指定からやり直す。
        for _ in 0..8 {
            let exit = unsafe { drain.run(config)? };
            match exit.reason {
                VmExitReason::NestedPageFault if exit.fault_address == 0 => return Ok(()),
                VmExitReason::Preempted => continue,
                _ => return Err(Error::UnexpectedVmExit(exit.raw_reason)),
            }
        }
        Err(Error::InvalidState)
    }

    /// Reads the hardware-saved privilege level, not a guest claim.
    ///
    /// # Safety
    /// The vCPU must have entered and be stopped on its owning CPU.
    pub unsafe fn guest_privilege_level(&self) -> Result<u8, Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        // SAFETY: CPL is a byte in the exclusively owned, stopped VMCB state area.
        Ok(unsafe { core::ptr::read_volatile((self.vmcb_phys + VMCB_CPL as u64) as *const u8) })
    }

    /// Reads the instruction pointer from a stopped guest.
    ///
    /// # Safety
    /// The vCPU must have entered at least once, be stopped, and remain owned
    /// by the current SVM-enabled CPU.
    pub unsafe fn guest_instruction_pointer(&self) -> Result<u64, Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        Ok(unsafe { read_u64(self.vmcb_phys, VMCB_RIP) })
    }

    /// Reads the stack pointer from a stopped guest for crash reporting.
    ///
    /// # Safety
    /// The vCPU must have entered at least once, be stopped, and remain owned
    /// by the current SVM-enabled CPU.
    pub unsafe fn guest_stack_pointer(&self) -> Result<u64, Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        Ok(unsafe { read_u64(self.vmcb_phys, VMCB_RSP) })
    }

    /// Reads CR0 and CR3 from a stopped guest for early paging diagnostics.
    ///
    /// # Safety
    /// The vCPU must have entered at least once, be stopped, and remain owned
    /// by the current SVM-enabled CPU.
    pub unsafe fn guest_paging_state(&self) -> Result<(u64, u64), Error> {
        if !self.active || !self.started {
            return Err(Error::InvalidState);
        }
        Ok(unsafe {
            (
                read_u64(self.vmcb_phys, VMCB_CR0),
                read_u64(self.vmcb_phys, VMCB_CR3),
            )
        })
    }

    /// Emulates an intercepted architectural MSR read from stopped guest state.
    ///
    /// # Safety
    /// The vCPU must be stopped and remain owned by the current SVM-enabled CPU.
    pub unsafe fn read_guest_msr(&self, msr: u32) -> Result<u64, Error> {
        if !self.active || msr != EFER {
            return Err(Error::InvalidState);
        }
        Ok(unsafe { read_u64(self.vmcb_phys, VMCB_EFER) })
    }

    /// Emulates an intercepted architectural MSR write into stopped guest state.
    ///
    /// # Safety
    /// The vCPU must be stopped and remain owned by the current SVM-enabled CPU.
    pub unsafe fn write_guest_msr(&mut self, msr: u32, value: u64) -> Result<(), Error> {
        if !self.active || msr != EFER {
            return Err(Error::InvalidState);
        }
        let current = unsafe { read_u64(self.vmcb_phys, VMCB_EFER) };
        let cr0 = unsafe { read_u64(self.vmcb_phys, VMCB_CR0) };
        let updated = updated_guest_efer(current, cr0, value).ok_or(Error::InvalidState)?;
        unsafe { write_u64(self.vmcb_phys, VMCB_EFER, updated) };
        Ok(())
    }

    unsafe fn enter(&mut self) -> Result<VmExit, Error> {
        // SAFETY: The stopped guest owns its VMCB RAX field.
        unsafe { write_u64(self.vmcb_phys, VMCB_RAX, self.run_context.rax) };
        super::timer::prepare_entry();
        // SAFETY: EFER.SVME and VM_HSAVE_PA are configured. The assembly bridge
        // preserves host callee-saved registers and captures guest registers.
        unsafe { mboot_svm_enter(self.vmcb_phys, &raw mut self.run_context, self.hsave_phys) };

        // SAFETY: VMEXIT completed and the processor wrote the control area.
        let exit_code = unsafe { read_u64(self.vmcb_phys, VMCB_EXIT_CODE) };
        // SAFETY: The initial flush has completed; later mapping changes must
        // request another flush explicitly before entering this vCPU.
        unsafe { write_u8(self.vmcb_phys, VMCB_TLB_CONTROL, 0) };
        // SAFETY: VMEXIT saved guest RAX in the VMCB state area.
        self.run_context.rax = unsafe { read_u64(self.vmcb_phys, VMCB_RAX) };
        match exit_code {
            SVM_EXIT_INTR | SVM_EXIT_IOIO => Ok(VmExit {
                reason: if exit_code == SVM_EXIT_IOIO {
                    // SAFETY: The intercepted scalar instruction is stopped.
                    // EXITINFO2 contains the next RIP, including any prefixes.
                    let info = unsafe { read_u64(self.vmcb_phys, VMCB_EXIT_INFO1) };
                    let next = unsafe { read_u64(self.vmcb_phys, VMCB_EXIT_INFO2) };
                    self.run_context.rax = absent_port(info, self.run_context.rax)
                        .ok_or(Error::UnexpectedVmExit(exit_code))?;
                    unsafe { write_u64(self.vmcb_phys, VMCB_RIP, next) };
                    VmExitReason::PortIo
                } else {
                    VmExitReason::Preempted
                },
                raw_reason: exit_code,
                hypercall_number: 0,
                arg0: 0,
                arg1: 0,
                arg2: 0,
                msr: 0,
                msr_value: 0,
                cpuid_leaf: 0,
                cpuid_subleaf: 0,
                fault_address: 0,
                fault_info: 0,
            }),
            SVM_EXIT_HLT => Ok(VmExit {
                reason: VmExitReason::Halt,
                raw_reason: exit_code,
                hypercall_number: 0,
                arg0: 0,
                arg1: 0,
                arg2: 0,
                msr: 0,
                msr_value: 0,
                cpuid_leaf: 0,
                cpuid_subleaf: 0,
                fault_address: 0,
                fault_info: 0,
            }),
            SVM_EXIT_VMMCALL => Ok(VmExit {
                reason: VmExitReason::Hypercall,
                raw_reason: exit_code,
                hypercall_number: self.run_context.rax,
                arg0: self.run_context.rdi,
                arg1: self.run_context.rsi,
                arg2: self.run_context.rdx,
                msr: 0,
                msr_value: 0,
                cpuid_leaf: 0,
                cpuid_subleaf: 0,
                fault_address: 0,
                fault_info: 0,
            }),
            SVM_EXIT_MSR => {
                let write = unsafe { read_u64(self.vmcb_phys, VMCB_EXIT_INFO1) } & 1 != 0;
                Ok(VmExit {
                    reason: if write {
                        VmExitReason::MsrWrite
                    } else {
                        VmExitReason::MsrRead
                    },
                    raw_reason: exit_code,
                    hypercall_number: 0,
                    arg0: 0,
                    arg1: 0,
                    arg2: 0,
                    msr: self.run_context.rcx as u32,
                    msr_value: u64::from(self.run_context.rax as u32)
                        | (u64::from(self.run_context.rdx as u32) << 32),
                    cpuid_leaf: 0,
                    cpuid_subleaf: 0,
                    fault_address: 0,
                    fault_info: 0,
                })
            }
            SVM_EXIT_CPUID => Ok(VmExit {
                reason: VmExitReason::Cpuid,
                raw_reason: exit_code,
                hypercall_number: 0,
                arg0: 0,
                arg1: 0,
                arg2: 0,
                msr: 0,
                msr_value: 0,
                cpuid_leaf: self.run_context.rax as u32,
                cpuid_subleaf: self.run_context.rcx as u32,
                fault_address: 0,
                fault_info: 0,
            }),
            SVM_EXIT_NPF => Ok(VmExit {
                reason: VmExitReason::NestedPageFault,
                raw_reason: exit_code,
                hypercall_number: 0,
                arg0: 0,
                arg1: 0,
                arg2: 0,
                msr: 0,
                msr_value: 0,
                cpuid_leaf: 0,
                cpuid_subleaf: 0,
                fault_address: unsafe { read_u64(self.vmcb_phys, VMCB_EXIT_INFO2) },
                fault_info: unsafe { read_u64(self.vmcb_phys, VMCB_EXIT_INFO1) },
            }),
            _ => Err(Error::UnexpectedVmExit(exit_code)),
        }
    }

    /// Disables SVM on the current logical CPU.
    ///
    /// # Safety
    /// Must run on the same logical CPU that called `enable`, with no guest
    /// executing and no code relying on the configured host-save area.
    pub unsafe fn disable(&mut self) {
        if !self.active {
            return;
        }
        if self.owns_svm_operation {
            // SAFETY: The caller guarantees the enabling CPU and no active guest.
            unsafe { write_msr(EFER, read_msr(EFER) & !EFER_SVME) };
        }
        self.active = false;
    }
}

unsafe fn initialize_guest(vmcb: u64, guest_asid: u32, config: GuestConfig) {
    // SAFETY: The caller owns the complete VMCB page.
    unsafe {
        write_bytes(vmcb as *mut u8, 0, 4096);
        write_u32(
            vmcb,
            VMCB_INTERCEPT_MISC1,
            INTERCEPT_INTR | INTERCEPT_CPUID | INTERCEPT_HLT | INTERCEPT_IOIO_PROT
                | INTERCEPT_MSR_PROT | INTERCEPT_SHUTDOWN,
        );
        // VMRUN must never recurse into a guest-provided VMCB. AMD defines this
        // as a mandatory intercept for a valid first-level guest.
        write_u32(
            vmcb,
            VMCB_INTERCEPT_MISC2,
            INTERCEPT_VMRUN | INTERCEPT_VMMCALL,
        );
        write_u32(vmcb, VMCB_GUEST_ASID, guest_asid);
        write_u64(vmcb, VMCB_IOPM_BASE_PA, config.io_permission_map);
        write_u64(vmcb, VMCB_MSRPM_BASE_PA, config.msr_permission_map);
        write_u8(vmcb, VMCB_TLB_CONTROL, TLB_CONTROL_FLUSH_ALL);
        // Physical interrupts are governed by host RFLAGS.IF while the guest is
        // running. The guest starts with IF clear until it installs its own IDT.
        write_u64(vmcb, VMCB_INTERRUPT_CONTROL, V_INTR_MASKING);
        write_u64(vmcb, VMCB_NP_ENABLE, 1);
        write_u64(vmcb, VMCB_NCR3, config.nested_root);

        for offset in [VMCB_ES, VMCB_SS, VMCB_DS, VMCB_FS, VMCB_GS] {
            write_segment(vmcb, offset, 0x10, SEGMENT_DATA_LONG_MODE, 0xffff_ffff, 0);
        }
        write_segment(
            vmcb,
            VMCB_CS,
            0x08,
            if config.boot_mode == GuestBootMode::Long64 {
                SEGMENT_CODE_LONG_MODE
            } else {
                0x0c9b
            },
            0xffff_ffff,
            0,
        );
        write_segment(vmcb, VMCB_GDTR, 0, 0, 0, 0);
        write_segment(vmcb, VMCB_IDTR, 0, 0, 0, 0);
        write_segment(vmcb, VMCB_LDTR, 0, 0, 0, 0);
        write_segment(vmcb, VMCB_TR, 0x18, 0x008b, 0x67, 0);

        // SVME remains set in guest EFER while SVM is active. LME and LMA start
        // the Domain directly in 64-bit mode.
        let long_mode = config.boot_mode == GuestBootMode::Long64;
        write_u64(
            vmcb,
            VMCB_EFER,
            EFER_SVME
                | if long_mode {
                    (1 << 8) | (1 << 10) | (1 << 11)
                } else {
                    0
                },
        );
        write_u64(vmcb, VMCB_CR4, if long_mode { 1 << 5 } else { 0 });
        write_u64(
            vmcb,
            VMCB_CR3,
            if long_mode { config.page_table_root } else { 0 },
        );
        write_u64(vmcb, VMCB_CR0, if long_mode { 0x8001_0033 } else { 0x11 });
        write_u64(vmcb, VMCB_DR7, 0x400);
        write_u64(vmcb, VMCB_DR6, 0xffff_0ff0);
        write_u64(vmcb, VMCB_RFLAGS, 2);
        write_u64(vmcb, VMCB_RIP, config.entry);
        write_u64(vmcb, VMCB_RSP, config.stack);
        write_u64(vmcb, VMCB_RAX, 0);
    }
}

unsafe fn write_segment(
    vmcb: u64,
    offset: usize,
    selector: u16,
    attributes: u16,
    limit: u32,
    base: u64,
) {
    // SAFETY: All fields are within the state-save area of the owned VMCB.
    unsafe {
        write_u16(vmcb, offset, selector);
        write_u16(vmcb, offset + 2, attributes);
        write_u32(vmcb, offset + 4, limit);
        write_u64(vmcb, offset + 8, base);
    }
}

unsafe fn write_u16(base: u64, offset: usize, value: u16) {
    // SAFETY: The caller provides an in-bounds, suitably aligned VMCB field.
    unsafe { ((base as *mut u8).add(offset).cast::<u16>()).write_volatile(value) };
}

unsafe fn write_u8(base: u64, offset: usize, value: u8) {
    // SAFETY: The caller provides an in-bounds VMCB field.
    unsafe { ((base as *mut u8).add(offset)).write_volatile(value) };
}

unsafe fn write_u32(base: u64, offset: usize, value: u32) {
    // SAFETY: The caller provides an in-bounds, suitably aligned VMCB field.
    unsafe { ((base as *mut u8).add(offset).cast::<u32>()).write_volatile(value) };
}

unsafe fn write_u64(base: u64, offset: usize, value: u64) {
    // SAFETY: The caller provides an in-bounds, suitably aligned VMCB field.
    unsafe { ((base as *mut u8).add(offset).cast::<u64>()).write_volatile(value) };
}

unsafe fn read_u64(base: u64, offset: usize) -> u64 {
    // SAFETY: The caller provides an in-bounds, suitably aligned VMCB field.
    unsafe { ((base as *const u8).add(offset).cast::<u64>()).read_volatile() }
}

// Scalar reads see an absent device. Writes have no effect. String
// transfers require guest memory access and are outside the MMIO profile.
fn absent_port(info: u64, rax: u64) -> Option<u64> {
    if info & (1 << 2) != 0 {
        return None;
    }
    let value = match (info >> 4) & 7 {
        // No CMOS is mapped. Return an invalid date with UIP clear so a
        // guest probing the RTC can fall back without polling indefinitely.
        1 if info >> 16 == 0x71 => rax & !0xff,
        1 => rax | 0xff,
        2 => rax | 0xffff,
        4 => u64::from(u32::MAX),
        _ => return None,
    };
    Some(if info & 1 != 0 { value } else { rax })
}

fn validate_page(phys: u64) -> Result<(), Error> {
    if phys == 0 || phys & 0xfff != 0 {
        Err(Error::InvalidPage)
    } else {
        Ok(())
    }
}

fn updated_guest_efer(current: u64, cr0: u64, requested: u64) -> Option<u64> {
    let writable = EFER_SCE | EFER_LME | EFER_NXE;
    if requested & !writable != current & !writable {
        return None;
    }
    if cr0 & CR0_PAGING != 0 && (requested ^ current) & EFER_LME != 0 {
        return None;
    }
    Some((current & !writable) | (requested & writable))
}

const fn valid_guest_asid(asid: u32, address_space_ids: u32) -> bool {
    asid != 0 && asid < address_space_ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_rejects_aliases_and_overflow_before_using_hardware() {
        let mut svm = Svm {
            hsave_phys: 0x2000,
            vmcb_phys: 0x5000,
            guest_asid: 1,
            active: true,
            owns_svm_operation: false,
            started: true,
            run_context: SvmRunContext::default(),
        };
        let config = GuestConfig {
            boot_mode: GuestBootMode::Long64,
            nested_root: 0x7000,
            page_table_root: 0,
            entry: 0,
            stack: 0,
            boot_info: 0,
            io_permission_map: 0x8000,
            msr_permission_map: 0xb000,
            msr_state_page: 0xd000,
        };
        for address in [0, 1, u64::MAX - 4095, u64::MAX - 8191] {
            assert_eq!(unsafe { svm.drain_nested(address, config) }, Err(Error::InvalidPage));
        }
        for address in [0x1000, 0x2000, 0x4000, 0x5000] {
            assert_eq!(unsafe { svm.drain_nested(address, config) }, Err(Error::InvalidState));
        }
    }

    #[test]
    fn port_io_never_reaches_the_host() {
        let rax = 0x1234_5678_1234_5678;
        assert_eq!(absent_port(0x0cf9_0010, rax), Some(rax));
        assert_eq!(absent_port(0x0071_0011, rax), Some(rax & !0xff));
        assert_eq!(absent_port(0x0011, rax), Some(rax | 0xff));
        assert_eq!(absent_port(0x0021, rax), Some(rax | 0xffff));
        assert_eq!(absent_port(0x0041, rax), Some(0xffff_ffff));
        assert_eq!(absent_port(0x0015, rax), None);
        assert_eq!(absent_port(0x0031, rax), None);
    }

    #[test]
    fn svm_control_pages_must_be_aligned() {
        assert_eq!(validate_page(0x1234), Err(Error::InvalidPage));
        assert_eq!(validate_page(0x4000), Ok(()));
    }

    #[test]
    fn assembly_context_offsets_include_all_guest_scratch_registers() {
        assert_eq!(core::mem::offset_of!(SvmRunContext, rcx), 80);
        assert_eq!(core::mem::offset_of!(SvmRunContext, r8), 88);
        assert_eq!(core::mem::offset_of!(SvmRunContext, r11), 112);
        assert_eq!(core::mem::offset_of!(SvmRunContext, guest_fx), 128);
        assert_eq!(core::mem::offset_of!(SvmRunContext, host_fx), 640);
        assert_eq!(core::mem::size_of::<SvmRunContext>(), 1152);
    }

    #[test]
    fn svm_guest_asids_exclude_zero_and_the_reported_limit() {
        assert!(!valid_guest_asid(0, 16));
        assert!(valid_guest_asid(1, 16));
        assert!(valid_guest_asid(15, 16));
        assert!(!valid_guest_asid(16, 16));
    }

    #[test]
    fn efer_lme_can_change_only_while_paging_is_disabled() {
        assert_eq!(
            updated_guest_efer(EFER_SVME, 0, EFER_SVME | EFER_LME),
            Some(EFER_SVME | EFER_LME)
        );
        assert_eq!(
            updated_guest_efer(EFER_SVME, CR0_PAGING, EFER_SVME | EFER_LME),
            None
        );
        assert_eq!(updated_guest_efer(EFER_SVME, 0, 0), None);
    }
}
