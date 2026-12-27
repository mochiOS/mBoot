use core::arch::{asm, x86_64::__cpuid, x86_64::_rdtsc};
use core::sync::atomic::{AtomicU64, Ordering};

use super::{read_msr, write_msr};

pub const VECTOR: u8 = 0xf0;

const IA32_APIC_BASE: u32 = 0x1b;
const IA32_TSC_DEADLINE: u32 = 0x6e0;
const APIC_ENABLE: u64 = 1 << 11;
pub(super) const X2APIC_ENABLE: u64 = 1 << 10;
pub(super) const X2APIC_EOI: u32 = 0x80b;
const X2APIC_TPR: u32 = 0x808;
const X2APIC_SIVR: u32 = 0x80f;
const X2APIC_LVT_TIMER: u32 = 0x832;
const X2APIC_LVT_LINT0: u32 = 0x835;
const X2APIC_LVT_LINT1: u32 = 0x836;
const X2APIC_INITIAL_COUNT: u32 = 0x838;
const X2APIC_CURRENT_COUNT: u32 = 0x839;
const X2APIC_DIVIDE: u32 = 0x83e;
const SIVR_ENABLE: u32 = 1 << 8;
const LVT_MASKED: u32 = 1 << 16;
const LVT_PERIODIC: u32 = 1 << 17;
const LVT_TSC_DEADLINE: u32 = 1 << 18;
const DIVIDE_BY_16: u32 = 0x3;
const INITIAL_COUNT: u32 = 1_000_000;

static TSC_DEADLINE_INTERVAL: AtomicU64 = AtomicU64::new(0);

const HYPERVISOR: u32 = 1 << 31;
const KVM: [u32; 3] = [
    u32::from_le_bytes(*b"KVMK"),
    u32::from_le_bytes(*b"VMKV"),
    u32::from_le_bytes(*b"M\0\0\0"),
];
const KVM_FREQUENCY: u32 = 0x4000_0010;

fn kvm_x2apic(base: u64, features: u32, vendor: [u32; 3]) -> bool {
    const X2APIC: u32 = 1 << 21;

    base & (APIC_ENABLE | X2APIC_ENABLE) == APIC_ENABLE
        && features & (X2APIC | HYPERVISOR) == X2APIC | HYPERVISOR
        && vendor == KVM
}

/// Use a single ICR write for KVM wakeups. Keep firmware's APIC mode on
/// physical systems, where interrupt remapping policy can restrict x2APIC.
///
/// # Safety
/// Call on the owning host CPU after firmware teardown with interrupts
/// disabled, before configuring its local timer or dispatching guest work.
pub unsafe fn prepare_local_apic() -> u64 {
    let base = unsafe { read_msr(IA32_APIC_BASE) };
    let features = __cpuid(1).ecx;
    let id = __cpuid(0x4000_0000);
    if !kvm_x2apic(base, features, [id.ebx, id.ecx, id.edx]) {
        return base;
    }

    // SAFETY: KVM advertises x2APIC and the local APIC is already enabled.
    // Preserve the base and BSP flag. Use the actual mode for subsequent IPIs.
    unsafe {
        write_msr(IA32_APIC_BASE, base | X2APIC_ENABLE);
        read_msr(IA32_APIC_BASE)
    }
}

/// Starts a Local APIC timer for vCPU time slicing.
///
/// A calibrated TSC deadline supplies 1 ms slices when the CPU reports enough
/// frequency information. Older CPUs use a conservative periodic APIC count.
pub unsafe fn initialize() -> bool {
    let apic_base = unsafe { read_msr(IA32_APIC_BASE) };
    if apic_base & APIC_ENABLE == 0 {
        return false;
    }
    if apic_base & X2APIC_ENABLE != 0 {
        unsafe {
            write_msr(X2APIC_SIVR, u64::from(SIVR_ENABLE | 0xff));
            write_msr(X2APIC_TPR, 0);
            write_msr(X2APIC_LVT_LINT0, u64::from(LVT_MASKED));
            write_msr(X2APIC_LVT_LINT1, u64::from(LVT_MASKED));
        }
        if initialize_tsc_deadline(true) {
            return true;
        }
        unsafe {
            write_msr(X2APIC_DIVIDE, u64::from(DIVIDE_BY_16));
            write_msr(
                X2APIC_LVT_TIMER,
                u64::from(LVT_PERIODIC | u32::from(VECTOR)),
            );
            write_msr(X2APIC_INITIAL_COUNT, u64::from(INITIAL_COUNT));
        }
        return true;
    }

    if __cpuid(1).edx & (1 << 9) == 0 {
        return false;
    }
    let base = (apic_base & 0xffff_f000) as *mut u32;
    unsafe {
        write_mmio(base, 0x0f0, SIVR_ENABLE | 0xff);
        write_mmio(base, 0x080, 0);
        write_mmio(base, 0x350, LVT_MASKED);
        write_mmio(base, 0x360, LVT_MASKED);
    }
    if initialize_tsc_deadline(false) {
        return true;
    }
    unsafe {
        write_mmio(base, 0x3e0, DIVIDE_BY_16);
        write_mmio(base, 0x320, LVT_PERIODIC | u32::from(VECTOR));
        write_mmio(base, 0x380, INITIAL_COUNT);
    }
    true
}

pub fn acknowledge() {
    let apic_base = unsafe { read_msr(IA32_APIC_BASE) };
    if apic_base & X2APIC_ENABLE != 0 {
        unsafe { write_msr(X2APIC_EOI, 0) };
    } else {
        let base = (apic_base & 0xffff_f000) as *mut u32;
        unsafe { write_mmio(base, 0x0b0, 0) };
    }
}

fn initialize_tsc_deadline(x2apic: bool) -> bool {
    let features = __cpuid(1);
    if features.ecx & (1 << 24) == 0 {
        return false;
    }
    let Some(frequency) = tsc_frequency_hz() else {
        return false;
    };
    let interval = frequency / 1_000;
    if interval == 0 {
        return false;
    }
    if x2apic {
        unsafe {
            write_msr(
                X2APIC_LVT_TIMER,
                u64::from(LVT_TSC_DEADLINE | u32::from(VECTOR)),
            )
        };
    } else {
        let apic_base = unsafe { read_msr(IA32_APIC_BASE) };
        let base = (apic_base & 0xffff_f000) as *mut u32;
        unsafe { write_mmio(base, 0x320, LVT_TSC_DEADLINE | u32::from(VECTOR)) };
    }
    TSC_DEADLINE_INTERVAL.store(interval, Ordering::Release);
    true
}

// 周期 APIC の初期値を超える設定は、従来より制御が戻るのを遅らせるため使わない。
fn slice_count(first: u32, last: u32, elapsed: u64, ticks_per_ms: u64) -> Option<u32> {
    if ticks_per_ms == 0 || elapsed < ticks_per_ms || elapsed / ticks_per_ms >= 2 {
        return None;
    }
    let delta = first.checked_sub(last)?;
    let count = u64::from(delta).checked_mul(ticks_per_ms)? / elapsed;
    (1..=u64::from(INITIAL_COUNT)).contains(&count).then_some(count as u32)
}

// ホストでの休止などで外れた値を採用しない。中央値と近い測定値がもう一つ必要。
fn stable_count(mut samples: [u32; 3]) -> Option<u32> {
    samples.sort_unstable();
    let [low, middle, high] = samples;
    let gap = (middle - low).min(high - middle);
    (middle != 0 && gap <= middle / 20).then_some(middle)
}

// 校正中だけカウンタを最大値から開始し、測定区間内の再装填を避ける。
fn measure_slice(ticks_per_ms: u64, current: impl Fn() -> u32) -> Option<u32> {
    let first = current();
    if first < u32::MAX / 2 {
        return None;
    }
    let start = now();
    for _ in 0..1_000_000 {
        let elapsed = now().checked_sub(start)?;
        if elapsed >= ticks_per_ms {
            return slice_count(first, current(), elapsed, ticks_per_ms);
        }
        core::hint::spin_loop();
    }
    None
}

/// 機器の再検査を実行する CPU で、割り込み周期をスケジューラの 1 ms に合わせる。
///
/// # Safety
/// mBoot がこの CPU の APIC を初期化した後、割り込み禁止かつゲスト停止中に一度だけ呼ぶ。
pub unsafe fn review_period(ticks_per_ms: u64) -> Option<(&'static str, u64)> {
    let interval = TSC_DEADLINE_INTERVAL.load(Ordering::Acquire);
    if interval != 0 {
        return Some(("tsc", interval));
    }

    let apic = unsafe { read_msr(IA32_APIC_BASE) };
    if apic & APIC_ENABLE == 0 || ticks_per_ms == 0 {
        return None;
    }
    let x2 = apic & X2APIC_ENABLE != 0;
    let base = (apic & 0xffff_f000) as *mut u32;
    let current = || unsafe {
        if x2 {
            read_msr(X2APIC_CURRENT_COUNT) as u32
        } else {
            base.byte_add(0x390).read_volatile()
        }
    };

    let reload = |count: u32| unsafe {
        if x2 {
            write_msr(X2APIC_INITIAL_COUNT, u64::from(count));
        } else {
            write_mmio(base, 0x380, count);
        }
    };

    reload(u32::MAX);
    let samples = core::array::from_fn(|_| measure_slice(ticks_per_ms, current).unwrap_or(0));
    let count = stable_count(samples);
    reload(count.unwrap_or(INITIAL_COUNT));
    count.map(|value| ("apic", u64::from(value)))
}

/// Arms a fresh deadline immediately before entering a guest. This prevents a
/// slow host-side scheduling pass from consuming the next guest's whole slice.
pub(crate) fn prepare_entry() {
    let interval = TSC_DEADLINE_INTERVAL.load(Ordering::Acquire);
    if interval != 0 {
        unsafe { write_msr(IA32_TSC_DEADLINE, _rdtsc().wrapping_add(interval)) };
    }
}

fn idle_deadline(observed: u64, current: u64, wake_at: u64, interval: u64) -> Option<u64> {
    if current < observed || current >= wake_at {
        return None;
    }
    Some(current.saturating_add(interval).min(wake_at))
}

/// ゲスト退出時に消費した単発割り込みを待機前に再設定する。
/// 期限到来・時計逆行なら眠らず、呼び出し側で状態を再確認する。
pub fn prepare_idle(observed: u64, wake_at: u64) -> bool {
    let interval = TSC_DEADLINE_INTERVAL.load(Ordering::Acquire);
    let Some(deadline) = idle_deadline(observed, now(), wake_at, interval) else {
        return false;
    };
    // 周期 APIC は待機中も動き続ける。
    if interval != 0 {
        unsafe { write_msr(IA32_TSC_DEADLINE, deadline) };
    }
    true
}

/// Returns the monotonic counter used by virtual Local APIC timers.
pub fn now() -> u64 {
    unsafe { _rdtsc() }
}

// QEMU が仮想 TSC の周波数を公開するときだけ kHz から Hz に換算する。
fn kvm_tsc_hz(vendor: [u32; 3], maximum: u32, read_khz: impl FnOnce() -> u32) -> Option<u64> {
    if vendor != KVM || maximum < KVM_FREQUENCY {
        return None;
    }
    let khz = read_khz();
    (khz != 0).then_some(u64::from(khz) * 1_000)
}

pub fn tsc_frequency_hz() -> Option<u64> {
    if __cpuid(1).ecx & HYPERVISOR != 0 {
        let id = __cpuid(0x4000_0000);
        let hz = kvm_tsc_hz([id.ebx, id.ecx, id.edx], id.eax, || __cpuid(KVM_FREQUENCY).eax);
        if hz.is_some() {
            return hz;
        }
    }
    let maximum_leaf = __cpuid(0).eax;
    if maximum_leaf >= 0x15 {
        let ratio = __cpuid(0x15);
        if ratio.eax != 0 && ratio.ebx != 0 && ratio.ecx != 0 {
            return u64::from(ratio.ecx)
                .checked_mul(u64::from(ratio.ebx))?
                .checked_div(u64::from(ratio.eax));
        }
    }
    if maximum_leaf >= 0x16 {
        let frequency = __cpuid(0x16).eax & 0xffff;
        if frequency != 0 {
            return Some(u64::from(frequency) * 1_000_000);
        }
    }
    None
}

unsafe fn write_mmio(base: *mut u32, offset: usize, value: u32) {
    unsafe {
        base.byte_add(offset).write_volatile(value);
        asm!("mfence", options(nostack, preserves_flags));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_never_sleeps_past_a_known_boundary() {
        assert_eq!(idle_deadline(100, 101, 150, 10), Some(111));
        assert_eq!(idle_deadline(100, 149, 150, 10), Some(150));
        assert_eq!(idle_deadline(100, 150, 150, 10), None);
        assert_eq!(idle_deadline(100, 151, 150, 0), None);
        assert_eq!(idle_deadline(100, 99, 150, 10), None);
        assert_eq!(idle_deadline(0, u64::MAX - 1, u64::MAX, 10), Some(u64::MAX));
    }

    #[test]
    fn periodic_count_needs_two_consistent_samples() {
        assert_eq!(stable_count([0, 0, 0]), None);
        assert_eq!(stable_count([200, 0, 0]), None);
        assert_eq!(stable_count([100, 120, 140]), None);
        assert_eq!(stable_count([105, 0, 100]), Some(100));
        assert_eq!(stable_count([999, 100, 99]), Some(100));
    }

    #[test]
    fn periodic_count_scales_to_one_millisecond() {
        assert_eq!(slice_count(400_000, 306_250, 5_400_000, 3_600_000), Some(62_500));
        assert_eq!(slice_count(100, 200, 1000, 1000), None);
        assert_eq!(slice_count(100, 100, 1000, 1000), None);
        assert_eq!(slice_count(100, 10, 2000, 1000), None);
        assert_eq!(slice_count(100, 10, 999, 1000), None);
        assert_eq!(slice_count(100, 10, 1000, 0), None);
        assert_eq!(slice_count(100, 10, u64::MAX, u64::MAX), None);
    }

    #[test]
    fn only_read_an_advertised_kvm_clock() {
        assert_eq!(kvm_tsc_hz([0; 3], KVM_FREQUENCY, || unreachable!()), None);
        assert_eq!(kvm_tsc_hz(KVM, KVM_FREQUENCY - 1, || unreachable!()), None);
        assert_eq!(kvm_tsc_hz(KVM, KVM_FREQUENCY, || 0), None);
        assert_eq!(kvm_tsc_hz(KVM, KVM_FREQUENCY, || 3_800_125), Some(3_800_125_000));
    }

    #[test]
    fn only_switch_enabled_legacy_apics_on_capable_kvm_hosts() {
        let vendor = [0x4b4d564b, 0x564b4d56, 0x0000004d];
        let features = (1 << 31) | (1 << 21);
        let base = 0xfee0_0900;

        assert!(kvm_x2apic(base, features, vendor));
        assert!(!kvm_x2apic(base & !APIC_ENABLE, features, vendor));
        assert!(!kvm_x2apic(base | X2APIC_ENABLE, features, vendor));
        assert!(!kvm_x2apic(base, 1 << 21, vendor));
        assert!(!kvm_x2apic(base, 1 << 31, vendor));
        assert!(!kvm_x2apic(base, features, [0; 3]));
    }
}
