use crate::CpuidResult;

pub const MAX_BASIC_LEAF: u32 = 0x0b;
pub const MAX_EXTENDED_LEAF: u32 = 0x8000_0008;
pub const MAX_HYPERVISOR_LEAF: u32 = 0x4000_0002;

const INTEL_CPU_VENDOR: [u8; 12] = *b"GenuineIntel";
const AMD_CPU_VENDOR: [u8; 12] = *b"AuthenticAMD";
const HYPERVISOR_VENDOR: [u8; 12] = *b"MochiOSmBoot";
const CPU_BRAND: [u8; 48] = *b"mochiOS Virtual CPU                             ";

const LEAF1_ECX_X2APIC: u32 = 1 << 21;
const LEAF1_ECX_HYPERVISOR: u32 = 1 << 31;
const LEAF1_EDX_BASELINE: u32 = (1 << 0)
    | (1 << 4)
    | (1 << 5)
    | (1 << 6)
    | (1 << 8)
    | (1 << 9)
    | (1 << 15)
    | (1 << 23)
    | (1 << 24)
    | (1 << 25)
    | (1 << 26);
const EXTENDED_EDX_NX: u32 = 1 << 20;
const EXTENDED_EDX_LONG_MODE: u32 = 1 << 29;
const EXTENDED_EDX_SYSCALL: u32 = 1 << 11;

/// Linux programs its periodic APIC count from the reported TSC frequency.
/// One tick per millisecond is one kHz. Prefer the architectural frequency.
pub fn guest_tsc_khz(frequency_hz: Option<u64>, measured_ticks_per_ms: u64) -> u32 {
    let usable = |khz| u32::try_from(khz).ok().filter(|value| *value != 0);
    frequency_hz
        .and_then(|hz| usable(hz / 1_000))
        .or_else(|| usable(measured_ticks_per_ms))
        .unwrap_or(1_000_000)
}

/// 命令選択に使う仮想 CPU の識別情報と機能。実行中に変わる時刻や共有窓は含めない。
pub fn code_profile(backend: u32) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut profile = Sha256::new();
    profile.update(b"mBoot-x86-code-v1");
    profile.update(backend.to_le_bytes());
    for leaf in [0, 1, 7, 0x8000_0001, 0x8000_0008] {
        let value = query(leaf, 0, 0, 1, 0, backend, 0, 0);
        for field in [value.eax, value.ebx, value.ecx, value.edx] {
            profile.update(field.to_le_bytes());
        }
    }
    profile.finalize().into()
}

/// Returns the stable CPU model exposed to a mochiOS domain.
///
/// `apic_id` and `vcpu_count` describe the domain, not the physical host.
pub fn query(
    leaf: u32,
    subleaf: u32,
    apic_id: u32,
    vcpu_count: u32,
    tsc_frequency_khz: u32,
    hypervisor_backend: u32,
    grant_window_start: u64,
    grant_window_size: u64,
) -> CpuidResult {
    match leaf {
        // glibc's unknown-vendor path does not read leaf 1, leaving even
        // baseline x86-64 ISA features unset. Keep the hardware vendor family;
        // the independent hypervisor leaf still identifies mBoot.
        0 => vendor_leaf(
            MAX_BASIC_LEAF,
            if hypervisor_backend == mnu_abi::hypervisor::HYPERVISOR_BACKEND_AMD_SVM {
                AMD_CPU_VENDOR
            } else {
                INTEL_CPU_VENDOR
            },
            false,
        ),
        1 => CpuidResult {
            eax: 0x0000_06a0,
            ebx: ((apic_id & 0xff) << 24) | (vcpu_count.clamp(1, 0xff) << 16),
            ecx: LEAF1_ECX_X2APIC | LEAF1_ECX_HYPERVISOR,
            edx: LEAF1_EDX_BASELINE,
        },
        // FSGSBASE lets a guest manage its thread-local FS/GS values without
        // granting access to arbitrary host MSRs.
        7 if subleaf == 0 => CpuidResult {
            ebx: 1,
            ..CpuidResult::default()
        },
        0x0b => topology_leaf(subleaf, apic_id, vcpu_count),
        0x4000_0000 => vendor_leaf(MAX_HYPERVISOR_LEAF, HYPERVISOR_VENDOR, true),
        // mBoot interface leaf: ABI version, virtual TSC kHz, backend ID.
        0x4000_0001 => CpuidResult {
            eax: 1,
            ebx: tsc_frequency_khz,
            ecx: hypervisor_backend,
            ..CpuidResult::default()
        },
        // Domain-local Grant window. Values are guest physical addresses.
        0x4000_0002 => CpuidResult {
            eax: grant_window_start as u32,
            ebx: (grant_window_start >> 32) as u32,
            ecx: grant_window_size as u32,
            edx: (grant_window_size >> 32) as u32,
        },
        0x8000_0000 => CpuidResult {
            eax: MAX_EXTENDED_LEAF,
            ..CpuidResult::default()
        },
        0x8000_0001 => CpuidResult {
            edx: EXTENDED_EDX_SYSCALL | EXTENDED_EDX_NX | EXTENDED_EDX_LONG_MODE,
            ..CpuidResult::default()
        },
        0x8000_0002..=0x8000_0004 => brand_leaf(leaf),
        0x8000_0008 => CpuidResult {
            // The initial model permits 64 GiB of guest physical addresses and
            // uses the conventional four-level, 48-bit linear address space.
            eax: 36 | (48 << 8),
            ..CpuidResult::default()
        },
        _ => CpuidResult::default(),
    }
}

fn vendor_leaf(max_leaf: u32, vendor: [u8; 12], hypervisor_order: bool) -> CpuidResult {
    let first = u32::from_le_bytes(vendor[0..4].try_into().unwrap());
    let second = u32::from_le_bytes(vendor[4..8].try_into().unwrap());
    let third = u32::from_le_bytes(vendor[8..12].try_into().unwrap());
    if hypervisor_order {
        CpuidResult {
            eax: max_leaf,
            ebx: first,
            ecx: second,
            edx: third,
        }
    } else {
        CpuidResult {
            eax: max_leaf,
            ebx: first,
            ecx: third,
            edx: second,
        }
    }
}

fn topology_leaf(subleaf: u32, apic_id: u32, vcpu_count: u32) -> CpuidResult {
    let logical_processors = vcpu_count.clamp(1, u16::MAX.into());
    match subleaf {
        0 => CpuidResult {
            eax: 0,
            ebx: 1,
            ecx: 1 << 8,
            edx: apic_id,
        },
        1 => CpuidResult {
            eax: logical_processors.next_power_of_two().trailing_zeros(),
            ebx: logical_processors,
            ecx: (2 << 8) | 1,
            edx: apic_id,
        },
        _ => CpuidResult {
            edx: apic_id,
            ..CpuidResult::default()
        },
    }
}

fn brand_leaf(leaf: u32) -> CpuidResult {
    let offset = ((leaf - 0x8000_0002) * 16) as usize;
    let word = |index: usize| {
        u32::from_le_bytes(
            CPU_BRAND[offset + index..offset + index + 4]
                .try_into()
                .unwrap(),
        )
    };
    CpuidResult {
        eax: word(0),
        ebx: word(4),
        ecx: word(8),
        edx: word(12),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_query(
        leaf: u32,
        subleaf: u32,
        apic_id: u32,
        vcpu_count: u32,
        tsc_frequency_khz: u32,
        hypervisor_backend: u32,
    ) -> CpuidResult {
        query(
            leaf,
            subleaf,
            apic_id,
            vcpu_count,
            tsc_frequency_khz,
            hypervisor_backend,
            0x3ff_0000,
            0x1_0000,
        )
    }

    #[test]
    fn linux_signed_profiles_match_the_exposed_guest_cpu() {
        // Keep in sync with the profiles in scripts/linux-code-list.py.
        assert_eq!(
            code_profile(mnu_abi::hypervisor::HYPERVISOR_BACKEND_INTEL_VMX),
            [
                0xaf, 0x58, 0x73, 0xdb, 0x45, 0xd7, 0xc4, 0x91,
                0xa0, 0x86, 0x9f, 0x26, 0x61, 0xd3, 0x57, 0xa7,
                0xa5, 0x57, 0xa8, 0x97, 0x10, 0x26, 0x78, 0x63,
                0x53, 0x78, 0xa4, 0xb8, 0xf6, 0x52, 0x19, 0x47,
            ]
        );
        assert_eq!(
            code_profile(mnu_abi::hypervisor::HYPERVISOR_BACKEND_AMD_SVM),
            [
                0xb4, 0x2f, 0xf0, 0x44, 0xf7, 0xb0, 0x5d, 0x7f,
                0x8e, 0x71, 0x60, 0xe5, 0x33, 0xc0, 0xb8, 0xad,
                0x70, 0xfb, 0xd3, 0x29, 0x5a, 0x9f, 0xda, 0x57,
                0xdb, 0xce, 0xb7, 0x33, 0xcc, 0xcf, 0xf9, 0xef,
            ]
        );
    }

    #[test]
    fn cpu_vendor_is_recognized_without_exposing_extra_features() {
        for (backend, expected) in [(1, INTEL_CPU_VENDOR), (2, AMD_CPU_VENDOR)] {
            let vendor = test_query(0, 0, 0, 1, 2_400_000, backend);
            let bytes = [vendor.ebx, vendor.edx, vendor.ecx]
                .map(u32::to_le_bytes)
                .concat();
            assert_eq!(bytes.as_slice(), expected);
            let features = test_query(1, 0, 0, 1, 2_400_000, backend);
            assert_eq!(features.edx, LEAF1_EDX_BASELINE);
            assert_eq!(features.ecx, LEAF1_ECX_X2APIC | LEAF1_ECX_HYPERVISOR);
        }
    }

    #[test]
    fn hides_nested_virtualization_and_identifies_mboot() {
        let features = test_query(1, 0, 0, 1, 2_400_000, 1);
        assert_eq!(features.ecx & (1 << 5), 0);
        assert_ne!(features.ecx & LEAF1_ECX_HYPERVISOR, 0);
        assert_ne!(features.ecx & LEAF1_ECX_X2APIC, 0);
        assert_eq!(
            test_query(0x8000_0001, 0, 0, 1, 2_400_000, 1).ecx & (1 << 2),
            0
        );

        let vendor = test_query(0x4000_0000, 0, 0, 1, 2_400_000, 1);
        let bytes = [vendor.ebx, vendor.ecx, vendor.edx]
            .map(u32::to_le_bytes)
            .concat();
        assert_eq!(bytes, HYPERVISOR_VENDOR);
    }

    #[test]
    fn reports_domain_topology_instead_of_host_topology() {
        let leaf = test_query(0x0b, 1, 3, 4, 2_400_000, 1);
        assert_eq!(leaf.eax, 2);
        assert_eq!(leaf.ebx, 4);
        assert_eq!(leaf.edx, 3);
    }

    #[test]
    fn unsupported_leaves_are_empty() {
        assert_eq!(
            test_query(0x1234_5678, 0, 0, 1, 2_400_000, 1),
            CpuidResult::default()
        );
        assert_eq!(test_query(7, 1, 0, 1, 2_400_000, 1), CpuidResult::default());
    }

    #[test]
    fn prefers_architectural_frequency_then_firmware_calibration() {
        assert_eq!(guest_tsc_khz(Some(3_700_000_000), 3_701_000), 3_700_000);
        assert_eq!(guest_tsc_khz(None, 3_701_000), 3_701_000);
        assert_eq!(guest_tsc_khz(Some(0), 3_701_000), 3_701_000);
        assert_eq!(guest_tsc_khz(None, 0), 1_000_000);
        assert_eq!(guest_tsc_khz(None, u64::MAX), 1_000_000);
    }

    #[test]
    fn reports_the_virtual_tsc_frequency_to_guests() {
        let leaf = test_query(0x4000_0001, 0, 0, 1, 2_400_000, 2);
        assert_eq!(leaf.ebx, 2_400_000);
        assert_eq!(leaf.ecx, 2);
    }

    #[test]
    fn reports_the_domain_grant_window() {
        let leaf = test_query(0x4000_0002, 0, 0, 1, 2_400_000, 2);
        assert_eq!(
            u64::from(leaf.eax) | (u64::from(leaf.ebx) << 32),
            0x3ff_0000
        );
        assert_eq!(u64::from(leaf.ecx) | (u64::from(leaf.edx) << 32), 0x1_0000);
    }
}
