//! ファームウェアが起動時から占有する領域の確認。機器の制御は行わない。

use super::{read_u16, read_u32, read_u8};

const INTEL_VENDOR_ID: u16 = 0x8086;
const INTEL_GRAPHICS_REQUESTER: u16 = 0x0010;
pub const INTEL_GRAPHICS_ASLS: u8 = 0xfc;
pub const INTEL_GRAPHICS_OPREGION_SIZE: u64 = 8 * 1024;
const INTEL_BDSM: u8 = 0xb0;
const INTEL_BGSM: u8 = 0xb4;
const INTEL_TOLUD: u8 = 0xbc;
const INTEL_MEMORY_BASE_MASK: u32 = 0xfff0_0000;
const MAX_INTEL_STOLEN_MEMORY: u64 = 1024 * 1024 * 1024;

/// 旧起動で転送するファームウェアのポインタを識別する。
pub fn firmware_pointer(requester: u16, offset: u16, identity: u32) -> bool {
    requester == INTEL_GRAPHICS_REQUESTER
        && offset == u16::from(INTEL_GRAPHICS_ASLS)
        && identity as u16 == INTEL_VENDOR_ID
}

/// Returns the Intel integrated graphics memory reserved below TOLUD.
///
/// The range contains both the GTT stolen area and the graphics data stolen
/// area. It is read from the Intel host bridge rather than guessed from the
/// framebuffer address. Only the conventional integrated display requester is
/// accepted so these chipset-specific registers are never interpreted for a
/// discrete GPU.
///
/// # Safety
/// The caller must exclusively own PCI configuration-space access.
pub unsafe fn intel_graphics_stolen_range(requester: u16) -> Option<(u64, u64)> {
    if requester != INTEL_GRAPHICS_REQUESTER
        || unsafe { read_u16(0, 0, 0, 0) } != INTEL_VENDOR_ID
        || unsafe { read_u8(0, 0, 0, 0x0b) } != 0x06
        || unsafe { read_u16(0, 2, 0, 0) } != INTEL_VENDOR_ID
        || unsafe { read_u8(0, 2, 0, 0x0b) } != 0x03
    {
        return None;
    }
    let bdsm = unsafe { read_u32(0, 0, 0, INTEL_BDSM) };
    let bgsm = unsafe { read_u32(0, 0, 0, INTEL_BGSM) };
    let tolud = unsafe { read_u32(0, 0, 0, INTEL_TOLUD) };
    intel_graphics_stolen_range_from_registers(bdsm, bgsm, tolud)
}

/// Returns the firmware ACPI OpRegion used by an Intel integrated display.
///
/// The ASLS register contains a 32-bit SystemMemory byte address. The
/// caller must still verify that the returned range belongs to firmware-owned
/// memory before reading it.
///
/// # Safety
/// The caller must exclusively own PCI configuration-space access.
pub unsafe fn intel_graphics_opregion_address(requester: u16) -> Option<u64> {
    if requester != INTEL_GRAPHICS_REQUESTER
        || unsafe { read_u16(0, 2, 0, 0) } != INTEL_VENDOR_ID
        || unsafe { read_u8(0, 2, 0, 0x0b) } != 0x03
    {
        return None;
    }
    intel_opregion_address_from_asls(unsafe { read_u32(0, 2, 0, INTEL_GRAPHICS_ASLS) })
}

fn intel_opregion_address_from_asls(asls: u32) -> Option<u64> {
    // i915 memremap() uses ASLS verbatim. Firmware may place the header
    // within a page; rounding down would read a different signature/VBT.
    (asls != 0 && asls != u32::MAX).then_some(u64::from(asls))
}

pub fn intel_opregion_version(image: &[u8]) -> Option<(u8, u8)> {
    // OpRegion header: signature[16], size[4], version[4], then BIOS text.
    Some((*image.get(23)?, *image.get(22)?))
}

fn intel_graphics_stolen_range_from_registers(
    bdsm: u32,
    bgsm: u32,
    tolud: u32,
) -> Option<(u64, u64)> {
    let data_base = u64::from(bdsm & INTEL_MEMORY_BASE_MASK);
    let gtt_base = u64::from(bgsm & INTEL_MEMORY_BASE_MASK);
    let top = u64::from(tolud & INTEL_MEMORY_BASE_MASK);
    let base = data_base.min(gtt_base);
    let size = top.checked_sub(base)?;
    if base == 0
        || data_base >= top
        || gtt_base >= top
        || size == 0
        || size > MAX_INTEL_STOLEN_MEMORY
    {
        return None;
    }
    Some((base, top - 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_pointer_is_specific_to_the_integrated_display() {
        assert!(firmware_pointer(0x10, 0xfc, 0x1234_8086));
        assert!(!firmware_pointer(0x10, 0xfc, 0x1234_5678));
        assert!(!firmware_pointer(0x28, 0xfc, 0x1234_8086));
        assert!(!firmware_pointer(0x10, 0xf8, 0x1234_8086));
    }

    #[test]
    fn intel_graphics_range_covers_gtt_and_data_stolen_memory() {
        assert_eq!(
            intel_graphics_stolen_range_from_registers(0x7800_0001, 0x7780_0001, 0x8000_0001),
            Some((0x7780_0000, 0x7fff_ffff))
        );
    }

    #[test]
    fn invalid_intel_graphics_ranges_are_rejected() {
        assert_eq!(intel_graphics_stolen_range_from_registers(0, 0, 0), None);
        assert_eq!(
            intel_graphics_stolen_range_from_registers(0x8000_0000, 0x7f00_0000, 0x8000_0000),
            None
        );
        assert_eq!(
            intel_graphics_stolen_range_from_registers(0x5000_0000, 0x4000_0000, 0x9000_0000),
            None
        );
    }

    #[test]
    fn opregion_version_uses_header_not_bios_text() {
        let mut header = [0_u8; 32];
        header[22] = 1;
        header[23] = 2;
        header[24..28].copy_from_slice(b"BIOS");
        assert_eq!(intel_opregion_version(&header), Some((2, 1)));
        header[22] = 0;
        assert_eq!(intel_opregion_version(&header), Some((2, 0)));
        header[23] = 3;
        assert_eq!(intel_opregion_version(&header), Some((3, 0)));
        assert_eq!(intel_opregion_version(&header[..23]), None);
    }

    #[test]
    fn opregion_asls_preserves_firmware_byte_address() {
        assert_eq!(
            intel_opregion_address_from_asls(0x43ab_d018),
            Some(0x43ab_d018)
        );
        assert_eq!(
            intel_opregion_address_from_asls(0x43ab_d000),
            Some(0x43ab_d000)
        );
        assert_eq!(intel_opregion_address_from_asls(0), None);
        assert_eq!(intel_opregion_address_from_asls(u32::MAX), None);
    }
}
