#!/usr/bin/env bash
set -euo pipefail

mdriver_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
output=${1:-"$mdriver_dir/output"}
images_dir="$output/images"
artifacts_dir="$mdriver_dir/output/artifacts"
kernel_configs=("$output"/build/linux-*/.config)

for source_file in "$images_dir/vmlinux" "$images_dir/rootfs.cpio.gz"; do
    [[ -f "$source_file" ]] || {
        printf 'mDriver build: missing %s\n' "$source_file" >&2
        exit 1
    }
done

if [[ ${#kernel_configs[@]} -ne 1 ]] || [[ ! -f "${kernel_configs[0]}" ]]; then
    printf 'mDriver build: final Linux configuration was not found\n' >&2
    exit 1
fi

if [[ ${2:-} == input ]]; then
    artifacts_dir+=/input
    for option in MBOOT_GUEST X86_MBOOT_GUEST USB_XHCI_PCI USB_HID HID_GENERIC; do
        grep -qx "CONFIG_${option}=y" "${kernel_configs[0]}" || {
            echo "mDriver input: missing $option" >&2
            exit 1
        }
    done
    if grep -E '^CONFIG_(USB_STORAGE|USB_UAS|ATA|SCSI|BLK_DEV_NVME|MODULES|DRM)=[ym]$' "${kernel_configs[0]}"; then
        echo "mDriver input: unexpected drivers or modules" >&2
        exit 1
    fi
    rm -f "$artifacts_dir/SHA256SUMS" "$artifacts_dir/inputs"
fi

mkdir -p "$artifacts_dir"
cp "$images_dir/vmlinux" "$artifacts_dir/vmlinux.new"
# Linux identifies compressed initramfs archives from their contents. Keep the
# stable artifact name consumed by mBoot while avoiding a large uncompressed
# copy in every boot image.
cp "$images_dir/rootfs.cpio.gz" "$artifacts_dir/initramfs.cpio.new"
cp "${kernel_configs[0]}" "$artifacts_dir/linux.config.new"
mv "$artifacts_dir/vmlinux.new" "$artifacts_dir/vmlinux"
mv "$artifacts_dir/initramfs.cpio.new" "$artifacts_dir/initramfs.cpio"
mv "$artifacts_dir/linux.config.new" "$artifacts_dir/linux.config"
if [[ ${2:-} == input ]]; then
    (cd "$artifacts_dir" && sha256sum vmlinux initramfs.cpio linux.config >SHA256SUMS)
fi
