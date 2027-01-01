#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
kernel=$MDRIVER_KERNEL
archive=$MDRIVER_INITRAMFS
: "${kernel:?MDRIVER_KERNEL is required}"
: "${archive:?MDRIVER_INITRAMFS is required}"
: "${MOCHIOS_INITFS:?MOCHIOS_INITFS is required}"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
image=$work/driver.img
payload=$work/initramfs.cpio
build=("$1" image CONFIG="$PWD/config/qemu-isolated-nvme.toml"
       IMAGE="$image" PXE_DIR="$work/pxe" UEFI_NET_DIR=
       MDRIVER_KERNEL="$kernel" MDRIVER_INITRAMFS="$payload")

# キャッシュ判定と、完成した ESP に格納された内容の両方を確認する。
check_image() {
    local sector
    "${build[@]}" > "$work/build.log" 2>&1 || { tail -30 "$work/build.log" >&2; exit 1; }
    sector=$(LC_ALL=C sgdisk -i 1 "$image" | awk '/^First sector:/ {print $3}')
    [[ $sector =~ ^[1-9][0-9]*$ ]]
    mcopy -i "$image@@$((sector * 512))" ::/EFI/MBOOT/MDRIVER.ELF - | cmp - "$kernel"
    mcopy -i "$image@@$((sector * 512))" ::/EFI/MBOOT/MDRIVER.CPIO - | cmp - "$payload"
}

cp -p "$archive" "$payload"
check_image
first=$(stat -c '%i %y' "$image")
check_image
[[ $(stat -c '%i %y' "$image") == "$first" ]]

# 展開後の内容と更新時刻は保ち、圧縮されたバイト列だけを変える。
gzip -dc "$archive" | gzip -n -1 > "$payload"
if cmp -s "$archive" "$payload"; then
    gzip -dc "$archive" | gzip -n -6 > "$payload"
fi
if cmp -s "$archive" "$payload"; then
    echo 'test-driver-image-cache: expected distinct initramfs encodings' >&2
    exit 1
fi
touch -r "$archive" "$payload"
check_image

# 署名必須へ切り替えた後に未署名のディスクを返してはいけない。
if MBOOT_REQUIRE_SECURE_BOOT=1 "${build[@]}" > "$work/sign.log" 2>&1; then
    echo 'test-driver-image-cache: reused an unsigned image' >&2
    exit 1
fi
grep -Fq 'Secure Boot requires a signed EFI application' "$work/sign.log"
echo 'test-driver-image-cache: PASS'
