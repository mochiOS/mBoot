#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ipm=${IPM_DIR:?set IPM_DIR to the IPM repository}
abi=${MNU_ABI_DIR:?set MNU_ABI_DIR to mnu/crates/abi}
bootui=${BOOTUI_DIR:?set BOOTUI_DIR to the pinned BootUI repository}
logo=${MBOOT_UI_LOGO:?set MBOOT_UI_LOGO to the mochiOS boot logo}
qemu=${QEMU:-qemu-system-x86_64}
log=${EA_STATUS_LOG:-"$root/output/ea-status.log"}
work=$(mktemp -d)
pid=

cleanup() {
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

mkdir -p "$(dirname "$log")"
make -C "$ipm" mboot-guests BUILD_DIR="$work"
perl "$root/scripts/create-launch-manifest.pl" --config "$root/config/qemu-ea-status.toml" \
    --image "system=$work/SYSTEM.ELF" --image "app=$work/APP.ELF" --image "ipm=$work/IPM.ELF" \
    --output "$work/LAUNCH.MF"

target=${EA_CARGO_TARGET_DIR:-"$work/target"}
MBOOT_LAUNCH_MANIFEST="$work/LAUNCH.MF" MBOOT_UI_LOGO="$logo" RUSTFLAGS='-C panic=abort -C debug-assertions=yes' \
    cargo +nightly-2026-05-14 build --offline -Z build-std=core,alloc,compiler_builtins \
    --release --target x86_64-unknown-uefi --target-dir "$target" \
    --manifest-path "$root/Cargo.toml" --bin mboot --features ea-status-probe \
    --config "patch.\"https://github.com/mochiOS/mnu\".mnu-abi.path=\"$abi\"" \
    --config "patch.\"https://github.com/mochiOS/BootUI\".bootui.path=\"$bootui\""

esp="$work/esp.img"
truncate -s 64M "$esp"
mkfs.vfat -n MBOOTEASTAT "$esp" >/dev/null
mmd -i "$esp" ::/EFI ::/EFI/BOOT ::/EFI/MBOOT
mcopy -i "$esp" "$target/x86_64-unknown-uefi/release/mboot.efi" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$esp" "$work/LAUNCH.MF" "$work/IPM.ELF" "$work/SYSTEM.ELF" "$work/APP.ELF" ::/EFI/MBOOT/
cp "${OVMF_VARS:-"$root/firmware/OVMF_VARS_4M.fd"}" "$work/vars.fd"
: > "$log"

"$qemu" -accel "${HV_ACCEL:-kvm}" -cpu "${HV_CPU:-host}" -machine q35 -smp 1 -m 512 \
    -boot menu=off,strict=on \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE:-"$root/firmware/OVMF_CODE_4M.fd"}" \
    -drive "if=pflash,format=raw,file=$work/vars.fd" \
    -drive "if=none,id=esp,format=raw,file=$esp" -device virtio-blk-pci,drive=esp,bootindex=1 \
    -display none -monitor none -serial "file:$log" -net none -no-reboot -no-shutdown &
pid=$!

for ((attempt = 0; attempt < ${HV_TIMEOUT_SECONDS:-45} * 10; ++attempt)); do
    if grep -Fq 'EA STATUS: own result received, foreign scope, port and protected control denied' "$log" 2>/dev/null &&
        grep -Fq '[Domain 4] EA PUBLISH: committed descriptor recovered; stale, invalid, and closed gate rejected' "$log" &&
        grep -Fq '[Domain 1] EA MAP: shared backing read and replaced by private backing after gate closure' "$log" &&
        grep -Fq 'Domain 1 stopped: reason=0 ' "$log" && grep -Fq 'Domain 3 stopped: reason=0 ' "$log"; then
        grep -E 'EA (STATUS|PUBLISH|MAP):|Domain [13] stopped: reason=0 ' "$log"
        printf 'EA STATUS / PUBLISH / MAP PASS. Serial log: %s\n' "$log"
        exit 0
    fi
    if grep -Eq 'Domain [134] (stopped: reason=[1-9]|crashed)' "$log" 2>/dev/null || ! kill -0 "$pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
tail -n 80 "$log" >&2
exit 1
