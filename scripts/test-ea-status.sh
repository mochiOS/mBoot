#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ipm=${IPM_DIR:?set IPM_DIR to the IPM repository}
abi=${MNU_ABI_DIR:?set MNU_ABI_DIR to mnu/crates/abi}
bootui=${BOOTUI_DIR:?set BOOTUI_DIR to the pinned BootUI repository}
logo=${MBOOT_UI_LOGO:?set MBOOT_UI_LOGO to the mochiOS boot logo}
qemu=${QEMU:-qemu-system-x86_64}
mode=${1:-mapping}
case $mode in
    mapping) system=SYSTEM.ELF; default_log=ea-status.log ;;
    write) system=SYSTEM-write.ELF; default_log=ea-status-write.log ;;
    execute) system=SYSTEM-execute.ELF; default_log=ea-status-execute.log ;;
    eap1-status) system=SYSTEM.ELF; default_log=ea-eap1-status.log ;;
    ea01-submit) system=SYSTEM.ELF; default_log=ea-ea01-submit.log ;;
    *) printf 'Usage: %s [mapping|write|execute|eap1-status|ea01-submit]\n' "$0" >&2; exit 2 ;;
esac
result_log=${EA_STATUS_LOG:-"$root/output/$default_log"}
work=$(mktemp -d)
log="$work/serial.log"
pid=

cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    if [[ -f $log ]] && ! cp -- "$log" "$result_log"; then
        status=1
    fi
    rm -rf -- "$work"
    exit "$status"
}
trap cleanup EXIT

mkdir -p "$(dirname "$result_log")"
if [[ $mode == eap1-status || $mode == ea01-submit ]]; then
    cmake -S "$ipm" -B "$work/ipm" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DIPM_BUILD_MBOOT_STATUS_GUESTS=ON "-DIPM_MBOOT_TEST=${mode#*-}"
    cmake --build "$work/ipm" --target ipm_mboot_status_guests --parallel 2
    cp "$work/ipm/SYSTEM.ELF" "$work/ipm/APP.ELF" "$work/ipm/IPM.ELF" "$work/"
else
    make -C "$ipm" BUILD_DIR="$work" "$work/$system" "$work/APP.ELF" "$work/IPM.ELF"
fi
perl "$root/scripts/create-launch-manifest.pl" --config "$root/config/qemu-ea-status.toml" \
    --image "system=$work/$system" --image "app=$work/APP.ELF" --image "ipm=$work/IPM.ELF" \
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
mcopy -i "$esp" "$work/LAUNCH.MF" "$work/IPM.ELF" "$work/APP.ELF" ::/EFI/MBOOT/
mcopy -i "$esp" "$work/$system" ::/EFI/MBOOT/SYSTEM.ELF
cp "${OVMF_VARS:-"$root/firmware/OVMF_VARS_4M.fd"}" "$work/vars.fd"
: > "$log"

"$qemu" -accel "${HV_ACCEL:-kvm}" -cpu "${HV_CPU:-host}" -machine q35 -smp 1 -m 512 \
    -boot menu=off,strict=on \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE:-"$root/firmware/OVMF_CODE_4M.fd"}" \
    -drive "if=pflash,format=raw,file=$work/vars.fd" \
    -drive "if=none,id=esp,format=raw,file=$esp" -device virtio-blk-pci,drive=esp,bootindex=1 \
    -display none -monitor none -serial "file:$log" -net none -no-reboot -no-shutdown &
pid=$!

# The generic crash record must show the expected nested fault, GPA page, and
# HW access type. Timeouts, guest exceptions and normal exits fail the test.
expected_page_fault() {
    local record=$1
    local pattern='exit=(0x[0-9a-f]+) address=(0x[0-9a-f]+) info=(0x[0-9a-f]+)$'
    [[ $record =~ $pattern ]] || return 1
    local reason=${BASH_REMATCH[1]} address=${BASH_REMATCH[2]} info=${BASH_REMATCH[3]}
    (( (address & ~0xfff) == 0x32000 )) || return 1
    case $reason:$mode in
        # AMD APM Vol. 2: protection violation (P) with W/R or I/D set.
        0x400:write)    (( (info & 0x13) == 0x03 )) ;;
        0x400:execute)  (( (info & 0x13) == 0x11 )) ;;
        # Intel SDM Vol. 3C: EPT violation qualification, requested access.
        0x30:write)     (( (info & 0x06) == 0x02 )) ;;
        0x30:execute)   (( (info & 0x06) == 0x04 )) ;;
        *) return 1 ;;
    esac
}

read_fault_record() {
    local line
    while IFS= read -r line; do
        if [[ $line == '[mBoot] Domain 1 crashed and was isolated:'* ]]; then
            printf '%s\n' "${line%$'\r'}"
            return
        fi
    done < "$log"
}

passed() {
    if [[ $mode == mapping ]]; then
        grep -Fq '[Domain 1] EA STATUS: own result received, foreign scope, port and protected control denied' "$log" &&
            grep -Fq '[Domain 1] EA MAP: shared backing read and replaced by private backing after gate closure' "$log" &&
            grep -Fq 'Domain 1 stopped: reason=0 ' "$log"
    else
        [[ -n $fault ]] &&
            grep -Fq "[Domain 1] EA MAP: attempting $mode" "$log" &&
            grep -Fq '[Domain 4] EA MAP: IPM backing unchanged after target isolation' "$log"
    fi
}

exchange_passed() {
    grep -Fq 'Domain 1 stopped: reason=0 ' "$log" &&
        grep -Fq 'Domain 3 stopped: reason=0 ' "$log" &&
        grep -Fq 'Domain 4 stopped: reason=0 ' "$log" || return 1
    if [[ $mode == ea01-submit ]]; then
        grep -Fq '[Domain 4] EA01 SUBMIT: exactly one protected mapping issued' "$log" &&
            grep -Fq '[Domain 1] EA01 SUBMIT: mapped page observed; replay and STATUS match' "$log" &&
            grep -Fq '[Domain 1] EA01 CONTROL: old mapping revoked despite full ledger; ACK preserved stop record' "$log" &&
            grep -Fq '[Domain 3] EA01 SUBMIT: foreign scope denied' "$log"
        return
    fi
    grep -Fq '[Domain 4] EAP1 STATUS: matched MBOOT reply; stale generation and replay rejected' "$log" &&
        grep -Fq '[Domain 1] EAP1 STATUS: foreign domain denied' "$log" &&
        grep -Fq '[Domain 3] EAP1 STATUS: foreign domain denied' "$log"
}

for ((attempt = 0; attempt < ${HV_TIMEOUT_SECONDS:-45} * 10; ++attempt)); do
    if grep -Eq 'Domain ([34] crashed|[134] stopped: reason=[1-9])' "$log" || ! kill -0 "$pid" 2>/dev/null; then
        break
    fi
    fault=$(read_fault_record)
    if [[ -n $fault ]]; then
        [[ $mode == write || $mode == execute ]] && expected_page_fault "$fault" || break
    fi
    if [[ $mode == eap1-status || $mode == ea01-submit ]]; then
        if exchange_passed; then
            grep -E 'EAP1 STATUS:|EA01 (SUBMIT|CONTROL):|Domain [134] stopped: reason=0 ' "$log"
            printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
            exit 0
        fi
        if grep -Fq '[mBoot] bootstrap complete;' "$log"; then
            break
        fi
        sleep 0.1
        continue
    fi
    if passed &&
        grep -Fq '[Domain 4] EA PUBLISH: committed descriptor recovered; stale, invalid, and closed gate rejected' "$log" &&
        grep -Fq 'Domain 3 stopped: reason=0 ' "$log"; then
        grep -E 'EA (STATUS|PUBLISH|MAP):|Domain [13] stopped: reason=0 |Domain 1 crashed and was isolated:' "$log"
        printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
        exit 0
    fi
    sleep 0.1
done
tail -n 80 "$log" >&2
exit 1
