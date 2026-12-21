#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ipm=${IPM_DIR:-"$root/../ipm"}
abi=${MNU_ABI_DIR:-"$root/../core/crates/abi"}
bootui=${BOOTUI_DIR:-"$root/../libraries/bootui"}
logo=${MBOOT_UI_LOGO:-"$root/../resources/system/icons/mochimochi-kun.png"}
qemu=${QEMU:-qemu-system-x86_64}
features=ea-protected
measure=OFF
mode=${1:-mapping}
case $mode in
    mapping) fixture=submit; default_log=ea-status.log ;;
    range|revoke|write|execute) fixture=$mode; default_log=ea-status-$mode.log ;;
    latency) fixture=service; measure=ON; default_log=ea-latency.log ;;
    service) fixture=service; default_log=ea-ipm-service.log ;;
    reply-loss) fixture=service; features=ea-reply-loss-test; default_log=ea-reply-loss.log ;;
    publish-close) fixture=publish-close; features=ea-publish-close-test; default_log=ea-publish-close.log ;;
    modules|modules-import|modules-reject) fixture=service; default_log=ea-$mode.log ;;
    failure) fixture=failure; default_log=ea-ipm-failure.log ;;
    eap1-status) fixture=status; default_log=ea-eap1-status.log ;;
    ea01-submit) fixture=submit; default_log=ea-ea01-submit.log ;;
    *) printf 'Usage: %s [mapping|range|revoke|write|execute|service|latency|reply-loss|publish-close|modules|modules-import|modules-reject|failure|eap1-status|ea01-submit]\n' "$0" >&2; exit 2 ;;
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
cmake -S "$ipm" -B "$work/ipm" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DIPM_BUILD_MBOOT_STATUS_GUESTS=ON "-DIPM_MBOOT_TEST=$fixture" "-DIPM_MEASURE_STATUS=$measure"
cmake --build "$work/ipm" --target ipm_mboot_status_guests --parallel 2
cp "$work/ipm/SYSTEM.ELF" "$work/ipm/APP.ELF" "$work/"
if [[ $fixture == service || $fixture == publish-close ]]; then
    cp "$work/ipm/domain/IPM.ELF" "$work/"
else
    cp "$work/ipm/IPM.ELF" "$work/"
fi

config="$root/config/qemu-ea-status.toml"
modules=()
if [[ $mode == modules* ]]; then
    config="$root/config/qemu-ea-modules.toml"
    source=boot_pass.c
    [[ $mode != modules-reject ]] || source=boot_reject.c

    # Ephemeral test identity. Only the catalog and signed module enter the VM.
    openssl genpkey -algorithm ED25519 -out "$work/test.pem"
    openssl pkey -in "$work/test.pem" -outform DER | tail -c 32 > "$work/seed"
    openssl pkey -in "$work/test.pem" -pubout -outform DER | tail -c 32 > "$work/key"
    imports=()
    catalog=(--module "$work/boot.eam" "$work/key")
    files=("$work/boot.eam")
    if [[ $mode == modules-import ]]; then
        eac compile --module ::provider --version 1.0.0 --idl "$ipm/tests/provider.idl" \
            --source "$ipm/tests/provider.c" --output "$work/provider.unsigned"
        eac sign --input "$work/provider.unsigned" --key "$work/seed" --output "$work/provider.eam"
        imports=(--import "$work/provider.eam")
        catalog+=(--module "$work/provider.eam" "$work/key")
        files+=("$work/provider.eam")
    fi

    eac compile --module ::boot --version 1.0.0 --idl "$ipm/tests/boot.idl" \
        --source "$ipm/tests/$source" "${imports[@]}" --output "$work/unsigned.eam"
    eac sign --input "$work/unsigned.eam" --key "$work/seed" --output "$work/boot.eam"
    eac catalog --output "$work/catalog" "${catalog[@]}"
    cat "$work/catalog" "${files[@]}" > "$work/IPM.EAM"
    modules=(--initramfs "eam=$work/IPM.EAM")
fi

perl "$root/scripts/create-launch-manifest.pl" --config "$config" "${modules[@]}" \
    --image "system=$work/SYSTEM.ELF" --image "app=$work/APP.ELF" --image "ipm=$work/IPM.ELF" \
    --output "$work/LAUNCH.MF"

target=${EA_CARGO_TARGET_DIR:-"$work/target"}
MBOOT_LAUNCH_MANIFEST="$work/LAUNCH.MF" MBOOT_UI_LOGO="$logo" \
    RUSTFLAGS='-C panic=abort -C debug-assertions=yes --cfg curve25519_dalek_backend="serial"' \
    cargo +nightly-2026-05-14 build --offline -Z build-std=core,alloc,compiler_builtins \
    --release --target x86_64-unknown-uefi --target-dir "$target" \
    --manifest-path "$root/Cargo.toml" --bin mboot --features "$features" \
    --config "patch.\"https://github.com/mochiOS/mnu\".mnu-abi.path=\"$abi\"" \
    --config "patch.\"https://github.com/mochiOS/BootUI\".bootui.path=\"$bootui\""

esp="$work/esp.img"
truncate -s 64M "$esp"
mkfs.vfat -n MBOOTEASTAT "$esp" >/dev/null
mmd -i "$esp" ::/EFI ::/EFI/BOOT ::/EFI/MBOOT
mcopy -i "$esp" "$target/x86_64-unknown-uefi/release/mboot.efi" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$esp" "$work/LAUNCH.MF" "$work/IPM.ELF" "$work/APP.ELF" ::/EFI/MBOOT/
mcopy -i "$esp" "$work/SYSTEM.ELF" ::/EFI/MBOOT/SYSTEM.ELF
if [[ -f $work/IPM.EAM ]]; then
    mcopy -i "$esp" "$work/IPM.EAM" ::/EFI/MBOOT/IPM.EAM
fi
cp "${OVMF_VARS:-"$root/firmware/OVMF_VARS_4M.fd"}" "$work/vars.fd"
: > "$log"

"$qemu" -accel "${HV_ACCEL:-kvm}" -cpu "${HV_CPU:-host}" -machine q35 -smp "${HV_CPUS:-1}" -m 512 \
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
    grep -Fq 'IPM ready; protected dispatch enabled' "$log" || return 1
    grep -Fq 'Domain 3 stopped: reason=0 ' "$log" &&
        grep -Fq 'Domain 4 stopped: reason=0 ' "$log" || return 1

    if [[ $fixture == status ]]; then
        grep -Fq 'Domain 1 stopped: reason=0 ' "$log" &&
            grep -Fq '[Domain 4] EAP1 STATUS: matched MBOOT reply; stale generation and replay rejected' "$log" &&
            grep -Fq '[Domain 1] EAP1 STATUS: foreign domain denied' "$log" &&
            grep -Fq '[Domain 3] EAP1 STATUS: foreign domain denied' "$log"
        return
    fi

    if [[ $fixture == service || $fixture == publish-close ]]; then
        if [[ $mode == latency && ${HV_CPUS:-1} -ge 3 ]]; then
            # Six deliberate stalls across three warmup bursts. Keep the
            # run-wide limit at one yield per burst on average.
            grep -Eq 'Domain 4 stopped: reason=0 yields=([0-9]|[12][0-9]|30) ' "$log" || return 1
        else
            grep -Fq 'Domain 4 stopped: reason=0 yields=0 ' "$log" || return 1
        fi
        grep -Fq 'Domain 1 stopped: reason=0 ' "$log" || return 1
        grep -Fq '[Domain 3] EA01 SUBMIT: foreign scope denied' "$log" || return 1
        if [[ $mode == reply-loss || $mode == publish-close ]]; then
            local trace publication
            trace=$(awk '/^\[mBoot\] EA recovery: / { sub(/\r$/, ""); print $NF }' "$log")
            publication=$'STATE_STATUS\nMEASURE\nSEAL\nPUBLISH\nSTATE_STATUS'
            if [[ $mode == publish-close ]]; then
                [[ $trace == "$publication" ]] &&
                    grep -Fq 'EA MAP: publication closed before registration; private backing retained' "$log"
                return
            fi
            [[ $trace == "$publication"$'\nPLAN_REGISTER\nSTATUS\nEXECUTE\nSTATUS' ]] || return 1
        fi
        grep -Fq '[Domain 1] EA01 CONTROL: old mapping revoked despite full ledger; ACK preserved stop record' "$log"
        return
    fi

    if [[ $fixture == revoke ]]; then
        grep -Fq 'Domain 1 stopped: reason=0 ' "$log" &&
            grep -Fq '[Domain 3] EA01 SUBMIT: foreign scope denied' "$log" &&
            grep -Fq '[Domain 4] EA01 CONTROL: ancestor revoked; child cancelled and unspent' "$log" &&
            grep -Fq '[Domain 1] EA MAP: private backing retained before handoff' "$log"
        return
    fi

    grep -Fq '[Domain 4] EA PUBLISH: lost reply recovered; permit spent once' "$log" &&
        grep -Fq '[Domain 4] EA01 SUBMIT: exactly one protected mapping issued' "$log" &&
        grep -Fq '[Domain 3] EA01 SUBMIT: foreign scope denied' "$log" || return 1

    if [[ $fixture == range ]]; then
        grep -Fq '[Domain 1] EA MAP: two pages restored; adjacent page stayed private' "$log" || return 1
    fi
    if [[ $fixture == submit || $fixture == range ]]; then
        grep -Fq 'Domain 1 stopped: reason=0 ' "$log" &&
            grep -Fq '[Domain 1] EA MAP: shared backing read and replaced by private backing after gate closure' "$log" &&
            grep -Fq '[Domain 1] EA01 SUBMIT: mapped page observed; replay and STATUS match' "$log" &&
            grep -Fq '[Domain 1] EA01 CONTROL: old mapping revoked despite full ledger; ACK preserved stop record' "$log"
    else
        [[ -n $fault ]] &&
            grep -Fq "[Domain 1] EA MAP: attempting $mode" "$log" &&
            grep -Fq '[Domain 4] EA MAP: IPM backing unchanged after target isolation' "$log"
    fi
}

for ((attempt = 0; attempt < ${HV_TIMEOUT_SECONDS:-45} * 10; ++attempt)); do
    if [[ $fixture == failure || $mode == modules-reject ]]; then
        if grep -Fq 'IPM unavailable; protected dispatch stopped' "$log"; then
            reason=41
            if [[ $mode == modules-reject ]]; then
                grep -Fq 'IPM boot modules verified: 1' "$log" || break
                reason=47
            fi
            grep -Fq "Domain 4 stopped: reason=$reason " "$log" || break
            if grep -Eq 'IPM ready;|\[Domain [13]\]|Domain [13] (stopped|crashed)' "$log"; then
                break
            fi
            printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
            exit 0
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
        continue
    fi
    if grep -Eq 'Domain ([34] crashed|[134] stopped: reason=[1-9])' "$log" || ! kill -0 "$pid" 2>/dev/null; then
        break
    fi
    fault=$(read_fault_record)
    if [[ -n $fault ]]; then
        [[ $mode == write || $mode == execute ]] && expected_page_fault "$fault" || break
    fi
    if passed; then
        if [[ $mode == latency ]]; then
            mapfile -t samples < <(awk '/EA01 STATUS ticks:/ { print $NF + 0 }' "$log" | sort -n)
            [[ ${#samples[@]} == 9 && ${samples[0]} -gt 0 ]] || break
            if [[ ${HV_CPUS:-1} -ge 3 ]]; then
                grep -Fq 'EA stream: register notice enabled' "$log" || break
                grep -Fq 'EA stream: stale generation denied and mailbox resumed' "$log" || break
                scopes=(
                    'local' 'local matched' 'stream send' 'stream wait' 'stream first'
                    'stream active' 'stream inclusive' 'stream width 2' 'stream width 8'
                    'stream single' 'mailbox single'
                )
                for scope in "${scopes[@]}"; do
                    mapfile -t times < <(awk -v key="EA $scope ticks:" 'index($0, key) { print $NF + 0 }' "$log" | sort -n)
                    [[ ${#times[@]} == 9 && ${times[0]} -gt 0 ]] || break 2
                    printf 'EA %s median %s TSC ticks per query\n' "$scope" "${times[4]}"
                done
            else
                grep -Fq 'EA stream: mailbox fallback' "$log" || break
            fi
            printf 'EA01 STATUS median %s TSC ticks per round trip (9 x 128)\n' "${samples[4]}"
        fi
        if [[ $mode == modules* ]]; then
            grep -F "IPM boot modules verified: ${#files[@]}" "$log" || break
        fi
        grep -E 'EA recovery:|EAP1 STATUS:|EA (PUBLISH|MAP):|EA01 (SUBMIT|CONTROL):|Domain [134] stopped: reason=0 |Domain 1 crashed and was isolated:' "$log"
        printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
        exit 0
    fi
    if grep -Fq '[mBoot] bootstrap complete;' "$log"; then
        break
    fi
    sleep 0.1
done
tail -n 80 "$log" >&2
exit 1
