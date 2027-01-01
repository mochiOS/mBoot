#!/usr/bin/env bash
set -euo pipefail

make=$1
config=config/qemu-system.toml
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

source scripts/test-firmware.sh
prepare_signed_disk_test "$work"

# 同じ ELF と起動モジュールに対して、毎回異なる開発鍵で署名する。
build=("$make" CONFIG="$config" OUTPUT_DIR="$work" IMAGE="$work/mochiOS.img")
"${build[@]}" image MOCHIOS_SYSTEM_ELF=
export MOCHIOS_SYSTEM_ELF="$MOCHIOS_SYSTEM_DIR/target/x86_64-unknown-none/release/mochios-system"
export HV_CONFIG="$config" HV_DISK_IMAGE="$work/mochiOS.img"

for mode in system-pages system-code system-code-reject system-code-page-reject; do
    export HV_SERIAL_LOG="$work/$mode.log"
    check_epoch=0
    if [[ $mode == system-code ]]; then check_epoch=1; fi
    MBOOT_TEST_CODE_EPOCH="$check_epoch" bash scripts/development-image.sh "$mode" "${build[@]}" image MOCHIOS_SYSTEM_ELF="$MOCHIOS_SYSTEM_ELF"
    if [[ $mode == system-code-page-reject ]]; then
        if scripts/test-image.sh >"$work/rejection" 2>&1; then
            echo 'unexpected System startup with a mismatched page' >&2
            exit 1
        fi
        grep -F 'IPM denied initial executable pages; all frozen' "$HV_SERIAL_LOG"
        grep -F 'stopped at init admission' "$HV_SERIAL_LOG"
        if grep -Eq 'IPM approved initial executable pages|init registered|System CPL3' "$HV_SERIAL_LOG"; then exit 1; fi
        continue
    fi

    HV_DESKTOP_MARKER='[mBoot] System CPL3 in initial executable range' scripts/test-image.sh
    awk '
        /IPM approved initial executable pages count=[1-9]/ { approved++ }
        /\[Domain 1\] \[BOOT\] init registered/ {
            if (approved != 1) bad = 1
            registered++
        }
        /System CPL3 in initial executable range/ {
            if (approved != 1) bad = 1
            observed++
        }
        END { exit (bad || approved != 1 || registered != 1 || observed != 1) }
    ' "$HV_SERIAL_LOG"
    case $mode in
        system-code)
            grep -F 'for System 1 count=1' "$HV_SERIAL_LOG"
            grep -F 'rejected code review epoch for call 0x45410114' "$HV_SERIAL_LOG"
            grep -F 'rejected code review epoch for call 0x45410115' "$HV_SERIAL_LOG"
            ;;
        system-code-reject) grep -F 'IPM denied code change; 1 original pages intact' "$HV_SERIAL_LOG" ;;
    esac
done
echo 'system-code: PASS'
