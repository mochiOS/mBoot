#!/usr/bin/env bash
set -euo pipefail

make=$1
: "${MBOOT_SYSTEM_DISK:?System disk image required}"
: "${MBOOT_SYSTEM_LBA:?first System sector required}"
: "${MBOOT_SYSTEM_SECTORS:?System sector count required}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

source scripts/test-firmware.sh
prepare_signed_disk_test "$work"

export HV_MEMORY_MIB=${HV_MEMORY_MIB:-3072} HV_TIMEOUT_SECONDS=${HV_TIMEOUT_SECONDS:-90}
export HV_CONFIG=config/qemu-system.toml HV_DISK_IMAGE="$work/mochiOS.img"
build=("$make" image CONFIG="$HV_CONFIG" OUTPUT_DIR="$work" IMAGE="$HV_DISK_IMAGE")
"${build[@]}" MOCHIOS_SYSTEM_ELF=
export MOCHIOS_SYSTEM_ELF="$MOCHIOS_SYSTEM_DIR/target/x86_64-unknown-none/release/mochios-system"

if [[ ${2:-disk} == exec-replay ]]; then
    : "${MBOOT_SERVICE_DIR:?System service directory required}"
    export MBOOT_EXEC_IMAGES="$MBOOT_SERVICE_DIR/logger.service"
    evidence=$work
    if [[ -n ${EA_EVIDENCE_DIR:-} ]]; then
        mkdir -p "$EA_EVIDENCE_DIR"
        evidence=$(mktemp -d "$EA_EVIDENCE_DIR/system-exec-replay.XXXXXXXX")
        echo "EA evidence: $evidence"
    fi
    bash scripts/test-exec-replay.sh "$evidence" "${build[@]}" MOCHIOS_SYSTEM_ELF="$MOCHIOS_SYSTEM_ELF"
    exit 0
fi

# ハッシュだけが異なる署名済み設定も、ゲストの起動前に拒否する。
modes=(system-disk system-disk-reject)
if [[ -n ${MBOOT_EXEC_IMAGES:-} ]]; then
    IFS=: read -ra images <<< "$MBOOT_EXEC_IMAGES"
    count=${#images[@]}
    modes+=(system-disk-images system-disk-images-reject system-disk-images-last-reject)
fi
for mode in "${modes[@]}"; do
    export HV_SERIAL_LOG="$work/$mode.log"
    bash scripts/development-image.sh "$mode" "${build[@]}" MOCHIOS_SYSTEM_ELF="$MOCHIOS_SYSTEM_ELF"
    if [[ $mode == system-disk ]]; then
        HV_DESKTOP_MARKER='[mBoot] System snapshot payload read' bash scripts/test-image.sh
        awk '
            /System snapshot verified/ { verified++ }
            /IPM approved initial executable pages/ { if (verified != 1) bad = 1; approved++ }
            /System snapshot payload read/ { if (approved != 1) bad = 1; reads++ }
            END { exit (bad || reads != 1 || approved != 1 || verified != 1) }
        ' "$HV_SERIAL_LOG"
    elif [[ $mode == system-disk-images* ]]; then
        reject=0
        case $mode in
            system-disk-images-reject) reject=1 ;;
            system-disk-images-last-reject) reject=$count ;;
        esac
        marker="[mBoot] IPM approved executable slot $count count="
        if ((reject)); then
            marker="[mBoot] IPM denied executable slot $reject; NX restored"
        fi
        HV_DESKTOP_MARKER="$marker" bash scripts/test-image.sh
        awk -v count="$count" -v reject="$reject" '
            /System snapshot verified/ { verified++ }
            /IPM approved initial executable pages/ { if (verified != 1) bad = 1; initial++ }
            /init registered/ { if (initial != 1) bad = 1; registered++ }
            /Kernel initialization complete/ { if (registered != 1) bad = 1; ready++ }
            /System snapshot payload read/ { if (ready != 1) bad = 1; reads++ }
            /IPM approved executable slot/ { if (reads != 1 || $6 != ++approved) bad = 1 }
            /IPM denied executable slot/ { if (reads != 1 || $6 != (reject ";") || approved != reject - 1) bad = 1; denied++ }
            END {
                if (bad || verified != 1 || initial != 1 || registered != 1 || ready != 1 || reads != 1) exit 1
                if (!reject) exit (approved != count || denied)
                exit (approved != reject - 1 || denied < 1)
            }
        ' "$HV_SERIAL_LOG"
    else
        if bash scripts/test-image.sh >"$work/negative" 2>&1; then exit 1; fi
        grep -F '[mBoot] stopped at System snapshot digest' "$HV_SERIAL_LOG"
        if grep -Eq 'System snapshot verified|IPM ready|System Domain 1 ready|snapshot payload read' "$HV_SERIAL_LOG"; then exit 1; fi
    fi
    test "$(grep -Fc '[mBoot] virtualization: AmdSvm' "$HV_SERIAL_LOG")" = 1
    if grep -Fq 'System snapshot read failed' "$HV_SERIAL_LOG"; then exit 1; fi
done
echo 'system-disk: PASS'
