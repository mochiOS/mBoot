#!/usr/bin/env bash
# 同じ署名対象を 3 回起動し、初回の承認を init と先頭サービスで個別に再提示する。
set -euo pipefail
export LC_ALL=C

evidence=$1
shift
build=("$@")
trap 'if (( $? != 0 )); then echo FAIL > "$evidence/result"; fi' EXIT

build_trial() {
    local trial=$1 mode=$2
    export HV_SERIAL_LOG="$evidence/$trial.log"
    bash scripts/development-image.sh system-disk-images "${build[@]}" TEST_EXEC_REPLAY="$mode"
    sha256sum < "$HV_DISK_IMAGE" | awk -v trial="$trial" '{print $1 "  " trial}' >> "$evidence/images.sha256"
}

# 一覧の位置、件数、ダイジェストを含めて比較する。起動番号は整数に変換せず扱う。
approval() {
    awk -v slot="$2" '
        /^\[mBoot\] executable approval / && $5 == ("slot=" slot) {
            sub(/\r$/, "")
            if (++found == 1) print substr($0, index($0, $4))
        }
        END { if (found != 1) exit 1 }
    ' "$evidence/$1.log"
}

check_replay() {
    local trial=$1 slot=$2 serial=$(( $2 + 1 )) source current
    source=$(approval source "$slot")
    [[ $source =~ ^[1-9][0-9]*:$serial\ slot=[01]\ pages=[1-9][0-9]*\ digest= ]]
    export MBOOT_PRIOR_EXEC_DECISION=${source%% *}
    build_trial "$trial" replay

    if [[ $trial == init ]]; then
        if bash scripts/test-image.sh > "$evidence/stop.log" 2>&1; then exit 1; fi
    else
        HV_DESKTOP_MARKER='decision identity mismatch for executable slot 1; NX restored' bash scripts/test-image.sh
    fi

    current=$(approval "$trial" "$slot")
    [[ $current =~ ^[1-9][0-9]*:$serial\  && ${current%% *} != "$MBOOT_PRIOR_EXEC_DECISION" ]]
    [[ ${source#* } == "${current#* }" ]]
    awk -v slot="$slot" -v prior="$MBOOT_PRIOR_EXEC_DECISION" '
        { sub(/\r$/, "") }
        /System snapshot verified/ { verified++ }
        /IPM approved initial executable pages/ { if (slot != 1 || replay) bad=1; initial++ }
        /init registered/ { if (initial != 1) bad=1; registered++ }
        /executable approval/ && $3 == "approval" && $5 == ("slot=" slot) { checked++ }
        /replaying executable approval/ {
            if (verified != 1 || checked != 1 || $NF != prior || replay++) bad=1
        }
        /decision identity mismatch for initial executable pages; all frozen/ { if (slot || !replay) bad=1; frozen++ }
        /stopped at init admission/ { if (frozen != 1) bad=1; stopped++ }
        /decision identity mismatch for executable slot 1; NX restored/ { if (!slot || !replay || registered != 1) bad=1; restored++ }
        /IPM approved executable slot|IPM denied|reported panic/ { bad=1 }
        END {
            if (bad || replay != 1) exit 1
            if (slot) exit (initial != 1 || registered != 1 || restored != 1)
            exit (frozen != 1 || stopped != 1 || initial || registered)
        }
    ' "$HV_SERIAL_LOG"
    echo "prior executable approval rejected: $trial"
}

{
    date -u '+utc=%FT%TZ'
    printf 'accelerator=%s\ncpu=%s\nvcpus=%s\nmemory_mib=%s\n' \
        "${HV_ACCEL:-kvm}" "${HV_CPU:-host}" "${HV_CPUS:-1}" "$HV_MEMORY_MIB"
    sha256sum "$MOCHIOS_INITFS" "$MBOOT_SYSTEM_DISK" "$MBOOT_EXEC_IMAGES"
} > "$evidence/environment"

build_trial source source
HV_DESKTOP_MARKER='IPM approved executable slot 1 count=' bash scripts/test-image.sh
grep -Fq 'IPM approved initial executable pages' "$HV_SERIAL_LOG"
grep -Fq 'IPM approved executable slot 1 count=' "$HV_SERIAL_LOG"
check_replay init 0
check_replay service 1
echo PASS > "$evidence/result"
echo 'system-exec-replay: PASS'
