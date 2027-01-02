#!/usr/bin/env bash
set -euo pipefail

make=$1
: "${IPM_DIR:?IPM source directory required}"
: "${MOCHIOS_INITFS:?System initfs required}"
test -s "$MOCHIOS_INITFS" || { echo "missing initfs: $MOCHIOS_INITFS" >&2; exit 1; }

umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

source scripts/test-firmware.sh
prepare_signed_disk_test "$work"

# 秘密鍵は署名処理の間だけ保持し、起動イメージの作業領域に置かない。
sign_module() {
    local source="$IPM_DIR/tests/boot_$1"
    local idl="$source.idl"
    if [[ $1 == transfer || $1 == allocate ]]; then idl="$IPM_DIR/tests/boot_mapping.idl"; fi
    eac compile --module ::ipm --version 1.0.0 --idl "$idl" \
        --source "$source.c" --output "$work/$1.unsigned"
    openssl genpkey -algorithm ED25519 -out "$work/test.pem"
    openssl pkey -in "$work/test.pem" -outform DER | tail -c 32 > "$work/seed"
    openssl pkey -in "$work/test.pem" -pubout -outform DER | tail -c 32 > "$work/key"
    eac sign --input "$work/$1.unsigned" --key "$work/seed" --output "$work/$1.eam"
    rm -f -- "$work/test.pem" "$work/seed"

    eac catalog --output "$work/$1.catalog" --module "$work/$1.eam" "$work/key"
    cat "$work/$1.catalog" "$work/$1.eam" > "$work/$1.bundle"
}

unset MBOOT_TEST_SYSTEM_PRIOR_EPOCH

if [[ ${2:-} == linux-application-test ]]; then
    sign_module process
    export HV_CONFIG="$PWD/config/qemu-linux-application.toml"
    export HV_TIMEOUT_SECONDS=90 HV_MEMORY_MIB=2048
    # Keep the test signing key outside the image builder. The second pass
    # must reproduce the signed manifest exactly, including the IPM module.
    export MBOOT_OUTPUT_DIR="$work/output" MBOOT_IPM_MODULES="$work/process.bundle"
    export MBOOT_MOCHIOS_INITFS="$MOCHIOS_INITFS" MBOOT_MOCHIOS_SYSTEM_ELF="$MOCHIOS_SYSTEM_ELF"
    bash scripts/development-image.sh system-pages perl scripts/build-image.pl \
        --config "$HV_CONFIG" --system-dir "$MOCHIOS_SYSTEM_DIR" --mnu-dir "$MNU_DIR" \
        --manifest-only --output "$work/LAUNCH.MF"
    export MBOOT_TRANSFER_KEY="$work/transfer.der" MBOOT_TRANSFER_SIGNATURE="$work/transfer.sig"
    openssl genpkey -algorithm ED25519 -out "$work/transfer.pem"
    openssl pkey -in "$work/transfer.pem" -pubout -outform DER -out "$MBOOT_TRANSFER_KEY"
    openssl pkeyutl -sign -rawin -inkey "$work/transfer.pem" -in "$work/LAUNCH.MF" -out "$MBOOT_TRANSFER_SIGNATURE"
    rm -f -- "$work/transfer.pem"
    bash scripts/development-image.sh system-pages "$make" image-test CONFIG="$HV_CONFIG" \
        IPM_MODULES="$work/process.bundle" OUTPUT_DIR="$work/output" \
        IMAGE="$work/output/mochiOS.img" PXE_DIR="$work/output/pxe" UEFI_NET_DIR= \
        MOCHIOS_SYSTEM_ELF="${MOCHIOS_SYSTEM_ELF:?Linux application System required}"
    exit 0
fi
evidence=$work
if [[ -n ${EA_EVIDENCE_DIR:-} ]]; then
    mkdir -p -- "$EA_EVIDENCE_DIR"
    evidence=$(mktemp -d "$EA_EVIDENCE_DIR/system-operations.XXXXXXXX")
    printf 'System evidence: %s\n' "$evidence"
fi

# 初回にセッション照合を通過した要求と、次の起動で拒否された要求の一致を確認する。
frames() {
    awk -v verdict="$2" '
        /IPM prior System requests rejected/ { exit }
        /^\[mBoot\] System frame / && $4 == verdict {
            sub(/\r$/, ""); print $5
        }
    ' "$1"
}

verify_previous() {
    local first=$1 second=$2 prior=$3 epoch
    epoch=$(awk '/^\[mBoot\] System test epoch / { sub(/\r$/, ""); print $NF }' "$second")
    [[ $epoch =~ ^[1-9][0-9]*$ && $epoch != "$prior" ]] || return 1
    grep -Fq '[Domain 1] IPM prior System requests rejected' "$second" || return 1

    # 同じ本文の再送も含め、順序・件数・通番を保ったまま比較する。
    frames "$first" accepted > "$work/accepted"
    frames "$second" rejected > "$work/rejected"
    awk 'length != 64 || /[^0-9a-f]/ { exit 1 } END { if (NR < 2) exit 1 }' "$work/accepted" || return 1
    cmp "$work/accepted" "$work/rejected" || return 1
    printf 'System prior frames verified: %s\n' "$(wc -l < "$work/accepted")"
}

boot() {
    local role=$1 query=$2 effect=$3
    local config=${4:-config/qemu-system-$role.toml}
    local log="$evidence/$(basename "$config")-$query-$effect.log"
    local first=$log prior=
    local -a options=()
    if [[ $role == process ]]; then options=("TEST_SYSTEM_PROCESS=$process_test"); fi
    if [[ $role == allocate ]]; then options=("TEST_SYSTEM_ALLOCATION=$allocation_test"); fi
    if [[ ${5:-} == replay ]]; then
        prior=$(awk '/^\[mBoot\] System test epoch / { sub(/\r$/, ""); print $NF }' "$first")
        [[ $prior =~ ^[1-9][0-9]*$ ]]
        log="$evidence/$role-replay.log"
        options=(-W "$config" "MBOOT_TEST_SYSTEM_PRIOR_EPOCH=$prior")
    fi
    HV_SERIAL_LOG="$log" "$make" image-test "${options[@]}" CONFIG="$config" \
        IPM_MODULES="$work/$role.bundle" MOCHIOS_SYSTEM_ELF= \
        OUTPUT_DIR="$work/output" IMAGE="$work/output/mochiOS.img" \
        PXE_DIR="$work/output/pxe" UEFI_NET_DIR="$work/output/uefi-net" \
        TEST_SYSTEM_QUERY="$query" TEST_SYSTEM_EFFECT="$effect" || {
            if [[ -f $log ]]; then tail -50 "$log"; fi
            return 1
        }
    grep -F '[Domain 1] IPM ' "$log"
    grep -Fq '[Domain 1] [BOOT] init registered' "$log"
    grep -Fq '[Domain 1] [BOOT] Kernel initialization complete. Entering idle loop...' "$log"
    if [[ -n $prior ]]; then
        verify_previous "$first" "$log" "$prior"
    elif grep -Fq '[Domain 1] IPM prior System requests rejected' "$log"; then
        return 1
    fi
    if (( !query && !effect )) && grep -Eq '^\[mBoot\] System (test epoch|frame) ' "$log"; then
        return 1
    fi
    local rejected
    rejected=$(grep -Fc '[Domain 1] IPM stale references rejected' "$log" || :)
    (( rejected == query + effect )) || return 1

    # 実際に起動した ESP と配布用ツリーを照合してから、各回の構成を比較する。
    local files="$work/output/pxe/EFI/MBOOT" file
    cmp "$work/$role.bundle" "$files/IPM.EAM"
    cmp "$work/output/launch.manifest" "$files/LAUNCH.MF"
    for file in IPM.EAM IPM.ELF LAUNCH.MF MOCHIOS.ELF; do
        mtype -i "$work/output/mochiOS.img@@1048576" "::/EFI/MBOOT/$file" | cmp - "$files/$file"
    done

    # 同じ設定で試験用 System を外したとき、IPM は同一で System と起動記録は変わる。
    if [[ $role == allocate ]]; then
        local limits
        limits=$(grep -Fc '[Domain 1] IPM allocation limits verified' "$log" || :)
        (( limits == allocation_test )) || return 1
        grep -Fq '[Domain 1] IPM memory allocation committed' "$log"
        echo 'System allocation: PASS'
        return
    fi
    if [[ $role == process ]]; then
        local verified
        verified=$(grep -Fc '[Domain 1] IPM process limits verified' "$log" || :)
        (( verified == (process_test == 1 || (process_test >= 6 && process_test <= 9)) )) || return 1
        mtype -i "$work/output/mochiOS.img@@1048576" "::/EFI/MBOOT/APP.ELF" | cmp - "$files/APP.ELF"
        echo 'System process: PASS'
        return
    fi
    if [[ $role == transfer ]]; then
        grep -Fq '[Domain 1] IPM memory transfer committed' "$log"
        echo 'System transfer: PASS'
        return
    fi
    local baseline="$work/$role.test"
    if [[ -n $prior ]]; then
        cmp "$baseline/IPM.ELF" "$files/IPM.ELF"
        if cmp -s "$baseline/MOCHIOS.ELF" "$files/MOCHIOS.ELF"; then return 1; fi
        echo "System $role prior request: PASS"
    elif (( query || effect )); then
        mkdir "$baseline"
        cp "$files"/{IPM.ELF,MOCHIOS.ELF,LAUNCH.MF} "$baseline/"
    elif [[ $config == "config/qemu-system-$role.toml" ]]; then
        cmp "$baseline/IPM.ELF" "$files/IPM.ELF"
        for file in MOCHIOS.ELF LAUNCH.MF; do
            if cmp -s "$baseline/$file" "$files/$file"; then
                echo "$role: test and ordinary boot have identical $file" >&2
                exit 1
            fi
        done
        echo "System $role image separation: PASS"
    fi
}

if [[ ${2:-} == system-allocate-test || ${2:-} == system-allocate-limits-test ]]; then
    allocation_test=0
    if [[ $2 == system-allocate-limits-test ]]; then allocation_test=1; fi
    sign_module allocate
    MBOOT_DEVELOPMENT_TRANSFER=1 boot allocate 0 0
    exit 0
fi

if [[ ${2:-} == system-transfer-test ]]; then
    sign_module transfer
    MBOOT_DEVELOPMENT_TRANSFER=1 boot transfer 0 0
    exit 0
fi

if [[ ${2:-} == system-process-share-test ]]; then
    process_test=0
    sign_module process
    MBOOT_DEVELOPMENT_TRANSFER=1 boot process 0 0 config/qemu-system-process-share.toml
    log="$evidence/qemu-system-process-share.toml-0-0.log"
    grep -Fq '[Domain 4] IPM application offer cancelled' "$log"
    grep -Fq '[Domain 1] IPM process control committed' "$log"
    echo 'System application share: PASS'
    exit 0
fi

if [[ ${2:-} == system-process-@(share-layout|dual|dual-limits|dual-retry|dual-exit-retry|dual-fault-retry)-test ]]; then
    process_test=1
    profile=qemu-system-process-share.toml
    if [[ $2 == system-process-dual* ]]; then profile=qemu-system-process-dual.toml; fi
    if [[ $2 == system-process-dual-test ]]; then process_test=0; fi
    if [[ $2 == system-process-dual-retry-test ]]; then process_test=7; fi
    if [[ $2 == system-process-dual-exit-retry-test ]]; then process_test=8; fi
    if [[ $2 == system-process-dual-fault-retry-test ]]; then process_test=9; fi
    sign_module process
    MBOOT_DEVELOPMENT_TRANSFER=1 boot process 0 0 "config/$profile"
    log="$evidence/$profile-0-0.log"
    if [[ $2 == system-process-dual* ]]; then
        awk -v mode="$process_test" '
            BEGIN { retry = mode >= 7 && mode <= 9 }
            index($0, "IPM application message received") { received++ }
            index($0, "IPM queued application message cancelled") { exit 1 }
            index($0, "IPM application offer cancelled") { if (received != 1) exit 1; closed++ }
            index($0, "Application receipt deferred") {
                if (!retry || closed != 1 || settled) exit 1
                deferred++
            }
            index($0, "IPM process control committed") {
                if (retry && (!deferred || retired)) exit 1
                confirmed++
            }
            index($0, "IPM application delivery confirmed on stop") {
                if (!retry || confirmed != 1 || retired) exit 1
                settled++
            }
            index($0, "IPM application record retired") {
                if (closed != 1 || settled != retry) exit 1
                retired++
            }
            index($0, "[BOOT] init registered") { if (retired != 1) exit 1; started++ }
            END { if (received != 1 || closed != 1 || retired != 1 || started != 1) exit 1 }
        ' "$log"
        if [[ $process_test == 0 ]]; then echo 'System application IPC and sharing: PASS'; exit 0; fi
    fi
    awk -v mode="$process_test" '
        BEGIN { spontaneous = mode == 8 || mode == 9 }
        { sub(/\r$/, "") }
        index($0, "[mBoot] Application 3 created, execution held") { created++ }
        index($0, "[mBoot] Application 3 private share window verified and zeroed") { if (created != 1) exit 1; checked++ }
        index($0, "[mBoot] Application 3 initial thread admitted") { if (checked != 1) exit 1; started++ }
        index($0, "[mBoot] Application share moved pages rejected") { if (started != 1) exit 1; moved++ }
        index($0, "[mBoot] Application share reserved serial=") { if (moved != 1 || $NF != "serial=5") exit 1; reserved++ }
        index($0, "[Domain 3] Application share limits verified") { if (reserved != 1) exit 1; verified++ }
        index($0, "[mBoot] Application share measurement mismatch injected") { if (reserved != 1 || published) exit 1; mismatch++ }
        index($0, "[mBoot] Application share published serial=") { if (mismatch != 1 || reserved != 1 || $NF != "serial=5") exit 1; published++ }
        index($0, "[Domain 1] IPM application mapping reference verified once") { if (published != 1 || closed) exit 1; disclosed++ }
        index($0, "[mBoot] Application share closed serial=") { if (published != 1 || disclosed != 1 || verified != 1 || moved != 2 || $NF != "serial=5") exit 1; closed++ }
        index($0, "[Domain 4] IPM application offer cancelled") { if (closed != 1) exit 1; cancelled++ }
        index($0, "[mBoot] Application 3 execution stopped") { if (spontaneous || cancelled != 1) exit 1; stopped++ }
        index($0, "[mBoot] Application 3 completed") || index($0, "[mBoot] Domain 3 crashed and was isolated:") {
            if (!spontaneous || disclosed != 1 || closed) exit 1
            stopped++
        }
        index($0, "[Domain 4] IPM application record retired") { if (stopped != 1 || cancelled != 1) exit 1; retired++ }
        END {
            if (created != 1 || checked != 1 || started != 1 || reserved != 1 || verified != 1 ||
                published != 1 || moved != 2 || closed != 1 || cancelled != 1 || stopped != 1 || retired != 1) exit 1
        }
    ' "$log"
    echo 'System application read-only mapping and restoration: PASS'
    exit 0
fi

if [[ ${2:-} == system-process-ipc-disconnect-test ]]; then
    process_test=5
    sign_module process
    MBOOT_DEVELOPMENT_TRANSFER=1 boot process 0 0 config/qemu-system-process-ipc.toml
    awk '
        index($0, "[Domain 1] IPM application message received") { exit 1 }
        index($0, "[mBoot] Application 3 initial thread admitted") { started++ }
        index($0, "[Domain 4] IPM queued application message cancelled") { if (started != 1) exit 1; cancelled++ }
        index($0, "[mBoot] Application 3 execution stopped") { if (cancelled != 1) exit 1; stopped++ }
        index($0, "[Domain 4] IPM application record retired") { if (stopped != 1) exit 1; retired++ }
        END { if (started != 1 || cancelled != 1 || stopped != 1 || retired != 1) exit 1 }
    ' "$evidence/qemu-system-process-ipc.toml-0-0.log"
    echo 'System application IPC disconnect: PASS'
    exit 0
fi

if [[ ${2:-} == system-process-ipc-@(cancel|exit|fault)-test ]]; then
    case $2 in
        system-process-ipc-cancel-test) process_test=2; marker='[mBoot] Application 3 terminated' ;;
        system-process-ipc-exit-test) process_test=3; marker='[mBoot] Application 3 completed' ;;
        system-process-ipc-fault-test) process_test=4; marker='[mBoot] Domain 3 crashed and was isolated:' ;;
    esac
    sign_module process
    MBOOT_DEVELOPMENT_TRANSFER=1 boot process 0 0 config/qemu-system-process-ipc.toml
    awk -v marker="$marker" '
        index($0, "[Domain 1] IPM application message received") { exit 1 }
        index($0, marker) { ended++ }
        index($0, "[Domain 4] IPM queued application message cancelled") { if (ended != 1) exit 1; cancelled++ }
        index($0, "[Domain 4] IPM application record retired") { if (cancelled != 1) exit 1; retired++ }
        index($0, "[Domain 1] [BOOT] init registered") { if (retired != 1) exit 1; started++ }
        END { if (ended != 1 || cancelled != 1 || retired != 1 || started != 1) exit 1 }
    ' "$evidence/qemu-system-process-ipc.toml-0-0.log"
    echo 'System application IPC cancellation: PASS'
    exit 0
fi
if [[ ${2:-} == system-process-ipc-test || ${2:-} == system-process-ipc-@(limits|delayed|retry|exit-retry|fault-retry)-test ]]; then
    process_test=0
    if [[ $2 == system-process-ipc-limits-test ]]; then process_test=1; fi
    if [[ $2 == system-process-ipc-delayed-test ]]; then process_test=6; fi
    if [[ $2 == system-process-ipc-retry-test ]]; then process_test=7; fi
    if [[ $2 == system-process-ipc-exit-retry-test ]]; then process_test=8; fi
    if [[ $2 == system-process-ipc-fault-retry-test ]]; then process_test=9; fi
    sign_module process
    MBOOT_DEVELOPMENT_TRANSFER=1 boot process 0 0 config/qemu-system-process-ipc.toml
    awk -v mode="$process_test" '
        BEGIN {
            retry = mode >= 7 && mode <= 9
            marker = mode == 8 ? "[mBoot] Application 3 completed" : "[mBoot] Application 3 terminated"
            if (mode == 9) marker = "[mBoot] Domain 3 crashed and was isolated:"
        }
        index($0, "[Domain 1] IPM application message received") { received++ }
        index($0, "[Domain 4] IPM application delivery confirmed on stop") {
            if ((mode != 6 && !retry) || ended != 1 || retired || settled++) exit 1
            if (retry && (!deferred || confirmed != 1)) exit 1
        }
        index($0, "[mBoot] Application receipt deferred") {
            if (!retry || ended != 1 || settled || retired) exit 1
            deferred++
        }
        index($0, "[Domain 4] IPM queued application message cancelled") { exit 1 }
        index($0, marker) { if (received != 1) exit 1; ended++ }
        index($0, "[Domain 4] IPM application record retired") { if (ended != 1) exit 1; retired++ }
        index($0, "[Domain 1] IPM process control committed") {
            if (retry ? (!deferred || retired) : retired != 1) exit 1
            confirmed++
        }
        index($0, "[Domain 1] [BOOT] init registered") { if (confirmed != 1 || retired != 1) exit 1; started++ }
        END { if (settled != (mode == 6 || retry) || received != 1 || ended != 1 || retired != 1 || confirmed != 1 || started != 1) exit 1 }
    ' "$evidence/qemu-system-process-ipc.toml-0-0.log"
    echo 'System application IPC: PASS'
    exit 0
fi
if [[ ${2:-} == system-process-control-test || ${2:-} == system-process-control-limits-test ]]; then
    process_test=0
    if [[ $2 == system-process-control-limits-test ]]; then process_test=1; fi
    sign_module process
    MBOOT_DEVELOPMENT_TRANSFER=1 boot process 0 0 config/qemu-system-process-control.toml
    exit 0
fi
if [[ ${2:-} == system-process-test || ${2:-} == system-process-limits-test ]]; then
    process_test=0
    if [[ $2 == system-process-limits-test ]]; then process_test=1; fi
    sign_module process
    MBOOT_DEVELOPMENT_TRANSFER=1 boot process 0 0
    exit 0
fi

# 同じ出力先で通常起動に戻し、試験用の要求が残らないことも確認する。
sign_module query
boot query 1 0
boot query 1 0 "" replay
boot query 0 0
sign_module effect
boot effect 0 1
boot effect 0 1 "" replay

# 署名済みモジュールと System を固定し、修復対象だけを変えて起動する。
check_binding() {
    local profile=$1 config=$2
    local files="$work/output/pxe/EFI/MBOOT"
    boot effect 0 0 "$config"
    (
        cd "$files"
        sha256sum IPM.ELF LAUNCH.MF MOCHIOS.ELF > "$work/$profile.sha256"
    )
}

for targets in 32+33 32+95; do
    config="$work/repair-$targets.toml"
    {
        printf 'repair_effect = "::ipm::Ops::put@%s"\n' "$targets"
        cat config/qemu-system-effect.toml
    } > "$config"
    check_binding "$targets" "$config"
done
check_binding ordinary config/qemu-system-effect.toml

# 予約を外した構成も区別する。署名済みモジュールだけの比較では対象の変更を検出できない。
for file in IPM.ELF LAUNCH.MF MOCHIOS.ELF; do
    expected=3
    if [[ $file == MOCHIOS.ELF ]]; then expected=1; fi
    distinct=$(awk -v file="$file" '$2 == file {print $1}' "$work"/*.sha256 | sort -u | wc -l)
    if (( distinct != expected )); then
        echo "unexpected number of distinct $file images: $distinct (expected $expected)" >&2
        exit 1
    fi
done
echo "System repair bindings: PASS"
