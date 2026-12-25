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
    range|revoke|write|execute|clock-write|clock-execute|text-write|data-execute) fixture=$mode; default_log=ea-status-$mode.log ;;
    latency) fixture=service; measure=ON; default_log=ea-latency.log ;;
    code-rule|code-rule-unpinned|code-rule-wrong-key|code-rule-wrong-image|code-rule-wrong-cpu) fixture=service; default_log=ea-$mode.log ;;
    timed-cpu) fixture=service; default_log=ea-timed-cpu.log ;;
    handoff-fault) fixture=service; default_log=ea-$mode.log ;;
    service) fixture=service; default_log=ea-ipm-service.log ;;
    modules-effect|modules-effect-timed|modules-query-timed|modules-query-import|modules-query-restricted|modules-query-missing) fixture=modules-query; default_log=ea-$mode.log ;;
    query|modules-query) fixture=$mode; default_log=ea-$mode.log ;;
    reply-loss) fixture=service; features=ea-reply-loss-test; default_log=ea-reply-loss.log ;;
    modules-recovery-issued) fixture=publish-close; features=ea-execute-recovery-test; default_log=ea-$mode.log ;;
    execute-loss|modules-recovery-unknown) fixture=execute-loss; features=ea-execute-loss-test; default_log=ea-$mode.log ;;
    recovery|recovery-next|modules-recovery|modules-recovery-budget) fixture=publish-close; features=ea-register-failure-test; default_log=ea-$mode.log ;;
    recovery-close) fixture=publish-close; features=ea-resume-close-test; default_log=ea-$mode.log ;;
    publish-close) fixture=publish-close; features=ea-publish-close-test; default_log=ea-publish-close.log ;;
    modules|modules-repair-load|modules-import|modules-import-reject|modules-reject|modules-budget|modules-budget-resource|modules-budget-fault|modules-budget-limit|modules-state|modules-state-range) fixture=service; default_log=ea-$mode.log ;;
    failure) fixture=failure; default_log=ea-ipm-failure.log ;;
    eap1-status) fixture=status; default_log=ea-eap1-status.log ;;
    ea01-submit) fixture=submit; default_log=ea-ea01-submit.log ;;
    *) printf 'Usage: %s [mapping|range|revoke|write|execute|clock-write|clock-execute|text-write|data-execute|code-rule|code-rule-unpinned|code-rule-wrong-key|code-rule-wrong-image|code-rule-wrong-cpu|service|handoff-fault|timed-cpu|latency|query|modules-query|modules-effect|modules-effect-timed|modules-query-timed|modules-query-import|modules-query-restricted|modules-query-missing|reply-loss|execute-loss|publish-close|recovery|recovery-next|recovery-close|modules-recovery|modules-recovery-issued|modules-recovery-unknown|modules-recovery-budget|modules|modules-repair-load|modules-import|modules-import-reject|modules-reject|modules-budget|modules-budget-resource|modules-budget-fault|modules-budget-limit|modules-state|modules-state-range|failure|eap1-status|ea01-submit]\n' "$0" >&2; exit 2 ;;
esac
result_log=${EA_STATUS_LOG:-"$root/output/$default_log"}
work=$(mktemp -d)
log="$work/serial.log"
pid=
evidence=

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
    if [[ -n $evidence ]]; then
        if [[ -f $log && $result_log != "$evidence/serial.log" ]]; then
            cp -- "$log" "$evidence/serial.log" || status=1
        fi
        local verdict=FAIL
        if ((status == 0)); then verdict=PASS; fi
        printf '%s\n' "$verdict" > "$evidence/result" || status=1
    fi
    rm -rf -- "$work"
    exit "$status"
}
trap cleanup EXIT

# 証拠は試行ごとに分け、既存のログを上書きしない。
if [[ -n ${EA_EVIDENCE_DIR:-} ]]; then
    mkdir -p -- "$EA_EVIDENCE_DIR"
    evidence=$(mktemp -d "$EA_EVIDENCE_DIR/$mode.XXXXXXXX")
    if [[ -z ${EA_STATUS_LOG:-} ]]; then result_log="$evidence/serial.log"; fi
    printf 'EA evidence: %s\n' "$evidence"
fi

mkdir -p "$(dirname "$result_log")"
rule_args=()
if [[ $mode == handoff-fault ]]; then
    rule_args+=("-DIPM_TEST_HANDOFF_FAULT=ON")
fi
case $mode in
    timed-cpu) rule_args+=("-DIPM_TEST_TIMED_CPU=ON" "-DIPM_EXPECT_POLICY_REASON=10") ;;
    modules-budget|modules-budget-resource) rule_args+=("-DIPM_EXPECT_POLICY_REASON=1") ;;
    modules-budget-fault) rule_args+=("-DIPM_EXPECT_POLICY_REASON=4") ;;
    modules-budget-limit) rule_args+=("-DIPM_EXPECT_POLICY_REASON=5") ;;
esac
if [[ $mode == code-rule* ]]; then
    export MBOOT_CODE_RULE_KEY="$work/rule.der"
    cmake -S "$ipm" -B "$work/ipm" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DIPM_BUILD_MBOOT_STATUS_GUESTS=ON "-DIPM_MBOOT_TEST=$fixture"
    cmake --build "$work/ipm" --target ipm_status_guest_1 --parallel 2
    objcopy --dump-section .text="$work/text" "$work/ipm/SYSTEM.ELF" "$work/system-copy"
    # AMD SVM の仮想 CPU の期待値を mBoot の応答とは独立に計算する。
    perl -MDigest::SHA=sha256 -e '
        open my $elf, "<:raw", shift or die $!;
        open my $text, "<:raw", shift or die $!;
        local $/;
        my $image = sha256(scalar <$elf>);
        my $before = ord(substr(scalar <$text>, 12, 1));
        my $edx = 0;
        $edx |= 1 << $_ for (0,4,5,6,8,9,15,23,24,25,26);
        my $profile = sha256("mBoot-x86-code-v1" . pack("VVa12", 2, 11, "AuthcAMDenti") .
            pack("V*", 0x6a0, 1<<16, 0x80200000, $edx, 0,1,0,0,
                 0,0,0,0x20100800, 0x3024,0,0,0));
        my $mode = shift;
        $image ^= chr(1) if $mode eq "code-rule-wrong-image";
        $profile ^= chr(1) if $mode eq "code-rule-wrong-cpu";
        print pack("a16 a32 a32 Q< V V v v C C", "mBoot-CodeRule-1",
            $image, $profile, 0x10000, 1, 1, 12, 1, $before, $before ^ 1);
    ' "$work/ipm/SYSTEM.ELF" "$work/text" "$mode" > "$work/body"
    python3 "$root/scripts/sign-development-rule.py" "$work"
    if [[ $mode == code-rule-unpinned ]]; then
        unset MBOOT_CODE_RULE_KEY
    elif [[ $mode == code-rule-wrong-key ]]; then
        openssl genpkey -algorithm ED25519 | openssl pkey -pubout -outform DER -out "$work/rule.der"
    fi
    rule_args+=("-DIPM_TEST_CODE_RULE=$work/rule")
fi

recovery=false
if [[ $mode == recovery-close || $mode == recovery || $mode == recovery-next || $mode == modules-recovery* ]]; then
    recovery=true
fi

config="$root/config/qemu-ea-status.toml"
if [[ $mode == modules* ]]; then
    config="$root/config/qemu-ea-modules.toml"
fi
if $recovery; then
    { echo 'recovery = "mapping-result-unavailable@2"'; cat "$config"; } > "$work/recovery.toml"
    config="$work/recovery.toml"
    rule_args+=("-DIPM_RECOVERY=mapping-result-unavailable@2")
    if [[ $mode == modules-recovery-issued ]]; then
        rule_args+=("-DIPM_TEST_HANDOFF_RECOVERY=ON")
    fi
    if [[ $mode == recovery-next || $mode == modules-recovery || $mode == modules-recovery-issued || $mode == modules-recovery-unknown ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON")
    elif [[ $mode == recovery-close ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_CLOSE=ON")
    elif [[ $mode == modules-recovery-budget ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_DENIED=ON")
    fi
fi
if [[ $fixture == modules-query ]]; then
    if [[ $mode == modules-query-timed || $mode == modules-effect-timed ]]; then
        rule_args+=("-DIPM_TEST_TIMED_OPERATION=ON")
    fi
    names=::ipm::Queries::count
    [[ $mode != modules-query && $mode != modules-query-import ]] || names+=,::ipm::Queries::limit,::ipm::Queries::report
    [[ $mode != modules-query-missing ]] || names+=,::ipm::Queries::missing
    if [[ $mode == modules-effect || $mode == modules-effect-timed ]]; then
        names=::ipm::Ops::get
        printf 'mnu_effects = "::ipm::Ops::duo@32+95,::ipm::Ops::set@32,::ipm::Ops::del@33,::ipm::Ops::tie@32+95,::ipm::Ops::rev@32+95,::ipm::Ops::cut@32+95,::ipm::Ops::own@32+95,::ipm::Ops::aud@32+95,::ipm::Ops::use@32+33,::ipm::Ops::via@32+33+95,::ipm::Ops::zap@33+95"\n' > "$work/queries.toml"
    fi
    { printf 'mnu_queries = "%s"\n' "$names"; cat "$config"; } >> "$work/queries.toml"
    config="$work/queries.toml"
    allowed=$("$root/scripts/config-value.pl" "$config" mnu_queries)
    effects=$("$root/scripts/config-value.pl" "$config" mnu_effects)
    rule_args+=("-DIPM_MNU_QUERIES=$allowed" "-DIPM_MNU_EFFECTS=$effects")
fi
cmake -S "$ipm" "${rule_args[@]}" -B "$work/ipm" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DIPM_BUILD_MBOOT_STATUS_GUESTS=ON "-DIPM_MBOOT_TEST=$fixture" "-DIPM_MEASURE_STATUS=$measure"
cmake --build "$work/ipm" --target ipm_mboot_status_guests --parallel 2
cp "$work/ipm/SYSTEM.ELF" "$work/ipm/APP.ELF" "$work/"
if [[ $fixture == service || $fixture == query || $fixture == modules-query || $fixture == execute-loss || $fixture == publish-close ]]; then
    cp "$work/ipm/domain/IPM.ELF" "$work/"
else
    cp "$work/ipm/IPM.ELF" "$work/"
fi

modules=()
if $recovery; then
    cp "$work/ipm/domain/RECOVERY.ELF" "$work/"
    modules=(--image "recovery=$work/RECOVERY.ELF")
fi
if [[ $mode == modules* ]]; then
    module=::boot
    idl=boot.idl
    source=boot_pass.c
    [[ $mode != modules-reject ]] || source=boot_reject.c
    if [[ $mode == modules-budget* || $mode == modules-recovery-budget ]]; then
        module=::ipm
        idl=boot_budget.idl
        source=boot_budget.c
        if [[ $mode == modules-budget-resource ]]; then
            idl=boot_resource.idl
            source=boot_resource.c
        fi
        [[ $mode != modules-budget-fault ]] || source=boot_budget_fault.c
        [[ $mode != modules-budget-limit ]] || source=boot_budget_limit.c
    elif [[ $mode == modules-repair-load ]]; then
        module=::ipm
        idl=boot_repair.idl
        source=boot_repair.c
    elif [[ $fixture == modules-query ]]; then
        module=::ipm
        idl=boot_query.idl
        [[ $mode != modules-query-import ]] || idl=boot_import_query.idl
        source=boot_query.c
        if [[ $mode == modules-effect || $mode == modules-effect-timed ]]; then
            idl=boot_effect.idl
            source=boot_effect.c
        fi
    elif [[ $mode == modules-state* || $mode == modules-recovery || $mode == modules-recovery-issued || $mode == modules-recovery-unknown ]]; then
        module=::ipm
        idl=boot_state.idl
        source=boot_state.c
        [[ $mode != modules-state-range ]] || source=boot_state_range.c
    fi

    # Ephemeral test identity. Only the catalog and signed module enter the VM.
    openssl genpkey -algorithm ED25519 -out "$work/test.pem"
    openssl pkey -in "$work/test.pem" -outform DER | tail -c 32 > "$work/seed"
    openssl pkey -in "$work/test.pem" -pubout -outform DER | tail -c 32 > "$work/key"
    imports=()
    catalog=(--module "$work/boot.eam" "$work/key")
    files=("$work/boot.eam")
    build_provider() {
        local output="$work/$1"
        eac compile --module ::contract --version "$2" --idl "$ipm/tests/provider.idl" \
            --source "$ipm/tests/$3" --output "$output.unsigned"
        eac sign --input "$output.unsigned" --key "$work/seed" --output "$output.eam"
    }

    expect_dependency_error() {
        local name=$1 expected=$2
        shift 2
        if eac catalog --output "$work/$name.catalog" "${catalog[@]}" "$@" 2>"$work/$name.err"; then
            echo "unexpected catalog success: $name" >&2
            exit 1
        fi
        grep -F "$expected" "$work/$name.err"
        [[ ! -e "$work/$name.catalog" ]]
    }

    if [[ $mode == modules-import* || $mode == modules-query-import ]]; then
        provider=provider.c
        [[ $mode != modules-import-reject ]] || provider=provider_reject.c
        build_provider provider 1.0.0 "$provider"
        imports=(--import "$work/provider.eam")
    fi

    eac compile --module "$module" --version 1.0.0 --idl "$ipm/tests/$idl" \
        --source "$ipm/tests/$source" "${imports[@]}" --output "$work/unsigned.eam"
    eac sign --input "$work/unsigned.eam" --key "$work/seed" --output "$work/boot.eam"

    # 同じ署名済みの参照元で、欠落・版違い・同じ版の内容違いを区別する。
    if [[ $mode == modules-import ]]; then
        expect_dependency_error missing 'missing EAM import ::contract required by ::boot'
        mismatch='EAM import ::contract has a different version or payload hash'
        build_provider updated 1.0.1 provider.c
        expect_dependency_error version "$mismatch" --module "$work/updated.eam" "$work/key"
        build_provider changed 1.0.0 provider_reject.c
        expect_dependency_error hash "$mismatch" --module "$work/changed.eam" "$work/key"
    fi

    if [[ $mode == modules-import* || $mode == modules-query-import ]]; then
        catalog+=(--module "$work/provider.eam" "$work/key")
        # eac のカタログは名前順。::boot < ::contract < ::ipm の順で本体も並べる。
        if [[ $module == ::ipm ]]; then
            files=("$work/provider.eam" "$work/boot.eam")
        else
            files+=("$work/provider.eam")
        fi
    fi

    eac catalog --output "$work/catalog" "${catalog[@]}"
    cat "$work/catalog" "${files[@]}" > "$work/IPM.EAM"
    modules+=(--initramfs "eam=$work/IPM.EAM")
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
if $recovery; then
    mcopy -i "$esp" "$work/RECOVERY.ELF" ::/EFI/MBOOT/RECOVERY.ELF
fi
if [[ -f $work/IPM.EAM ]]; then
    mcopy -i "$esp" "$work/IPM.EAM" ::/EFI/MBOOT/IPM.EAM
fi
cp "${OVMF_VARS:-"$root/firmware/OVMF_VARS_4M.fd"}" "$work/vars.fd"
: > "$log"

# 署名用の一時鍵は対象に含めない。実際に起動する各ファイルを測定する。
record_hash() {
    local digest
    digest=$(sha256sum < "$2")
    printf '%s  %s\n' "${digest%% *}" "$1"
}

# 関連する試験番号であり、各要件全体の合格宣言ではない。
scenario_ids() {
    case $mode in
        mapping|ea01-submit) echo 'T08 T36 T37' ;;
        range) echo 'T24 T39 T40 T45' ;;
        code-rule*|text-write|data-execute) echo 'T56' ;;
        clock-write|clock-execute) echo 'T16 T26' ;;
        write|execute) echo 'T26' ;;
        revoke) echo 'T14 T50 T52' ;;
        timed-cpu) echo 'T57' ;;
        service) echo 'T26 T52 T54' ;;
        query) echo 'T04 T05 T17' ;;
        modules-effect-timed|modules-query-timed) echo 'T42' ;;
        modules-effect) echo 'T07 T08 T19' ;;
        modules-query|modules-query-restricted|modules-query-missing) echo 'T04 T17 T29 T32' ;;
        reply-loss) echo 'T46 T51' ;;
        execute-loss) echo 'T07 T08 T46' ;;
        recovery-close) echo 'T08 T38 T46 T60' ;;
        recovery|recovery-next|modules-recovery|modules-recovery-budget|modules-recovery-issued|modules-recovery-unknown) echo 'T27 T46 T60' ;;
        publish-close) echo 'T08 T38 T46' ;;
        failure|handoff-fault) echo 'T46' ;;
        modules-query-import) echo 'T04 T17 T29 T32 T49' ;;
        modules-import*) echo 'T29 T30 T49' ;;
        modules-budget-resource) echo 'T07 T08' ;;
        modules-budget) echo 'T07 T08' ;;
        modules-budget-fault) echo 'T07 T08 T35' ;;
        modules-budget-limit) echo "T07 T08 T33" ;;
        modules-state|modules-state-range) echo 'T10 T22 T34 T35' ;;
        modules|modules-repair-load|modules-reject) echo 'T29 T30' ;;
        eap1-status) echo 'T36 T37' ;;
        latency) echo 'measurement' ;;
    esac
}

if [[ -n $evidence ]]; then
    {
        printf 'mode=%s\nfeatures=%s\n' "$mode" "$features"
        printf 'machine=q35\naccelerator=%s\ncpu=%s\nvcpus=%s\nram_mib=512\n' \
            "${HV_ACCEL:-kvm}" "${HV_CPU:-host}" "${HV_CPUS:-1}"
        printf 'related_scenarios=%s\n' "$(scenario_ids)"
        date -u '+utc=%FT%TZ'
        uname -srmo
        "$qemu" --version
        awk -F ': ' '/^model name/ {print "host_cpu=" $2; exit}' /proc/cpuinfo
    } > "$evidence/environment"
    {
        record_hash config "$config"
        if $recovery; then
            record_hash RECOVERY.ELF "$work/RECOVERY.ELF"
        fi
        record_hash test-ea-status.sh "${BASH_SOURCE[0]}"
        record_hash mboot.efi "$target/x86_64-unknown-uefi/release/mboot.efi"
        record_hash OVMF_CODE.fd "${OVMF_CODE:-"$root/firmware/OVMF_CODE_4M.fd"}"
        for name in vars.fd LAUNCH.MF IPM.ELF SYSTEM.ELF APP.ELF; do
            record_hash "$name" "$work/$name"
        done
        if [[ $mode == code-rule* ]]; then
            record_hash rule "$work/rule"
            if [[ -n ${MBOOT_CODE_RULE_KEY:-} ]]; then
                record_hash rule.der "$MBOOT_CODE_RULE_KEY"
            fi
        fi
        if [[ $mode == modules* ]]; then
            record_hash IPM.EAM "$work/IPM.EAM"
            for file in "${files[@]}"; do record_hash "${file##*/}" "$file"; done
        fi
    } > "$evidence/sha256"
fi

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
    local record=$1 access=${mode##*-}
    local pattern='exit=(0x[0-9a-f]+) address=(0x[0-9a-f]+) info=(0x[0-9a-f]+)$'
    [[ $record =~ $pattern ]] || return 1
    local reason=${BASH_REMATCH[1]} address=${BASH_REMATCH[2]} info=${BASH_REMATCH[3]}
    local page=0x32000
    case $mode in
        clock-*) page=0x35000 ;;
        handoff-fault) page=0x35000; access=write ;;
        text-write) page=0x10000 ;;
        data-execute) page=0x34000 ;;
    esac
    (( (address & ~0xfff) == page )) || return 1
    case $reason:$access in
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

    if [[ $fixture == service || $fixture == query || $fixture == modules-query || $fixture == execute-loss || $fixture == publish-close ]]; then
        if [[ $mode == latency && ${HV_CPUS:-1} -ge 3 ]]; then
            # Six deliberate stalls across three warmup bursts. Keep the
            # run-wide limit at one yield per burst on average.
            grep -Eq 'Domain 4 stopped: reason=0 yields=([0-9]|[12][0-9]|30) ' "$log" || return 1
        else
            grep -Fq 'Domain 4 stopped: reason=0 yields=0 ' "$log" || return 1
        fi
        grep -Fq 'Domain 1 stopped: reason=0 ' "$log" || return 1
        grep -Fq '[Domain 3] EA01 SUBMIT: foreign scope denied' "$log" || return 1
        if [[ $mode == modules-effect-timed ]]; then
            grep -Fq '[Domain 1] EA01 EFFECT: unbounded clock denied commit and retry' "$log"
            return
        fi
        if [[ $mode == modules-query-timed ]]; then
            grep -Fq '[Domain 1] EA01 QUERY: unbounded clock denied disclosure and status' "$log"
            return
        fi
        if [[ $mode == modules-effect ]]; then
            grep -Fq '[Domain 1] EA01 EFFECT: target, authority, relation, projection, replay, constraint and stop verified' "$log"
            return
        fi
        if [[ $mode == modules-query-restricted ]]; then
            grep -Fq '[Domain 1] EA01 QUERY: unlisted operation and memory authority denied' "$log"
            return
        fi
        if [[ $mode == modules-query || $mode == modules-query-import ]]; then
            grep -Fq '[Domain 1] EA01 QUERY: nested report delivered once at byte limit' "$log" &&
            grep -Fq '[Domain 1] EA01 QUERY: signed repeat budget exhausted after two deliveries' "$log" &&
            grep -Fq '[Domain 1] EA01 QUERY: second operation constraint denied disclosure' "$log" &&
                grep -Fq '[Domain 1] EA01 QUERY: signed count once; authorization, threshold and type checked' "$log"
            return
        fi
        if [[ $mode == query ]]; then
            grep -Fq '[Domain 1] EA01 QUERY: original version once; private replacement denied' "$log" &&
                grep -Fq '[Domain 1] EA01 QUERY: two units delivered; last unit cancelled before handoff' "$log"
            return
        fi
        if [[ $mode == modules-budget* || $mode == timed-cpu ]]; then
            grep -Fq '[Domain 1] EA01 SUBMIT: candidate rejected; private window retained and stop confirmed' "$log"
            return
        fi
        if $recovery; then
            if [[ $mode == recovery-close ]]; then
                local recovery_trace
                recovery_trace=$(awk '/^\[mBoot\] EA recovery: / { sub(/\r$/, ""); print $NF }' "$log")
                [[ $recovery_trace == $'STATE_STATUS\nMEASURE\nSEAL\nPUBLISH\nSTATE_STATUS\nSTATUS\nMEASURE\nSEALED_WHILE_CLOSED\nSUCCESSOR_CLOSED\nPUBLISH\nSTATE_STATUS' ]] &&
                    grep -Fq 'Domain 6 stopped: reason=0 ' "$log" &&
                    grep -Fq '[Domain 4] EA recovery: new plan required; mapping remains blocked' "$log" &&
                    grep -Fq '[Domain 1] EA MAP: second publication closed; private backing retained' "$log"
                return
            fi
            if [[ $mode == modules-recovery-unknown ]]; then
                grep -Fq 'Domain 6 ready: role=Application capabilities=0x0 ' "$log" &&
                    [[ $(grep -Fc 'EA recovery: LOST_HANDOFF_STATUS' "$log") == 2 ]] &&
                    [[ $(grep -Fc 'EA recovery: EXECUTE' "$log") == 1 ]] &&
                    ! grep -Fq 'EA recovery: new plan required' "$log" &&
                    grep -Fq 'EA MAP: handoff unresolved after stop; private backing retained' "$log"
                return
            fi
            if [[ $mode == recovery-next || $mode == modules-recovery || $mode == modules-recovery-issued ]]; then
                if [[ $mode == modules-recovery-issued ]]; then
                    [[ $(grep -Fc 'EA recovery: EXECUTE' "$log") == 2 ]] &&
                        grep -Fq 'EA recovery: LOST_HANDOFF_STATUS' "$log" &&
                        grep -Fq 'EA recovery: HANDOFF_STATUS_RESTORED' "$log" &&
                        grep -Fq 'EA MAP: original handoff confirmed after release; private backing retained' "$log" || return 1
                fi
                grep -Fq 'Domain 6 stopped: reason=0 ' "$log" &&
                    grep -Fq '[Domain 4] EA recovery: new plan required; mapping remains blocked' "$log" &&
                    grep -Fq 'EA MAP: fresh request mapped and revoked under the second epoch' "$log"
                return
            fi
            grep -Fq 'Domain 6 stopped: reason=0 ' "$log" &&
                grep -Fq '[Domain 4] EA recovery: request verified; access denied; mapping remains blocked' "$log" &&
                grep -Fq 'EA MAP: publication closed before registration; private backing retained' "$log"
            return
        fi
        if [[ $mode == reply-loss || $mode == execute-loss || $mode == publish-close ]]; then
            local trace publication
            trace=$(awk '/^\[mBoot\] EA recovery: / { sub(/\r$/, ""); print $NF }' "$log")
            publication=$'STATE_STATUS\nMEASURE\nSEAL\nPUBLISH\nSTATE_STATUS'
            if [[ $mode == execute-loss ]]; then
                [[ $trace == "$publication"$'\nPLAN_REGISTER\nSTATUS\nEXECUTE\nSTATUS\nLOST_HANDOFF_STATUS' ]] &&
                    grep -Fq 'EA MAP: handoff unresolved after stop; private backing retained' "$log"
                return
            fi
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
        grep -Fq '[Domain 4] EA MAP: pending DMA reservation blocked publication' "$log" || return 1
        grep -Fq '[Domain 4] EA MAP: residual byte blocked before publication' "$log" || return 1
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
    if [[ $mode == handoff-fault ]]; then
        if grep -Fq 'stopped at IPM unavailable; protected dispatch stopped' "$log"; then
            fault=$(grep -F '[mBoot] Domain 4 crashed and was isolated:' "$log" | tr -d '\r') || break
            expected_page_fault "$fault" || break
            awk '
                /IPM ready; protected dispatch enabled/ { if (step != 0) exit 1; step = 1 }
                /\[Domain 4\] EA MAP: IPM fault after handoff/ { if (step != 1) exit 1; step = 2 }
                /Domain 4 crashed and was isolated:/ { if (step != 2) exit 1; step = 3 }
                /IPM unavailable; gate closed and mapping revoked/ { if (step != 3) exit 1; step = 4 }
                /stopped at IPM unavailable; protected dispatch stopped/ { if (step != 4) exit 1; step = 5 }
                step >= 3 && /\[Domain [0-9]+\]|restarted/ { exit 1 }
                END { if (step != 5) exit 1 }
            ' "$log" || break
            printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
            exit 0
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
        continue
    fi
    if [[ $mode == clock-* ]]; then
        if grep -Fq 'IPM unavailable; protected dispatch stopped' "$log"; then
            grep -Fq "[Domain 4] EA CLOCK: attempting ${mode#clock-}" "$log" || break
            fault=$(grep -F '[mBoot] Domain 4 crashed and was isolated:' "$log" | tr -d '\r') || break
            expected_page_fault "$fault" || break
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
    if [[ $fixture == failure || $mode == modules-import-reject || $mode == modules-reject || $mode == modules-state-range || $mode == modules-query-missing || $mode == code-rule-* ]]; then
        if grep -Fq 'IPM unavailable; protected dispatch stopped' "$log"; then
            reason=41
            case $mode in
                code-rule-wrong-key|code-rule-unpinned) reason=51 ;;
                code-rule-wrong-image) reason=52 ;;
                code-rule-wrong-cpu) reason=53 ;;
            esac
            if [[ $mode == modules-import-reject || $mode == modules-reject || $mode == modules-state-range || $mode == modules-query-missing ]]; then
                grep -Fq "IPM boot modules verified: ${#files[@]}" "$log" || break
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
        [[ $mode == write || $mode == execute || $mode == text-write || $mode == data-execute ]] && expected_page_fault "$fault" || break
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
        if [[ $mode == code-rule ]]; then
            grep -F '[Domain 4] IPM code rule checked' "$log" || break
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
