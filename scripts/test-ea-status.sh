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
check_retired=false
mode=${1:-mapping}
case $mode in
    mapping) fixture=submit; default_log=ea-status.log ;;
    range|revoke|write|execute|clock-write|clock-execute|text-write|data-execute) fixture=$mode; default_log=ea-status-$mode.log ;;
    latency) fixture=service; measure=ON; default_log=ea-latency.log ;;
    code-rule|code-rule-unpinned|code-rule-wrong-key|code-rule-wrong-image|code-rule-wrong-cpu) fixture=service; default_log=ea-$mode.log ;;
    memory-share|memory-share-map|memory-share-write|memory-share-execute|memory-unmap|memory-transfer|memory-transfer-dirty|memory-transfer-reload|modules-transfer|modules-transfer-reject|modules-transfer-boot|modules-transfer-unsigned|modules-transfer-invalid|modules-transfer-rule-invalid|window-unmap|recovery-window-unmap|recovery-batch-window-unmap) fixture=service; features=ea-boot-replay-test; default_log=ea-$mode.log ;;
    shorten) fixture=service; default_log=ea-shorten.log ;;
    timed-cpu|timed-cpu-child|timed-cpu-plan) fixture=service; default_log=ea-$mode.log ;;
    handoff-fault) fixture=service; default_log=ea-$mode.log ;;
    handoff-proof-loss) fixture=service; features=ea-stop-proof-loss-test; default_log=ea-$mode.log ;;
    handoff-loss-source) fixture=service; features=ea-boot-replay-test,ea-reply-loss-test; default_log=ea-$mode.log ;;
    boot-source|boot-replay|handoff-loss-replay) fixture=service; features=ea-boot-replay-test; default_log=ea-$mode.log ;;
    ipm-text-write|ipm-data-execute) fixture=service; default_log=ea-$mode.log ;;
    service) fixture=service; default_log=ea-ipm-service.log ;;
    modules-lifetime|modules-effect|modules-effect-source|modules-effect-replay|modules-effect-pending|modules-repair-mixed|modules-repair-remote|modules-repair-remote-args|modules-repair-invalid-args|modules-repair-notice|modules-repair-replay|modules-repair-issue|modules-repair-resume|modules-repair-loss|modules-repair-cutoff|modules-repair-cutoff-loss|modules-effect-timed|modules-query-timed|modules-query-import|modules-query-values|modules-query-objects|modules-query-objects-live|modules-query-objects-reject|modules-query-objects-unknown|modules-query-grid|modules-query-ledger|modules-query-restricted|modules-query-busy|modules-query-cancel|modules-query-revoked|modules-query-fault|modules-query-replay|modules-query-missing) fixture=modules-query; default_log=ea-$mode.log ;;
    network|network-stop|network-replay|ipc|ipc-async|ipc-async-stop|ipc-async-generation|ipc-async-generation-read|ipc-async-generation-missing|ipc-async-generation-reject|ipc-async-generation-mixed-reject|ipc-async-generation-shift|ipc-async-read|ipc-retire|ipc-replay|query-range) fixture=query; default_log=ea-$mode.log ;;
    query|modules-query) fixture=$mode; default_log=ea-$mode.log ;;
    reply-loss) fixture=service; features=ea-reply-loss-test; default_log=ea-reply-loss.log ;;
    modules-recovery-issued|recovery-batch-issued) fixture=publish-close; features=ea-execute-recovery-test; default_log=ea-$mode.log ;;
    execute-loss|recovery-batch-unknown|modules-recovery-unknown) fixture=execute-loss; features=ea-execute-loss-test; default_log=ea-$mode.log ;;
    recovery|recovery-batch|recovery-batch-budget|recovery-next|recovery-unmap|recovery-batch-unmap|modules-recovery|modules-recovery-batch|modules-recovery-batch-reserve|modules-recovery-budget|modules-recovery-changed|modules-recovery-retired|modules-recovery-destroy|modules-recovery-dirty) fixture=publish-close; features=ea-register-failure-test; default_log=ea-$mode.log ;;
    modules-recovery-seal) fixture=publish-close; features=ea-seal-backing-test; default_log=ea-$mode.log ;;
    modules-recovery-publication) fixture=publish-close; features=ea-publication-backing-test; default_log=ea-$mode.log ;;
    modules-recovery-backing) fixture=publish-close; features=ea-recovery-backing-test; default_log=ea-$mode.log ;;
    recovery-source|recovery-replay) fixture=publish-close; features=ea-register-failure-test,ea-boot-replay-test; default_log=ea-$mode.log ;;
    recovery-close) fixture=publish-close; features=ea-resume-close-test; default_log=ea-$mode.log ;;
    revision-stop-first) fixture=publish-close; features=ea-last-revision-test; default_log=ea-$mode.log ;;
    revision-publish-first) fixture=publish-close; features=ea-last-revision-test,ea-publish-close-test; default_log=ea-$mode.log ;;
    handoff-status) fixture=publish-close; features=ea-execute-recovery-test; default_log=ea-$mode.log ;;
    multi-capacity) fixture=service; features=ea-boot-replay-test; default_log=ea-$mode.log ;;
    multi-window-unmap|modules-unmap|modules-unmap-reject|multi-unmap|multi-unmap-early|multi-unmap-rights|multi-unmap-all|multi-unmap-loss) fixture=service; features=ea-boot-replay-test; default_log=ea-$mode.log ;;
    multi|multi-two) fixture=service; default_log=ea-$mode.log ;;
    multi-loss|modules-multi-reserve) fixture=service; features=ea-reply-loss-test; default_log=ea-$mode.log ;;
    multi-parent-cutoff) fixture=publish-close; features=ea-boot-replay-test; default_log=ea-$mode.log ;;
    parent-cutoff) fixture=publish-close; default_log=ea-$mode.log ;;
    multi-prepare-close) fixture=publish-close; features=ea-prepare-second-test; default_log=ea-$mode.log ;;
    multi-handoff-status) fixture=publish-close; features=ea-execute-recovery-test,ea-boot-replay-test; default_log=ea-$mode.log ;;
    prepare-close) fixture=publish-close; features=ea-prepare-close-test; default_log=ea-$mode.log ;;
    publish-close) fixture=publish-close; features=ea-publish-close-test; default_log=ea-publish-close.log ;;
    modules|modules-authority|modules-alias-adjacent|modules-alias-import|modules-alias-import-owner|modules-alias-import-edge|modules-alias-import-reject|modules-alias-missing|modules-alias-change|modules-alias-request-loss|modules-alias-reply-loss|modules-alias-overlap|modules-alias-fault|modules-overlap-fault|modules-delegate|modules-delegate-source|modules-delegate-replay|modules-pair|modules-seal|modules-seal-disabled|modules-repair-load|modules-repair-missing|modules-import|modules-import-reject|modules-import-missing|modules-import-version|modules-import-hash|modules-import-file-missing|modules-import-file-extra|modules-import-file-digest|modules-import-file-key|modules-import-file-signature|modules-import-header-magic|modules-import-header-version|modules-import-header-size|modules-import-header-reserved|modules-import-header-hash|modules-bytecode-valid|modules-bytecode-stack|modules-bytecode-local|modules-reject|modules-initial-limit|modules-replaced|modules-invalid-signature|modules-budget|modules-budget-resource|modules-budget-fault|modules-budget-limit|modules-budget-stop|modules-state|modules-state-range) fixture=service; default_log=ea-$mode.log ;;
    failure) fixture=failure; default_log=ea-ipm-failure.log ;;
    eap1-status) fixture=status; default_log=ea-eap1-status.log ;;
    ea01-submit) fixture=submit; default_log=ea-ea01-submit.log ;;
    *) printf 'Usage: %s [network|network-stop|network-replay|memory-share|memory-share-map|memory-share-write|memory-share-execute|memory-unmap|memory-transfer|memory-transfer-dirty|memory-transfer-reload|modules-transfer|modules-transfer-reject|modules-transfer-boot|modules-transfer-unsigned|modules-transfer-invalid|modules-transfer-rule-invalid|window-unmap|multi-window-unmap|recovery-window-unmap|recovery-batch-window-unmap|multi-unmap|multi-unmap-early|multi-unmap-rights|multi-unmap-all|multi-unmap-loss|modules-unmap|modules-unmap-reject|mapping|range|revoke|write|execute|clock-write|clock-execute|text-write|data-execute|ipm-text-write|ipm-data-execute|code-rule|code-rule-unpinned|code-rule-wrong-key|code-rule-wrong-image|code-rule-wrong-cpu|service|boot-source|boot-replay|handoff-proof-loss|handoff-loss-source|handoff-loss-replay|handoff-fault|timed-cpu|timed-cpu-child|timed-cpu-plan|shorten|latency|query|ipc|ipc-async|ipc-async-stop|ipc-async-generation|ipc-async-generation-read|ipc-async-generation-missing|ipc-async-generation-reject|ipc-async-generation-mixed-reject|ipc-async-generation-shift|ipc-async-read|ipc-retire|ipc-replay|query-range|modules-query|modules-lifetime|modules-effect|modules-effect-source|modules-effect-replay|modules-effect-pending|modules-repair-mixed|modules-repair-remote|modules-repair-remote-args|modules-repair-invalid-args|modules-repair-notice|modules-repair-replay|modules-repair-issue|modules-repair-resume|modules-repair-loss|modules-repair-cutoff|modules-repair-cutoff-loss|modules-effect-timed|modules-query-timed|modules-query-import|modules-query-values|modules-query-objects|modules-query-objects-live|modules-query-objects-reject|modules-query-objects-unknown|modules-query-grid|modules-query-ledger|modules-query-restricted|modules-query-busy|modules-query-cancel|modules-query-revoked|modules-query-fault|modules-query-replay|modules-query-missing|reply-loss|execute-loss|publish-close|multi|multi-two|multi-capacity|multi-loss|modules-multi-reserve|parent-cutoff|multi-parent-cutoff|multi-prepare-close|multi-handoff-status|prepare-close|handoff-status|revision-stop-first|revision-publish-first|recovery|recovery-batch|recovery-batch-issued|recovery-batch-unknown|recovery-batch-budget|recovery-next|recovery-unmap|recovery-batch-unmap|recovery-source|recovery-replay|recovery-close|modules-recovery|modules-recovery-batch|modules-recovery-batch-reserve|modules-recovery-issued|modules-recovery-unknown|modules-recovery-budget|modules-recovery-changed|modules-recovery-retired|modules-recovery-destroy|modules-recovery-dirty|modules-recovery-backing|modules-recovery-publication|modules-recovery-seal|modules|modules-authority|modules-alias-adjacent|modules-alias-import|modules-alias-import-owner|modules-alias-import-edge|modules-alias-import-reject|modules-alias-missing|modules-alias-change|modules-alias-request-loss|modules-alias-reply-loss|modules-alias-overlap|modules-alias-fault|modules-overlap-fault|modules-delegate|modules-delegate-source|modules-delegate-replay|modules-pair|modules-seal|modules-seal-disabled|modules-repair-load|modules-repair-missing|modules-import|modules-import-reject|modules-import-missing|modules-import-version|modules-import-hash|modules-import-file-missing|modules-import-file-extra|modules-import-file-digest|modules-import-file-key|modules-import-file-signature|modules-import-header-magic|modules-import-header-version|modules-import-header-size|modules-import-header-reserved|modules-import-header-hash|modules-bytecode-valid|modules-bytecode-stack|modules-bytecode-local|modules-reject|modules-initial-limit|modules-replaced|modules-invalid-signature|modules-budget|modules-budget-resource|modules-budget-fault|modules-budget-limit|modules-budget-stop|modules-state|modules-state-range|failure|eap1-status|ea01-submit]\n' "$0" >&2; exit 2 ;;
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
# 初回起動の実際の番号を、別の起動の制御応答にだけ使う。
unset MBOOT_TEST_PRIOR_EPOCH
replay_source=
case $mode in
    boot-replay) replay_source=boot-source ;;
    handoff-loss-replay) replay_source=handoff-loss-source ;;
esac
if [[ -n $replay_source ]]; then
    EA_STATUS_LOG="$work/first.log" bash "$0" "$replay_source"
    if [[ -n $evidence ]]; then cp -- "$work/first.log" "$evidence/first.log"; fi
    prior=$(awk '/^\[mBoot\] EA current epoch / { sub(/\r$/, ""); print $NF }' "$work/first.log")
    [[ $prior =~ ^[1-9][0-9]*$ ]]
    export MBOOT_TEST_PRIOR_EPOCH="$prior"
fi

rule_args=()
case $mode in
    memory-transfer-reload) rule_args+=("-DIPM_TEST_WINDOW_UNMAP=ON" "-DIPM_TEST_TRANSFER=ON" "-DIPM_TEST_TRANSFER_RELOAD=ON") ;;
    memory-transfer-dirty) rule_args+=("-DIPM_TEST_WINDOW_UNMAP=ON" "-DIPM_TEST_TRANSFER=ON" "-DIPM_TEST_TRANSFER_DIRTY=ON") ;;
    modules-transfer-boot|modules-transfer-unsigned|modules-transfer-invalid|modules-transfer-rule-invalid) rule_args+=("-DIPM_TEST_WINDOW_UNMAP=ON" "-DIPM_TEST_TRANSFER=ON" "-DIPM_TEST_PRODUCTION_TRANSFER=ON") ;;
    modules-transfer-reject) rule_args+=("-DIPM_TEST_WINDOW_UNMAP=ON" "-DIPM_TEST_TRANSFER=ON" "-DIPM_TEST_TRANSFER_REJECT=ON") ;;
    memory-transfer|modules-transfer) rule_args+=("-DIPM_TEST_WINDOW_UNMAP=ON" "-DIPM_TEST_TRANSFER=ON") ;;
    window-unmap|multi-window-unmap|recovery-window-unmap|recovery-batch-window-unmap) rule_args+=("-DIPM_TEST_WINDOW_UNMAP=ON") ;;
    memory-unmap) rule_args+=("-DIPM_TEST_UNMAP=ON") ;;
    multi-unmap) rule_args+=("-DIPM_TEST_MULTI_UNMAP=ON") ;;
    multi-unmap-early) rule_args+=("-DIPM_TEST_EARLY_UNMAP=ON") ;;
    multi-unmap-loss) rule_args+=("-DIPM_TEST_UNMAP_LOSS=ON") ;;
    multi-unmap-all) rule_args+=("-DIPM_TEST_UNMAP_ALL=ON") ;;
    multi-unmap-rights|modules-unmap) rule_args+=("-DIPM_TEST_UNMAP_RIGHTS=ON") ;;
    modules-unmap-reject) rule_args+=("-DIPM_TEST_UNMAP_REJECT=ON") ;;
esac
case $mode in
    memory-share-map) rule_args+=("-DIPM_TEST_SHARE_MAP=ON") ;;
    memory-share-write|memory-share-execute)
        rule_args+=("-DIPM_TEST_SHARE_MAP=ON" "-DIPM_TEST_SHARE_ACCESS=${mode##*-}") ;;
esac
if [[ $mode == memory-share ]]; then rule_args+=("-DIPM_TEST_MEMORY_SHARE=ON"); fi
if [[ $mode == ipm-text-write || $mode == ipm-data-execute ]]; then
    rule_args+=("-DIPM_TEST_LAYOUT=${mode#ipm-}")
fi
if [[ $mode == ipc-async ]]; then rule_args+=("-DIPM_TEST_IPC_ASYNC=ON"); fi
mixed_renewal=false
if [[ $mode == ipc-async-generation-read || $mode == ipc-async-generation-mixed-reject ]]; then
    mixed_renewal=true
fi
renewal=false
if [[ $mode == ipc-async-generation* ]]; then
    renewal=true
    rule_args+=("-DIPM_TEST_IPC_GENERATION=ON")
fi
if [[ $mode == ipc-async-stop || ( $renewal == true && $mode != ipc-async-generation-read ) ]]; then rule_args+=("-DIPM_TEST_IPC_STOP=ON"); fi
if [[ $mode == ipc-async-read || $mode == ipc-async-generation-read ]]; then rule_args+=("-DIPM_TEST_IPC_READ=ON"); fi
if [[ $mode == ipc-retire || $mode == ipc-replay ]]; then
    rule_args+=("-DIPM_TEST_IPC_RETIRE=ON")
    if [[ $mode == ipc-replay ]]; then
        EA_STATUS_LOG="$work/first.log" bash "$0" ipc-retire
        if [[ -n $evidence ]]; then cp -- "$work/first.log" "$evidence/first.log"; fi
        prior=$(awk '/^\[Domain 4\] IPM: IPC buffer epoch / { sub(/\r$/, ""); print $NF }' "$work/first.log")
        [[ $prior =~ ^[0-9a-f]{16}$ ]]
        rule_args+=("-DIPM_TEST_IPC_PRIOR=$prior")
    fi
fi
if [[ $mode == network || $mode == network-stop || $mode == network-replay ]]; then
    rule_args+=("-DIPM_TEST_NETWORK=ON")
    if [[ $mode == network-stop ]]; then rule_args+=("-DIPM_TEST_NETWORK_STOP=ON"); fi
    if [[ $mode == network-replay ]]; then
        EA_STATUS_LOG="$work/first.log" bash "$0" network
        if [[ -n $evidence ]]; then cp -- "$work/first.log" "$evidence/first.log"; fi
        prior=$(awk '/^\[Domain 3\] EA network: UDP receipt / { sub(/\r$/, ""); print $NF }' "$work/first.log")
        [[ $prior =~ ^[0-9a-f]{54}$ ]]
        rule_args+=("-DIPM_TEST_PRIOR_DATAGRAM=$prior")
    fi
fi
if [[ $mode == ipc ]]; then rule_args+=("-DIPM_TEST_IPC=ON"); fi
if [[ $mode == query-range ]]; then rule_args+=("-DIPM_TEST_QUERY_RANGE=ON"); fi
remote_repair=false
logical_notice=false
case $mode in
    modules-repair-remote|modules-repair-remote-args) remote_repair=true; logical_notice=true ;;
    modules-repair-notice|modules-repair-invalid-args) logical_notice=true ;;
esac

mixed_repair=false
case $mode in
    modules-repair-mixed|modules-repair-remote|modules-repair-remote-args|modules-repair-invalid-args|modules-repair-notice|modules-repair-replay|modules-repair-issue|modules-repair-resume|modules-repair-loss|modules-repair-cutoff|modules-repair-cutoff-loss) mixed_repair=true ;;
esac
effect_test=false
case $mode in
    modules-effect|modules-effect-source|modules-effect-replay) effect_test=true ;;
esac
if [[ $mode == modules-delegate-source || $mode == modules-effect-source ]]; then
    rule_args+=("-DIPM_TEST_CHANNEL=record")
elif [[ $mode == modules-delegate-replay || $mode == modules-effect-replay ]]; then
    EA_STATUS_LOG="$work/first.log" bash "$0" "${mode%-replay}-source"
    if [[ -n $evidence ]]; then cp -- "$work/first.log" "$evidence/first.log"; fi
    rule_args+=("-DIPM_TEST_CHANNEL=replay")
    messages=(delegate mapping status ack stop)
    if $effect_test; then messages=(effect query ack effect_stop query_stop); fi
    for message in "${messages[@]}"; do
        sender=1
        if [[ $message == delegate ]]; then sender=3; fi
        frame=$(awk -v id="$sender]" -v name="$message" '
            $1 == "[Domain" && $2 == id && $3 == "EA" && $4 == "channel" && $5 == name {
                sub(/\r$/, ""); print $6
            }' "$work/first.log")
        [[ $frame =~ ^([0-9a-f]{2}){40,144}$ ]]
        rule_args+=("-DIPM_TEST_CHANNEL_$message=$frame")
    done
fi
if [[ $mode == modules-repair-replay ]]; then
    EA_STATUS_LOG="$work/first.log" bash "$0" modules-repair-mixed
    prior=$(awk '/^\[Domain 4\] IPM: accepted stop / { sub(/\r$/, ""); print $NF }' "$work/first.log")
    [[ $prior =~ ^([0-9a-f]{2}){1,256}$ ]]
    if [[ -n $evidence ]]; then cp -- "$work/first.log" "$evidence/first.log"; fi
    rule_args+=("-DIPM_TEST_PRIOR_STOP=$prior")
fi
if [[ $mode == recovery-replay ]]; then
    EA_STATUS_LOG="$work/first.log" bash "$0" recovery-source
    prior=$(awk '/^\[mBoot\] EA recovery epoch / { sub(/\r$/, ""); print $NF }' "$work/first.log")
    [[ $prior =~ ^[1-9][0-9]*$ ]]
    rule_args+=("-DIPM_TEST_PRIOR_RECOVERY=$prior")
fi
handoff_terminal=
case $mode in
    handoff-fault|handoff-loss-source) handoff_terminal='stopped at IPM unavailable; protected dispatch stopped' ;;
    handoff-proof-loss) handoff_terminal='EA revocation flush confirmation initialization failed: InvalidState' ;;
esac
if [[ -n $handoff_terminal ]]; then
    rule_args+=("-DIPM_TEST_HANDOFF_FAULT=ON")
fi
case $mode in
    handoff-status|multi-handoff-status) rule_args+=("-DIPM_TEST_HANDOFF_RECOVERY=ON") ;;
    parent-cutoff|multi-parent-cutoff) rule_args+=("-DIPM_TEST_PARENT_CUTOFF=ON") ;;
    prepare-close|multi-prepare-close) rule_args+=("-DIPM_TEST_PREPARE_CLOSE=ON") ;;
    revision-stop-first) rule_args+=("-DIPM_TEST_LAST_REVISION=0") ;;
    revision-publish-first) rule_args+=("-DIPM_TEST_LAST_REVISION=1") ;;
    modules-delegate|modules-delegate-source|modules-delegate-replay) rule_args+=("-DIPM_TEST_DELEGATE=ON") ;;
    modules-pair) rule_args+=("-DIPM_TEST_PAIR=ON") ;;
    modules-seal) rule_args+=("-DIPM_TEST_SEAL=ON") ;;
    multi-capacity) rule_args+=("-DIPM_TEST_CAPACITY=ON") ;;
    shorten) rule_args+=("-DIPM_TEST_SHORTEN=ON") ;;
    timed-cpu|timed-cpu-child|timed-cpu-plan)
        deadline_source=ON
        if [[ $mode != timed-cpu ]]; then deadline_source=${mode##*-}; fi
        rule_args+=("-DIPM_TEST_TIMED_CPU=$deadline_source" "-DIPM_EXPECT_POLICY_REASON=10")
        ;;
    modules-budget|modules-budget-resource|modules-multi-reserve) rule_args+=("-DIPM_EXPECT_POLICY_REASON=1") ;;
    # 通常の一件だけの台帳で、別名を必須とする同じ署名済み不変条件を検査する。
    modules-alias-missing) ;;
    modules-alias-fault) rule_args+=("-DIPM_TEST_ALIAS=adjacent" "-DIPM_EXPECT_POLICY_REASON=4") ;;
    modules-alias-change|modules-alias-request-loss|modules-alias-reply-loss)
        rule_args+=("-DIPM_TEST_ALIAS=${mode#modules-alias-}") ;;
    modules-alias-import-reject) rule_args+=("-DIPM_TEST_ALIAS=overlap") ;;
    modules-alias-import|modules-alias-import-owner|modules-alias-import-edge|modules-alias-adjacent|modules-query-ledger) rule_args+=("-DIPM_TEST_ALIAS=adjacent") ;;
    modules-alias-overlap) rule_args+=("-DIPM_TEST_ALIAS=overlap" "-DIPM_EXPECT_POLICY_REASON=1") ;;
    modules-budget-fault|modules-overlap-fault) rule_args+=("-DIPM_EXPECT_POLICY_REASON=4") ;;
    modules-budget-stop) rule_args+=("-DIPM_EXPECT_POLICY_REASON=5" "-DIPM_TEST_BUDGET_STOP=ON") ;;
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
if [[ $mode == recovery-* || $mode == recovery || $mode == recovery-next || $mode == modules-recovery* ]]; then
    recovery=true
fi

config="$root/config/qemu-ea-status.toml"
if [[ $mode == modules* || $mode == memory-transfer* || $renewal == true ]]; then
    config="$root/config/qemu-ea-modules.toml"
fi
if $recovery; then
    { echo 'recovery = "mapping-result-unavailable@2"'; cat "$config"; } > "$work/recovery.toml"
    config="$work/recovery.toml"
    rule_args+=("-DIPM_RECOVERY=mapping-result-unavailable@2")
    if [[ $mode == recovery-unmap || $mode == recovery-batch-unmap ]]; then
        rule_args+=("-DIPM_TEST_RECOVERY_UNMAP=ON")
    fi
    case $mode in
        recovery-next|recovery-unmap|recovery-batch-unmap|modules-recovery|recovery-batch|modules-recovery-batch|modules-recovery-issued|recovery-batch-issued)
            rule_args+=("-DIPM_TEST_RETIRED_MAPPING=ON")
            check_retired=true ;;
    esac
    if [[ $mode == modules-recovery-issued || $mode == recovery-batch-issued ]]; then
        rule_args+=("-DIPM_TEST_HANDOFF_RECOVERY=ON")
    fi
    if [[ $mode == recovery-next || $mode == recovery-unmap || $mode == recovery-source || $mode == recovery-replay || $mode == modules-recovery || $mode == modules-recovery-issued || $mode == modules-recovery-unknown ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON")
    elif [[ $mode == modules-recovery-publication || $mode == modules-recovery-seal ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_CLOSE=ON" "-DIPM_TEST_PUBLICATION_BACKING=ON")
    elif [[ $mode == recovery-close ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_CLOSE=ON")
    elif [[ $mode == modules-recovery-batch-reserve ]]; then
        rule_args+=("-DIPM_TEST_RESUME_DENIED=ON")
    elif [[ $mode == modules-recovery-backing ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_DENIED=ON" "-DIPM_TEST_MOVED_BACKING=ON")
    elif [[ $mode == modules-recovery-dirty ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_DENIED=ON" "-DIPM_TEST_DIRTY_WINDOW=ON")
    elif [[ $mode == modules-recovery-destroy ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_DENIED=ON" "-DIPM_TEST_DESTROY_SPACE=ON")
    elif [[ $mode == modules-recovery-retired ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_DENIED=ON" "-DIPM_TEST_RETIRED_SPACE=ON")
    elif [[ $mode == modules-recovery-changed ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_DENIED=ON" "-DIPM_TEST_CHANGED_STOP=ON")
    elif [[ $mode == modules-recovery-budget ]]; then
        rule_args+=("-DIPM_TEST_SECOND_USE=ON" "-DIPM_TEST_RESUME_DENIED=ON")
    fi
fi
if $renewal && [[ $mode != ipc-async-generation-missing ]]; then
    holder=1
    if [[ $mode == ipc-async-generation-reject ]]; then holder=3; fi
    authority_id=43
    if [[ $mode == ipc-async-generation-shift ]]; then authority_id=44; fi
    objects="::renewal::Field@40=20,::renewal::Field@41=1,::renewal::Field@42=$holder,::renewal::Field@$authority_id=22"
    if $mixed_renewal; then
        provider_objects="::contract::Counter@32=100,::contract::Item@33=10"
        if [[ $mode == ipc-async-generation-mixed-reject ]]; then provider_objects+=",::contract::Item@34=11"; fi
        objects="$provider_objects,$objects"
    fi
    { printf 'external_objects = "%s"\n' "$objects"; cat "$config"; } > "$work/renewal.toml"
    config="$work/renewal.toml"
    external=$("$root/scripts/config-value.pl" "$config" external_objects)
    rule_args+=("-DIPM_EXTERNAL_OBJECTS=$external")
fi
if [[ $fixture == modules-query ]]; then
    if [[ $mode == modules-query ]]; then rule_args+=("-DIPM_TEST_QUERY_RECEIPT=ON"); fi
    if [[ $mode == modules-effect-pending ]]; then rule_args+=("-DIPM_TEST_EFFECT_PENDING=ON"); fi
    if [[ $mode == modules-query-cancel ]]; then rule_args+=("-DIPM_TEST_QUERY_CANCEL=ON"); fi
    if [[ $mode == modules-query-revoked ]]; then rule_args+=("-DIPM_TEST_QUERY_REVOKED=ON"); fi
    if [[ $mode == modules-query-fault ]]; then rule_args+=("-DIPM_TEST_QUERY_FAULT=ON"); fi
    if [[ $mode == modules-query-replay ]]; then
        EA_STATUS_LOG="$work/first.log" bash "$0" modules-query-fault
        if [[ -n $evidence ]]; then cp -- "$work/first.log" "$evidence/first.log"; fi
        prior=$(awk '/^\[Domain 4\] IPM: queued response / { sub(/\r$/, ""); print $NF }' "$work/first.log")
        [[ $prior =~ ^([0-9a-f]{2}){41,144}$ ]]
        rule_args+=("-DIPM_TEST_QUERY_CANCEL=ON" "-DIPM_TEST_PRIOR_QUERY=$prior")
    fi
    if [[ $mode == modules-query-busy ]]; then rule_args+=("-DIPM_TEST_QUERY_BUSY=ON"); fi
    if [[ $mode == modules-query-timed || $mode == modules-effect-timed ]]; then
        rule_args+=("-DIPM_TEST_TIMED_OPERATION=ON")
    fi
    case $mode in
        modules-query-objects-live) objects='::contract::Counter@32=100,::contract::Item@33=10' ;;
        modules-query-objects-reject) objects='::contract::Counter@32=100,::contract::Item@33=11' ;;
        modules-query-objects-unknown) objects='::contract::Counter@32=100,::contract::Other@33=10' ;;
        *) objects='' ;;
    esac
    if [[ -n $objects ]]; then
        printf 'external_objects = "%s"\n' "$objects" > "$work/queries.toml"
    fi
    names=::ipm::Queries::count
    [[ $mode != modules-query-grid ]] || names=::ipm::Options::reverse
    [[ $mode != modules-query && $mode != modules-query-import && $mode != modules-query-values && $mode != modules-query-objects* ]] || names+=,::ipm::Queries::limit,::ipm::Queries::report
    [[ $mode != modules-query-missing ]] || names+=,::ipm::Queries::missing
    if [[ $mode == modules-lifetime ]]; then
        names=::ipm::Ops::get
        rule_args+=("-DIPM_TEST_LIFETIME=ON")
        printf 'mnu_effects = "::ipm::Ops::gen@32+33,::ipm::Ops::use@32+34+35,::ipm::Ops::cut@32+33+34,::ipm::Ops::zap@32+34,::ipm::Ops::aud@32+34,::ipm::Ops::dep@32,::ipm::Ops::off@32,::ipm::Ops::pin@34,::ipm::Ops::rel@32+34"\n' > "$work/queries.toml"
    elif [[ $effect_test == true || $mode == modules-effect-pending || $mixed_repair == true || $mode == modules-effect-timed ]]; then
        names=::ipm::Ops::get
        printf 'mnu_effects = "::ipm::Ops::duo@32+95,::ipm::Ops::set@32,::ipm::Ops::del@33,::ipm::Ops::tie@32+95,::ipm::Ops::rev@32+95,::ipm::Ops::cut@32+95,::ipm::Ops::own@32+95,::ipm::Ops::aud@32+95,::ipm::Ops::use@32+33,::ipm::Ops::via@32+33+95,::ipm::Ops::zap@33+95,::ipm::Ops::pin@33+95,::ipm::Ops::pop@33+95"\n' > "$work/queries.toml"
    fi
    { printf 'mnu_queries = "%s"\n' "$names"; cat "$config"; } >> "$work/queries.toml"
    config="$work/queries.toml"
    allowed=$("$root/scripts/config-value.pl" "$config" mnu_queries)
    effects=$("$root/scripts/config-value.pl" "$config" mnu_effects)
    external=$("$root/scripts/config-value.pl" "$config" external_objects)
    rule_args+=("-DIPM_MNU_QUERIES=$allowed" "-DIPM_MNU_EFFECTS=$effects" "-DIPM_EXTERNAL_OBJECTS=$external")
fi
if [[ $mode == multi* || $mode == modules-unmap* || $mode == modules-multi-reserve || $mode == recovery-batch* || $mode == modules-recovery-batch* ]]; then
    requested=3
    if [[ $mode == multi-two || $mode == recovery-batch-budget ]]; then requested=2; fi
    { echo "mapping_limit = $requested"; cat "$config"; } > "$work/multi.toml"
    config="$work/multi.toml"
fi
if [[ $mode == modules-repair-* ]]; then
    case $mode in
        modules-repair-load) operation=set@32+33; rule_args+=("-DIPM_TEST_STAGED_REPAIR=ON") ;;
        modules-repair-missing) operation=missing@32+33 ;;
        modules-repair-mixed|modules-repair-remote|modules-repair-remote-args|modules-repair-invalid-args|modules-repair-notice|modules-repair-replay) operation=put@32+95 ;;
        modules-repair-issue) operation=put@32+95; rule_args+=("-DIPM_TEST_LOGICAL_PUBLICATION=issue") ;;
        modules-repair-resume) operation=put@32+95; rule_args+=("-DIPM_TEST_LOGICAL_PUBLICATION=resume") ;;
        modules-repair-cutoff-loss) operation=put@32+95; rule_args+=("-DIPM_TEST_LOGICAL_PUBLICATION=cutoff-loss") ;;
        modules-repair-cutoff) operation=put@32+95; rule_args+=("-DIPM_TEST_LOGICAL_PUBLICATION=cutoff") ;;
        modules-repair-loss) operation=put@32+95; rule_args+=("-DIPM_TEST_LOGICAL_PUBLICATION=loss") ;;
        *) exit 2 ;;
    esac
    { printf 'repair_effect = "::ipm::Ops::%s"\n' "$operation"; cat "$config"; } > "$work/repair.toml"
    config="$work/repair.toml"
    if $logical_notice; then
        { echo 'recovery = "logical-stop-notice"'; cat "$config"; } > "$work/notice.toml"
        config="$work/notice.toml"
        rule_args+=("-DIPM_RECOVERY=logical-stop-notice")
        if [[ $mode == modules-repair-invalid-args ]]; then
            { echo 'repair_arguments = "8201f4"'; cat "$config"; } > "$work/invalid.toml"
            config="$work/invalid.toml"
        fi
        if $remote_repair; then
            arguments=820108
            if [[ $mode == modules-repair-remote-args ]]; then arguments=820109; fi
            { printf 'repair_arguments = "%s"\n' "$arguments"; cat "$config"; } > "$work/remote.toml"
            config="$work/remote.toml"
            rule_args+=("-DIPM_TEST_REMOTE_REPAIR=ON")
        fi
    fi
    repair=$("$root/scripts/config-value.pl" "$config" repair_effect)
    arguments=$("$root/scripts/config-value.pl" "$config" repair_arguments)
    rule_args+=("-DIPM_REPAIR_EFFECT=$repair" "-DIPM_REPAIR_ARGUMENTS=$arguments")
fi
unset MBOOT_TRANSFER_KEY MBOOT_TRANSFER_SIGNATURE
if [[ $mode == modules-transfer* || $mode == memory-transfer* ]]; then
    { echo 'memory_transfer = "system-to-ipm-once"'; cat "$config"; } > "$work/transfer.toml"
    config="$work/transfer.toml"
fi
transfer=$("$root/scripts/config-value.pl" "$config" memory_transfer)
rule_args+=("-DIPM_MEMORY_TRANSFER=$transfer")
limit=$("$root/scripts/config-value.pl" "$config" mapping_limit)
cmake -S "$ipm" "-DIPM_MAPPING_LIMIT=$limit" "${rule_args[@]}" -B "$work/ipm" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DIPM_BUILD_MBOOT_STATUS_GUESTS=ON "-DIPM_MBOOT_TEST=$fixture" "-DIPM_MEASURE_STATUS=$measure"
cmake --build "$work/ipm" --target ipm_mboot_status_guests --parallel 2
cp "$work/ipm/SYSTEM.ELF" "$work/ipm/APP.ELF" "$work/"
if [[ $fixture == service || $fixture == query || $fixture == modules-query || $fixture == execute-loss || $fixture == publish-close ]]; then
    cp "$work/ipm/domain/IPM.ELF" "$work/"
else
    cp "$work/ipm/IPM.ELF" "$work/"
fi

if [[ $mode == ipm-text-write || $mode == ipm-data-execute ]]; then
    symbol=__ipm_text
    marker='IPM: checking executable page protection'
    if [[ $mode == ipm-data-execute ]]; then
        symbol=__ipm_private
        marker='IPM: checking private page protection'
    fi
    layout_page=$(nm --defined-only "$work/IPM.ELF" | awk -v name="$symbol" '$3 == name { print "0x" $1 }')
    [[ $layout_page =~ ^0x[0-9a-f]+$ ]] && ((layout_page >= 0x36000 && layout_page % 4096 == 0)) || exit 1
fi

modules=()
if $recovery || $logical_notice; then
    cp "$work/ipm/domain/RECOVERY.ELF" "$work/"
    modules=(--image "recovery=$work/RECOVERY.ELF")
fi
if [[ $mode == modules* || $mode == memory-transfer* || $renewal == true ]]; then
    module=::boot
    idl=boot.idl
    source=boot_pass.c
    if $renewal; then
        module=::renewal
        idl=boot_renewal.idl
        source=boot_renewal.c
    fi
    [[ $mode != modules-reject ]] || source=boot_reject.c
    [[ $mode != modules-initial-limit ]] || source=boot_initial_limit.c
    if [[ $mode == modules-budget* || $mode == modules-multi-reserve || $mode == modules-recovery-budget || $mode == modules-recovery-batch-reserve ]]; then
        module=::ipm
        idl=boot_budget.idl
        source=boot_budget.c
        if [[ $mode == modules-budget-resource ]]; then
            idl=boot_resource.idl
            source=boot_resource.c
        fi
        [[ $mode != modules-budget-fault ]] || source=boot_budget_fault.c
        [[ $mode != modules-budget-limit && $mode != modules-budget-stop ]] || source=boot_budget_limit.c
    elif [[ $mode == memory-transfer* || $mode == modules-transfer* || $mode == modules-authority || $mode == modules-unmap* || $mode == modules-overlap-fault || $mode == modules-alias-* ]]; then
        module=::ipm
        idl=boot_mapping.idl
        source=boot_mapping.c
        if [[ $mode == modules-transfer* || $mode == memory-transfer* ]]; then source=boot_transfer.c; fi
        [[ $mode != modules-transfer-reject ]] || source=boot_keep_owner.c
        [[ $mode != modules-unmap ]] || source=boot_unmap.c
        if [[ $mode == modules-alias-* ]]; then
            idl=boot_alias.idl
            source=boot_alias.c
            [[ $mode != modules-alias-fault ]] || source=boot_alias_fault.c
        fi
        [[ $mode != modules-overlap-fault ]] || source=boot_mapping_fault.c
    elif [[ $mode == modules-delegate* ]]; then
        module=::ipm
        idl=boot_delegate.idl
        source=boot_delegate.c
    elif [[ $mode == modules-pair ]]; then
        module=::ipm
        idl=boot_pair.idl
        source=boot_pair.c
    elif [[ $mode == modules-seal* ]]; then
        module=::ipm
        idl=boot_seal.idl
        source=boot_seal.c
    elif [[ $mode == modules-repair-load || $mode == modules-repair-missing ]]; then
        module=::ipm
        idl=boot_repair.idl
        source=boot_repair.c
    elif [[ $fixture == modules-query ]]; then
        module=::ipm
        idl=boot_query.idl
        [[ $mode != modules-query-import && $mode != modules-query-values ]] || idl=boot_import_query.idl
        source=boot_query.c
        if [[ $mode == modules-query-ledger ]]; then
            idl=boot_ledger_query.idl
            source=boot_ledger_query.c
        elif [[ $mode == modules-query-grid ]]; then
            idl=boot_enum.idl
            source=boot_enum.c
        elif [[ $mode == modules-lifetime ]]; then
            idl=boot_lifetime.idl
            source=boot_lifetime.c
        elif [[ $effect_test == true || $mode == modules-effect-pending || $mixed_repair == true || $mode == modules-effect-timed ]]; then
            idl=boot_effect.idl
            source=boot_effect.c
        fi
    elif [[ $mode == modules-state* || $mode == modules-recovery-seal || $mode == modules-recovery-publication || $mode == modules-recovery-backing || $mode == modules-recovery-changed || $mode == modules-recovery-retired || $mode == modules-recovery-destroy || $mode == modules-recovery-dirty || $mode == modules-recovery-batch || $mode == modules-recovery || $mode == modules-recovery-issued || $mode == modules-recovery-unknown ]]; then
        module=::ipm
        idl=boot_state.idl
        source=boot_state.c
        [[ $mode != modules-state-range ]] || source=boot_state_range.c
    fi

    # 一時鍵は試験ディレクトリ内だけで扱う。
    test_identity() (
        umask 077
        openssl genpkey -algorithm ED25519 -out "$work/test.pem"
        openssl pkey -in "$work/test.pem" -outform DER | tail -c 32 > "$work/seed"
        openssl pkey -in "$work/test.pem" -pubout -outform DER | tail -c 32 > "$work/key"
    )
    test_identity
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

    if [[ $mode == modules-query-objects* ]] || $mixed_renewal; then
        eac compile --module ::contract --version 1.0.0 --idl "$ipm/tests/object_owner.idl" \
            --source "$ipm/tests/object_owner.c" --output "$work/provider.unsigned"
        eac sign --input "$work/provider.unsigned" --key "$work/seed" --output "$work/provider.eam"
        if ! $mixed_renewal; then
            imports=(--import "$work/provider.eam" --idl "$ipm/tests/object_import.idl" --source "$ipm/tests/object_import.c")
        fi
    elif [[ $mode == modules-query-values ]]; then
        eac compile --module ::contract --version 1.0.0 --idl "$ipm/tests/shared_values.idl" \
            --output "$work/provider.unsigned"
        eac sign --input "$work/provider.unsigned" --key "$work/seed" --output "$work/provider.eam"
        imports=(--import "$work/provider.eam")
    elif [[ $mode == modules-import* || $mode == modules-query-import ]]; then
        provider=provider.c
        [[ $mode != modules-import-reject ]] || provider=provider_reject.c
        build_provider provider 1.0.0 "$provider"
        imports=(--import "$work/provider.eam")
    fi

    eac compile --module "$module" --version 1.0.0 --idl "$ipm/tests/$idl" \
        --source "$ipm/tests/$source" "${imports[@]}" --output "$work/unsigned.eam"
    if [[ $mode == modules-bytecode-valid ]]; then
        # 構造の誤りは eac が署名前に拒否する。鍵や入出力の失敗と区別する。
        for case_name in opcode branch; do
            cp "$work/unsigned.eam" "$work/$case_name.unsigned"
            python3 "$root/scripts/test-module-bytecode.py" "$work/$case_name.unsigned" "$case_name"
            if eac sign --input "$work/$case_name.unsigned" --key "$work/seed" \
                --output "$work/$case_name.eam" 2>"$work/$case_name.error"; then
                echo "unexpected signature for $case_name" >&2
                exit 1
            fi
            reason="unknown opcode"
            if [[ $case_name == branch ]]; then reason="table index out of range"; fi
            grep -Fx "eac: FORMAT: $reason" "$work/$case_name.error"
            [[ ! -s $work/$case_name.eam ]]
        done
    fi
    if [[ $mode == modules-bytecode-* ]]; then
        python3 "$root/scripts/test-module-bytecode.py" "$work/unsigned.eam" "${mode#modules-bytecode-}"
    fi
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

    if [[ $mode == modules-import* || $mode == modules-query-import || $mode == modules-query-values || $mode == modules-query-objects* ]] || $mixed_renewal; then
        catalog+=(--module "$work/provider.eam" "$work/key")
        # eac のカタログは名前順。::boot < ::contract < ::ipm < ::renewal の順で本体も並べる。
        if [[ $module == ::ipm || $module == ::renewal ]]; then
            files=("$work/provider.eam" "$work/boot.eam")
        else
            files+=("$work/provider.eam")
        fi
    fi

    if $mixed_renewal; then
        eac compile --module ::ipm --version 1.0.0 --idl "$ipm/tests/boot_requester.idl" \
            --source "$ipm/tests/boot_requester.c" --output "$work/requester.unsigned"
        eac sign --input "$work/requester.unsigned" --key "$work/seed" --output "$work/requester.eam"
        catalog+=(--module "$work/requester.eam" "$work/key")
        files=("$work/provider.eam" "$work/requester.eam" "$work/boot.eam")
    fi

    if [[ $mode == modules-alias-import* ]]; then
        case $mode in
            modules-alias-import-owner) ledger_idl=boot_ledger_owner.idl ;;
            modules-alias-import-edge) ledger_idl=boot_alias_owner.idl ;;
            *) ledger_idl=boot_import_ledger.idl ;;
        esac
        eac compile --module ::ledger --version 1.0.0 --import "$work/boot.eam" \
            --idl "$ipm/tests/$ledger_idl" --source "$ipm/tests/boot_import_ledger.c" \
            --output "$work/ledger.unsigned"
        eac sign --input "$work/ledger.unsigned" --key "$work/seed" --output "$work/ledger.eam"
        catalog+=(--module "$work/ledger.eam" "$work/key")
        files+=("$work/ledger.eam")
    fi

    if [[ $mode == modules-seal* ]]; then
        eac compile --module ::maintenance --version 1.0.0 --import "$work/boot.eam" \
            --idl "$ipm/tests/boot_maintain.idl" --source "$ipm/tests/boot_maintain.c" \
            --output "$work/maintenance.unsigned"
        eac sign --input "$work/maintenance.unsigned" --key "$work/seed" --output "$work/maintenance.eam"
        catalog+=(--module "$work/maintenance.eam" "$work/key")
        files+=("$work/maintenance.eam")
    fi

    eac catalog --output "$work/catalog" "${catalog[@]}"
    # eac が拒否する組合せを、認証後の IPM でも独立に検査する。
    # 正常な2件のカタログから ::boot の行を残し、署名済み EAM 自体は変更しない。
    if [[ $mode == modules-import-missing || $mode == modules-import-version || $mode == modules-import-hash ]]; then
        eac catalog --output "$work/old.catalog" --module "$work/provider.eam" "$work/key"
        files=("$work/boot.eam")
        if [[ $mode != modules-import-missing ]]; then
            if [[ $mode == modules-import-version ]]; then
                build_provider replacement 1.0.1 provider.c
            else
                build_provider replacement 1.0.0 provider_reject.c
            fi
            eac catalog --output "$work/new.catalog" --module "$work/replacement.eam" "$work/key"
            files+=("$work/replacement.eam")
        fi

        python3 - "$work" <<'PYTHON'
from pathlib import Path
import sys

work = Path(sys.argv[1])
catalog = work / "catalog"
original = catalog.read_bytes()
provider = (work / "old.catalog").read_bytes()
if original[:1] != b"\x82" or provider[:1] != b"\x81" or not original.endswith(provider[1:]):
    raise ValueError("unexpected catalog order")
consumer = original[1:1 - len(provider)]
replacement = work / "new.catalog"
if replacement.exists():
    other = replacement.read_bytes()
    if other[:1] != b"\x81" or other == provider:
        raise ValueError("expected a distinct provider")
    catalog.write_bytes(b"\x82" + consumer + other[1:])
else:
    catalog.write_bytes(b"\x81" + consumer)
PYTHON
    fi
    # 起動設定には試験対象の一式を記録する。認可表と先頭の正常な EAM は維持する。
    case $mode in
        modules-import-header-*)
            # 2件目の指定フィールドだけを変更し、外側の起動設定は変更後の一式に合わせる。
            python3 - "$mode" "$work/provider.eam" "$work/invalid.eam" <<'PYTHON'
from pathlib import Path
import sys

offsets = {"magic": 0, "version": 4, "size": 8, "reserved": 92, "hash": 24}
field = sys.argv[1].rsplit("-", 1)[1]
data = bytearray(Path(sys.argv[2]).read_bytes())
data[offsets[field]] ^= 1
Path(sys.argv[3]).write_bytes(data)
PYTHON
            files[1]="$work/invalid.eam" ;;
        modules-import-file-missing) files=("$work/boot.eam") ;;
        modules-import-file-extra) files+=("$work/boot.eam") ;;
        modules-import-file-digest)
            build_provider other 1.0.0 provider_reject.c
            files[1]="$work/other.eam" ;;
        modules-import-file-key)
            test_identity
            eac sign --input "$work/provider.unsigned" --key "$work/seed" --output "$work/other.eam"
            files[1]="$work/other.eam" ;;
        modules-transfer-rule-invalid|modules-invalid-signature|modules-import-file-signature)
            head -c -64 "${files[-1]}" > "$work/invalid.eam"
            head -c 64 /dev/zero >> "$work/invalid.eam"
            files[-1]="$work/invalid.eam" ;;
    esac
    cat "$work/catalog" "${files[@]}" > "$work/IPM.EAM"
    modules+=(--initramfs "eam=$work/IPM.EAM")
fi

perl "$root/scripts/create-launch-manifest.pl" --config "$config" "${modules[@]}" \
    --image "system=$work/SYSTEM.ELF" --image "app=$work/APP.ELF" --image "ipm=$work/IPM.ELF" \
    --output "$work/LAUNCH.MF"

if [[ $mode == modules-replaced ]]; then
    # 起動設定を固定した後、同じ未署名本体から別の鍵で有効な一式を作る。
    cp "$work/IPM.EAM" "$work/pinned.eam"
    test_identity
    eac sign --input "$work/unsigned.eam" --key "$work/seed" --output "$work/replacement.eam"
    eac catalog --output "$work/replacement.catalog" --module "$work/replacement.eam" "$work/key"
    cat "$work/replacement.catalog" "$work/replacement.eam" > "$work/IPM.EAM"
    [[ $(stat -c %s "$work/IPM.EAM") == $(stat -c %s "$work/pinned.eam") ]]
    if cmp -s "$work/IPM.EAM" "$work/pinned.eam"; then exit 1; fi
    files+=("$work/unsigned.eam" "$work/pinned.eam" "$work/replacement.eam")
fi

if [[ -n $transfer && $mode != modules-transfer-unsigned ]]; then
    export MBOOT_TRANSFER_KEY="$work/transfer.der" MBOOT_TRANSFER_SIGNATURE="$work/transfer.sig"
    openssl genpkey -algorithm ED25519 -out "$work/transfer.pem"
    openssl pkey -in "$work/transfer.pem" -pubout -outform DER -out "$MBOOT_TRANSFER_KEY"
    message="$work/LAUNCH.MF"
    if [[ $mode == modules-transfer-invalid ]]; then
        message="$work/other.mf"
        cp "$work/LAUNCH.MF" "$message"
        printf '\0' | dd of="$message" bs=1 seek=29 count=1 conv=notrunc status=none
    fi
    openssl pkeyutl -sign -rawin -inkey "$work/transfer.pem" -in "$message" -out "$MBOOT_TRANSFER_SIGNATURE"
fi

target=${EA_CARGO_TARGET_DIR:-"$work/target"}
MBOOT_LAUNCH_MANIFEST="$work/LAUNCH.MF" MBOOT_UI_LOGO="$logo" \
    RUSTFLAGS='-C panic=abort -C debug-assertions=yes --cfg curve25519_dalek_backend="serial"' \
    cargo +nightly-2026-05-14 build --offline -Z build-std=core,alloc,compiler_builtins \
    --release --target x86_64-unknown-uefi --target-dir "$target" \
    --manifest-path "$root/Cargo.toml" --bin mboot --features "$features" \
    --config "patch.\"https://github.com/mochiOS/mnu\".mnu-abi.path=\"$abi\"" \
    --config "patch.\"https://github.com/mochiOS/mnu\".mnu-time-core.path=\"$abi/../time-core\"" \
    --config "patch.\"https://github.com/mochiOS/BootUI\".bootui.path=\"$bootui\""

esp="$work/esp.img"
truncate -s 64M "$esp"
mkfs.vfat -n MBOOTEASTAT "$esp" >/dev/null
mmd -i "$esp" ::/EFI ::/EFI/BOOT ::/EFI/MBOOT
mcopy -i "$esp" "$target/x86_64-unknown-uefi/release/mboot.efi" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$esp" "$work/LAUNCH.MF" "$work/IPM.ELF" "$work/APP.ELF" ::/EFI/MBOOT/
mcopy -i "$esp" "$work/SYSTEM.ELF" ::/EFI/MBOOT/SYSTEM.ELF
if $recovery || $logical_notice; then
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
        range) echo 'T20 T24 T39 T40 T45' ;;
        code-rule*|text-write|data-execute|ipm-text-write|ipm-data-execute) echo 'T56' ;;
        clock-write|clock-execute) echo 'T16 T26' ;;
        write|execute) echo 'T26' ;;
        revoke) echo 'T14 T50 T52' ;;
        multi-capacity) echo 'T54' ;;
        multi|multi-two|multi-window-unmap|multi-unmap|multi-unmap-early|multi-unmap-rights|multi-unmap-all|multi-unmap-loss) echo 'T18 T50 T52 T54' ;;
        modules-multi-reserve) echo 'T07 T08 T50 T51 T54' ;;
        multi-loss) echo 'T50 T51 T54' ;;
        parent-cutoff) echo 'T50' ;;
        multi-parent-cutoff) echo 'T50 T53' ;;
        shorten) echo 'T18' ;;
        timed-cpu*) echo 'T57' ;;
        memory-share|memory-share-map|memory-share-write|memory-share-execute|memory-unmap|memory-transfer|memory-transfer-dirty|memory-transfer-reload|modules-transfer|modules-transfer-reject|modules-transfer-boot|modules-transfer-unsigned|modules-transfer-invalid|modules-transfer-rule-invalid|window-unmap|recovery-window-unmap|recovery-batch-window-unmap) echo 'T08 T36 T37' ;;
        service) echo 'T26 T52 T54' ;;
        network|network-stop|network-replay) echo 'T44' ;;
        query) echo 'T04 T05 T17 T23' ;;
        ipc-retire|ipc-replay) echo 'T05 T07 T17 T37 T46' ;;
        ipc-async-read) echo 'T05 T07 T17 T37' ;;
        ipc|ipc-async|ipc-async-stop|ipc-async-generation|ipc-async-generation-read|ipc-async-generation-missing|ipc-async-generation-reject|ipc-async-generation-mixed-reject|ipc-async-generation-shift) echo 'T05 T07 T17' ;;
        query-range) echo 'T04 T05 T17' ;;
        modules-effect-timed|modules-query-timed) echo 'T05 T42 T53' ;;
        modules-lifetime) echo 'T02 T21' ;;
        modules-effect-pending) echo 'T02 T04 T05 T19 T54' ;;
        modules-effect-replay) echo 'T07 T08 T19 T46' ;;
        modules-effect|modules-effect-source) echo 'T07 T08 T19' ;;
        modules-repair-replay|modules-repair-issue|modules-repair-resume|modules-repair-loss|modules-repair-cutoff|modules-repair-cutoff-loss) echo 'T46 T55' ;;
        modules-repair-mixed|modules-repair-remote|modules-repair-remote-args|modules-repair-invalid-args|modules-repair-notice) echo 'T04 T07 T08 T19 T55' ;;
        modules-query-fault|modules-query-replay) echo 'T05 T17 T46' ;;
        modules-query-cancel|modules-query-revoked) echo 'T05 T17 T23' ;;
        modules-query-busy) echo 'T04 T05 T17 T32' ;;
        modules-query|modules-query-grid|modules-query-ledger|modules-query-restricted|modules-query-missing) echo 'T04 T17 T29 T32' ;;
        reply-loss) echo 'T46 T51' ;;
        execute-loss) echo 'T07 T08 T46' ;;
        recovery-source|recovery-replay) echo 'T27 T46 T60' ;;
        recovery-close) echo 'T08 T38 T46 T60' ;;
        modules-recovery-dirty) echo 'T24 T27 T45 T60' ;;
        modules-recovery-retired|modules-recovery-destroy) echo 'T15 T21 T27 T60' ;;
        recovery|recovery-batch|recovery-batch-issued|recovery-batch-unknown|recovery-batch-budget|recovery-next|recovery-unmap|recovery-batch-unmap|modules-recovery|modules-recovery-batch|modules-recovery-batch-reserve|modules-recovery-budget|modules-recovery-issued|modules-recovery-unknown|modules-recovery-changed|modules-recovery-backing|modules-recovery-publication|modules-recovery-seal) echo 'T27 T46 T60' ;;
        revision-stop-first|revision-publish-first) echo 'T38 T46 T58' ;;
        multi-prepare-close|multi-handoff-status) echo 'T52' ;;
        prepare-close|handoff-status) echo 'T07 T08 T46 T52' ;;
        publish-close) echo 'T08 T38 T46' ;;
        boot-source|boot-replay|failure|handoff-fault|handoff-proof-loss|handoff-loss-source|handoff-loss-replay) echo 'T46' ;;
        modules-delegate-replay) echo 'T03 T42 T46' ;;
        modules-delegate|modules-delegate-source) echo 'T03 T42' ;;
        modules-pair) echo T19 ;;
        modules-seal*) echo T01 ;;
        modules-query-import|modules-query-values|modules-query-objects*) echo 'T04 T17 T29 T32 T49' ;;
        modules-import-file-*|modules-import-header-*) echo 'T29 T30' ;;
        modules-import*) echo 'T29 T30 T49' ;;
        modules-alias-import-owner|modules-alias-import-edge) echo 'T29 T30' ;;
        modules-alias-import*) echo 'T07 T08 T20 T49' ;;
        modules-alias-missing) echo 'T07 T08 T29 T30' ;;
        modules-alias-change|modules-alias-request-loss|modules-alias-reply-loss) echo 'T07 T08 T20 T27 T45' ;;
        modules-alias-fault) echo 'T07 T08 T22 T35' ;;
        modules-alias-*) echo 'T07 T08 T20' ;;
        modules-authority|modules-unmap|modules-unmap-reject) echo 'T07 T08 T34 T35' ;;
        modules-budget-resource) echo 'T07 T08' ;;
        modules-budget) echo 'T07 T08' ;;
        modules-budget-fault|modules-overlap-fault) echo 'T07 T08 T22 T35' ;;
        modules-bytecode-*) echo 'T32' ;;
        modules-initial-limit) echo 'T29 T30 T33' ;;
        modules-budget-limit|modules-budget-stop) echo "T07 T08 T33" ;;
        modules-state|modules-state-range) echo 'T10 T22 T34 T35' ;;
        modules-repair-load|modules-repair-missing) echo 'T29 T30 T55' ;;
        modules|modules-reject|modules-replaced|modules-invalid-signature) echo 'T29 T30' ;;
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
        source "$root/scripts/source-evidence.sh"
        record_source_revision mboot "$root"
        record_source_revision ipm "$ipm"
        record_source_revision abi "$abi"
        record_source_revision bootui "$bootui"
        date -u '+utc=%FT%TZ'
        uname -srmo
        "$qemu" --version
        awk -F ': ' '/^model name/ {print "host_cpu=" $2; exit}' /proc/cpuinfo
    } > "$evidence/environment"
    {
        record_hash config "$config"
        if $recovery || $logical_notice; then
            record_hash RECOVERY.ELF "$work/RECOVERY.ELF"
        fi
        record_hash test-ea-status.sh "${BASH_SOURCE[0]}"
        record_hash source-evidence.sh "$root/scripts/source-evidence.sh"
        if [[ -f $evidence/first.log ]]; then record_hash first.log "$evidence/first.log"; fi
        record_hash mboot.efi "$target/x86_64-unknown-uefi/release/mboot.efi"
        record_hash OVMF_CODE.fd "${OVMF_CODE:-"$root/firmware/OVMF_CODE_4M.fd"}"
        for name in vars.fd LAUNCH.MF IPM.ELF SYSTEM.ELF APP.ELF; do
            record_hash "$name" "$work/$name"
        done
        if [[ -n $transfer && $mode != modules-transfer-unsigned ]]; then
            record_hash transfer.der "$MBOOT_TRANSFER_KEY"
            record_hash transfer.sig "$MBOOT_TRANSFER_SIGNATURE"
        fi
        if [[ $mode == code-rule* ]]; then
            record_hash rule "$work/rule"
            if [[ -n ${MBOOT_CODE_RULE_KEY:-} ]]; then
                record_hash rule.der "$MBOOT_CODE_RULE_KEY"
            fi
        fi
        if [[ $mode == modules* || $mode == memory-transfer* || $renewal == true ]]; then
            # 一時鍵が異なる試行間でも、署名前の規則を比較できるようにする。
            if [[ $mode != modules-replaced && -f $work/unsigned.eam ]]; then
                record_hash unsigned.eam "$work/unsigned.eam"
                if [[ $mode == modules-alias-import* ]]; then
                    record_hash ledger.unsigned "$work/ledger.unsigned"
                fi
            fi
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

# 例外の対象とアクセス種別を照合する。時間切れや通常終了は認めない。
source "$root/scripts/nested-fault.sh"
expected_page_fault() {
    local record=$1 access=${mode##*-}
    local page=0x32000
    case $mode in
        clock-*) page=0x35000 ;;
        modules-query-fault|handoff-fault|handoff-proof-loss|handoff-loss-source) page=0x35000; access=write ;;
        ipm-text-write|ipm-data-execute) page=$layout_page ;;
        text-write) page=0x10000 ;;
        data-execute) page=0x34000 ;;
    esac
    nested_page_fault "$record" "$access" "$page"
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

# 公開後に状態を、登録・実行後に各操作を照合する。追記前には現在の版も取得する。
batch_reconciled() {
    local trace expected row
    trace=$(awk '/^\[mBoot\] EA recovery: / { sub(/\r$/, ""); print $NF }' "$log")
    row=$'STATE_STATUS\nMEASURE\nSEAL\nPUBLISH\nSTATE_STATUS\nPLAN_REGISTER\nSTATUS\nEXECUTE'
    expected="$row"$'\nSTATUS\nMEASURE\n'"$row"
    case $mode in
        multi-prepare-close) expected+=$'\nCANCELLED_BEFORE_HANDOFF\nSTATUS\nSTATE_STATUS\nSTATUS' ;;
        multi-handoff-status) expected+=$'\nSTATUS\nLOST_HANDOFF_STATUS\nSTATE_STATUS\nSTATUS\nHANDOFF_STATUS_RESTORED' ;;
        modules-multi-reserve) expected+=$'\nSTATUS' ;;
        multi-loss) expected+=$'\nSTATUS\nMEASURE\n'"$row"$'\nSTATUS' ;;
        *) return 1 ;;
    esac
    # 一括遮断後の停止記録を取得する前に版を確認する。
    [[ $trace == "$expected"$'\nSTATE_STATUS' ]]
}

# 原因集合、遮断位置、版、先頭の残存、停止完了を通知順に照合する。
parent_cutoff_preserved() {
    awk '
        /^\[mBoot\] EA cutoff: / {
            sub(/\r$/, "")
            if (NF != 8 || $5 !~ /^[1-9][0-9]*$/ || $6 !~ /^[1-9][0-9]*$/) exit 1
            if (++seen == 1) {
                if ($4 != 1 || $7 != "true" || $8 != "false") exit 1
                cutoff = $5
                revision = $6
                next
            }
            if ($4 != 3 || $5 != cutoff || $7 != "false" || $8 != "true") exit 1
            if (seen == 2 && $6 <= revision) exit 1
            if (seen == 3 && $6 != revision) exit 1
            revision = $6
        }
        END { if (seen != 3) exit 1 }
    ' "$log"
}

passed() {
    grep -Fq 'IPM ready; protected dispatch enabled' "$log" || return 1
    grep -Fq 'Domain 3 stopped: reason=0 ' "$log" &&
        grep -Fq 'Domain 4 stopped: reason=0 ' "$log" || return 1

    if [[ $mode == memory-share-write || $mode == memory-share-execute ]]; then
        [[ -n $fault ]] || return 1
        awk -v access="${mode##*-}" '
            /EA share: IPM authorized System; mapping still private/ { if (step != 0) exit 1; step++ }
            /EA mapping issued/ { if (step != 1) exit 1; step++ }
            index($0, "[Domain 1] EA MAP: attempting " access) { if (step != 2) exit 1; step++ }
            /Domain 1 crashed and was isolated:/ { if (step != 3) exit 1; step++ }
            /EA share: recipient mapping stopped; both uses charged/ { if (step != 4) exit 1; step++ }
            END { if (step != 5) exit 1 }
        ' "$log"
        return
    fi
    if [[ $mode == modules-pair ]]; then
        awk '
            /IPM boot modules verified: 1\r?$/ { if (step) exit 1; step = 1 }
            /\[Domain 4\] EA pair: unequal and excess rejected; equal total preserved/ { if (step != 1) exit 1; step = 2 }
            /IPM ready; protected dispatch enabled/ { if (step != 2) exit 1; step = 3 }
            END { if (step != 3) exit 1 }
        ' "$log" || return 1
    fi
    if [[ $mode == modules-repair-load ]]; then
        grep -Fq '[Domain 4] EA REPAIR: two failures, one failure, then full recertification' "$log" || return 1
        grep -Fq "IPM boot modules verified: ${#files[@]}" "$log" || return 1
    fi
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
        if [[ -n $transfer ]]; then
            grep -Fq '[mBoot] EA transfer manifest verified' "$log" || return 1
            awk '
                /EA transfer: mapping reference verified before release/ { if (++phase != 1) exit 1 }
                /EA01 SUBMIT: mapped page observed; replay and STATUS match/ { if (++phase != 2) exit 1 }
                /EA unmap: wrong generation denied; private pages restored before forced stop/ { if (++phase != 3) exit 1 }
                END { if (phase != 3) exit 1 }
            ' "$log" || return 1
            grep -Fq '[Domain 1] EA transfer: stale recipient denied; replay retained private pages' "$log" || return 1
        fi
        if [[ $mode == modules-transfer-reject ]]; then
            grep -Fq '[Domain 4] EA transfer: policy denied before clearing; one use preserved' "$log" || return 1
            grep -Fq '[Domain 1] EA transfer: stale recipient denied; replay retained private pages' "$log" || return 1
        elif [[ $mode == modules-transfer || $mode == memory-transfer || $mode == memory-transfer-dirty || $mode == memory-transfer-reload ]]; then
            local result='generation 2 owned by IPM; full window zeroed'
            if [[ $mode == memory-transfer-dirty ]]; then
                result='last byte changed; no successor published'
            elif [[ $mode == memory-transfer-reload ]]; then
                result='old generation reload quarantined'
            fi
            grep -Fq '[Domain 4] EA transfer: old grants retired without retargeting' "$log" || return 1
            grep -Fq '[Domain 1] EA transfer: stale recipient denied; replay retained private pages' "$log" || return 1
            grep -Fq "[Domain 4] EA transfer: $result" "$log" || return 1
        fi
        if [[ $mode == modules-transfer* || $mode == memory-unmap || $mode == window-unmap || $mode == memory-transfer || $mode == memory-transfer-dirty || $mode == memory-transfer-reload ]]; then
            grep -Fq '[Domain 1] EA unmap: wrong generation denied; private pages restored before forced stop' "$log" || return 1
        fi
        if [[ $mode == memory-share-map || $mode == memory-unmap ]]; then
            awk '
                /EA share: IPM authorized System; mapping still private/ { if (step != 0) exit 1; step++ }
                /EA mapping issued/ { if (step != 1) exit 1; step++ }
                /EA01 SUBMIT: mapped page observed; replay and STATUS match/ { if (step != 2) exit 1; step++ }
                /EA MAP: shared backing read and replaced by private backing/ { if (step != 3) exit 1; step++ }
                /EA share: recipient mapping stopped; both uses charged/ { if (step != 4) exit 1; step++ }
                END { if (step != 5) exit 1 }
            ' "$log" || return 1
        fi
        if [[ $mode == memory-share ]]; then
            grep -Fq '[Domain 1] EA share: six claim changes denied before one acceptance' "$log" &&
            grep -Fq '[Domain 1] EA share: wrong generation denied; fresh request refused after ACK' "$log" &&
                grep -Fq '[Domain 1] EA share: changed recipient refused; replay preserved stop and private pages' "$log" &&
                grep -Fq '[Domain 4] EA share: stopped claim retained; parent spent once; no mapping plan' "$log" &&
                ! grep -Fq '[mBoot] EA mapping issued' "$log"
            return
        fi
        if [[ $mode == modules-delegate* ]]; then
            grep -Fq '[Domain 3] EA01 DELEGATE: stale session and issuer scope rejected' "$log" || return 1
            grep -Fq '[Domain 3] EA01 DELEGATE: unbounded clock denied creation' "$log" || return 1
            grep -Fq '[Domain 1] EA01 DELEGATE: direct and unbound submissions denied' "$log" || return 1
            grep -Fq '[Domain 4] IPM: delegation refused without time guarantee' "$log" || return 1
            if [[ $mode == modules-delegate-replay ]]; then
                grep -Fq '[Domain 3] EA channel: prior delegation rejected' "$log" || return 1
                grep -Fq '[Domain 1] EA channel: prior mapping, status, ACK and stop rejected' "$log" || return 1
            fi
        fi
        if [[ $mode == modules-effect-timed || $mode == modules-query-timed ]]; then
            grep -Fq '[mBoot] timed disclosure refused before queueing' "$log" || return 1
            grep -Fq '[Domain 4] IPM: clock and explicit stop retained at first cutoff' "$log" || return 1
        fi
        if [[ $mode == modules-effect-timed ]]; then
            grep -Fq '[Domain 1] EA01 EFFECT: unbounded clock denied commit and retry' "$log"
            return
        fi
        if [[ $mode == modules-query-timed ]]; then
            grep -Fq '[Domain 1] EA01 QUERY: unbounded clock denied disclosure and status' "$log"
            return
        fi
        if [[ $mode == modules-lifetime ]]; then
            grep -Fq '[Domain 1] EA01 EFFECT: explicit and automatic retirement blocked new references; dependency released; reuse denied' "$log"
            return
        fi
        if [[ $mode == modules-effect-pending ]]; then
            grep -Fq '[Domain 4] IPM: both cutoffs and revision preserved across ACK' "$log" &&
            grep -Fq '[Domain 1] EA01 EFFECT: full query and effect scopes stopped before ACK and stayed closed' "$log" &&
            grep -Fq '[Domain 1] EA01 EFFECT: rejected change preserved pending disclosure' "$log" &&
            grep -Fq '[Domain 4] IPM: unread disclosure withdrawn before commit' "$log" &&
            grep -Fq '[Domain 1] EA01 EFFECT: private state denied pending and new disclosure' "$log" &&
            grep -Fq '[Domain 1] EA01 EFFECT: relation constrained endpoint until unlink' "$log" &&
            grep -Fq '[Domain 1] EA01 EFFECT: independent setting and audit relation enforced both ways' "$log"
            return
        fi
        if [[ $effect_test == true || $mixed_repair == true ]]; then
            if [[ $mode == modules-effect-replay ]]; then
                grep -Fq '[Domain 1] EA channel: prior query, effect, ACK and both stops rejected' "$log" || return 1
            fi
            if $logical_notice; then
                if $remote_repair; then
                    local value=8
                    if [[ $mode == modules-repair-remote-args ]]; then value=9; fi
                    grep -Fq "[Domain 4] IPM: repaired object 95 value=$value" "$log" &&
                    grep -Fq '[Domain 4] IPM: repaired candidate sealed; separate resume authority required' "$log" &&
                    grep -Fq '[Domain 6] EA recovery: repair once; mismatch and duplicate denied' "$log" &&
                        grep -Fq '[Domain 4] IPM: recovery VM repair committed without reopening' "$log" || return 1
                else
                    grep -Fq '[Domain 6] EA recovery: notification grants no repair' "$log" || return 1
                fi
                grep -Fq '[Domain 6] EA recovery: mismatched receipt rejected' "$log" &&
                grep -Fq '[Domain 6] EA recovery: logical stop acknowledged' "$log" &&
                    grep -Fq '[Domain 4] IPM: logical receipt verified while stopped' "$log" || return 1
            fi
            if [[ $mode == modules-repair-issue ]]; then
                grep -Fq '[Domain 1] EA01 EFFECT: new authorities used and stopped' "$log" || return 1
                grep -Fq '[Domain 1] EA01 EFFECT: two prior generations retained through third stop' "$log" || return 1
                grep -Fq '[Domain 4] IPM: successor control records verified' "$log" || return 1
            fi
            if [[ $mode == modules-repair-resume || $mode == modules-repair-loss ]]; then
                grep -Fq '[Domain 4] IPM: publication verified and retired at epoch 2' "$log" || return 1
            fi
            if [[ $mode == modules-repair-cutoff-loss ]]; then
                grep -Fq '[Domain 4] IPM: both replies discarded' "$log" || return 1
            fi
            if [[ $mode == modules-repair-cutoff* ]]; then
                grep -Fq '[Domain 4] IPM: publication closed before status and retired without grants' "$log" || return 1
            fi
            if [[ $mode == modules-repair-loss ]]; then
                grep -Fq '[Domain 4] IPM: lost publication resolved by status' "$log" || return 1
            fi
            if [[ $mode == modules-repair-replay ]]; then
                grep -Fq '[Domain 4] IPM: prior boot stop rejected before and after registration' "$log" || return 1
            fi
            if [[ $effect_test != true ]]; then
                grep -Fq '[Domain 4] IPM: logical scopes stopped and retired independently; new stop digest verified' "$log" || return 1
            fi
            grep -Fq '[Domain 1] EA01 EFFECT: typed relation linked, filtered and removed' "$log" &&
            grep -Fq '[Domain 1] EA01 EFFECT: target, authority, relation, projection, replay, constraint and stop verified' "$log"
            return
        fi
        if [[ $mode == modules-query-grid ]]; then
            grep -Fq '[Domain 1] EA01 QUERY: signed grid reversed once; invalid cell, short row and new serial denied' "$log"
            return
        fi
        if [[ $mode == modules-query-cancel || $mode == modules-query-revoked || $mode == modules-query-replay ]]; then
            if [[ $mode == modules-query-replay ]]; then
                grep -Fq '[Domain 4] IPM: prior response, receipt and cancellation rejected at ticket 1' "$log" || return 1
            fi
            grep -Fq '[Domain 1] EA01 QUERY: unread payload withdrawn before stop reply' "$log" || return 1
            if [[ $mode == modules-query-revoked ]]; then
                grep -Fq '[Domain 4] IPM: pending disclosure withdrawn before stop without refund' "$log"
                return
            fi
            grep -Fq '[Domain 4] IPM: cancelled queued disclosure without refund' "$log"
            return
        fi
        if [[ $mode == modules-query-busy ]]; then
            grep -Fq '[Domain 4] IPM: refused disclosure charged once without confirmation' "$log" &&
                grep -Fq '[Domain 1] EA01 QUERY: stop confirmed after lost reply on occupied mailbox' "$log"
            return
        fi
        if [[ $mode == modules-query-restricted || $mode == modules-query-ledger ]]; then
            grep -Fq '[Domain 1] EA01 QUERY: unlisted operation and memory authority denied' "$log"
            return
        fi
        if [[ $mode == modules-query ]]; then
            grep -Fq '[Domain 4] IPM: mailbox receipt matched once after epoch and serial rejection' "$log" || return 1
        fi
        if [[ $mode == modules-query || $mode == modules-query-import || $mode == modules-query-values || $mode == modules-query-objects* ]]; then
            grep -Fq '[Domain 1] EA01 QUERY: nested report delivered once at byte limit' "$log" &&
            grep -Fq '[Domain 1] EA01 QUERY: signed repeat budget exhausted after two deliveries' "$log" &&
            grep -Fq '[Domain 1] EA01 QUERY: second operation constraint denied disclosure' "$log" &&
                grep -Fq '[Domain 1] EA01 QUERY: signed count once; authorization, threshold and type checked' "$log"
            return
        fi
        if [[ $fixture == query ]]; then
            if [[ $mode == ipc-retire || $mode == ipc-replay ]]; then
                awk '
                    /EA IPC: application stopped before receiving reply/ { if (stage) exit 1; stage = 1 }
                    /Application mailbox retired with unread reply and closed boot session/ { if (stage != 1) exit 1; stage = 2 }
                    /Domain 3 stopped: reason=0 / { if (stage != 2) exit 1; stage = 3 }
                    /restarted|Event Channel reconnected/ { exit 1 }
                    END { if (stage != 3) exit 1 }
                ' "$log" || return 1
            fi
            if [[ $mode == ipc-replay ]]; then
                grep -Fq '[Domain 3] EA IPC: previous scope, authority and both endpoints rejected' "$log" || return 1
                grep -Fq '[Domain 3] EA IPC: previous boot buffer update rejected' "$log" || return 1
            fi
            if [[ $mode == ipc || $mode == ipc-async* || $mode == ipc-retire || $mode == ipc-replay ]]; then
                grep -Fq '[Domain 3] EA IPC: channel reference disclosed once' "$log" || return 1
                grep -Fq '[Domain 3] EA IPC: stale buffer version rejected' "$log" || return 1
            fi
            if [[ $mode == ipc-async-generation || $mode == ipc-async-generation-read ]]; then
                grep -Fq '[Domain 3] EA IPC: application reconnected with fresh grants and buffer' "$log" || return 1
                grep -Fq '[Domain 3] EA IPC: final serial acknowledged' "$log" || return 1
                grep -Fq '[Domain 1] EA IPC: final serial acknowledged' "$log" || return 1
                grep -Fq '[Domain 4] IPM: final ACKs released cleared storage and retained stop evidence' "$log" || return 1
                grep -Fq '[Domain 4] IPM: third service generation preserved both earlier ledgers and buffers' "$log" || return 1
                grep -Fq '[Domain 1] EA IPC: renewal result retained until System ACK' "$log" || return 1
                grep -Fq '[Domain 1] EA IPC: System renewed service once without borrowing receive authority' "$log" || return 1
                grep -Fq '[Domain 4] IPM: service routes checked both VM and port and expired on retirement' "$log" || return 1
                grep -Fq '[Domain 4] IPM: service registered again without prior endpoint or grants' "$log" || return 1
                grep -Fq '[Domain 4] IPM: only original stop and status principals confirmed retirement' "$log" || return 1
            fi
            if [[ $mode == ipc-async-stop || $mode == ipc-async-read ]]; then
                grep -Fq '[Domain 3] EA IPC: stop status confirmed receipt settlement' "$log" || return 1
            fi
            if [[ $mode == ipc-async-generation-read ]]; then
                grep -Fq '[Domain 1] EA IPC: signed constraint denied first renewal' "$log" || return 1
                grep -Fq '[Domain 3] EA IPC: successor send confirmed twice' "$log" || return 1
                grep -Fq '[Domain 1] EA IPC: successor rejected old receive grant and delivered new bytes once' "$log" || return 1
                grep -Fq '[Domain 4] IPM: recipient retirement retained the original delivery' "$log" || return 1
            elif [[ $mode == ipc-async-generation ]]; then
                grep -Fq '[Domain 3] EA IPC: successor send denied without new send grant' "$log" || return 1
                grep -Fq '[Domain 4] IPM: recipient generation retired both unread messages' "$log" || return 1
            fi
            if [[ $mode == ipc-async ]]; then
                grep -Fq '[Domain 4] IPM: second send accepted before first receipt settled' "$log" || return 1
            fi
            if [[ $mode == ipc-async-read || $mode == ipc-retire || $mode == ipc-replay ]]; then
                grep -Fq '[Domain 4] IPM: disconnect retained delivery before receipt settlement' "$log" || return 1
                grep -Fq '[Domain 1] EA IPC: mixed ACK refused until delivery settled' "$log" || return 1
            fi
            if [[ $mode == ipc-async-stop || $mode == ipc-async-generation ]]; then
                grep -Fq '[Domain 3] EA IPC: buffer replaced, send repeated, channel disconnected' "$log" || return 1
                grep -Fq '[Domain 1] EA IPC: withdrawal confirmed, no payload received' "$log" || return 1
                grep -Fq '[Domain 4] IPM: two sends charged, tracked delivery withdrawn before receive' "$log" || return 1
            elif [[ $mode == ipc || $mode == ipc-async || $mode == ipc-async-generation-read || $mode == ipc-async-read || $mode == ipc-retire || $mode == ipc-replay ]]; then
                grep -Fq '[Domain 3] EA IPC: buffer replaced, send repeated, channel disconnected' "$log" || return 1
                grep -Fq '[Domain 1] EA IPC: original bytes once, no payload after disconnect' "$log" || return 1
                grep -Fq '[Domain 4] IPM: two sends charged, one receipt, unread unit cancelled' "$log" || return 1
            fi
            if [[ $mode == network || $mode == network-stop || $mode == network-replay ]]; then
                if [[ $mode == network-replay ]]; then
                    grep -Fq '[Domain 3] EA network: prior boot receipt rejected' "$log" || return 1
                    grep -Fq '[Domain 1] EA network: unread UDP withdrawn before status' "$log" || return 1
                fi
                grep -Fq '[Domain 1] EA network: fixed address and port, endpoint disclosed once' "$log" || return 1
                grep -Fq '[Domain 1] EA network: send replay resolved after close' "$log" || return 1
                grep -Fq '[Domain 1] EA network: inbound UDP endpoint disclosed once' "$log" || return 1
                grep -Fq '[Domain 1] EA network: changed receive buffer generation and replay denied' "$log" || return 1
                grep -Fq '[Domain 1] EA network: recipient change denied both close requests' "$log" || return 1
                grep -Fq '[Domain 1] EA network: original UDP bytes received once' "$log" || return 1
                grep -Fq '[Domain 4] IPM: UDP receive retained until matching receipt, early ACK refused' "$log" || return 1
                if [[ $mode == network-stop ]]; then
                    grep -Fq '[Domain 1] EA network: UDP stop retained prior delivery' "$log" || return 1
                    grep -Fq '[Domain 4] IPM: UDP replacement clock ignored during receipt recovery' "$log" || return 1
                    grep -Fq '[Domain 4] IPM: UDP stop settled by late receipt without refund' "$log" || return 1
                else
                    grep -Fq '[Domain 4] IPM: revoked and unread datagrams discarded' "$log" || return 1
                fi
                grep -Fq '[Domain 3] EA network: peer verified one UDP envelope and payload' "$log" || return 1
                grep -Fq '[Domain 3] EA network: peer confirmed three arrivals and five rejections' "$log" || return 1
                grep -Fq '[Domain 4] IPM: UDP input aliases and changed bindings refused without charge' "$log" || return 1
                grep -Fq '[Domain 4] IPM: one UDP handoff, late receipt matched once' "$log" || return 1
            fi
            if [[ $mode == query-range ]]; then
                grep -Fq 'IPM: three delayed stream units confirmed once' "$log" || return 1
                grep -Fq '[Domain 1] EA01 QUERY: separate authority returned only the middle unit once' "$log" || return 1
            else
                grep -Fq '[Domain 1] EA01 QUERY: pending result survived full scope and prefix retirement' "$log" || return 1
                grep -Fq '[Domain 1] EA01 QUERY: pending result materialized once' "$log" || return 1
                grep -Fq '[Domain 1] EA01 QUERY: separate authority returned saved version once' "$log" || return 1
            fi
            grep -Fq '[Domain 1] EA01 QUERY: original version once; private replacement denied' "$log" &&
                grep -Fq '[Domain 1] EA01 QUERY: two units delivered; last unit cancelled before handoff' "$log"
            return
        fi
        if [[ $mode == modules-budget* || $mode == modules-alias-overlap || $mode == modules-alias-fault || $mode == modules-overlap-fault || $mode == timed-cpu* ]]; then
            if [[ $mode == modules-budget-stop ]]; then
                awk '
                    /^\[Domain 4\] IPM: next frame queued during policy evaluation/ { if (++step != 1) bad=1 }
                    /^\[Domain 1\] EA01 CONTROL: queued stop confirmed after evaluation limit/ { if (++step != 2) bad=1 }
                    /^\[Domain 1\] EA01 SUBMIT: candidate rejected;/ { if (++step != 3) bad=1 }
                    END { if (bad || step != 3) exit 1 }
                ' "$log" || return 1
            fi
            grep -Fq '[Domain 1] EA01 SUBMIT: candidate rejected; private window retained and stop confirmed' "$log"
            return
        fi
        if [[ $mode == recovery-window-unmap || $mode == recovery-batch-window-unmap ]]; then
            grep -Fq 'Domain 6 stopped: reason=0 ' "$log" || return 1
            grep -Fq '[Domain 6] EA recovery: subscription closed without a fault notice' "$log" || return 1
            ! grep -Fq 'EA recovery: new plan required' "$log" || return 1
            ! grep -Fq 'EA recovery: request verified' "$log" || return 1
            if [[ $mode == recovery-window-unmap ]]; then
                [[ $(grep -Fc '[mBoot] EA mapping issued' "$log") == 1 ]] &&
                    grep -Fq '[Domain 1] EA unmap: wrong generation denied; private pages restored before forced stop' "$log"
            else
                [[ $(grep -Fc '[mBoot] EA mapping issued' "$log") == 3 ]] &&
                    grep -Fq '[Domain 1] EA unmap: second mapping restored; first and third still readable' "$log" &&
                    grep -Fq '[Domain 1] EA MAP: overlapping request refused; 3 independent pages restored' "$log"
            fi
            return
        fi
        if $recovery; then
            if [[ $mode == recovery-unmap || $mode == recovery-batch-unmap ]]; then
                grep -Fq '[Domain 1] EA recovery: stale unmap denied; successor restored before parent stop' "$log" || return 1
            fi
            if $check_retired; then
                local stages
                stages=$(awk '/^\[Domain 4\] EA recovery: retired requests denied; new permit / { sub(/\r$/, ""); print $NF }' "$log")
                [[ $stages == $'reserved\nspent' ]] || return 1
            fi
            if [[ $mode == modules-recovery-issued || $mode == recovery-batch-issued ]]; then
                local expected=5
                if [[ $mode == recovery-batch-issued ]]; then expected=7; fi
                awk -v expected="$expected" '
                    /^\[mBoot\] EA recovery: retired handoff retained/ { count++ }
                    /^\[Domain 4\] EA recovery: retired requests denied; new permit / {
                        if (count != expected) bad=1
                        count=0
                    }
                    END { if (bad || count) exit 1 }
                ' "$log" || return 1
            fi
            if [[ $mode == recovery-batch-unknown ]]; then
                grep -Fq 'Domain 6 ready: role=Application capabilities=0x0 ' "$log" &&
                    [[ $(grep -Fc 'EA recovery: LOST_HANDOFF_STATUS' "$log") == 2 ]] &&
                    [[ $(grep -Fc 'EA recovery: EXECUTE' "$log") == 2 ]] &&
                    ! grep -Fq 'EA recovery: new plan required' "$log" &&
                    grep -Fq '[Domain 1] EA recovery: second result unresolved; both pages restored' "$log"
                return
            fi
            if [[ $mode == recovery-batch* || $mode == modules-recovery-batch* ]]; then
                grep -Fq 'Domain 6 stopped: reason=0 ' "$log" || return 1
                if [[ $mode == recovery-batch-issued ]]; then
                    [[ $(grep -Fc '[mBoot] EA recovery: EXECUTE' "$log") == 3 ]] &&
                        [[ $(grep -Fc 'EA recovery: LOST_HANDOFF_STATUS' "$log") == 1 ]] &&
                        [[ $(grep -Fc 'EA recovery: HANDOFF_STATUS_RESTORED' "$log") == 3 ]] || return 1
                fi
                if [[ $mode == modules-recovery-batch-reserve ]]; then
                    grep -Fq 'EA recovery: request verified; access denied; mapping remains blocked' "$log" &&
                        ! grep -Fq 'EA recovery: new plan required' "$log" &&
                        grep -Fq '[Domain 1] EA recovery: signed reserve retained; both mappings stopped' "$log"
                elif [[ $mode == recovery-batch || $mode == recovery-batch-unmap || $mode == recovery-batch-issued || $mode == modules-recovery-batch ]]; then
                    grep -Fq 'EA recovery: new plan required; mapping remains blocked' "$log" &&
                        grep -Fq '[Domain 1] EA recovery: only second mapping retried and revoked' "$log"
                else
                    grep -Fq 'EA recovery: request verified; access denied; mapping remains blocked' "$log" &&
                        grep -Fq '[Domain 1] EA recovery: both mappings stopped; budget exhausted' "$log"
                fi
                return
            fi
            if [[ $mode == recovery-close ]]; then
                local recovery_trace
                recovery_trace=$(awk '/^\[mBoot\] EA recovery: / { sub(/\r$/, ""); print $NF }' "$log")
                [[ $recovery_trace == $'STATE_STATUS\nMEASURE\nSEAL\nPUBLISH\nSTATE_STATUS\nSTATUS\nMEASURE\nSEALED_WHILE_CLOSED\nSUCCESSOR_CLOSED\nPUBLISH\nSTATE_STATUS' ]] &&
                    grep -Fq 'Domain 6 stopped: reason=0 ' "$log" &&
                    grep -Fq '[Domain 4] EA recovery: new plan required; mapping remains blocked' "$log" &&
                    grep -Fq '[Domain 1] EA MAP: second publication closed; private backing retained' "$log"
                return
            fi
            if [[ $mode == recovery-replay ]]; then
                local current
                current=$(awk '/^\[mBoot\] EA recovery epoch / { sub(/\r$/, ""); print $NF }' "$log")
                [[ $current =~ ^[1-9][0-9]*$ && $current != "$prior" ]] &&
                    grep -Fq '[Domain 6] EA recovery: prior boot request rejected' "$log" || return 1
            fi
            if [[ $mode == modules-recovery-publication || $mode == modules-recovery-seal ]]; then
                grep -Fq 'Domain 6 stopped: reason=0 ' "$log" &&
                    awk -v stage="${mode#modules-recovery-}" '
                        /EA recovery: new plan required/ { if (step) exit 1; step = 1 }
                        /EA recovery: moved backing before / {
                            sub(/\r$/, "")
                            if (step != 1 || $NF != stage) exit 1
                            step = 2
                        }
                        /EA MAP: second publication closed; private backing retained/ { if (step != 2) exit 1; step = 3 }
                        /EA recovery: backing unknown; previous plan quarantined/ { if (step != 3) exit 1; step = 4 }
                        /fresh request mapped|stop record changed/ { exit 1 }
                        END { if (step != 4) exit 1 }
                    ' "$log"
                return
            fi
            if [[ $mode == modules-recovery-backing ]]; then
                grep -Fq 'Domain 6 stopped: reason=0 ' "$log" &&
                    grep -Fq '[Domain 1] EA MAP: publication closed before registration; private backing retained' "$log" &&
                    awk '
                        /EA recovery: restored backing remains quarantined/ { if (step) exit 1; step = 1 }
                        /EA recovery: backing unknown; previous plan quarantined/ { if (step != 1) exit 1; step = 2 }
                        /new plan required|fresh request mapped|stop record changed/ { exit 1 }
                        END { if (step != 2) exit 1 }
                    ' "$log"
                return
            fi
            if [[ $mode == modules-recovery-retired || $mode == modules-recovery-destroy || $mode == modules-recovery-dirty ]]; then
                local before='retired space reloaded' after='retired space quarantined'
                if [[ $mode == modules-recovery-destroy ]]; then
                    before='retired space destruction requested'
                elif [[ $mode == modules-recovery-dirty ]]; then
                    before='fixed window changed'
                    after='zeroed window remained quarantined'
                fi
                grep -Fq 'Domain 6 stopped: reason=0 ' "$log" &&
                    grep -Fq '[Domain 1] EA MAP: publication closed before registration; private backing retained' "$log" &&
                    awk -v before="$before" -v after="$after" '
                        index($0, "EA recovery: " before " before review") { if (step) exit 1; step = 1 }
                        /EA recovery: request verified; access denied/ { if (step != 1) exit 1; step = 2 }
                        index($0, "EA recovery: " after " with spare authority") { if (step != 2) exit 1; step = 3 }
                        /new plan required|fresh request mapped|stop record changed/ { exit 1 }
                        END { if (step != 3) exit 1 }
                    ' "$log"
                return
            fi
            if [[ $mode == modules-recovery-changed ]]; then
                grep -Fq 'Domain 6 stopped: reason=0 ' "$log" &&
                    [[ $(grep -Fc '[Domain 4] EA recovery: stop record changed; mapping remains blocked' "$log") == 1 ]] &&
                    ! grep -Eq 'new plan required|fresh request mapped' "$log" &&
                    grep -Fq '[Domain 1] EA MAP: publication closed before registration; private backing retained' "$log"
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
            if [[ $mode == recovery-next || $mode == recovery-unmap || $mode == recovery-source || $mode == recovery-replay || $mode == modules-recovery || $mode == modules-recovery-issued ]]; then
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
        if [[ $mode == multi-prepare-close || $mode == multi-handoff-status ]]; then
            local issued message
            batch_reconciled || return 1
            if [[ $mode == multi-prepare-close ]]; then
                issued=1
                message='second handoff cancelled; private pages restored'
            else
                issued=2
                message='both handoffs confirmed once; private pages restored'
            fi
            [[ $(grep -Fxc '[mBoot] EA mapping issued'$'\r' "$log") == "$issued" ]] &&
                grep -Fq "[Domain 1] EA MAP: $message" "$log"
            return
        fi
        if [[ $mode == multi-parent-cutoff ]]; then
            parent_cutoff_preserved || return 1
            [[ $(grep -Fxc '[mBoot] EA mapping issued'$'\r' "$log") == 1 ]] &&
                grep -Fq '[Domain 4] EA MAP: reserved child denied after parent restriction; unspent' "$log" &&
                grep -Fq '[Domain 1] EA MAP: first mapping restored; reserved and fresh children denied' "$log"
            return
        fi
        if [[ $mode == multi-unmap-early ]]; then
            grep -Fq '[Domain 1] EA unmap: MAP alone denied; issued page still readable' "$log" || return 1
            grep -Fq '[Domain 4] EA unmap: denial and stop preserved budget' "$log" || return 1
        fi
        if [[ $mode == modules-unmap-reject ]]; then
            [[ $(grep -Fc '[mBoot] EA mapping issued' "$log") == 1 ]] &&
                grep -Fq '[Domain 4] EA unmap: denial and stop preserved budget' "$log" &&
                grep -Fq '[Domain 1] EA unmap: signed policy denied release; forced stop restored pages' "$log"
            return
        fi
        if [[ $mode == multi-unmap-rights || $mode == modules-unmap ]]; then
            grep -Fq '[Domain 4] EA unmap: UNLINK and MAP charged once' "$log" || return 1
        fi
        if [[ $mode == multi-unmap-early || $mode == multi-unmap-rights || $mode == modules-unmap ]]; then
            [[ $(grep -Fc '[mBoot] EA mapping issued' "$log") == 1 ]] || return 1
            grep -Fq '[Domain 1] EA unmap: only issued page restored before capacity' "$log"
            return
        fi
        if [[ $mode == multi* || $mode == modules-multi-reserve ]]; then
            grep -Fq '[Domain 1] EA CONTROL: full ledger refused admission; stop survived retirement' "$log" || return 1
            if [[ $mode == multi-unmap-loss ]]; then
                [[ $(grep -Fc '[mBoot] EA mapping issued' "$log") == 3 ]] || return 1
                [[ $(grep -Fc '[Domain 4] EA unmap: release confirmation lost after restore' "$log") == 1 ]] || return 1
                grep -Fq '[Domain 1] EA unmap: unknown replayed; all pages restored before parent request' "$log" || return 1
            fi
            if [[ $mode == multi-unmap-all ]]; then
                grep -Fq '[Domain 1] EA unmap: retired reference denied; all pages restored before parent stop' "$log" || return 1
            fi
            if [[ $mode == multi-window-unmap || $mode == multi-unmap || $mode == multi-unmap-all ]]; then
                [[ $(grep -Fc '[mBoot] EA mapping issued' "$log") == 3 ]] || return 1
                grep -Fq '[Domain 1] EA unmap: second mapping restored; first and third still readable' "$log" || return 1
            fi
            if [[ $mode == multi-capacity ]]; then
                [[ $(grep -Fxc '[mBoot] EA mapping issued'$'\r' "$log") == 3 ]] || return 1
                grep -Fq '[Domain 4] EA CONTROL: full plan and view slots; pre-stop ranges preserved' "$log" || return 1
            fi
            if [[ $mode == multi-loss || $mode == modules-multi-reserve ]]; then
                batch_reconciled || return 1
            fi
            if [[ $mode == modules-multi-reserve ]]; then
                grep -Fq '[Domain 1] EA MAP: signed reserve denied third mapping; first two restored' "$log"
                return
            fi
            grep -Fq "[Domain 1] EA MAP: overlapping request refused; $requested independent pages restored" "$log"
            return
        fi
        if [[ $mode == parent-cutoff ]]; then
            grep -Fq '[Domain 4] EA MAP: reserved child denied after parent restriction; unspent' "$log" &&
                grep -Fq '[Domain 1] EA MAP: parent restricted before handoff; private backing retained' "$log"
            return
        fi
        if [[ $mode == reply-loss || $mode == execute-loss || $fixture == publish-close ]]; then
            local trace publication
            trace=$(awk '/^\[mBoot\] EA recovery: / { sub(/\r$/, ""); print $NF }' "$log")
            publication=$'STATE_STATUS\nMEASURE\nSEAL\nPUBLISH\nSTATE_STATUS'
            if [[ $mode == handoff-status ]]; then
                [[ $trace == "$publication"$'\nPLAN_REGISTER\nSTATUS\nEXECUTE\nSTATUS\nLOST_HANDOFF_STATUS\nSTATUS\nHANDOFF_STATUS_RESTORED' ]] &&
                    grep -Fq 'EA MAP: original handoff confirmed after release; private backing retained' "$log"
                return
            fi
            if [[ $mode == prepare-close ]]; then
                [[ $trace == "$publication"$'\nPLAN_REGISTER\nSTATUS\nEXECUTE\nCANCELLED_BEFORE_HANDOFF\nSTATUS\nSTATUS' ]] &&
                    grep -Fq 'EA MAP: cancelled before handoff; private backing retained' "$log"
                return
            fi
            if [[ $mode == execute-loss ]]; then
                [[ $trace == "$publication"$'\nPLAN_REGISTER\nSTATUS\nEXECUTE\nSTATUS\nLOST_HANDOFF_STATUS\nSTATUS\nLOST_HANDOFF_STATUS' ]] &&
                    grep -Fq 'EA MAP: handoff unresolved after stop; private backing retained' "$log"
                return
            fi
            if [[ $mode == revision-* ]]; then
                grep -Fq '[Domain 4] EA revision: maximum reached; permanently closed' "$log" || return 1
            fi
            if [[ $fixture == publish-close ]]; then
                [[ $trace == "$publication" ]] &&
                    grep -Fq 'EA MAP: publication closed before registration; private backing retained' "$log"
                return
            fi
            [[ $trace == "$publication"$'\nPLAN_REGISTER\nSTATUS\nEXECUTE\nSTATUS' ]] || return 1
        fi
        if [[ $mode == modules-alias-change ]]; then
            grep -Fq '[Domain 4] EA MAP: alias changed; original access stopped' "$log" || return 1
            grep -Fq '[Domain 1] EA MAP: original result replayed with private pages restored' "$log" || return 1
        fi
        if [[ $mode == shorten ]]; then
            grep -Fq '[Domain 1] EA MAP: shared backing read and replaced by private backing after gate closure' "$log" &&
                grep -Fq '[Domain 1] EA MAP: shortened parent stopped live mapping and refused fresh child' "$log"
            return
        fi
        if [[ $mode == service || $mode == latency ]]; then
            grep -Fq '[Domain 1] EA01 MAP: stale boot rejected' "$log" || return 1
            grep -Fq '[Domain 1] EA01 MAP: stale references rejected' "$log" || return 1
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
        grep -Fq '[Domain 4] EA MAP: moved alias denied; original reservation stopped' "$log" || return 1
        grep -Fq '[Domain 4] EA MAP: pending DMA reservation blocked publication' "$log" || return 1
        grep -Fq '[Domain 4] EA MAP: mediated alias blocked publication after DMA stop' "$log" || return 1
        grep -Fq '[Domain 4] EA MAP: residual byte blocked before publication' "$log" || return 1
        grep -Fq '[Domain 1] EA MAP: two pages restored; adjacent page stayed private' "$log" || return 1
    fi
    if [[ $mode == ea01-submit ]]; then
        grep -Fq '[Domain 1] EA01 ACK: retired and unused serials denied; stop retained' "$log" || return 1
    fi
    if [[ $fixture == submit || $fixture == range ]]; then
        grep -Fq '[Domain 1] EA01 MAP: stale boot rejected' "$log" || return 1
        grep -Fq '[Domain 1] EA01 MAP: stale references rejected' "$log" || return 1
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

# 署名確認の後、IPM が初期登録を拒否する構成。
registration_failure=0
case $mode in
    modules-bytecode-stack|modules-bytecode-local) registration_failure=1 ;;
    modules-import-reject|modules-seal-disabled|modules-reject|modules-initial-limit|\
    modules-alias-missing|modules-alias-import-reject|modules-state-range|\
    modules-query-objects-reject|modules-query-objects-unknown|\
    ipc-async-generation-missing|ipc-async-generation-reject|ipc-async-generation-mixed-reject|ipc-async-generation-shift|\
    modules-repair-missing|modules-query-missing) registration_failure=1 ;;
esac

module_error=
case $mode in
    modules-replaced) module_error=CatalogDigest ;;
    modules-import-file-missing|modules-import-file-extra) module_error=MissingOrExtraModule ;;
    modules-import-file-digest|modules-import-header-hash) module_error=ModuleDigest ;;
    modules-import-header-version) module_error=Version ;;
    modules-import-header-*) module_error=Format ;;
    modules-import-file-key) module_error=UntrustedKey ;;
    modules-transfer-rule-invalid|modules-invalid-signature|modules-import-file-signature) module_error=ModuleSignature ;;
esac

case $module_error in
    CatalogDigest|ModuleDigest) module_class=HASH ;;
    MissingOrExtraModule|Format) module_class=FORMAT ;;
    Version) module_class=VERSION ;;
    UntrustedKey) module_class=TRUST ;;
    ModuleSignature) module_class=SIGNATURE ;;
esac

for ((attempt = 0; attempt < ${HV_TIMEOUT_SECONDS:-45} * 10; ++attempt)); do
    if [[ $mode == modules-transfer-invalid || $mode == modules-transfer-unsigned ]]; then
        if grep -Fq '[mBoot] EA transfer manifest signature rejected' "$log"; then
            if grep -Eq 'transfer manifest verified|IPM ready;|EA mapping issued|Domain [134] ready:' "$log"; then break; fi
            printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
            exit 0
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
        continue
    fi
    if [[ -n $module_error ]]; then
        if grep -Fqx "[mBoot] IPM boot module verification failed: $module_error"$'\r' "$log"; then
            grep -Fqx "[mBoot] EA loader error: $module_class"$'\r' "$log" || break
            if grep -Eq 'IPM boot modules verified:|IPM ready;|EA mapping issued|\[Domain [134]\]|bootstrap complete;' "$log"; then
                break
            fi
            printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
            exit 0
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
        continue
    fi
    if [[ $mode == modules-query-fault ]]; then
        if grep -Fq 'IPM unavailable; protected dispatch stopped' "$log"; then
            fault=$(grep -F '[mBoot] Domain 4 crashed and was isolated:' "$log" | tr -d '\r') || break
            expected_page_fault "$fault" || break
            awk '
                /IPM boot modules verified:/ { if (step != 0) exit 1; step = 1 }
                /IPM ready; protected dispatch enabled/ { if (step != 1) exit 1; step = 2 }
                /\[Domain 4\] IPM: fault with unread disclosure 1/ { if (step != 2) exit 1; step = 3 }
                /Domain 4 stopped; unread disclosure 1 withdrawn/ { if (step != 3) exit 1; step = 4 }
                /Domain 4 crashed and was isolated:/ { if (step != 4) exit 1; step = 5 }
                /stopped at IPM unavailable; protected dispatch stopped/ { if (step != 5) exit 1; step = 6 }
                /bootstrap complete;|restarted|Domain 1 (stopped|crashed)/ { exit 1 }
                step >= 4 && /\[Domain [0-9]+\]/ { exit 1 }
                END { if (step != 6) exit 1 }
            ' "$log" || break
            printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
            exit 0
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
        continue
    fi
    if [[ -n $handoff_terminal ]]; then
        if grep -Fq "$handoff_terminal" "$log"; then
            fault=$(grep -F '[mBoot] Domain 4 crashed and was isolated:' "$log" | tr -d '\r') || break
            expected_page_fault "$fault" || break
            if [[ $mode != handoff-fault ]]; then
                # 応答を落としても照会で確定し、実際の共有は一度だけ成立する。
                trace=$(awk '
                    /^\[mBoot\] EA recovery: / { sub(/\r$/, ""); print $NF }
                    /^\[mBoot\] EA mapping issued/ { print "MAPPED" }
                    /^\[Domain 4\] EA MAP: IPM fault after handoff/ { print "FAULT" }
                ' "$log")
                [[ $trace == $'STATE_STATUS\nMEASURE\nSEAL\nPUBLISH\nSTATE_STATUS\nPLAN_REGISTER\nSTATUS\nMAPPED\nEXECUTE\nSTATUS\nFAULT' ]] || break
            fi
            awk -v mode="$mode" '
                /IPM ready; protected dispatch enabled/ { if (step != 0) exit 1; step = 1 }
                /\[Domain 4\] EA MAP: IPM fault after handoff/ { if (step != 1) exit 1; step = 2 }
                /Domain 4 crashed and was isolated:/ { if (step != 2) exit 1; step = 3 }
                /EA mapping confirmation lost/ { if (mode != "handoff-proof-loss" || step != 3) exit 1; step = 4 }
                /EA revocation flush confirmation initialization failed/ { if (mode != "handoff-proof-loss" || step != 4) exit 1; step = 5 }
                /IPM unavailable; gate closed and mapping revoked/ { if (mode == "handoff-proof-loss" || step != 3) exit 1; step = 4 }
                /stopped at IPM unavailable; protected dispatch stopped/ { if (mode == "handoff-proof-loss" || step != 4) exit 1; step = 5 }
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
    if [[ $mode == modules-alias-request-loss || $mode == modules-alias-reply-loss ]]; then
        if grep -Fq 'IPM unavailable; protected dispatch stopped' "$log"; then
            # 要求が届かなければ mBoot が残った共有を解除する。応答だけの消失では既に解除済み。
            awk -v mode="$mode" '
                BEGIN { pending = (mode == "modules-alias-request-loss") }
                /IPM boot modules verified: 1$/ || /IPM boot modules verified: 1\r$/ { verified++ }
                /IPM ready; protected dispatch enabled/ { if (verified != 1 || step) exit 1; step = 1 }
                /EA MAP: shared page observed before alias update/ { if (step != 1) exit 1; step = 2 }
                /EA MAP: stop (request|reply) lost/ {
                    if ((step != 2 && step != 3) || pending != ($0 ~ /request lost/)) exit 1
                    step++
                }
                /Domain 4 stopped: reason=91 / { if (step != 4) exit 1; step = 5 }
                /IPM unavailable; gate closed and mapping revoked/ { if (!pending || step != 5) exit 1; step = 6 }
                /stopped at IPM unavailable; protected dispatch stopped/ {
                    if (step != 5 + pending) exit 1
                    step = 7
                }
                /crashed and was isolated|bootstrap complete;|original result replayed|alias changed;|Domain 1 stopped:/ { exit 1 }
                END { if (step != 7) exit 1 }
            ' "$log" || break
            printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
            exit 0
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
        continue
    fi
    if [[ $mode == clock-* || $mode == ipm-text-write || $mode == ipm-data-execute ]]; then
        if grep -Fq 'IPM unavailable; protected dispatch stopped' "$log"; then
            if [[ $mode == clock-* ]]; then marker="EA CLOCK: attempting ${mode#clock-}"; fi
            grep -Fq "[Domain 4] $marker" "$log" || break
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
    if [[ -n $replay_source || $fixture == failure || $mode == modules-import-* || $mode == modules-alias-import-owner || $mode == modules-alias-import-edge || $registration_failure == 1 || $mode == modules-repair-invalid-args || $mode == code-rule-* ]]; then
        if [[ -n $replay_source ]] && grep -Eq 'IPM ready;|EA mapping issued' "$log"; then break; fi
        if grep -Fq 'IPM unavailable; protected dispatch stopped' "$log"; then
            reason=41
            case $mode in
                boot-replay|handoff-loss-replay)
                    if grep -Fq "EA mapping issued" "$log"; then break; fi
                    grep -Fqx "[mBoot] EA prior epoch $prior"$'\r' "$log" || break
                    current=$(awk '/^\[mBoot\] EA current epoch / { sub(/\r$/, ""); print $NF }' "$log")
                    [[ $current =~ ^[1-9][0-9]*$ && $current != "$prior" ]] || break
                    reason=17 ;;
                modules-import-missing|modules-import-version|modules-import-hash|modules-alias-import-owner|modules-alias-import-edge)
                    grep -Fqx "[mBoot] IPM boot modules verified: ${#files[@]}"$'\r' "$log" || break
                    if grep -Fq 'EA mapping issued' "$log"; then break; fi
                    reason=48 ;;
                code-rule-wrong-key|code-rule-unpinned) reason=51 ;;
                modules-repair-invalid-args)
                    grep -Fq "IPM boot modules verified: ${#files[@]}" "$log" || break
                    if grep -Fq '[Domain 6]' "$log"; then break; fi
                    reason=80 ;;
                code-rule-wrong-image) reason=52 ;;
                code-rule-wrong-cpu) reason=53 ;;
            esac
            if [[ $registration_failure == 1 ]]; then
                grep -Fq "IPM boot modules verified: ${#files[@]}" "$log" || break
                if grep -Fq 'EA mapping issued' "$log"; then break; fi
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
    # 判定中に終了行が届いた場合は、次の周回で全ログを照合する。
    completed=false
    if grep -Fq '[mBoot] bootstrap complete;' "$log"; then completed=true; fi
    fault=$(read_fault_record)
    if [[ -n $fault ]]; then
        [[ $mode == write || $mode == execute || $mode == text-write || $mode == data-execute ||
           $mode == memory-share-write || $mode == memory-share-execute ]] && expected_page_fault "$fault" || break
    fi
    if passed; then
        if [[ $mode == modules-query-busy ]]; then
            for sample in '1 pending' '1 send' '1 fence' '4 dispatch'; do
                key="[Domain ${sample% *}] EA stop ${sample#* } ticks: "
                mapfile -t times < <(awk -v key="$key" 'index($0, key) { print $NF + 0 }' "$log")
                [[ ${#times[@]} == 1 && ${times[0]} -gt 0 ]] || break 2
                printf 'EA stop %s %s TSC ticks\n' "${sample#* }" "${times[0]}"
            done
        fi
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
        if [[ $mode == modules* || $mode == memory-transfer* || $renewal == true ]]; then
            grep -F "IPM boot modules verified: ${#files[@]}" "$log" || break
        fi
        grep -E 'EA recovery:|EAP1 STATUS:|EA (PUBLISH|MAP):|EA01 (SUBMIT|CONTROL):|Domain [134] stopped: reason=0 |Domain 1 crashed and was isolated:' "$log"
        printf 'EA %s PASS. Serial log: %s\n' "$mode" "$result_log"
        exit 0
    fi
    if $completed; then break; fi
    sleep 0.1
done
tail -n 80 "$log" >&2
exit 1
