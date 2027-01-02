#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

make=$1
: "${MBOOT_SYSTEM_DISK:?System disk image required}"
: "${MBOOT_SYSTEM_LBA:?first System sector required}"
: "${MBOOT_SYSTEM_SECTORS:?System sector count required}"
: "${MBOOT_SERVICE_DIR:?directory of System service binaries required}"
: "${MOCHIOS_INITFS:?System initfs required}"

work=$(mktemp -d)
requested_log=${HV_SERIAL_LOG:-}
evidence=
suite=${2:-data}

# 専用領域は内容を保存せず、試験に使ったサービスとページ全体の測定値を残す。
directory_hash() {
    if [[ $suite == data-directory-extent || $content == true ]]; then
        dd if="$HV_DATA_VOLUME" bs=4096 skip=32766 count=1 status=none |
            sha256sum | awk -v label="body-${1#directory-}" '{print $1 "  " label}'
    fi
    tail -c 4096 "$HV_DATA_VOLUME" | sha256sum | awk -v label="$1" '{print $1 "  " label}'
}

# VM の終了後に行う媒体の検査も判定に含める。
finish_boot() {
    [[ -n $evidence ]] || return 0
    local verdict=$1
    if [[ -f $HV_SERIAL_LOG ]]; then
        cp -- "$HV_SERIAL_LOG" "$evidence/serial.log"
        sha256sum < "$evidence/serial.log" | awk '{ print $1 "  serial.log" }' >> "$evidence/sha256"
    else
        verdict=FAIL
    fi
    sha256sum < "$HV_DATA_VOLUME" | awk '{ print $1 "  data-after" }' >> "$evidence/sha256"
    if [[ $suite == data-directory-update || $suite == data-directory-extent || $content == true ]]; then
        directory_hash directory-after >> "$evidence/sha256"
    fi
    printf '%s\n' "$verdict" > "$evidence/result"
    evidence=
    [[ $verdict == PASS ]]
}

cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n $evidence ]]; then
        finish_boot FAIL || status=1
    fi
    rm -rf -- "$work"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

source scripts/test-firmware.sh
prepare_signed_disk_test "$work"

run_boot() {
    local trial=$1 related
    shift
    export HV_SERIAL_LOG="${requested_log:-$work/$trial.log}"
    if [[ -s $HV_SERIAL_LOG || -L $HV_SERIAL_LOG ]]; then
        HV_SERIAL_LOG=$(mktemp "$HV_SERIAL_LOG.$trial.XXXXXXXX")
        printf 'Serial log: %s\n' "$HV_SERIAL_LOG"
    fi

    if [[ -n ${EA_EVIDENCE_DIR:-} ]]; then
        mkdir -p -- "$EA_EVIDENCE_DIR"
        evidence=$(mktemp -d "$EA_EVIDENCE_DIR/system-$suite.$trial.XXXXXXXX")
        printf 'EA evidence: %s\n' "$evidence"
        case $suite in
            profile-reject|input-profile-reject|input-dma-reject|input-mmio-reject|input-offset-reject|input-group-reject) related=T48 ;;
            data-flush|data-flush-failure) related=T43 ;;
            data-replay|data-frame-replay|window-replay) related='T41 T46' ;;
            late-event) related='T28 T41 T53' ;;
            window-event|data-slot|pci-start) related='T28 T41' ;;
            window-moved) related='T20 T41' ;;
            window-stall) related='T41 T46' ;;
            window-timeout|window-idle|peer-failure|input-failure|display-failure) related=T41 ;;
            *) related=integration ;;
        esac
        printf 'suite=%s\ntrial=%s\nrelated_scenarios=%s\n' "$suite" "$trial" "$related" > "$evidence/environment"
    fi
    local initial=
    if [[ -n $evidence && ( $suite == data-directory-update || $suite == data-directory-extent || $content == true ) ]]; then
        initial=$(directory_hash directory-before)
    fi
    HV_SYSTEM_TRIAL="$trial" HV_SYSTEM_EVIDENCE="$evidence" bash scripts/test-image.sh "$@"
    grep -Fq '[mBoot] UEFI SecureBoot=1 SetupMode=0' "$HV_SERIAL_LOG"
    if [[ -n $initial ]]; then
        printf '%s\n' "$initial" >> "$evidence/sha256"
    fi
}

# ディスクのコピー中に並行ビルドが入力を差し替えても、別の世代の実行一覧を署名しない。
snapshot_system() {
    local image
    local -a services=("$MBOOT_SERVICE_DIR"/*.service "$MBOOT_SERVICE_DIR/display.driver")
    case "$suite" in
        desktop|input-desktop|objects-desktop|data-replay|data-frame-replay)
            services+=("$MBOOT_SERVICE_DIR/../applications/Binder.app/entry.elf") ;;
    esac

    mkdir "$work/services"
    cp --reflink=auto -- "$MOCHIOS_INITFS" "$work/initfs.img"
    cp --reflink=auto -- "${services[@]}" "$work/services/"
    cp --reflink=auto --sparse=always -- "$MBOOT_SYSTEM_DISK" "$work/system.img"

    cmp -- "$MBOOT_SYSTEM_DISK" "$work/system.img"
    cmp -- "$MOCHIOS_INITFS" "$work/initfs.img"
    for image in "${services[@]}"; do
        cmp -- "$image" "$work/services/${image##*/}"
    done
    chmod 400 "$work/system.img" "$work/initfs.img" "$work/services/"*
    export MBOOT_SYSTEM_DISK="$work/system.img" MOCHIOS_INITFS="$work/initfs.img"
    export MBOOT_SERVICE_DIR="$work/services"
}

[[ -f $MBOOT_SYSTEM_DISK ]]
snapshot_system

# 書き込み先は固定した GPT の第3区画から取り出した試験用 Data に限る。
export HV_DATA_VOLUME="$work/data.img"
partition=$(sgdisk -i 3 "$MBOOT_SYSTEM_DISK")
grep -q '^Partition GUID code: 6D6F6368-694F-5300-8000-6D5061727402 ' <<< "$partition"
grep -q '^Partition size: 262144 sectors ' <<< "$partition"
first=$(awk '/^First sector:/ {print $3}' <<< "$partition")
[[ $first =~ ^[0-9]+$ ]]
dd if="$MBOOT_SYSTEM_DISK" of="$HV_DATA_VOLUME" bs=512 skip="$first" count=262144 status=none
[[ $(stat -c %s "$HV_DATA_VOLUME") == 134217728 ]]

access_time() {
    debugfs -R 'stat /var/lib/packages' "$HV_DATA_VOLUME" 2>/dev/null |
        awk '$1 == "atime:" {print $2; found=1} END {if (!found) exit 1}'
}

metadata_range() {
    local digest
    digest=$(dd if="$HV_DATA_VOLUME" bs=1 skip="$1" count="$2" status=none | sha256sum)
    echo "$1${3:-.}$2${3:-.}${digest%% *}"
}

# 変更が指定範囲内だけに収まることを確かめる。引数なしなら全件一致を要求する。
check_policy_ranges() {
    local item start size hash mask value changed=0
    for item in "${ranges[@]}"; do
        IFS=: read -r start size hash mask <<< "$item"
        if [[ -n $mask ]]; then
            [[ $size == 1 && $mask =~ ^[0-9a-f]{2}$ && $mask != 00 ]]
            value=$(od -An -tu1 -j "$start" -N 1 "$HV_DATA_VOLUME")
            if (( (value & 16#$mask) != 16#$mask )); then
                [[ $# == 1 && $1 == released && $changed == 0 ]]
                changed=1
            fi
            continue
        fi
        [[ $(metadata_range "$start" "$size" :) == "$item" ]] && continue
        [[ $# == 2 ]] && (( start >= $1 && start + size <= $2 ))
        changed=1
    done
    (( changed == ($# != 0) ))
}

prepare_policy_files() {
    local name policy table offset inode_bytes
    sample=/ipm-policy-test
    peer=/ipm-policy-peer
    printf '%0512d' 1 > "$work/payload"
    for name in "$sample" "$peer"; do
        debugfs -R "stat $name" "$HV_DATA_VOLUME" 2>&1 | grep -Fq 'File not found'
        debugfs -w -R "write $work/payload $name" "$HV_DATA_VOLUME"
        debugfs -R "cat $name" "$HV_DATA_VOLUME" 2>/dev/null | cmp - "$work/payload"
    done

    inode_bytes=$(debugfs -R stats "$HV_DATA_VOLUME" 2>/dev/null | awk '$1 == "Inode" && $2 == "size:" {print $3}')
    read -r table offset < <(debugfs -R "imap $sample" "$HV_DATA_VOLUME" 2>/dev/null |
        awk '/located at block/ {sub(/,/, "", $4); print $4, $6}')
    [[ $table =~ ^[1-9][0-9]*$ && $offset =~ ^0x[0-9a-f]+$ && $inode_bytes =~ ^[1-9][0-9]*$ ]]
    inode_start=$((table * bytes + offset))
    inode_end=$((inode_start + inode_bytes))

    policy=$(python3 scripts/data-file-policy.py "$HV_DATA_VOLUME" "$sample")
    [[ $policy =~ ^data_metadata\ =\ \"([^\"]+)\"$ ]]
    # 比較用ファイルは割当ビットだけを追加で署名する。内容と inode は更新可能に保つ。
    local primary=${BASH_REMATCH[1]}
    policy=$(python3 scripts/data-file-policy.py "$HV_DATA_VOLUME" "$sample" "$peer")
    [[ $policy =~ ^data_metadata\ =\ \"([^\"]+)\"$ ]]
    range=$({
        tr ',' '\n' <<< "$primary" | awk -F: 'NF == 3'
        tr ',' '\n' <<< "${BASH_REMATCH[1]}" | awk -F: 'NF == 4'
    } | sort -n | paste -sd, )
}

swap_policy_blocks() {
    # 同じ内容の二つのファイルで、名前・inode 番号・内容を保ったまま配置を交換する。
    local first second name
    first=$(debugfs -R "bmap $sample 0" "$HV_DATA_VOLUME" 2>/dev/null)
    second=$(debugfs -R "bmap $peer 0" "$HV_DATA_VOLUME" 2>/dev/null)
    [[ $first =~ ^[1-9][0-9]*$ && $second =~ ^[1-9][0-9]*$ && $first != "$second" ]]
    debugfs -R 'ls -p /' "$HV_DATA_VOLUME" 2>/dev/null > "$work/names"

    debugfs -w -R "bmap $sample 0 $second" "$HV_DATA_VOLUME"
    debugfs -w -R "bmap $peer 0 $first" "$HV_DATA_VOLUME"
    [[ $(debugfs -R "bmap $sample 0" "$HV_DATA_VOLUME" 2>/dev/null) == "$second" ]]
    [[ $(debugfs -R "bmap $peer 0" "$HV_DATA_VOLUME" 2>/dev/null) == "$first" ]]
    debugfs -R 'ls -p /' "$HV_DATA_VOLUME" 2>/dev/null | cmp - "$work/names"
    for name in "$sample" "$peer"; do
        debugfs -R "cat $name" "$HV_DATA_VOLUME" 2>/dev/null | cmp - "$work/payload"
    done
    echo "Data policy: $sample moved from block $first to $second"
}

change_policy_contents() {
    local block
    block=$(debugfs -R "bmap $sample 0" "$HV_DATA_VOLUME" 2>/dev/null)
    [[ $block =~ ^[1-9][0-9]*$ ]]
    # 元の位置に戻した後、ファイル先頭の一バイトだけを変更する。
    debugfs -w -R "zap_block -f $sample -o 0 -l 1 -p 65 0" "$HV_DATA_VOLUME"
    { printf A; tail -c +2 "$work/payload"; } > "$work/changed"
    debugfs -R "cat $sample" "$HV_DATA_VOLUME" 2>/dev/null | cmp - "$work/changed"
    check_policy_ranges "$((block * bytes))" "$(((block + 1) * bytes))"
}

reject_stale_policy() {
    local before
    e2fsck -fn "$HV_DATA_VOLUME"
    before=$(sha256sum "$HV_DATA_VOLUME")
    run_boot "$1" --file-stale
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    finish_boot PASS
    echo "Data startup metadata: PASS (Data unchanged)"
}

previous=$(access_time)
profile=${2:-data}
content=false
response=
case $suite in
    data-directory-content) content=true ;;
    data-directory-stop|data-directory-loss) content=true; profile=data-directory-content ;;
    data-directory-readback|data-directory-disclosure)
        response=${suite#data-directory-}
        profile=data-directory-content
        content=true ;;
esac
reserved=false
if [[ $suite == data-directory-reserved || $suite == data-directory-update || $suite == data-directory-extent || $content == true ]]; then
    reserved=true
fi
if [[ $suite == data-frame-replay ]]; then profile=data-replay; fi
expected_slots=11
unset HV_ACCOUNT_SLOT
case $profile in
    data-policy|data-policy-stale|data-policy-mask|data-directory-reserved|data-directory-update|data-directory-content|data-directory-extent|data-directory-unbound|data-policy-moved|data-file|data-file-failure|data-file-moved|data-file-renamed|data-file-metadata|data-file-stale) memory=3072; profile=data ;;
    data) memory=3072 ;;
    input|input-failure|input-profile-reject|input-dma-reject|input-mmio-reject|input-offset-reject|input-group-reject|peer-failure|window-timeout|window-idle|window-stall|window-moved|window-event|data-slot|pci-start|late-event|data-readonly|window-replay) memory=5120; expected_slots=12; profile=input ;;
    display|display-failure|profile-reject) memory=4096; expected_slots=12; profile=display ;;
    login|data-flush|data-flush-failure|desktop|input-desktop|objects-desktop|data-replay)
        # 開発用アカウントの初期設定だけを対象とする。実ディスクには書き込まない。
        settings=/var/config/account/settings.conf
        debugfs -R "cat $settings" "$HV_DATA_VOLUME" 2>/dev/null |
            cmp -s - <(printf 'auto_login=true\nauto_login_user=testuser\n') || {
                echo 'A fresh DEVELOPMENT_DEFAULT_ACCOUNT Data image is required' >&2
                exit 2
            }
        if [[ $profile == login ]]; then
            debugfs -w -R "rm $settings" "$HV_DATA_VOLUME"
            debugfs -R "stat $settings" "$HV_DATA_VOLUME" 2>&1 | grep -Fq 'File not found'
            expected_slots=15
        elif [[ $profile == data-flush || $profile == data-flush-failure ]]; then
            # コピーだけに旧設定の属性を再現する。通常の user.service が置換と同期を行う。
            debugfs -w -R "set_inode_field $settings mode 0100664" "$HV_DATA_VOLUME"
            debugfs -R "stat $settings" "$HV_DATA_VOLUME" 2>/dev/null | grep -Eq 'Mode: +0664 '
            expected_slots=15
        else
            expected_slots=17
        fi
        if [[ $profile == input-desktop || $profile == objects-desktop || $profile == data-replay ]]; then
            memory=5120
            profile=input
        else
            memory=4096
            profile=display
        fi
        ;;
    *) exit 2 ;;
esac
export HV_MEMORY_MIB=${HV_MEMORY_MIB:-$memory} HV_TIMEOUT_SECONDS=${HV_TIMEOUT_SECONDS:-90}
export HV_CONFIG="config/qemu-system-$profile.toml" HV_DISK_IMAGE="$work/mochiOS.img"
export HV_DESKTOP_MARKER='IPM approved executable slot 11 count='

# 既存の起動設定から入力 VM の容量だけを変え、署名と実測の両方を検査する。
if [[ -n ${HV_INPUT_MEMORY_MIB:-} ]]; then
    [[ $suite == window-timeout && $HV_INPUT_MEMORY_MIB =~ ^[1-9][0-9]{1,2}$ ]] || exit 2
    awk -v mib="$HV_INPUT_MEMORY_MIB" '
        /^\[\[/ { input=0 }
        /^id = 6$/ { input=1 }
        input && /^memory_mib = / { $0="memory_mib = " mib; changed++ }
        { print }
        END { if (changed != 1) exit 1 }
    ' "$HV_CONFIG" > "$work/input-memory.toml"
    HV_CONFIG="$work/input-memory.toml"
fi

# Data 単体の構成はネイティブのストレージ VM だけを使う。
case "$profile" in
    display|input)
        if [[ -z $MDRIVER_KERNEL && -z $MDRIVER_INITRAMFS ]]; then
            "$make" -C mdriver build
            export MDRIVER_KERNEL="$PWD/mdriver/output/artifacts/vmlinux"
            export MDRIVER_INITRAMFS="$PWD/mdriver/output/artifacts/initramfs.cpio"
        elif [[ ! -s $MDRIVER_KERNEL || ! -s $MDRIVER_INITRAMFS ]]; then
            echo "MDRIVER_KERNEL and MDRIVER_INITRAMFS must both be supplied" >&2
            exit 2
        fi
        ;;
esac

# 入力用の標準構成を維持し、操作の入口を持たない二つの不変条件だけを署名する。
prepare_external_objects() {
    local tests="$IPM_DIR/tests"
    eac compile --module ::contract --version 1.0.0 --idl "$tests/object_owner.idl" \
        --source "$tests/object_owner.c" --output "$work/owner.unsigned"
    openssl genpkey -algorithm ED25519 -out "$work/test.pem"
    openssl pkey -in "$work/test.pem" -outform DER | tail -c 32 > "$work/seed"
    openssl pkey -in "$work/test.pem" -pubout -outform DER | tail -c 32 > "$work/key"
    eac sign --input "$work/owner.unsigned" --key "$work/seed" --output "$work/owner.eam"
    eac compile --module ::ipm --version 1.0.0 --idl "$tests/object_import.idl" \
        --source "$tests/object_import.c" --import "$work/owner.eam" --output "$work/user.unsigned"
    eac sign --input "$work/user.unsigned" --key "$work/seed" --output "$work/user.eam"
    rm -f -- "$work/test.pem" "$work/seed"

    eac catalog --output "$work/catalog" --module "$work/owner.eam" "$work/key" \
        --module "$work/user.eam" "$work/key"
    cat "$work/catalog" "$work/owner.eam" "$work/user.eam" > "$work/objects.eam"
    {
        echo 'external_objects = "::contract::Counter@32=100,::contract::Item@33=10"'
        sed '/^image = "ipm"$/a initramfs = "eam"\ninitramfs_path = "\\\\EFI\\\\MBOOT\\\\IPM.EAM"' "$HV_CONFIG"
    } > "$work/objects.toml"
    HV_CONFIG="$work/objects.toml"
}

if [[ $suite == objects-desktop ]]; then
    umask 077
    prepare_external_objects
fi
build=("$make" image MOCHIOS_INITFS="$MOCHIOS_INITFS" CONFIG="$HV_CONFIG" OUTPUT_DIR="$work" IMAGE="$HV_DISK_IMAGE")
if [[ $suite == objects-desktop ]]; then build+=(IPM_MODULES="$work/objects.eam"); fi
"${build[@]}" MOCHIOS_SYSTEM_ELF= TEST_DATA_RESPONSE="$response"
bin="$MOCHIOS_SYSTEM_DIR/target/x86_64-unknown-none/release"
export MOCHIOS_SYSTEM_ELF="$bin/mochios-system" MBOOT_DATA_ADAPTER="$bin/block-adapter"
if [[ -n $response ]]; then
    MBOOT_DATA_ADAPTER="$work/adapter-test/x86_64-unknown-none/release/block-adapter"
    [[ -s $MBOOT_DATA_ADAPTER ]]
fi
export MBOOT_EXEC_IMAGES=
for name in logger capability signature package service-manager filesystem posix drivers mboot-agent input; do
    MBOOT_EXEC_IMAGES+="${MBOOT_EXEC_IMAGES:+:}$MBOOT_SERVICE_DIR/$name.service"
done
MBOOT_EXEC_IMAGES+=":$MBOOT_SERVICE_DIR/display.driver"
if [[ $profile == display || $profile == input ]]; then
    export HV_DESKTOP_MARKER='IPM approved executable slot 12 count='
    MBOOT_EXEC_IMAGES+=":$MBOOT_SERVICE_DIR/compositor.service"
fi
if ((expected_slots >= 15)); then
    for name in user keychain secure-ui; do
        MBOOT_EXEC_IMAGES+=":$MBOOT_SERVICE_DIR/$name.service"
    done
    export HV_ACCOUNT_SLOT=$expected_slots
fi
if ((expected_slots == 17)); then
    # 入力 2 台の試験と同じく、Dock の読み込みと機器処理を並行できる構成を既定にする。
    case "$suite" in
        desktop|input-desktop|objects-desktop) export HV_CPUS=${HV_CPUS:-2} ;;
    esac
    export MBOOT_EXEC_IMAGES+=":$MBOOT_SERVICE_DIR/workspace.service:$MBOOT_SERVICE_DIR/entry.elf"
fi
case ${2:-} in
    profile-reject|input-profile-reject) rejection=reject-profile ;;
    input-group-reject) rejection=reject-group ;;
    input-dma-reject|input-mmio-reject|input-offset-reject) rejection=reject-window-size ;;
    *) rejection= ;;
esac
if [[ -n $rejection ]]; then
    bash scripts/development-image.sh "system-disk-$2" "${build[@]}"
    before=$(sha256sum "$HV_DATA_VOLUME")
    run_boot "$rejection" "--$rejection" "$profile"
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    finish_boot PASS
    echo "signed $2: PASS (Data unchanged)"
    exit 0
fi
if [[ ${2:-} == window-stall ]]; then
    bash scripts/development-image.sh system-disk-input "${build[@]}" TEST_WINDOW_STALL=1
    run_boot window-stall --window-stall
    finish_boot PASS
    exit 0
fi
if [[ $suite == window-replay ]]; then
    bash scripts/development-image.sh system-disk-input "${build[@]}" TEST_WINDOW_REPLAY=source
    run_boot source
    approval=$(awk '/^\[mBoot\] device renewal approval / {sub(/\r$/, ""); print $NF}' "$HV_SERIAL_LOG")
    [[ $approval =~ ^([1-9][0-9]*):1$ ]]
    export MBOOT_PRIOR_WINDOW_EPOCH=${BASH_REMATCH[1]}
    grep -Fq '[mBoot] IPM renewed device lease' "$HV_SERIAL_LOG"
    e2fsck -fn "$HV_DATA_VOLUME"
    finish_boot PASS

    bash scripts/development-image.sh system-disk-input "${build[@]}" TEST_WINDOW_REPLAY=replay
    run_boot replay --window-replay
    finish_boot PASS
    echo 'Device renewal replay: PASS (prior approval rejected, display and input revoked)'
    exit 0
fi
if [[ $suite == data-readonly ]]; then
    before=$(sha256sum "$HV_DATA_VOLUME")
    bash scripts/development-image.sh system-disk-input "${build[@]}" TEST_DATA_READONLY=1
    run_boot "$suite" --data-readonly
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    finish_boot PASS
    echo 'Data read-only destination: PASS (delivery withheld, Data unchanged)'
    exit 0
fi
data_event() {
    local kind=approval
    if [[ $1 == *-* ]]; then kind=${1%-*}; fi
    awk -v kind="$kind" -v op="operation=${1##*-}" '
        /^\[mBoot\] Data / && $3 == kind && $5 == op {
            sub(/\r$/, "")
            if (kind == "report" && $8 != "success=1") exit 1
            if (kind == "submit" || kind == "complete") print $4, $6, $7, $8, $9
            else print $4, $6, $7
        }
    ' "$2"
}

replay_data() {
    local operation=$1 original current before
    original=$(data_event "$operation" "$work/approvals")
    local format='^[1-9][0-9]*:[1-9][0-9]* lba=[0-9]+ sectors=[0-8]'
    if [[ $suite == data-frame-replay ]]; then format+=' serial=[1-9][0-9]* [a-f0-9]{64}'; fi
    [[ $original =~ ${format}$ ]]
    export MBOOT_PRIOR_DATA_DECISION="${original%% *}:$operation"
    if [[ $suite == data-frame-replay ]]; then
        MBOOT_PRIOR_DATA_FRAME=$(awk -v kind="${operation%-*}" -v op="${operation##*-}" '
            $3 == "bytes" && $4 == kind && $5 == op {
                for (i=6; i<=NF; i++) { gsub(/[^a-f0-9]/, "", $i); printf "%s", $i }
            }
        ' "$work/approvals")
        [[ $MBOOT_PRIOR_DATA_FRAME =~ ^[a-f0-9]{112}$ ]]
        export MBOOT_PRIOR_DATA_FRAME
    fi
    cp "$work/initial.img" "$HV_DATA_VOLUME"
    before=$(sha256sum "$HV_DATA_VOLUME")

    bash scripts/development-image.sh system-disk-input "${build[@]}" TEST_DATA_REPLAY=replay
    run_boot "replay-$operation" --data-replay
    current=$(data_event "$operation" "$HV_SERIAL_LOG")
    [[ ${current%%:*} != "${original%%:*}" && ${current#*:} == "${original#*:}" ]]
    # 発行済みの書き込みは、完了報告を拒否しても媒体に反映され得る。
    if [[ ${operation##*-} == 1 || $operation == 2 || $operation == submit-2 ]]; then
        [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    fi
    finish_boot PASS
    echo "Data replay operation $operation: PASS"
}

if [[ $suite == data-replay || $suite == data-frame-replay ]]; then
    cp "$HV_DATA_VOLUME" "$work/initial.img"
    bash scripts/development-image.sh system-disk-input "${build[@]}" TEST_DATA_REPLAY=source
    run_boot source
    grep -E '^\[mBoot\] Data (approval|report|submit|complete|bytes) ' "$HV_SERIAL_LOG" > "$work/approvals"
    for operation in 1 2 4; do
        grep -Fq "[mBoot] IPM confirmed Data operation $operation" "$HV_SERIAL_LOG"
    done
    e2fsck -fn "$HV_DATA_VOLUME"
    finish_boot PASS

    cases=(report-1 report-2 report-4 1 2 4)
    if [[ $suite == data-frame-replay ]]; then
        cases=(submit-1 complete-1 submit-2 complete-2 submit-4 complete-4)
    fi
    for operation in "${cases[@]}"; do
        replay_data "$operation"
    done
    exit 0
fi
if [[ $suite == window-event || $suite == window-moved || $suite == data-slot || $suite == pci-start || $suite == late-event ]]; then
    fault=TEST_WINDOW_EVENT=1
    if [[ $suite == window-moved ]]; then fault=TEST_WINDOW_MOVED=1; fi
    if [[ $suite == data-slot ]]; then fault=TEST_DATA_SLOT=1; fi
    if [[ $suite == pci-start ]]; then fault=TEST_DATA_SLOT=pci-start; fi
    if [[ $suite == late-event ]]; then fault=TEST_DATA_SLOT=late-event; fi
    bash scripts/development-image.sh system-disk-input "${build[@]}" "$fault"
    run_boot "$suite" "--$suite"
    finish_boot PASS
    exit 0
fi
if [[ $suite == window-timeout || $suite == window-idle ]]; then
    if [[ $suite == window-idle ]]; then build+=(TEST_WINDOW_IDLE=1); fi
    MBOOT_DEVELOPMENT_WINDOW_MS=30000 bash scripts/development-image.sh system-disk-input "${build[@]}"
    run_boot "$suite" "--$suite"
    if [[ -n ${HV_INPUT_MEMORY_MIB:-} ]]; then
        grep -Fq "Driver 5 private RAM=512 MiB" "$HV_SERIAL_LOG"
        grep -Fq "Driver 6 private RAM=$HV_INPUT_MEMORY_MIB MiB" "$HV_SERIAL_LOG"
    fi
    finish_boot PASS
    exit 0
fi
if [[ $suite == data-file || $suite == data-file-failure || $suite == data-file-moved ||
      $suite == data-file-renamed || $suite == data-file-metadata || $suite == data-file-stale ]]; then
    # 試験用コピーに新規作成し、既存ファイルや未割当て領域は使用しない。
    sample=/ipm-write-test
    debugfs -R "stat $sample" "$HV_DATA_VOLUME" 2>&1 | grep -Fq 'File not found'
    printf '%0512d' 0 > "$work/before"
    tr '0' 'B' < "$work/before" > "$work/after"
    if [[ $suite == data-file ]]; then
        # 次の新規 inode とセクターを共有し、隣の更新時に保護部分の再照合を発生させる。
        next=$(debugfs -R ffi "$HV_DATA_VOLUME" 2>/dev/null | awk '/Free inode found:/ {print $4}')
        [[ $next =~ ^[1-9][0-9]*$ ]]
        if ((next % 2 == 0)); then
            debugfs -R 'stat /ipm-alignment' "$HV_DATA_VOLUME" 2>&1 | grep -Fq 'File not found'
            debugfs -w -R "write $work/before /ipm-alignment" "$HV_DATA_VOLUME"
        fi
    fi
    debugfs -w -R "write $work/before $sample" "$HV_DATA_VOLUME"
    debugfs -R "cat $sample" "$HV_DATA_VOLUME" 2>/dev/null | cmp - "$work/before"
    block=$(debugfs -R "bmap $sample 0" "$HV_DATA_VOLUME" 2>/dev/null)
    bytes=$(debugfs -R stats "$HV_DATA_VOLUME" 2>/dev/null | awk '/^Block size:/ {print $3}')
    [[ $block =~ ^[1-9][0-9]*$ && $bytes =~ ^(1024|2048|4096)$ ]]
    sector=$((block * bytes / 512))
    ((sector > 0 && sector < 262144))
    inode=$(debugfs -R "stat $sample" "$HV_DATA_VOLUME" 2>/dev/null | awk '$1 == "Inode:" {print $2}')
    [[ $inode =~ ^[1-9][0-9]*$ ]]
    if [[ $suite == data-file-moved || $suite == data-file-renamed ]]; then
        # 改名だけの試験では同じ inode を保持し、再作成の試験では位置だけを変える。
        old=/ipm-write-old
        debugfs -R "stat $old" "$HV_DATA_VOLUME" 2>&1 | grep -Fq 'File not found'
        debugfs -w -R "ln $sample $old" "$HV_DATA_VOLUME"
        debugfs -w -R "unlink $sample" "$HV_DATA_VOLUME"
        if [[ $suite == data-file-moved ]]; then
            debugfs -w -R "write $work/before $sample" "$HV_DATA_VOLUME"
        else
            debugfs -R "stat $sample" "$HV_DATA_VOLUME" 2>&1 | grep -Fq 'File not found'
            sample=$old
        fi
        [[ $(debugfs -R "bmap $old 0" "$HV_DATA_VOLUME" 2>/dev/null) == "$block" ]]
        e2fsck -fn "$HV_DATA_VOLUME"
    fi
    debugfs -R "stat $sample" "$HV_DATA_VOLUME" 2>/dev/null > "$work/entry"
    current=$(awk '$1 == "Inode:" {print $2}' "$work/entry")
    links=$(awk '$1 == "Links:" {print $2}' "$work/entry")
    [[ $current =~ ^[1-9][0-9]*$ && $links == 1 ]]
    name=$(debugfs -R "ls -p /" "$HV_DATA_VOLUME" 2>/dev/null |
        awk -F/ -v inode="$current" '$2 == inode {print $6}')
    [[ /$name == "$sample" && $name =~ ^ipm-write-(test|old)$ ]]
    if [[ $suite == data-file-renamed ]]; then
        [[ $current == "$inode" && $name == ipm-write-old ]]
        debugfs -R "cat $sample" "$HV_DATA_VOLUME" 2>/dev/null | cmp - "$work/before"
    fi
    observed=$(debugfs -R "bmap $sample 0" "$HV_DATA_VOLUME" 2>/dev/null)
    [[ $observed =~ ^[1-9][0-9]*$ ]]
    observed=$((observed * bytes / 512))
    if [[ $suite == data-file-moved ]]; then
        ((observed != sector))
    else
        ((observed == sector))
    fi
    # このコピーのルートは一つのブロックに収まる。inode 表は他ファイルと共有する。
    root=$(debugfs -R 'blocks /' "$HV_DATA_VOLUME" 2>/dev/null | awk 'NF == 1 {print $1}')
    inode_bytes=$(debugfs -R stats "$HV_DATA_VOLUME" 2>/dev/null | awk '$1 == "Inode" && $2 == "size:" {print $3}')
    read -r table offset < <(debugfs -R "imap $sample" "$HV_DATA_VOLUME" 2>/dev/null |
        awk '/located at block/ {sub(/,/, "", $4); print $4, $6}')
    [[ $root =~ ^[1-9][0-9]*$ && $table =~ ^[1-9][0-9]*$ && $offset =~ ^0x[0-9a-f]+$ ]]
    [[ $inode_bytes =~ ^[1-9][0-9]*$ ]]
    ((offset + inode_bytes <= bytes))
    if [[ $suite == data-file ]]; then
        ((inode_bytes == 256 && offset % 512 == 0))
    fi

    if [[ $suite == data-file-metadata ]]; then
        # 起動後にアクセス日時を更新するディレクトリのセクターも固定する。
        read -r other position < <(debugfs -R 'imap /var/lib/packages' "$HV_DATA_VOLUME" 2>/dev/null |
            awk '/located at block/ {sub(/,/, "", $4); print $4, $6}')
        [[ $other =~ ^[1-9][0-9]*$ && $position =~ ^0x[0-9a-f]+$ ]]
        start=$((other * bytes + position / 512 * 512))
    fi
    metadata=$( {
        metadata_range "$((root * bytes))" "$bytes"
        metadata_range "$((table * bytes + offset))" "$inode_bytes"
        if [[ $suite == data-file-metadata ]]; then metadata_range "$start" 512; fi
    } | sort -n | paste -sd, )
    build+=("TEST_FILE_SECTOR=$sector:$observed:$name:$links@$metadata")
    if [[ $suite == data-file-failure ]]; then
        build+=(TEST_QUARANTINE_EPOCH=1)
    fi
fi
if [[ $reserved == true || $suite == data-directory-unbound || $suite == data-policy || $suite == data-policy-stale || $suite == data-policy-mask || $suite == data-policy-moved ]]; then
    bytes=$(debugfs -R stats "$HV_DATA_VOLUME" 2>/dev/null | awk '/^Block size:/ {print $3}')
    [[ $bytes =~ ^(1024|2048|4096)$ ]]
    if [[ $reserved == true ]]; then
        # 試験用コピーだけを縮小する。媒体の容量は変えず末尾の 4 KiB を分離する。
        [[ $bytes == 4096 ]]
        e2fsck -fp "$HV_DATA_VOLUME"
        # 縮小前の正しい ext4 も、専用領域と重なるため同じ署名では使えない。
        [[ $(od -An -tu4 -j 1028 -N 4 "$HV_DATA_VOLUME" | tr -d ' ') == 32768 ]]
        cp --sparse=always "$HV_DATA_VOLUME" "$work/overlap.img"
        blocks=32767
        if [[ $suite == data-directory-extent || $content == true ]]; then blocks=32766; fi
        resize2fs "$HV_DATA_VOLUME" "$blocks"
        truncate -s 128M "$HV_DATA_VOLUME"
        if [[ $suite == data-directory-extent || $content == true ]]; then
            dd if=/dev/urandom of="$HV_DATA_VOLUME" bs=4096 seek=32766 count=1 conv=notrunc status=none
        fi
        dd if=/dev/zero of="$HV_DATA_VOLUME" bs=4096 seek=32767 count=1 conv=notrunc status=none
        e2fsck -fn "$HV_DATA_VOLUME"
        range="$(metadata_range 1028 4 :),$(metadata_range 1048 4 :)"
        range+=",$(metadata_range 1080 2 :),$(metadata_range 1360 4 :)"
    elif [[ $suite == data-policy-moved ]]; then
        prepare_policy_files
    elif [[ $suite == data-policy-mask ]]; then
        # ext4 の i_atime 上位バイトは初期値 0x41、更新時は 0x6d と 0x70。
        debugfs -w -R 'set_inode_field /var/lib/packages atime 1104537600' "$HV_DATA_VOLUME"
        read -r table position < <(debugfs -R 'imap /var/lib/packages' "$HV_DATA_VOLUME" 2>/dev/null |
            awk '/located at block/ {sub(/,/, "", $4); print $4, $6}')
        [[ $table =~ ^[1-9][0-9]*$ && $position =~ ^0x[0-9a-f]+$ ]]
        start=$((table * bytes + position + 11))
        [[ $(od -An -tx1 -j "$start" -N 1 "$HV_DATA_VOLUME" | tr -d ' ') == 41 ]]
        digest=$(printf '\0' | sha256sum)
        range="$start:1:${digest%% *}:10"
        e2fsck -fn "$HV_DATA_VOLUME"
    else
        # 起動設定だけでルートディレクトリの先頭ブロックを保護する。
        root=$(debugfs -R 'bmap / 0' "$HV_DATA_VOLUME" 2>/dev/null)
        [[ $root =~ ^[1-9][0-9]*$ ]]
        range=$(metadata_range "$((root * bytes))" "$bytes" :)
    fi
    IFS=, read -ra ranges <<< "$range"
    {
        if [[ $content == true ]]; then
            printf 'data_directory = "3:20:create,bind,write,read:61:reserved"\n'
        elif [[ $suite == data-directory-extent ]]; then
            printf 'data_directory = "3:20:create,bind:61:reserved"\n'
        elif [[ $reserved == true ]]; then
            printf 'data_directory = "3:20:create,unlink:61:reserved"\n'
        elif [[ $suite == data-directory-unbound ]]; then
            printf 'data_directory = "3:20:create,unlink:61"\n'
        fi
        printf 'data_metadata = "%s"\n' "$range"
        cat "$HV_CONFIG"
    } > "$work/policy.toml"
    export HV_CONFIG="$work/policy.toml"
    build=("$make" image MOCHIOS_INITFS="$MOCHIOS_INITFS" CONFIG="$HV_CONFIG" OUTPUT_DIR="$work" IMAGE="$HV_DISK_IMAGE")
    case $suite in
        data-directory-loss) build+=(TEST_DATA_TRACE=1 TEST_DIRECTORY_LOSS=1) ;;
        data-directory-stop) build+=(TEST_DATA_TRACE=1 TEST_DIRECTORY_STOP=1) ;;
        data-policy-mask|data-directory-unbound|data-directory-update|data-directory-content|data-directory-readback|data-directory-disclosure|data-directory-extent) build+=(TEST_DATA_TRACE=1) ;;
    esac
fi
bash scripts/development-image.sh "system-disk-$profile" "${build[@]}"

if [[ $suite == data-file-stale ]]; then
    # 起動前に登録時と異なる inode にする。最初の System 要求もファイルの更新も拒否する。
    start=$((table * bytes + offset))
    debugfs -w -R "set_inode_field $sample atime 1000000000" "$HV_DATA_VOLUME"
    [[ $metadata != *"$(metadata_range "$start" "$inode_bytes")"* ]]
elif [[ $suite == data-policy-stale ]]; then
    debugfs -w -R 'mkdir /ipm-policy-test' "$HV_DATA_VOLUME"
    [[ $(metadata_range "$((root * bytes))" "$bytes" :) != "$range" ]]
fi
if [[ $suite == data-file-stale || $suite == data-policy-stale ]]; then
    reject_stale_policy "$suite"
    exit 0
fi

if [[ $suite == data-directory-reserved ]]; then
    # 署名済みの起動イメージを固定し、媒体だけを替えて隔離と無変更を確認する。
    boot_digest=$(sha256sum "$HV_DISK_IMAGE")
    HV_DATA_VOLUME="$work/overlap.img" reject_stale_policy overlap
    [[ $(sha256sum "$HV_DISK_IMAGE") == "$boot_digest" ]]
fi

if [[ $suite == data-directory-unbound ]]; then
    before=$(sha256sum "$HV_DATA_VOLUME")
    run_boot unbound --directory-unbound
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    finish_boot PASS
    echo 'Data directory: PASS (unbound parent rejected, Data unchanged)'
    exit 0
fi

if [[ $suite == data-policy-mask ]]; then
    boot_digest=$(sha256sum "$HV_DISK_IMAGE")
    cp --sparse=always "$HV_DATA_VOLUME" "$work/initial.img"
    dd if="$HV_DATA_VOLUME" bs=512 skip="$((start / 512))" count=1 status=none > "$work/initial.sector"
    run_boot allowed --mask-allow
    bash scripts/check-data-mask.sh "$HV_DATA_VOLUME" "$start" allowed "$work" "$HV_SERIAL_LOG"
    finish_boot PASS
    [[ $(sha256sum "$HV_DISK_IMAGE") == "$boot_digest" ]]
    mv "$work/initial.img" "$HV_DATA_VOLUME"
    run_boot denied --mask-deny
    bash scripts/check-data-mask.sh "$HV_DATA_VOLUME" "$start" denied "$work" "$HV_SERIAL_LOG"
    finish_boot PASS
    exit 0
fi

if [[ $suite == data-file-metadata ]]; then
    table=$other
    dd if="$HV_DATA_VOLUME" bs="$bytes" skip="$table" count=1 status=none > "$work/table.before"
    run_boot "$suite" --file-metadata
    dd if="$HV_DATA_VOLUME" bs="$bytes" skip="$table" count=1 status=none > "$work/table.after"
    # 同じ表の別セクターには先行する正当な更新がある。全差分を発行済みの範囲と照合する。
    cmp -l "$work/table.before" "$work/table.after" > "$work/differences" || [[ $? == 1 ]]
    awk -v base="$((table * bytes / 512))" -v start="$start" -v size=512 '
        function number(field) { sub(/^[a-z]+=/, "", field); return field + 0 }
        FILENAME == ARGV[1] {
            if (/System write lba=/) { first=number($4); count=number($5); measured=0 }
            if (/measured Data metadata bytes=/) measured=(number($5) == size)
            if (/Data write lba=/) {
                lba=number($4)
                for (i=0; i<number($5); ++i) issued[lba+i]=1
            }
            if (/IPM denied Data request before issue/ && !rejected) {
                if (!measured || first*512 > start || (first+count)*512 < start+size) bad=1
                rejected=1
                for (i=0; i<count; ++i) denied[first+i]=1
            }
            next
        }
        { if (!(base + int(($1-1)/512) in issued)) bad=1 }
        END {
            for (lba in denied) if (lba in issued) bad=1
            if (!rejected || bad) exit 1
        }
    ' "$HV_SERIAL_LOG" "$work/differences"
    debugfs -R "cat $sample" "$HV_DATA_VOLUME" 2>/dev/null | cmp - "$work/after"
    finish_boot PASS
    echo "Data metadata: PASS (denied sectors unchanged in inode table block $table)"
    exit 0
fi

if [[ $suite == data-file-moved || $suite == data-file-renamed ]]; then
    before=$(sha256sum "$HV_DATA_VOLUME")
    run_boot "$suite" --file-moved
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    finish_boot PASS
    echo "Data file $name sector $sector -> $observed: PASS (Data unchanged)"
    exit 0
fi

if [[ $suite == data-file-failure ]]; then
    printf '%s\n' '[inject-error]' 'event = "flush_to_disk"' 'errno = "5"' >"$work/flush-error.conf"
    run_boot "$suite" --file-flush-failure
    awk '
        /Data delivery withheld/ { if (++phase != 1) exit 1 }
        /rejected quarantine receipt before confirmation/ { if (phase != 1 && phase != 3) exit 1; phase++ }
        /rejected unreviewed quarantine confirmation/ { if (phase != 2 && phase != 4) exit 1; phase++ }
        /IPM quarantined Data volume/ { if (++phase != 6) exit 1 }
        END { if (phase != 6) exit 1 }
    ' "$HV_SERIAL_LOG"
    finish_boot PASS
    echo 'Data file sync failure: PASS (publication withheld, Data quarantined)'
    exit 0
fi

if [[ $suite == data-flush-failure ]]; then
    # 書き込み自体は成功させ、専用 VM からの明示的な同期だけを失敗させる。
    printf '%s\n' '[inject-error]' 'event = "flush_to_disk"' 'errno = "5"' >"$work/flush-error.conf"
    run_boot "$suite" --flush-failure
    finish_boot PASS
    echo 'Data flush failure: PASS (write acknowledged, flush rejected, Data quarantined)'
    exit 0
fi

if [[ ${2:-} == peer-failure ]]; then
    before=$(sha256sum "$HV_DATA_VOLUME")
    run_boot peer-failure --peer-failure
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    finish_boot PASS
    echo 'Data VM failure: PASS (Data unchanged)'

    # 最初の書き込みを失敗させ、完了を拒否した IPM が隔離を続行できることを確認する。
    printf '%s\n' '[inject-error]' 'event = "write_aio"' 'errno = "5"' >"$work/write-error.conf"
    run_boot write-failure --write-failure
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    finish_boot PASS
    echo 'Data I/O failure: PASS (Data unchanged)'
    exit 0
fi

if [[ ${2:-} == display-failure || ${2:-} == input-failure ]]; then
    run_boot display-failure --display-failure
    finish_boot PASS
    exit 0
fi

# 形式 1、内容版、親 3、ファイル 20、System 1、名前 a。余白を含む全ページを比較する。
check_directory_page() {
    local version
    case $1 in
        created) version='\x01' ;;
        deleted) version='\x02' ;;
        *) return 1 ;;
    esac
    printf '\x86\x01%b\x82\x03\x01\x82\x14\x01\x82\x01\x01\x61a' "$version" > "$work/expected-page"
    truncate -s 4096 "$work/expected-page"
    tail -c 4096 "$HV_DATA_VOLUME" | cmp - "$work/expected-page"
}

check_body() {
    if [[ $1 == content ]]; then
        python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256)).ljust(4096, bytes(1)))' > "$work/content"
        dd if="$HV_DATA_VOLUME" bs=4096 skip=32766 count=1 status=none | cmp - "$work/content"
    else
        dd if="$HV_DATA_VOLUME" bs=4096 skip=32766 count=1 status=none | cmp -n 4096 - /dev/zero
    fi
}

# 初回起動の前に専用領域を分岐し、同期失敗時の媒体を正常系に持ち込まない。
directory_flush_failure() {
    local trial=$1 page=$2 restart=$3 mode=$4
    cp --sparse=always "$HV_DATA_VOLUME" "$work/$trial.img"
    local HV_DATA_VOLUME="$work/$trial.img"

    # 名前、初期化、内容の同期を区別し、対象の同期だけを失敗させる。
    local fail_at=1 state
    case $mode in
        --file-directory-flush-failure) ;;
        --file-directory-unlink-failure|--file-directory-bind-failure) fail_at=2 ;;
        --file-directory-content-failure) fail_at=3 ;;
        *) return 1 ;;
    esac
    {
        for ((state=1; state<fail_at; state++)); do
            printf '[set-state]\nevent = "flush_to_disk"\nstate = "%d"\nnew_state = "%d"\n\n' "$state" "$((state+1))"
        done
        printf '[inject-error]\nevent = "flush_to_disk"\nerrno = "5"\nstate = "%d"\n' "$fail_at"
    } >"$work/flush-error.conf"
    run_boot "$trial" "$mode"
    check_directory_page "$page"
    case $mode in
        --file-directory-bind-failure) check_body empty ;;
        --file-directory-content-failure) check_body content ;;
    esac
    finish_boot PASS
    echo "Data directory: PASS ($trial quarantined before publication)"

    directory_restart "$restart"
}

# 3回目の同期後、最初の読み取りは確定前の照合、次は開示前の照合。
directory_read_failure() {
    local phase=$1 state
    cp --sparse=always "$HV_DATA_VOLUME" "$work/$phase.img"
    local HV_DATA_VOLUME="$work/$phase.img"
    {
        for state in 1 2 3; do
            printf '[set-state]\nevent = "flush_to_disk"\nstate = "%d"\nnew_state = "%d"\n\n' "$state" "$((state+1))"
        done
        state=4
        if [[ $phase == disclosure ]]; then
            printf '[set-state]\nevent = "read_aio"\nstate = "4"\nnew_state = "5"\n\n'
            state=5
        fi
        printf '[inject-error]\nevent = "read_aio"\nsector = "262128"\nerrno = "5"\nstate = "%d"\n' "$state"
    } >"$work/read-error.conf"
    run_boot "$phase-failure" "--file-directory-$phase-failure"
    check_directory_page created
    check_body content
    finish_boot PASS
    echo "Data directory: PASS ($phase failed, delivery withheld)"
}

directory_restart() {
    local before
    before=$(sha256sum "$HV_DATA_VOLUME")
    run_boot "$1" --file-directory-restart
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    finish_boot PASS
    echo "Data directory: PASS ($1 quarantined, Data unchanged)"
}

if [[ -n $response ]]; then
    run_boot "$response-mismatch" "--file-directory-$response-mismatch"
    check_directory_page created
    check_body content
    finish_boot PASS
    echo "Data directory: PASS ($response mismatch quarantined, medium intact)"
    exit 0
fi

if [[ $suite == data-directory-update ]]; then
    boot_digest=$(sha256sum "$HV_DISK_IMAGE")
    directory_flush_failure directory-failure created unconfirmed --file-directory-flush-failure
    directory_flush_failure unlink-failure deleted unconfirmed-unlink --file-directory-unlink-failure
elif [[ $content == true && $suite != data-directory-stop && $suite != data-directory-loss ]]; then
    directory_flush_failure bind-failure created unconfirmed-bind --file-directory-bind-failure
    directory_flush_failure content-failure created unconfirmed-content --file-directory-content-failure
    directory_read_failure readback
    directory_read_failure disclosure
fi

boot_options=()
if [[ $suite == data-file ]]; then boot_options+=(--file-flush); fi
if [[ $suite == data-flush ]]; then boot_options+=(--flush); fi
for boot in 1 2; do
    if [[ $suite == data-directory-reserved && $boot == 2 ]]; then
        # 全ゼロのままでは誤った消去を検出できない。試験用媒体の各セクターに異なる目印を置く。
        python3 -c 'import sys; sys.stdout.buffer.write(b"".join(bytes([i]) * 512 for i in range(1, 9)))' > "$work/marker"
        dd if="$work/marker" of="$HV_DATA_VOLUME" bs=4096 seek=32767 count=1 conv=notrunc status=none
        tail -c 4096 "$HV_DATA_VOLUME" | cmp - "$work/marker"
    fi
    run_boot "boot-$boot" "${boot_options[@]}"
    if [[ $suite == objects-desktop ]]; then
        awk '
            /IPM boot modules verified: 2\r?$/ { if (ready || verified++) bad=1 }
            /IPM ready; protected dispatch enabled/ { if (verified != 1 || ready++) bad=1 }
            /IPM query port 17 ready/ { bad=1 }
            END { if (bad || verified != 1 || ready != 1) exit 1 }
        ' "$HV_SERIAL_LOG"
        if [[ -n $evidence ]]; then
            digest=$(sha256sum < "$work/objects.eam")
            grep -Fxq "${digest%% *}  IPM.EAM" "$evidence/sha256"
        fi
    fi
    awk -v expected="$expected_slots" '
        /IPM accepted dedicated Data volume/ { accepted++ }
        /IPM confirmed Data operation 1[[:space:]]*$/ { if (accepted != 1) bad=1; reads++ }
        /IPM confirmed Data operation 2[[:space:]]*$/ { if (!reads) bad=1; writes++ }
        /IPM approved executable slot/ { if ($6 != ++approved) bad=1 }
        /IPM denied executable slot/ { bad=1 }
        END { if (bad || accepted != 1 || !reads || !writes || approved != expected) exit 1 }
    ' "$HV_SERIAL_LOG"
    e2fsck -fn "$HV_DATA_VOLUME"
    if [[ $suite == data-flush ]]; then
        if [[ $boot == 1 ]]; then
            awk '
                /IPM confirmed Data operation 2[[:space:]]*$/ { written=1 }
                /IPM approved executable slot 13 / { account=1 }
                /IPM confirmed Data operation 4[[:space:]]*$/ { if (!written || !account) bad=1; synced=1 }
                /IPM approved executable slot 15 / { if (!synced) bad=1 }
                END { if (bad || !synced) exit 1 }
            ' "$HV_SERIAL_LOG"
        fi
        debugfs -R "stat $settings" "$HV_DATA_VOLUME" 2>/dev/null | grep -Eq 'Mode: +0644 '
        debugfs -R "cat $settings" "$HV_DATA_VOLUME" 2>/dev/null |
            cmp -s - <(printf 'auto_login=false\nauto_login_user=\n')
        echo "Data settings boot $boot: PASS"
    fi
    if [[ $suite == data-file ]]; then
        [[ $(grep -Fc 'IPM published Data test file version 2 and verified readback' "$HV_SERIAL_LOG") == 1 ]]
        debugfs -R "cat $sample" "$HV_DATA_VOLUME" 2>/dev/null | cmp - "$work/after"
        grep -Fq '[mBoot] IPM verified Data metadata ranges=2' "$HV_SERIAL_LOG"
        grep -Fq "[mBoot] measured Data metadata bytes=$inode_bytes" "$HV_SERIAL_LOG"
        if grep -Fq '[mBoot] IPM denied Data request before issue' "$HV_SERIAL_LOG"; then exit 1; fi
        echo "Data file sector $sector: PASS"
        finish_boot PASS

        # 同じ起動構成のまま再起動する。旧版と異なる媒体には書き込まない。
        before=$(sha256sum "$HV_DATA_VOLUME")
        run_boot restart --file-restart
        [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
        finish_boot PASS
        echo 'Data file restart: PASS (unexpected contents quarantined, Data unchanged)'
        exit 0
    fi
    if [[ $suite == data-directory-reserved ]]; then
        if [[ $boot == 1 ]]; then
            tail -c 4096 "$HV_DATA_VOLUME" | cmp -n 4096 - /dev/zero
        else
            tail -c 4096 "$HV_DATA_VOLUME" | cmp - "$work/marker"
            echo 'Data directory: PASS (all eight reserved sectors unchanged after ext4 writes)'
        fi
    fi
    if [[ $reserved == true || $suite == data-policy || $suite == data-policy-moved ]]; then
        awk -v expected="${#ranges[@]}" '
            /IPM verified Data metadata/ {
                sub(/\r$/, "")
                if ($NF != "ranges=" expected) bad=1
                verified++
            }
            /IPM confirmed Data operation/ { if (verified != 1) bad=1 }
            /IPM denied Data request|IPM published Data test file/ { bad=1 }
            END { if (bad || verified != 1) exit 1 }
        ' "$HV_SERIAL_LOG"
        check_policy_ranges
    fi
    if [[ $suite == data-directory-extent || $content == true ]]; then
        awk -v content="$content" -v suite="$suite" '
            { sub(/\r$/, "") }
            /Data directory submitted$/ { if (requests != cleared) bad=1; requests++ }
            /Data directory exchange cleared$/ { if (++cleared != requests) bad=1 }
            /Data write lba=262136 sectors=8$/ { if (requests != 2 || ++names != 1) bad=1 }
            /Data write lba=262128 sectors=8$/ { if (requests != 5 || ++writes != 1) bad=1 }
            /Data write lba=262128 sectors=1$/ { if (requests != 8 || ++updates != 1) bad=1 }
            /Data directory content reply lost$/ { if (requests != 13 || ++lost != 1) bad=1 }
            END { if (bad || requests != cleared || requests != (content == "true" ? 18 : 6) || names != 1 || writes != 1 ||
                      updates != (content == "true" ? 1 : 0) || lost + 0 != (suite == "data-directory-loss")) exit 1 }
        ' "$HV_SERIAL_LOG"
        check_directory_page created
        if [[ $content == true ]]; then check_body content; else check_body empty; fi
        [[ $(access_time) != "$previous" ]]
        finish_boot PASS
        if [[ $suite == data-directory-loss ]]; then
            echo 'Data directory: PASS (content response lost, replay returned receipt only)'
        elif [[ $suite == data-directory-stop ]]; then
            echo 'Data directory: PASS (stop after verification, no content on first reply or replay)'
        elif [[ $content == true ]]; then
            echo 'Data content: PASS (single write, separate read authority, verified read, replay and reuse checks)'
        else
            echo 'Data extent: PASS (range rejection, initialization and replay)'
        fi

        # 同期まで成功しても、次の起動では最新版の証明がない。名前と本体を上書きさせない。
        boot_digest=$(sha256sum "$HV_DISK_IMAGE")
        if [[ $content == true ]]; then
            directory_restart committed-content
        else
            directory_restart committed-extent
        fi
        [[ $(sha256sum "$HV_DISK_IMAGE") == "$boot_digest" ]]
        exit 0
    fi
    if [[ $suite == data-directory-update ]]; then
        # 再送や拒否を含む 5 件の申請で、専用領域へ書き込むのは作成と削除だけ。
        awk '
            { sub(/\r$/, "") }
            /Data directory epoch requested$/ { if (++epochs != 1 || requests) bad=1 }
            /Data directory submitted$/ { if (epochs != 1 || requests != cleared) bad=1; requests++ }
            /Data directory exchange cleared$/ { if (++cleared != requests) bad=1 }
            /Data write lba=262136 sectors=8$/ {
                if (requests != (writes ? 4 : 2)) bad=1
                writes++
            }
            END { if (bad || epochs != 1 || requests != cleared || requests != 5 || writes != 2) exit 1 }
        ' "$HV_SERIAL_LOG"
        check_directory_page deleted
        [[ $(access_time) != "$previous" ]]
        finish_boot PASS
        echo 'Data directory: PASS (filesystem create, replay, unlink and reuse rejection)'

        # 使用済みの版を未使用として受け付けない。末尾の一バイトだけが異なる場合も同様。
        directory_restart deleted
        printf '\x01' | dd of="$HV_DATA_VOLUME" bs=1 seek=$((128 * 1024 * 1024 - 1)) conv=notrunc status=none
        dd if=/dev/zero of="$HV_DATA_VOLUME" bs=1 seek=$((32767 * 4096)) count=4095 conv=notrunc status=none
        directory_restart partial
        [[ $(sha256sum "$HV_DISK_IMAGE") == "$boot_digest" ]]
        exit 0
    fi
    current=$(access_time)
    [[ $current != "$previous" ]]
    echo "Data boot $boot: /var/lib/packages atime $previous -> $current"
    finish_boot PASS
    if [[ $suite == data-policy-moved ]]; then
        swap_policy_blocks
        check_policy_ranges "$inode_start" "$inode_end"
        reject_stale_policy relocated

        swap_policy_blocks
        check_policy_ranges
        change_policy_contents
        reject_stale_policy changed

        # 先頭の文字を元の 0 に戻し、比較用ファイルの領域だけを正規の手順で解放する。
        debugfs -w -R "zap_block -f $sample -o 0 -l 1 -p 48 0" "$HV_DATA_VOLUME"
        check_policy_ranges
        debugfs -w -R "punch $peer 0 0" "$HV_DATA_VOLUME"
        check_policy_ranges released
        reject_stale_policy released
        exit 0
    fi
    previous=$current
    if [[ $boot == 1 && ( $suite == data || $suite == data-directory-reserved || $suite == display ||
            $suite == input || $suite == desktop || $suite == input-desktop || $suite == objects-desktop ) ]]; then
        # 同期前に VM が停止したときは、未検査の ext4 を読み取り専用で再起動する。
        state=$(od -An -tu2 -j 1082 -N 2 "$HV_DATA_VOLUME")
        echo "Data ext4 state: $state"
        if ((state == 0)); then
            before=$(sha256sum "$HV_DATA_VOLUME")
            run_boot unclean
            required_ranges=0
            if [[ $suite == data-directory-reserved ]]; then required_ranges=1; fi
            awk -v expected="$expected_slots" -v required="$required_ranges" '
                /IPM verified Data metadata ranges=4[[:space:]]*$/ { verified++ }
                /IPM confirmed Data operation 1[[:space:]]*$/ { reads++ }
                /IPM confirmed Data operation [24]|IPM denied/ { bad=1 }
                /IPM approved executable slot/ { if ($6 != ++approved) bad=1 }
                END { if (bad || verified + 0 != required || !reads || approved != expected) exit 1 }
            ' "$HV_SERIAL_LOG"
            [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
            finish_boot PASS
            echo 'Data unclean reboot: PASS (Data unchanged)'
            # 終了値 1 は修復済み。再起動要求や未修復を含む終了値は失敗とする。
            e2fsck -fp "$HV_DATA_VOLUME" || [[ $? == 1 ]]
            e2fsck -fn "$HV_DATA_VOLUME"
            [[ $(access_time) == "$previous" ]]
            if [[ $suite == data-directory-reserved ]]; then
                check_policy_ranges
                tail -c 4096 "$HV_DATA_VOLUME" | cmp -n 4096 - /dev/zero
            fi
        fi
    fi
done
