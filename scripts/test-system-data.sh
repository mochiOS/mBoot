#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

make=$1
: "${MBOOT_SYSTEM_DISK:?System disk image required}"
: "${MBOOT_SYSTEM_LBA:?first System sector required}"
: "${MBOOT_SYSTEM_SECTORS:?System sector count required}"
: "${MBOOT_SERVICE_DIR:?directory of System service binaries required}"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

# 開発用 GPT の第3区画を一度だけ複製し、原本は読み取り専用で使う。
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

previous=$(access_time)
profile=${2:-data}
expected_slots=11
unset HV_ACCOUNT_SLOT
case $profile in
    data) memory=3072 ;;
    input|input-failure|input-profile-reject|peer-failure|window-timeout|window-stall) memory=5120; expected_slots=12; profile=input ;;
    display|display-failure|profile-reject) memory=4096; expected_slots=12; profile=display ;;
    login|desktop|input-desktop)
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
        else
            expected_slots=17
        fi
        if [[ $profile == input-desktop ]]; then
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
build=("$make" image CONFIG="$HV_CONFIG" OUTPUT_DIR="$work" IMAGE="$HV_DISK_IMAGE")
"${build[@]}" MOCHIOS_SYSTEM_ELF=
bin="$MOCHIOS_SYSTEM_DIR/target/x86_64-unknown-none/release"
export MOCHIOS_SYSTEM_ELF="$bin/mochios-system" MBOOT_DATA_ADAPTER="$bin/block-adapter"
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
    export MBOOT_EXEC_IMAGES+=":$MBOOT_SERVICE_DIR/workspace.service:$MBOOT_SERVICE_DIR/../applications/Binder.app/entry.elf"
fi
if [[ ${2:-} == profile-reject || ${2:-} == input-profile-reject ]]; then
    bash scripts/development-image.sh "system-disk-$2" "${build[@]}"
    before=$(sha256sum "$HV_DATA_VOLUME")
    bash scripts/test-image.sh --reject-profile "$profile"
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    echo 'signed unregistered profile: PASS (Data unchanged)'
    exit 0
fi
if [[ ${2:-} == window-stall ]]; then
    bash scripts/development-image.sh system-disk-input "${build[@]}" TEST_WINDOW_STALL=1
    bash scripts/test-image.sh --window-stall
    exit 0
fi
if [[ ${2:-} == window-timeout ]]; then
    MBOOT_DEVELOPMENT_WINDOW_MS=30000 bash scripts/development-image.sh system-disk-input "${build[@]}"
    bash scripts/test-image.sh --window-timeout
    exit 0
fi
bash scripts/development-image.sh "system-disk-$profile" "${build[@]}"

if [[ ${2:-} == peer-failure ]]; then
    before=$(sha256sum "$HV_DATA_VOLUME")
    bash scripts/test-image.sh --peer-failure
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    echo 'Data VM failure: PASS (Data unchanged)'

    # 最初の書き込みを失敗させ、完了を拒否した IPM が隔離を続行できることを確認する。
    printf '%s\n' '[inject-error]' 'event = "write_aio"' 'errno = "5"' >"$work/write-error.conf"
    bash scripts/test-image.sh --write-failure
    [[ $(sha256sum "$HV_DATA_VOLUME") == "$before" ]]
    echo 'Data I/O failure: PASS (Data unchanged)'
    exit 0
fi

if [[ ${2:-} == display-failure || ${2:-} == input-failure ]]; then
    bash scripts/test-image.sh --display-failure
    exit 0
fi

for boot in 1 2; do
    export HV_SERIAL_LOG="$work/boot-$boot.log"
    bash scripts/test-image.sh
    awk -v expected="$expected_slots" '
        /IPM accepted dedicated Data volume/ { accepted++ }
        /IPM confirmed Data operation 1[[:space:]]*$/ { if (accepted != 1) bad=1; reads++ }
        /IPM confirmed Data operation 2[[:space:]]*$/ { if (!reads) bad=1; writes++ }
        /IPM approved executable slot/ { if ($6 != ++approved) bad=1 }
        /IPM denied executable slot/ { bad=1 }
        END { if (bad || accepted != 1 || !reads || !writes || approved != expected) exit 1 }
    ' "$HV_SERIAL_LOG"
    e2fsck -fn "$HV_DATA_VOLUME"
    current=$(access_time)
    [[ $current != "$previous" ]]
    echo "Data boot $boot: /var/lib/packages atime $previous -> $current"
    previous=$current
done
