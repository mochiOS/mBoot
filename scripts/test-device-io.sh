#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
MNU_DIR=${MNU_DIR:-"$ROOT/../core"}
QEMU=${QEMU:-qemu-system-x86_64}
ACCEL=${HV_ACCEL:-auto}
if [[ $ACCEL == auto ]]; then
    if [[ -r /dev/kvm && -w /dev/kvm ]] && grep -qw svm /proc/cpuinfo; then
        ACCEL=kvm
    else
        ACCEL=tcg
    fi
fi
if [[ $ACCEL == kvm ]]; then
    CPU=${HV_CPU:-host}
else
    CPU=${HV_CPU:-EPYC}
fi
TIMEOUT_SECONDS=${HV_TIMEOUT_SECONDS:-60}
TRACE_EVENTS=${HV_TRACE_EVENTS:-}
CONFIG="$ROOT/config/qemu-device-io.toml"
MEMORY_MIB=512
DRIVER_ARGS=()
ISOLATED=0
PAIR=0
EXTRA_DEVICES=()
REQUESTER=0x18
DEVICE=virtio-blk-pci,drive=test,addr=0x3,disable-legacy=on,iommu_platform=on
case ${1:-} in
    '') ;;
    protected|protected-reject|system|nvme-pages-reject|nvme|nvme-code|nvme-code-alt|nvme-code-alt-linux|nvme-code-alt-linux-pair|nvme-code-alt-linux-pair-images|nvme-code-alt-linux-reject|nvme-code-alt-list|nvme-code-alt-list-reject|nvme-code-alt-reject|nvme-code-reject|nvme-code-batch|nvme-code-batch-reject|nvme-pair|nvme-pair-release|nvme-pair-timeout|nvme-pair-timeout-reverse|nvme-pair-failure|nvme-reads|nvme-mismatch|nvme-timeout|nvme-release|nvme-pending|nvme-stop|nvme-route|nvme-quarantine-stall|nvme-failure)
        CONFIG="$ROOT/config/qemu-protected-block.toml"
        MEMORY_MIB=1536
        if [[ $1 == system ]]; then
            CONFIG="$ROOT/config/qemu-system-storage.toml"
            MEMORY_MIB=2048
        elif [[ $1 == nvme || $1 == nvme-* ]]; then
            CONFIG="${HV_NVME_CONFIG:-$ROOT/config/qemu-isolated-nvme.toml}"
            MEMORY_MIB=2048
            ISOLATED=1
            if [[ $1 == nvme-pair || $1 == nvme-pair-* || $1 == nvme-code-alt-linux-pair* ]]; then
                PAIR=1
                CONFIG="${HV_NVME_CONFIG:-$ROOT/config/qemu-isolated-pair.toml}"
                if [[ $1 == nvme-code-alt-linux-pair-images ]]; then
                    CONFIG="$ROOT/config/qemu-isolated-pair-images.toml"
                fi
                MEMORY_MIB=3072
            fi
            requester=$("$ROOT/scripts/config-value.pl" "$CONFIG" isolated_requester)
            printf -v REQUESTER '0x%x' "$requester"
            printf -v retired '%04x' "$requester"
            printf -v slot '0x%x' "$((requester >> 3))"
            if [[ $1 == nvme-mismatch ]]; then
                # Keep the manifest intact and move only the QEMU endpoint.
                slot=$((requester == 0x18 ? 5 : 3))
            fi
            DEVICE=nvme,drive=test,addr=$slot,serial=mochiOS-test,msix_qsize=2,max_ioqpairs=1
        fi
        DRIVER_ARGS=(
            "MDRIVER_KERNEL=${MDRIVER_KERNEL:-$ROOT/mdriver/output/artifacts/vmlinux}"
            "MDRIVER_INITRAMFS=${MDRIVER_INITRAMFS:-$ROOT/mdriver/output/artifacts/initramfs.cpio}"
        )
        ;;
    *) echo 'usage: test-device-io.sh [protected|protected-reject|system|nvme-pages-reject|nvme|nvme-code|nvme-code-alt|nvme-code-alt-linux|nvme-code-alt-linux-pair|nvme-code-alt-linux-pair-images|nvme-code-alt-linux-reject|nvme-code-alt-list|nvme-code-alt-list-reject|nvme-code-alt-reject|nvme-code-reject|nvme-code-batch|nvme-code-batch-reject|nvme-pair|nvme-pair-release|nvme-pair-timeout|nvme-pair-timeout-reverse|nvme-pair-failure|nvme-reads|nvme-mismatch|nvme-timeout|nvme-release|nvme-pending|nvme-stop|nvme-route|nvme-quarantine-stall|nvme-failure]' >&2; exit 2 ;;
esac
source "$ROOT/scripts/test-firmware.sh"

for command in "$QEMU" awk dd grep make mktemp printf sha256sum truncate; do
    command -v "$command" >/dev/null 2>&1 || {
        echo "test-device-io: missing command: $command" >&2
        exit 1
    }
done

WORK=$(mktemp -d)
QEMU_PID=
cleanup() {
    if [[ -n $QEMU_PID ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    rm -rf -- "$WORK"
}
trap cleanup EXIT
if [[ ${1:-} == nvme-code-alt-linux-pair-images ]]; then
    export MDRIVER_KERNEL=${MDRIVER_KERNEL:-$ROOT/mdriver/output/artifacts/vmlinux}
    export MDRIVER_INITRAMFS=${MDRIVER_INITRAMFS:-$ROOT/mdriver/output/artifacts/initramfs.cpio}
    export MBOOT_MDRIVER_KERNEL_ALT=$MDRIVER_KERNEL
    export MBOOT_MDRIVER_INITRAMFS_ALT="$WORK/driver-alt.cpio.gz"
    gzip -dc "$MDRIVER_INITRAMFS" | gzip -n -1 > "$MBOOT_MDRIVER_INITRAMFS_ALT"
    export UEFI_NET_DIR=
fi

BOOT_IMAGE="$WORK/mochiOS.img"
TEST_DISK="$WORK/virtio-test.img"
SERIAL="$WORK/serial.log"
TRACE="$WORK/qemu.trace"
target=image
confirmation='[mBoot] IPM confirmed device quarantine'
if [[ ${1:-} == nvme-release ]]; then
    DRIVER_ARGS+=("TEST_QUARANTINE_EPOCH=1")
fi
if [[ ${1:-} == nvme-stop ]]; then
    DRIVER_ARGS+=("TEST_NVME_STOP=1")
elif [[ ${1:-} == nvme-route ]]; then
    DRIVER_ARGS+=("TEST_NVME_STOP=route")
fi
if [[ ${1:-} == nvme-pending ]]; then
    DRIVER_ARGS+=("TEST_NVME_PENDING=1")
fi
if [[ ${1:-} == nvme-quarantine-stall ]]; then
    DRIVER_ARGS+=("TEST_NVME_STALL=1")
    confirmation='[mBoot] stopped at IPM quarantine unconfirmed'
fi
if [[ ${1:-} == system ]]; then
    target=development-image
    DRIVER_ARGS+=("DEVELOPMENT_CASE=protected-block")
elif [[ ${1:-} == protected* ]]; then
    target=development-image
    DRIVER_ARGS+=("DEVELOPMENT_CASE=${1/protected/protected-block}")
elif [[ ${1:-} == nvme-code* ]]; then
    target=development-image
    DRIVER_ARGS+=("DEVELOPMENT_CASE=$1")
fi
if [[ -n ${2:-} ]]; then
    cp --sparse=always "$2" "$BOOT_IMAGE"
    # 持ち込まれたイメージには再署名しない。
    openssl x509 -inform DER -in "$(dirname "$2")/mochiOS.cer" -out "$WORK/db.pem"
else
    create_test_identity
    MBOOT_UEFI_SIGNING_DIR="$WORK" MBOOT_SIGN_KEY="$WORK/db.key" \
    MBOOT_SIGN_CERT="$WORK/db.pem" MBOOT_REQUIRE_SECURE_BOOT=1 \
    make -C "$ROOT" "$target" CONFIG="$CONFIG" MNU_DIR="$MNU_DIR" \
        OUTPUT_DIR="$WORK/build" IMAGE="$BOOT_IMAGE" "${DRIVER_ARGS[@]}"
fi

# 識別子と連番を別々の媒体に書き、先頭セクターとの取り違えも検査する。
write_pair_disk() {
    local disk=$1 tag=$2 command=$3
    awk -v tag="$tag" 'BEGIN { for (i = 0; i < 256; i++) printf "%4092s%s%03d", "", tag, i }' >"$disk"
    printf 'mochiOS isolated NVMe test\nR%s%s\n' "$command" "$tag" | dd of="$disk" bs=1 conv=notrunc status=none
}

truncate -s 1M "$TEST_DISK"
backend=$TEST_DISK
signature='mochiOS virtio-blk DMA test'
if ((ISOLATED)); then
    signature='mochiOS isolated NVMe test'
    expected='driver ready'
    if [[ $1 == nvme-code-alt-linux-reject ]]; then
        expected='driver crashed'
    fi
    if [[ $1 == nvme-pair-timeout* ]]; then
        expected='lease expired'
    elif [[ $1 == nvme-pair-release ]]; then
        expected='driver released'
    elif [[ $1 == nvme-reads || $PAIR == 1 ]]; then
        # Number the last three bytes of every 4 KiB block, including block zero.
        awk 'BEGIN { for (i = 0; i < 256; i++) printf "%4093s%03d", "", i }' >"$TEST_DISK"
        signature+=$'\nR'
    elif [[ $1 == nvme-release ]]; then
        signature+=$'\nL'
        expected='driver released'
    elif [[ $1 == nvme-timeout ]]; then
        # A mismatched sector suppresses the Linux readiness acknowledgement.
        signature='unexpected sector'
        expected='lease expired'
    elif [[ $1 == nvme-failure ]]; then
        # Exercise the normal Linux init error path on the disposable disk.
        cat >"$WORK/read-error.conf" <<'EOF'
[inject-error]
event = "read_aio"
errno = "5"
sector = "0"
EOF
        backend="blkdebug:$WORK/read-error.conf:$TEST_DISK"
        expected='driver crashed'
    fi
fi
if [[ ${1:-} == nvme-pair-release || ${1:-} == nvme-pair-timeout-reverse ]]; then
    write_pair_disk "$TEST_DISK" A L
elif [[ $ISOLATED == 1 && $1 == nvme-pair-timeout ]]; then
    write_pair_disk "$TEST_DISK" A W
else
    printf '%s\n' "$signature" | dd of="$TEST_DISK" bs=1 conv=notrunc status=none
fi
disk_before=$(sha256sum "$TEST_DISK")
if ((PAIR)); then
    SECOND_DISK="$WORK/second.img"
    if [[ $1 == nvme-pair-release || $1 == nvme-pair-timeout ]]; then
        write_pair_disk "$SECOND_DISK" B L
    elif [[ $1 == nvme-pair-timeout-reverse ]]; then
        write_pair_disk "$SECOND_DISK" B W
    else
        cp "$TEST_DISK" "$SECOND_DISK"
    fi
    second_before=$(sha256sum "$SECOND_DISK")
    second_backend=$SECOND_DISK
    if [[ $1 == nvme-pair-failure ]]; then
        # Keep the first owner active until the second fails halfway through I/O.
        printf 'unexpected sector\n' | dd of="$TEST_DISK" bs=1 conv=notrunc status=none
        disk_before=$(sha256sum "$TEST_DISK")
        expected='driver crashed'
        cat >"$WORK/second-error.conf" <<'EOF'
[inject-error]
event = "read_aio"
errno = "5"
sector = "1024"
EOF
        second_backend="blkdebug:$WORK/second-error.conf:$SECOND_DISK"
    fi
    EXTRA_DEVICES=(
        -drive "if=none,id=second,format=raw,file=$second_backend"
        -device nvme,drive=second,addr=0x5,serial=mochiOS-second,msix_qsize=2,max_ioqpairs=1
    )
fi
enroll_test_identity

MACHINE=q35,smm=on
IOMMU=amd-iommu
if [[ ${#DRIVER_ARGS[@]} -gt 0 ]]; then
    IOMMU+=,intremap=on
    if [[ $ACCEL == kvm ]]; then
        MACHINE+=,kernel-irqchip=split
    fi
fi
if "$QEMU" -device amd-iommu,help 2>&1 | grep -q 'dma-remap='; then
    IOMMU+=,dma-remap=on
fi

QEMU_TRACE_ARGS=()
if [[ ${#DRIVER_ARGS[@]} -gt 0 ]]; then
    QEMU_TRACE_ARGS=(-trace "enable=amdvi_ir*,file=$TRACE")
fi
if ((ISOLATED)); then
    QEMU_TRACE_ARGS+=(-trace enable=pci_nvme_err_aio -trace enable=pci_nvme_read -trace "enable=pci_nvme_io_cmd,file=$TRACE")
fi
if [[ -n $TRACE_EVENTS ]]; then
    QEMU_TRACE_ARGS+=(-trace "enable=$TRACE_EVENTS,file=$TRACE")
fi

printf 'test-device-io: accel=%s cpu=%s iommu=%s\n' "$ACCEL" "$CPU" "$IOMMU"
"$QEMU" \
    -accel "$ACCEL" \
    -cpu "$CPU" \
    -machine "$MACHINE" \
    -global driver=cfi.pflash01,property=secure,value=on \
    -boot menu=off,strict=on \
    -smp 1 \
    -m "$MEMORY_MIB" \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,file=$WORK/OVMF_VARS.fd" \
    -drive "if=none,id=boot,format=raw,file=$BOOT_IMAGE" \
    -device virtio-blk-pci,drive=boot,addr=0x2,bootindex=1 \
    -drive "if=none,id=test,format=raw,file=$backend" \
    -device "$DEVICE" \
    "${EXTRA_DEVICES[@]}" \
    -device "$IOMMU" \
    -display none \
    -monitor none \
    -serial "file:$SERIAL" \
    -net none \
    -no-reboot \
    -no-shutdown \
    "${QEMU_TRACE_ARGS[@]}" &
QEMU_PID=$!

verified=0
for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
    if [[ ${1:-} == protected-reject ]]; then
        if grep -Fq 'stopped at mediated Linux code admission' "$SERIAL" 2>/dev/null; then
            verified=1
            break
        fi
    elif ((ISOLATED)); then
        if [[ $1 == nvme-pages-reject ]]; then
            if grep -Fq '[mBoot] stopped at init admission' "$SERIAL" 2>/dev/null; then
                verified=1
                break
            fi
        elif [[ $1 == nvme-stop || $1 == nvme-route ]]; then
            if grep -Fq '[mBoot] stopped at PCI DMA revocation incomplete' "$SERIAL" 2>/dev/null; then
                verified=1
                break
            fi
        elif [[ $1 == nvme-mismatch ]]; then
            if grep -Fq '[mBoot] stopped at Unsupported isolated PCI endpoint' "$SERIAL" 2>/dev/null; then
                verified=1
                break
            fi
        elif grep -Fq "[mBoot] isolated NVMe $expected; DMA revoked" "$SERIAL" 2>/dev/null \
            && grep -Fq "$confirmation" "$SERIAL" \
            && grep -Fq '[Domain 1] [BOOT] Kernel initialization complete' "$SERIAL"; then
            grep -Fq '[mBoot] IPM reserved isolated NVMe for Driver 5' "$SERIAL" || break
            grep -Fq '[mBoot] DMA remapping: AmdVi' "$SERIAL" || break
            verified=1
            break
        fi
    elif grep -Fq 'PCI requester 0018 returned to IOMMU deny-all by Hardware Domain 2' "$SERIAL" 2>/dev/null \
        && grep -Fq 'Hardware Domain 2 ready' "$SERIAL" 2>/dev/null; then
        if [[ ${#DRIVER_ARGS[@]} -gt 0 ]]; then
            if ! grep -Fq '[mBoot] mDriver protected block device ready' "$SERIAL"; then
                sleep 0.1
                continue
            fi
            grep -Fq '[mBoot] virtualization: AmdSvm' "$SERIAL" || break
            grep -Fq '[mBoot] DMA remapping: AmdVi' "$SERIAL" || break
            grep -Eq 'AMD PCI requester groups: [1-9][0-9]*' "$SERIAL" || break
            grep -Fq '[mBoot] PCI requester 0018 retired until reboot' "$SERIAL" || break
            grep -Fq '[mBoot] IPM accepted mediated PCI inventory' "$SERIAL" || break
            grep -Fq '[mBoot] IPM ready; protected dispatch enabled' "$SERIAL" || break
            grep -Fq '[mBoot] starting mDriver Linux' "$SERIAL" || break
            if [[ $CONFIG == */qemu-system-storage.toml ]]; then
                grep -Fq '[mBoot] PCI bus masters disabled before protected dispatch' "$SERIAL" || break
                if ! grep -Fq '[Domain 1] [BOOT] Kernel initialization complete. Entering idle loop...' "$SERIAL"; then
                    sleep 0.1
                    continue
                fi
            fi
        fi
        verified=1
        break
    fi
    kill -0 "$QEMU_PID" 2>/dev/null || break
    sleep 0.1
done

if kill -0 "$QEMU_PID" 2>/dev/null; then
    kill "$QEMU_PID" 2>/dev/null || true
fi
wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=
grep -Fq '[mBoot] UEFI SecureBoot=1 SetupMode=0' "$SERIAL" || {
    tail -20 "$SERIAL" >&2
    echo 'test-device-io: missing Secure Boot confirmation' >&2
    exit 1
}
[[ $(sha256sum "$TEST_DISK") == "$disk_before" ]] || verified=0
if [[ ${1:-} == protected-reject ]]; then
    [[ $verified == 1 ]]
    grep -F 'IPM denied code change;' "$SERIAL"
    if grep -Eq 'IPM approved code page|Hardware Domain 2 ready|mDriver protected block device ready' "$SERIAL" ||
        grep -q 'amdvi_ir_remap_msi ' "$TRACE"; then exit 1; fi
    echo 'test-device-io: PASS'
    exit 0
fi
if [[ ${1:-} == protected || ${1:-} == system ]]; then
    awk '
        /IPM approved code page .* for Driver 5 count=/ { if (++step != 1) bad = 1 }
        /PCI requester 0018 returned to IOMMU deny-all/ { if (++step != 2) bad = 1 }
        /Linux executable pages frozen count=.* Driver 5/ { if (++step != 3) bad = 1 }
        /IPM approved Linux executable pages count=.* Driver 5/ { if (++step != 4) bad = 1 }
        /mDriver protected block device ready/ { if (++step != 5) bad = 1 }
        END { exit (bad || step != 5) }
    ' "$SERIAL" || verified=0
fi
expected_page=
expected_count=
if [[ ${1:-} == nvme-code-alt* ]]; then
    kernel=${MDRIVER_KERNEL:-$ROOT/mdriver/output/artifacts/vmlinux}
    read -r virtual physical < <(objdump -h "$kernel" | awk '$2 == ".text" {print $4,$5}')
    entry=$(nm --defined-only "$kernel" | awk '$2 == "T" && $3 == "mboot_hypercall" {print $1}')
    [[ $entry =~ ^[0-9a-f]+$ ]] || exit 1
    printf -v expected_page '0x%x' "$(((16#$entry - 16#$virtual + 16#$physical) & ~4095))"
fi

if [[ ${1:-} == nvme-code-alt-linux* ]]; then
    # 実際に起動した EFI の一覧で、呼び出し方式の切替と先頭ページを別々に確認する。
    sector=$(LC_ALL=C sgdisk -i 1 "$BOOT_IMAGE" | awk '/^First sector:/ {print $3}')
    [[ $sector =~ ^[1-9][0-9]*$ ]] || exit 1
    mcopy -i "$BOOT_IMAGE@@$((sector * 512))" ::/EFI/BOOT/BOOTX64.EFI "$WORK/mboot.efi"
    nm --defined-only "$kernel" > "$WORK/symbols"
    objdump -h "$kernel" > "$WORK/sections"
    read -r expected_page expected_count < <(python3 "$ROOT/scripts/check-linux-code-list.py" \
        "$WORK" "$kernel" "$expected_page" "$1" "${MBOOT_TEST_REJECT_MEMBER-}")
fi

if [[ ${1:-} == nvme-code-alt-linux-pair ]]; then
    # 二つの VM の署名済み一覧をそれぞれ提示し、IPM が別番号で承認する。
    if ! awk '
        /Linux executable list verified: 1 pages for Driver 5/ { verified5++ }
        /Linux executable list verified: 1 pages for Driver 6/ { verified6++ }
        /IPM approved code page .* for Driver 5 count=247/ { code5++ }
        /IPM approved code page .* for Driver 6 count=247/ { code6++ }
        /code mappings verified before claim count=247/ { mappings++ }
        /Linux executable pages frozen count=1 Driver [56]/ {
            driver = $NF
            sub(/\r$/, "", driver)
            if (pending || frozen[driver]++) bad = 1
            pending = driver
        }
        /IPM approved Linux executable pages count=1 Driver [56]/ {
            driver = $NF
            sub(/\r$/, "", driver)
            if (pending != driver || approved[driver]++) bad = 1
            pending = 0
        }
        END { exit (bad || pending || verified5 != 1 || verified6 != 1 ||
                    code5 != 1 || code6 != 1 || mappings != 2 ||
                    frozen[5] != 1 || frozen[6] != 1 || approved[5] != 1 || approved[6] != 1) }
    ' "$SERIAL"; then
        tail -n 45 "$SERIAL" >&2
        exit 1
    fi
fi

if [[ ${1:-} == nvme-code-alt-linux ]]; then
    # 機器の正常終了だけでは実行候補の承認を証明できない。順序も確認する。
    if ! awk '
        /Linux executable list verified: 1 pages/ { if (++order != 1) bad = 1 }
        /Linux executable pages frozen count=1/ { if (++order != 2) bad = 1 }
        /IPM approved Linux executable pages count=1/ { if (++order != 3) bad = 1 }
        /isolated NVMe driver ready; DMA revoked/ { if (++order != 4) bad = 1 }
        END { exit (bad || order != 4) }
    ' "$SERIAL"; then
        tail -n 40 "$SERIAL" >&2
        exit 1
    fi
fi

if [[ ${1:-} == nvme-code-alt-linux-reject ]]; then
    # アドレス上限が未確定なら、機器を取得する前に停止する必要がある。
    if [[ $verified -ne 1 ]] || grep -Eq 'pci_nvme_read |amdvi_ir_remap_msi ' "$TRACE" ||
        ! awk -v page="$expected_page" -v count="$expected_count" '
            function step(n) { if (++order != n) bad = 1 }
            /IPM denied code change/ {
                if ($0 !~ ("; " count " original pages intact, first=" page "[[:space:]]*$")) bad = 1
                step(1)
            }
            /Driver 5 reported panic/ { step(2) }
            /isolated NVMe driver crashed; DMA revoked/ { step(3) }
            /IPM confirmed device quarantine/ { step(4) }
            /IPM approved code page|code mappings verified before claim|DMA code exclusions|active for Driver/ { bad = 1 }
            END { exit (bad || order != 4) }
        ' "$SERIAL"; then
        tail -n 32 "$SERIAL" >&2
        exit 1
    fi
    grep -E 'virtualization:|IPM denied code|reported panic|DMA revoked|confirmed device quarantine' "$SERIAL"
    echo 'test-device-io: PASS'
    exit 0
fi
if [[ ${1:-} == nvme-pages-reject ]]; then
    # 拒否時は VM の初回入場も、機器の有効化も発生しない。
    if [[ $verified -ne 1 ]] || ! grep -Fq 'IPM reserved isolated NVMe for Driver 5' "$SERIAL" \
        || ! grep -Fq 'IPM denied initial executable pages; all frozen' "$SERIAL" \
        || grep -Eq 'IPM approved initial|init registered|starting mDriver Linux|active for Driver|DMA code exclusions' "$SERIAL"; then
        tail -n 32 "$SERIAL" >&2
        exit 1
    fi
    grep -F 'IPM denied initial executable pages' "$SERIAL"
    echo 'test-device-io: PASS'
    exit 0
fi
if [[ ${1:-} == nvme-mismatch ]]; then
    if [[ $verified -ne 1 ]] || grep -Eq 'DMA remapping:|IPM reserved|starting mDriver Linux' "$SERIAL"; then
        tail -n 32 "$SERIAL" >&2
        echo 'test-device-io: expected rejection before DMA setup' >&2
        exit 1
    fi
    grep -F '[mBoot] stopped at Unsupported isolated PCI endpoint' "$SERIAL"
    echo 'test-device-io: PASS'
    exit 0
fi

if [[ ${HV_EXPECT_EXEC_PAGES:-0} == 1 ]]; then
    awk -v drivers="$((1 + PAIR))" '
        /IPM reserved isolated NVMe/ { reserved++ }
        /IPM approved initial executable pages count=[1-9]/ {
            if (reserved != drivers || started) bad = 1
            approved++
        }
        /\[Domain 1\] \[BOOT\] init registered/ {
            if (approved != 1) bad = 1
            registered++
        }
        /starting mDriver Linux/ {
            if (approved != 1) bad = 1
            started++
        }
        END { exit (bad || approved != 1 || registered != 1 || started != drivers) }
    ' "$SERIAL" || verified=0
fi

if ((ISOLATED || PAIR)); then
    awk -v count="$((1 + PAIR))" '
        /DMA code exclusions verified for/ {
            if (!index($0, "including staging, device and grant windows")) bad = 1
            sub(/\r$/, "", $9)
            if (++seen[$7, $9] != 1) bad = 1
            checks++
        }
        /isolated NVMe .* active for Driver/ {
            if (!seen[$4, $8]) bad = 1
        }
        END { exit (bad || checks != count || !seen["0018", 5] || (count == 2 && !seen["0028", 6])) }
    ' "$SERIAL" || verified=0
fi

if ((PAIR)); then
    [[ $(sha256sum "$SECOND_DISK") == "$second_before" ]] || verified=0
    # Both controllers must be active together. Either VM can finish first.
    awk -v expected="$expected" -v mode="$1" '
        BEGIN { reverse = (mode == "nvme-pair-timeout-reverse") }
        /Driver 6 reported panic/ { panic++ }
        /PCI DMA detached before reset:/ {
            if (expected == "lease expired") {
                if (panic || a + b != 1 || released_a + released_b != 1 || $NF + 0 != 1) bad = 1
            } else if (panic != 1 || a || b || $NF + 0 != 2) bad = 1
            detached++
        }
        /isolated NVMe 0018 active for Driver 5 / { first++ }
        /isolated NVMe 0028 active for Driver 6 / { second++ }
        /retired until reboot; FLR Responsive/ {
            if (first != 1 || second != 1) bad = 1
            if (expected == "driver crashed" && (panic != 1 || detached != 1)) bad = 1
            if ($4 == "0018") a++
            if ($4 == "0028") b++
        }
        /isolated NVMe exits=/ {
            if ($11 == "driver=5" && a == 1) measured_a++
            else if ($11 == "driver=6" && b == 1) measured_b++
            else bad = 1
        }
        /isolated NVMe lease expired; DMA revoked/ {
            if (expected != "lease expired" || detached != 1 || a != 1 || b != 1) bad = 1
            expired++
        }
        /isolated NVMe driver ready; DMA revoked/ { ready++ }
        /isolated NVMe driver released; DMA revoked/ {
            if (groups || confirmed || detached) bad = 1
            if (expected == "lease expired") {
                if (a + b != 1 || measured_a + measured_b != 1) bad = 1
            } else if (expected != "driver released") bad = 1
            if ($9 == "0018" && $11 + 0 == 5 && a == 1) released_a++
            else if ($9 == "0028" && $11 + 0 == 6 && b == 1) released_b++
            else bad = 1
        }
        /IPM quarantined group/ {
            if (a != 1 || b != 1 || confirmed || measured_a != 1 || measured_b != 1) bad = 1
            if (expected == "lease expired" && (expired != 1 || released_a != reverse || released_b != 1 - reverse)) bad = 1
            if (ready != (expected == "driver ready" ? 2 : 0)) bad = 1
            if (expected == "driver released" && (released_a != 1 || released_b != 1)) bad = 1
            groups = groups ($NF + 0)
        }
        /IPM confirmed device quarantine/ {
            if (groups != "13") bad = 1
            confirmed++
        }
        END { exit (bad || confirmed != 1 || first != 1 || second != 1 || measured_a != 1 || measured_b != 1) }
    ' "$SERIAL" || verified=0
    if [[ $1 == nvme-pair-failure ]]; then
        grep -Fq 'pci_nvme_err_aio ' "$TRACE" || verified=0
    else
        if grep -Fq 'pci_nvme_err_aio ' "$TRACE"; then verified=0; fi
        awk '
            /^pci_nvme_read .* nlb 8 count 4096 lba / { reads[$NF]++ }
            END {
                for (i = 0; i < 256; i++)
                    if (reads[sprintf("0x%x", i * 8)] < 2) exit 1
            }
        ' "$TRACE" || verified=0
    fi
    grep -Eq 'amdvi_ir_remap_msi_req .*data 0x1 devid 0x28$' "$TRACE" || verified=0
    grep -Eq 'amdvi_ir_remap_msi .*data 0x1\) -> .*data 0x(40)?53\)' "$TRACE" || verified=0
elif [[ ${1:-} == nvme-route ]]; then
    awk '
        function step(n) { if (++order != n) bad=1 }
        /DMA remapping: AmdVi/ { step(1) }
        /IPM reserved isolated NVMe for Driver 5/ { step(2) }
        /DMA code exclusions verified for 0018 Driver 5/ { step(3) }
        /terminal DMA containment: entries=1 invalidations=0/ { step(4) }
        /PCI revocation failed: Dma\(24, CommandTimeout\)/ { step(5) }
        /stopped at PCI DMA revocation incomplete/ { step(6) }
        /active for Driver|retired until reboot|DMA revoked|IPM confirmed device quarantine|IPM quarantined group/ { bad=1 }
        END { exit (bad || order != 6) }
    ' "$SERIAL" || verified=0
    grep -Fq '[Domain 1] [BOOT] Kernel initialization complete' "$SERIAL" || verified=0
elif [[ ${1:-} == nvme-stop ]]; then
    awk '
        function step(n) { if (++order != n) bad=1 }
        /DMA remapping: AmdVi/ { step(1) }
        /IPM reserved isolated NVMe for Driver 5/ { step(2) }
        /isolated NVMe 0018 active for Driver 5/ { step(3) }
        /terminal DMA containment: entries=1 invalidations=1/ { step(4) }
        /PCI revocation failed: Device\(24, RegisterWriteFailed\)/ { step(5) }
        /stopped at PCI DMA revocation incomplete/ { step(6) }
        /retired until reboot|DMA revoked|IPM confirmed device quarantine|IPM quarantined group/ { bad=1 }
        END { exit (bad || order != 6) }
    ' "$SERIAL" || verified=0
    grep -Fq 'pci_nvme_read ' "$TRACE" || verified=0
    grep -Fq '[Domain 1] [BOOT] Kernel initialization complete' "$SERIAL" || verified=0
elif ((ISOLATED)); then
    # Require a single ordered handoff. A later timeout must not mask a
    # failed crash notification, and quarantine must follow host teardown.
    awk -v expected="$expected" -v retired="$retired" -v mode="$1" '
        /Driver 5 reported panic/ {
            if (expected != "driver crashed" || phase != 0) bad = 1
            phase = 1
        }
        /PCI requester .* retired until reboot; FLR / {
            sub(/\r$/, "")
            result = mode == "nvme-pending" ? "Pending" : "Responsive"
            if ($NF != result || !index($0, "PCI requester " retired " retired")) bad = 1
            if (phase != (expected == "driver crashed" ? 1 : 0)) bad = 1
            phase = 2
        }
        /isolated NVMe .* active for Driver/ { if (phase >= 2) bad = 1 }
        /; DMA revoked/ {
            if (phase != 2 || !index($0, "isolated NVMe " expected "; DMA revoked")) bad = 1
            phase = 3
        }
        /rejected quarantine receipt before confirmation/ {
            if (mode != "nvme-release" || phase != 3 || ++rejected > 2) bad = 1
        }
        /rejected unreviewed quarantine confirmation/ {
            if (mode != "nvme-release" || phase != 3 || rejected != 1 || ++early != 1) bad = 1
        }
        /quarantine confirmation deadline expired/ {
            if (mode != "nvme-quarantine-stall" || phase != 3) bad = 1
            phase = 4
        }
        /stopped at IPM quarantine unconfirmed/ {
            if (mode != "nvme-quarantine-stall" || phase != 4) bad = 1
            phase = 5
        }
        /IPM confirmed device quarantine/ {
            if (mode == "nvme-quarantine-stall" || phase != 3) bad = 1
            if (mode == "nvme-release" && (rejected != 2 || early != 1)) bad = 1
            phase = 5
        }
        END { exit (bad || phase != 5) }
    ' "$SERIAL" || verified=0
    grep -Fq 'pci_nvme_read ' "$TRACE" || verified=0
    if [[ $1 == nvme-reads ]]; then
        # Discovery may add reads. Require the entire direct sequence in order.
        awk '
            /^pci_nvme_read / {
                reads++
                if ($5 == 1 && $7 == 8 && $9 == 4096 && $11 == sprintf("0x%x", block * 8))
                    block++
            }
            END {
                printf "test-device-io: NVMe reads=%d ordered=%d\n", reads, block
                exit block != 256
            }
        ' "$TRACE" || verified=0
        grep -Fq '[mBoot] isolated NVMe exits=' "$SERIAL" || verified=0
    fi
    if [[ $1 == nvme-failure ]]; then
        grep -Fq 'pci_nvme_err_aio ' "$TRACE" || verified=0
    elif grep -Fq 'pci_nvme_err_aio ' "$TRACE"; then
        verified=0
    fi
    if grep -Fq 'Hardware Domain 2 ready' "$SERIAL"; then verified=0; fi
else
    [[ $(grep -Fc 'PCI requester 0018 returned to IOMMU deny-all' "$SERIAL") == 1 ]] || verified=0
fi

if [[ ${1:-} == nvme-route ]]; then
    # 有効化前に停止するため、ゲストのキューに配送した割り込みを認めない。
    if grep -Eq 'amdvi_ir_remap_msi .*data 0x1\) -> .*data 0x(40)?51\)' "$TRACE"; then verified=0; fi
elif [[ ${#DRIVER_ARGS[@]} -gt 0 ]]; then
    # Check the actual MSI translation, not just the controller capability.
    # Slot zero uses vector 0x51 for the queue. Bit 14 is the level bit.
    grep -Eq "amdvi_ir_remap_msi_req .*data 0x1 devid $REQUESTER$" "$TRACE" || verified=0
    grep -Eq 'amdvi_ir_remap_msi .*data 0x1\) -> .*data 0x(40)?51\)' "$TRACE" || verified=0
fi

if [[ ${1:-} == nvme-code* && ${1:-} != nvme-code-alt-linux-pair* ]]; then
    awk -v mode="$1" -v page="$expected_page" -v count="$expected_count" '
        BEGIN { if (!count) count = mode ~ /alt-list/ ? 417 : (mode ~ /batch/ ? 3 : 1) }
        /IPM approved code page/ && page && !index($0, "page " page " for Driver 5 ") { bad = 1 }
        /IPM denied code change/ && page && $0 !~ ("first=" page "[[:space:]]*$") { bad = 1 }
        /IPM approved code page/ { approved++; if ($0 !~ ("count=" count "[[:space:]]*$")) bad = 1 }
        /IPM denied code change/ { denied++; if (!index($0, "; " count " original pages intact")) bad = 1 }
        /code mappings verified before claim/ {
            if (approved + denied != 1 || $0 !~ ("count=" count "[[:space:]]*$")) bad = 1
            checked++
        }
        /DMA code exclusions verified/ {
            if (checked != 1) bad = 1
        }
        END { exit (bad || checked != 1 || approved + denied != 1 || approved != (mode !~ /reject$/)) }
    ' "$SERIAL" || verified=0
fi

if [[ $verified -ne 1 ]]; then
    sed -n '1,240p' "$SERIAL" >&2
    if [[ -s $TRACE ]]; then
        sed -n '1,240p' "$TRACE" >&2
    fi
    echo "test-device-io: $DEVICE DMA/IRQ verification failed" >&2
    exit 1
fi

grep -E 'virtualization:|IPM approved initial|IPM approved code|IPM denied code|code mappings verified|DMA code exclusions|DMA remapping:|AMD PCI requester groups:|Kernel initialization complete|IOMMU|PCI DMA detached before reset|PCI requester [0-9a-f]{4}|virtio-blk|Hardware Domain 2 ready|IPM accepted mediated PCI inventory|IPM ready|mDriver protected block|starting mDriver Linux|isolated DMA|isolated NVMe|rejected quarantine receipt|rejected unreviewed quarantine|IPM quarantined group|IPM confirmed|quarantine confirmation deadline|IPM quarantine unconfirmed|terminal DMA containment|PCI revocation failed|PCI DMA revocation incomplete|reported panic' "$SERIAL"
if [[ ${#DRIVER_ARGS[@]} -gt 0 && ${1:-} != nvme-route ]]; then
    if [[ ${1:-} == nvme-failure ]]; then
        grep -m1 'pci_nvme_err_aio ' "$TRACE"
    fi
    grep -m1 'amdvi_ir_remap_msi .*data 0x1)' "$TRACE"
fi
echo 'test-device-io: PASS'
