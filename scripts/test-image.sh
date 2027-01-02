#!/usr/bin/env bash
set -euo pipefail

directory_fault=

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
IMAGE=${HV_DISK_IMAGE:?HV_DISK_IMAGE is required}
CONFIG=${HV_CONFIG:?HV_CONFIG is required}
QEMU=${QEMU:-qemu-system-x86_64}
ACCEL=${HV_ACCEL:-kvm}
CPU=${HV_CPU:-host}
TIMEOUT_SECONDS=${HV_TIMEOUT_SECONDS:-30}
MEMORY_MIB=${HV_MEMORY_MIB:-1024}
OVMF_CODE="$ROOT/firmware/OVMF_CODE_4M.fd"
OVMF_VARS="$ROOT/firmware/OVMF_VARS_4M.fd"
DOMAIN_COUNT=$($ROOT/scripts/config-value.pl "$CONFIG" domain_count)
PROTECTED=$($ROOT/scripts/config-value.pl "$CONFIG" protected)
SYSTEM_IMAGE=$($ROOT/scripts/config-value.pl "$CONFIG" system_image)
VERSION=$($ROOT/scripts/config-value.pl "$CONFIG" version)
if [[ $VERSION == 7 ]]; then
    exec "$ROOT/scripts/test-device-io.sh" nvme "$IMAGE"
fi
DATA_PROFILE=$($ROOT/scripts/config-value.pl "$CONFIG" protected_data)
if [[ $DATA_PROFILE == 1 ]]; then
    : "${HV_DATA_VOLUME:?dedicated Data image required}"
elif [[ $($ROOT/scripts/config-value.pl "$CONFIG" protected_block) == 1 ]]; then
    mode=protected
    if [[ $SYSTEM_IMAGE == mochios-system ]]; then
        mode=system
    fi
    exec "$ROOT/scripts/test-device-io.sh" "$mode" "$IMAGE"
fi
HARDWARE_BOOTSTRAP_ID=$($ROOT/scripts/config-value.pl "$CONFIG" hardware_bootstrap_id)
GPU_TEST=${HV_GPU_TEST:-0}
DESKTOP_MARKER=${HV_DESKTOP_MARKER:-}
application=$("$ROOT/scripts/config-value.pl" "$CONFIG" application_image)
if [[ $application == linux-application ]]; then
    DESKTOP_MARKER='mochiOS Linux application init started'
fi
IOMMU_TEST=${HV_IOMMU_TEST:-auto}
if [[ $IOMMU_TEST == auto ]]; then
    if [[ $CPU == EPYC* ]] || { [[ $CPU == host ]] && grep -qw svm /proc/cpuinfo; }; then
        IOMMU_TEST=amd
    else
        IOMMU_TEST=intel
    fi
fi

SYSTEM_ARGS=()
if [[ -n ${MBOOT_SYSTEM_DISK:-} ]]; then
    [[ $MBOOT_SYSTEM_DISK != *,* && -f $MBOOT_SYSTEM_DISK ]] || exit 2
    SYSTEM_ARGS+=(-drive "if=none,id=system,format=raw,readonly=on,file=$MBOOT_SYSTEM_DISK"
        -device virtio-blk-pci,drive=system)
fi

if [[ -n ${HV_DATA_VOLUME:-} ]]; then
    [[ $DATA_PROFILE == 1 && $GPU_TEST == 0 && $IOMMU_TEST == amd && -n ${MBOOT_SYSTEM_DISK:-} ]] || exit 2
    [[ $HV_DATA_VOLUME != *,* && -f $HV_DATA_VOLUME && ! -L $HV_DATA_VOLUME ]] || exit 2
    [[ ! $HV_DATA_VOLUME -ef $MBOOT_SYSTEM_DISK && $(stat -c %s "$HV_DATA_VOLUME") == 134217728 ]] || exit 2
    [[ ! $HV_DATA_VOLUME -ef $IMAGE && $(stat -c %h "$HV_DATA_VOLUME") == 1 ]] || exit 2
    iommu=amd-iommu
    if "$QEMU" -device amd-iommu,help 2>&1 | grep -q 'dma-remap='; then
        iommu+=,dma-remap=on
    fi
    if [[ $VERSION == 8 || $VERSION == 9 ]]; then
        iommu+=,intremap=on
    fi
    case ${1:-} in
        --file-directory-flush-failure|--file-directory-unlink-failure|--file-directory-bind-failure|--file-directory-content-failure)
            directory_fault=flush-error.conf ;;
        --file-directory-readback-failure|--file-directory-disclosure-failure)
            directory_fault=read-error.conf ;;
    esac
    # 書き込み不能な媒体では Data VM が通常の初期化で停止する。
    data_backend=$HV_DATA_VOLUME
    data_mode=cache=writethrough
    if [[ ${1:-} == --peer-failure ]]; then
        [[ $VERSION == 9 ]] || exit 2
        data_mode=readonly=on
    elif [[ ${1:-} == --write-failure ]]; then
        [[ $VERSION == 9 && -f ${HV_DATA_VOLUME%/*}/write-error.conf ]] || exit 2
        data_backend="blkdebug:${HV_DATA_VOLUME%/*}/write-error.conf:$HV_DATA_VOLUME"
    elif [[ ${1:-} == --flush || ${1:-} == --flush-failure || ${1:-} == --file-metadata || ${1:-} == --file-stale || ${1:-} == --file-moved || ${1:-} == --file-restart || ${1:-} == --file-flush || ${1:-} == --file-flush-failure ||
           ${1:-} == --file-directory-restart || -n $directory_fault ]]; then
        if [[ $1 == --file-* ]]; then
            [[ $VERSION == 6 ]] || exit 2
        else
            [[ $VERSION == 8 ]] || exit 2
        fi
        # 両試験とも書き込み完了と明示的な同期を分ける。
        data_mode=cache=writeback,werror=report
        if [[ $1 == --flush-failure || $1 == --file-flush-failure || -n $directory_fault ]]; then
            fault_file=${HV_DATA_VOLUME%/*}/${directory_fault:-flush-error.conf}
            [[ -f $fault_file ]] || exit 2
            data_backend="blkdebug:$fault_file:$HV_DATA_VOLUME"
        fi
    fi
    # 同一の署名設定で atime 上位バイトの保護対象外と対象内を順に変化させる。
    rtc=utc
    case ${1:-} in
        --mask-allow) rtc=2028-01-01T00:00:00 ;;
        --mask-deny) rtc=2030-01-01T00:00:00 ;;
    esac
    SYSTEM_ARGS=(
        -drive "if=none,id=system,format=raw,readonly=on,file=$MBOOT_SYSTEM_DISK"
        -rtc "base=$rtc"
        -device virtio-blk-pci,drive=system,addr=0x4
        -drive "if=none,id=data,format=raw,$data_mode,file=$data_backend"
        -device virtio-blk-pci,drive=data,addr=0x3,disable-legacy=on,iommu_platform=on,ioeventfd=off
        -device "$iommu"
    )
fi

QEMU_GPU_ARGS=()
QEMU_MACHINE=q35
if [[ $VERSION == 8 || $VERSION == 9 ]]; then
    if [[ $ACCEL == kvm ]]; then
        QEMU_MACHINE+=,kernel-irqchip=split
    fi
    slot=$("$ROOT/scripts/config-value.pl" "$CONFIG" display_slot)
    gpu="virtio-gpu-pci,id=scanout,addr=$slot,disable-legacy=on,iommu_platform=on"
    if [[ ${1:-} == --display-failure ]]; then
        # 共有画面より小さい出力モードを渡し、通常の初期化失敗経路を通す。
        gpu+=,xres=640,yres=480
    fi
    SYSTEM_ARGS=(-device "$gpu" "${SYSTEM_ARGS[@]}")
    if [[ $VERSION == 9 ]]; then
        QEMU_MACHINE+=,i8042=off
        input_slot=$("$ROOT/scripts/config-value.pl" "$CONFIG" input_slot)
        SYSTEM_ARGS+=(
            -device "qemu-xhci,id=hid,addr=$input_slot"
            -device usb-kbd,bus=hid.0
            -device usb-mouse,bus=hid.0
        )
    fi
elif [[ $GPU_TEST == 1 ]]; then
    if [[ $IOMMU_TEST == amd ]]; then
        iommu=amd-iommu
        if "$QEMU" -device amd-iommu,help 2>&1 | grep -q 'dma-remap='; then
            iommu+=,dma-remap=on
        fi
        QEMU_GPU_ARGS+=(
            -device "$iommu"
            -vga none
            -device virtio-gpu-pci,disable-legacy=on,iommu_platform=on
        )
    else
        # QEMU cannot expose interrupt remapping through the in-kernel irqchip.
        # Split mode keeps interrupt routing visible to the emulated VT-d unit.
        QEMU_MACHINE=q35,kernel-irqchip=split
        QEMU_GPU_ARGS+=(
            -device intel-iommu,intremap=on
            -vga none
            -device virtio-vga
        )
    fi
fi

test -s "$IMAGE" || { echo "missing image: $IMAGE" >&2; exit 1; }
secure_boot=0
if [[ ${HV_TEST_SIGNED_DISK:-0} == 1 ]] ||
    { [[ ${HV_USB_BOOT:-0} == 1 ]] && grep -qx REQUIRE_UEFI_SECURE_BOOT=y "$ROOT/../.config"; }; then
    secure_boot=1
    source "$ROOT/scripts/test-firmware.sh"
    QEMU_MACHINE+=,smm=on
    BOOT_ARGS+=(-global driver=cfi.pflash01,property=secure,value=on)
fi
for file in "$OVMF_CODE" "$OVMF_VARS"; do
    test -s "$file" || { echo "missing firmware: $file" >&2; exit 1; }
done

WORK=$(mktemp -d)
QEMU_PID=
SWTPM_PID=
if [[ $VERSION == 8 || $VERSION == 9 ]]; then
    QEMU_GPU_ARGS+=(-qmp "unix:$WORK/display.qmp,server=on,wait=off")
fi
cleanup() {
    if [[ -n $QEMU_PID ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    if [[ -n $SWTPM_PID ]]; then
        kill "$SWTPM_PID" 2>/dev/null || true
        wait "$SWTPM_PID" 2>/dev/null || true
    fi
    rm -rf -- "$WORK"
}
trap cleanup EXIT
# Never attach a host TPM. Limit the socket and state to this disposable VM.
if [[ ${HV_USB_SWTPM:-0} == 1 ]]; then
    [[ ${HV_USB_BOOT:-0} == 1 && $secure_boot == 1 ]] || exit 2
    mkdir -m 700 "$WORK/tpm"
    swtpm socket --tpm2 --tpmstate "dir=$WORK/tpm" \
        --ctrl "type=unixio,path=$WORK/tpm.sock,mode=0600" &
    SWTPM_PID=$!
    for ((attempt=0; attempt<100; attempt++)); do
        [[ -S $WORK/tpm.sock ]] && break
        kill -0 "$SWTPM_PID" || exit 1
        sleep 0.05
    done
    [[ -S $WORK/tpm.sock ]] || exit 1
    QEMU_GPU_ARGS+=(-chardev "socket,id=usbtesttpm,path=$WORK/tpm.sock"
        -tpmdev emulator,id=tpm0,chardev=usbtesttpm -device tpm-tis,tpmdev=tpm0)
fi
if (( secure_boot )); then
    # Provision only the disposable guest. Keep the development signing
    # certificate in db, never use it for platform ownership or KEK.
    certificate="${IMAGE%/*}/mochiOS.cer"
    if [[ ${HV_TEST_SIGNED_DISK:-0} == 1 ]]; then
        certificate="${MBOOT_UEFI_SIGNING_DIR:?}/mochiOS.cer"
    fi
    openssl x509 -inform DER -in "$certificate" -out "$WORK/db.pem"
    enroll_test_identity
else
    cp "$OVMF_VARS" "$WORK/OVMF_VARS.fd"
fi
if [[ ${HV_USB_BOOT:-0} == 1 ]]; then
    # Do not equate kernel initialization with usable input or display.
    DESKTOP_MARKER=${DESKTOP_MARKER:-'IPM approved executable slot 17 count='}
    QEMU_GPU_ARGS+=(-qmp "unix:$WORK/display.qmp,server=on,wait=off")
    # Boot the exported GPT, with no second system drive and no host writes.
    [[ $PROTECTED == 1 && $SYSTEM_IMAGE == mochios-system && $GPU_TEST == 0 && ${#SYSTEM_ARGS[@]} == 0 ]] || exit 2
    controller=qemu-xhci,id=stick
    if [[ ${HV_USB_INPUT_MSI:-0} == 1 ]]; then
        [[ $VERSION == 10 && ${HV_USB_HID:-0} == 1 ]] || exit 2
        controller=nec-usb-xhci,id=stick,msi=on,msix=off,intrs=1
    fi
    if [[ ($VERSION == 10 || $VERSION == 11) ]]; then
        input_slot=$("$ROOT/scripts/config-value.pl" "$CONFIG" input_slot)
        if [[ -n ${HV_USB_SLOT:-} ]]; then
            [[ $HV_USB_SLOT =~ ^([3-9]|1[0-9]|2[0-9]|30)$ ]] || exit 2
            [[ $HV_USB_SLOT != 3 || ($VERSION == 10 && ${HV_USB_SEPARATE_MEDIA:-0} != 1) ]] || exit 2
            printf -v input_slot '0x%x' "$HV_USB_SLOT"
        fi
        controller+=,addr=$input_slot
    fi
    media_bus=stick
    BOOT_ARGS+=(-drive "if=none,id=disk,format=raw,snapshot=on,file=$IMAGE" -device "$controller")
    if [[ ${HV_USB_SEPARATE_MEDIA:-0} == 1 ]]; then
        [[ ($VERSION == 10 || $VERSION == 11) && ${HV_USB_HID:-0} == 1 ]] || exit 2
        # Separate test fixture for a dedicated USB boot controller.
        media_bus=media
        BOOT_ARGS+=(-device qemu-xhci,id=media,addr=0x3)
    fi
    BOOT_ARGS+=(-device "usb-storage,id=boot-media,bus=$media_bus.0,port=1,drive=disk,bootindex=1")
    if [[ ${HV_USB_HID:-0} == 1 ]]; then
        [[ ($VERSION == 10 || $VERSION == 11) ]] || exit 2
        # No emulated PS/2 device may satisfy the USB interaction test.
        QEMU_MACHINE+=,i8042=off
        pointer_bus=stick
        if [[ $VERSION == 11 ]]; then
            [[ $IOMMU_TEST == amd && -z ${HV_USB_SLOT:-} ]] || exit 2
            if [[ ${HV_USB_PEER_MSI:-0} == 1 ]]; then
                BOOT_ARGS+=(-device nec-usb-xhci,id=peer,addr=0x6,msi=on,msix=off,intrs=1)
            else
                BOOT_ARGS+=(-device qemu-xhci,id=peer,addr=0x6)
            fi
            pointer_bus=peer
        fi
        BOOT_ARGS+=(-device usb-kbd,id=keyboard,bus=stick.0 -device "usb-mouse,id=pointer,bus=$pointer_bus.0")
    fi
    case "$IOMMU_TEST" in
        amd) iommu=amd-iommu
             if [[ ($VERSION == 10 || $VERSION == 11) ]]; then
                 QEMU_MACHINE+=,kernel-irqchip=split
                 iommu+=,intremap=on
                 if "$QEMU" -device amd-iommu,help 2>&1 | grep -q 'dma-remap='; then
                     iommu+=,dma-remap=on
                 fi
             fi
             BOOT_ARGS+=(-device "$iommu"); backend=AmdSvm; remapper=AmdVi ;;
        intel) QEMU_MACHINE+=,kernel-irqchip=split
               iommu=intel-iommu,intremap=on
               if [[ ($VERSION == 10 || $VERSION == 11) ]]; then iommu+=,aw-bits=48; fi
               BOOT_ARGS+=(-device "$iommu"); backend=IntelVmx; remapper=IntelVtd ;;
        *) exit 2 ;;
    esac
else
    if [[ $application == linux-application ]]; then
        QEMU_MACHINE+=,kernel-irqchip=split
        case "$IOMMU_TEST" in
            amd) iommu=amd-iommu,intremap=on
                 if "$QEMU" -device amd-iommu,help 2>&1 | grep -q 'dma-remap='; then
                     iommu+=,dma-remap=on
                 fi ;;
            intel) iommu=intel-iommu,intremap=on,aw-bits=48 ;;
            *) exit 2 ;;
        esac
        BOOT_ARGS+=(-device "$iommu")
    fi
    cp --sparse=always "$IMAGE" "$WORK/mochiOS.img"
    BOOT_ARGS+=(-drive "if=none,id=disk,format=raw,file=$WORK/mochiOS.img"
               -device virtio-blk-pci,drive=disk,bootindex=1)
fi
SERIAL_LOG=${HV_SERIAL_LOG:-"$WORK/serial.log"}
mkdir -p "$(dirname "$SERIAL_LOG")"
: > "$SERIAL_LOG"

if [[ ${HV_USB_BOOT:-0} == 1 && ${HV_USB_HID:-0} == 1 ]]; then
    reports=$(dirname "${HV_SERIAL_LOG:-$ROOT/out/serial.log}")
    mkdir -p "$reports"
    evidence=$(mktemp -d "$reports/usb-hid.XXXXXX")
    echo "USB HID evidence: $evidence"
    if [[ $VERSION == 11 ]]; then
        QEMU_GPU_ARGS+=(-trace "enable=amdvi_ir*,file=$evidence/interrupts.log")
    fi
    inputs=("$IMAGE" "$CONFIG" "$ROOT/scripts/check-display.py" "$ROOT/scripts/test-image.sh" "$ROOT/scripts/usb_handoff.py")
    if (( secure_boot )); then
        inputs+=("$certificate" "$OVMF_CODE")
    fi
    if [[ -f $ROOT/../.config ]]; then
        inputs+=("$ROOT/../.config")
    fi
    sha256sum -- "${inputs[@]}" > "$evidence/inputs.sha256"
    {
        date -u +%FT%TZ
        "$QEMU" --version
        echo "$ACCEL cpu=$CPU smp=${HV_CPUS:-1} memory=$MEMORY_MIB machine=$QEMU_MACHINE"
        if [[ $VERSION == 11 ]]; then
            echo "input peer=0030 single_msi=${HV_USB_PEER_MSI:-0}"
        fi
        echo "$controller $iommu usb-kbd usb-mouse storage=$media_bus.0 port=1 disconnect=${HV_USB_DISCONNECT:-0}"
    } > "$evidence/environment.txt"
fi

if [[ -n ${HV_SYSTEM_EVIDENCE:-} && $DATA_PROFILE == 1 ]]; then
    source "$ROOT/scripts/system-evidence.sh"
    record_system_boot "$HV_SYSTEM_EVIDENCE"
fi

"$QEMU" \
    -accel "$ACCEL" \
    -cpu "$CPU" \
    -machine "$QEMU_MACHINE" \
    -boot menu=off,strict=on \
    -smp "${HV_CPUS:-1}" \
    -m "$MEMORY_MIB" \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,file=$WORK/OVMF_VARS.fd" \
    "${BOOT_ARGS[@]}" \
    -display none \
    -monitor none \
    -serial "file:$SERIAL_LOG" \
    -net none \
    "${SYSTEM_ARGS[@]}" \
    "${QEMU_GPU_ARGS[@]}" \
    -no-reboot \
    -no-shutdown &
QEMU_PID=$!

# 拒否を期待する試験でも、署名済みファームウェアから起動したことを確認する。
if [[ ${HV_TEST_SIGNED_DISK:-0} == 1 ]]; then
    for ((probe = 0; probe < TIMEOUT_SECONDS * 10; probe++)); do
        grep -Fq '[mBoot] UEFI SecureBoot=' "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    grep -Fq '[mBoot] UEFI SecureBoot=1 SetupMode=0' "$SERIAL_LOG" || {
        echo 'Secure Boot was not confirmed for the test disk' >&2
        exit 1
    }
fi

# 署名は正常起動と同じまま、ポインター側に割り込み方式が異なる機器を接続した試験。
if [[ ${1:-} == --reject-input-irq ]]; then
    [[ $VERSION == 11 && ${HV_USB_BOOT:-0} == 1 && ${HV_USB_HID:-0} == 1 ]] || exit 2
    reason=MsixOnMsiOnlyContract
    if [[ ${HV_USB_PEER_MSI:-0} == 1 ]]; then reason=MissingMsix; fi
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq '[mBoot] stopped at ' "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    cp "$SERIAL_LOG" "$evidence/serial.log"
    awk -v reason="$reason" -v secure="$secure_boot" '
        function step(n) { if (++order != n) bad=1 }
        { sub(/\r$/, "") }
        /UEFI SecureBoot=/ { if (secure && $0 != "[mBoot] UEFI SecureBoot=1 SetupMode=0") bad=1; step(1) }
        /System snapshot verified at LBA/ { step(2) }
        /PCI bus masters disabled before protected dispatch/ { step(3) }
        $0 == "[mBoot] PCI 0030 window rejected: " reason { step(4) }
        $0 == "[mBoot] stopped at PCI resource window" { step(5) }
        /DMA remapping:|IPM approved input|PCI IRQ |device active for Driver|starting mDriver Linux/ { bad=1 }
        END { exit (bad || order != 5) }
    ' "$evidence/serial.log" || { tail -24 "$SERIAL_LOG" >&2; exit 1; }
    sha256sum --check "$evidence/inputs.sha256"
    (cd "$evidence" && sha256sum inputs.sha256 environment.txt serial.log > SHA256SUMS)
    echo "input IRQ rejection: $reason PASS"
    exit 0
fi

# Data を読み終えた直後に仮想媒体を外す。タイムアウトだけでは拒否とみなさない。
if [[ ${HV_USB_MEDIA_LOSS:-0} == 1 ]]; then
    [[ ($VERSION == 10 || $VERSION == 11) && ${HV_USB_BOOT:-0} == 1 && ${HV_USB_HID:-0} == 1 && $secure_boot == 1 ]] || exit 2
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq '[mBoot] Reading Data:' "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    grep -Fq '[mBoot] UEFI SecureBoot=1 SetupMode=0' "$SERIAL_LOG"
    grep -Eq '^\[mBoot\] Reading Data: ([1-9][0-9]*)/\1 bytes fetched' "$SERIAL_LOG"
    if grep -Eq 'Reading System:|System snapshot read failed' "$SERIAL_LOG"; then
        echo 'missed the USB removal window' >&2
        exit 1
    fi
    python3 -B "$ROOT/scripts/check-display.py" "$WORK/display.qmp" --remove-boot-media | tee "$evidence/removal.log"
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq '[mBoot] System snapshot read failed ' "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    cp "$SERIAL_LOG" "$evidence/serial.log"
    grep -F '[mBoot] System snapshot read failed ' "$evidence/serial.log"
    if grep -Eq 'Reading System:|USB handoff|input device active|starting mDriver Linux' "$evidence/serial.log"; then
        echo 'unexpected handoff after USB removal' >&2
        exit 1
    fi
    sha256sum --check "$evidence/inputs.sha256"
    (cd "$evidence" && sha256sum inputs.sha256 environment.txt removal.log serial.log > SHA256SUMS)
    echo 'USB media loss: PASS'
    exit 0
fi

wait_for_quarantine() {
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq "${1:-[mBoot] IPM confirmed device quarantine}" "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
}

# 全機器の IOMMU 遮断が、最初のリセットより先に完了することを確認する。
check_shutdown_time() {
    awk -f "$ROOT/scripts/check-shutdown.awk" "$SERIAL_LOG" || { echo 'Missing or invalid PCI shutdown timing' >&2; exit 1; }
}

check_group_stop() {
    local display input
    printf -v display '%04x' "$((slot << 3))"
    printf -v input '%04x' "$((input_slot << 3))"
    awk -v display="$display" -v input="$input" -v reason="${1:-expiry}" '
        /input mappings revoked:/ { if (count || retired || shared) bad=1; shared++ }
        /display mappings revoked:/ { if (count || retired || shared != 1) bad=1; shared++ }
        /PCI DMA detached before reset:/ { if (count || retired || shared != 2) bad=1; count=$NF + 0 }
        /PCI requester .* retired until reboot;/ {
            if (!count || seen[$4]++) bad=1
            retired++
        }
        /cutoff ticks/ {
            if (retired != count || !count || samples++) bad=1
            sub(/\r$/, "")
            if (reason == "denied") {
                if ($0 !~ /^\[mBoot\] denied cutoff ticks\/ms=[1-9][0-9]* dma=[0-9]+ shared=[0-9]+$/) bad=1
            } else if ($0 !~ /^\[mBoot\] cutoff ticks\/ms=[1-9][0-9]* detection=[0-9]+ dma=[0-9]+ shared=[0-9]+$/) bad=1
        }
        /review timer=/ {
            if (samples != 1 || timers++) bad=1
            sub(/\r$/, "")
            if ($0 !~ /^\[mBoot\] review timer=(apic|tsc) period=[1-9][0-9]* dispatches=[1-9][0-9]* total=[1-9][0-9]* longest=[1-9][0-9]* last=[1-9][0-9]*$/) bad=1
        }
        END { if (bad || samples != 1 || timers != 1 || count < 2 || retired != count || !seen[display] || !seen[input]) exit 1 }
    ' "$SERIAL_LOG" || { tail -65 "$SERIAL_LOG"; exit 1; }
}

if [[ ${1:-} == --pci-start || ${1:-} == --window-event || ${1:-} == --data-slot || ${1:-} == --late-event ]]; then
    [[ $VERSION == 9 ]] || exit 2
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq '[mBoot] stopped at ' "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    printf -v display '%04x' "$((slot << 3))"
    printf -v input '%04x' "$((input_slot << 3))"
fi

if [[ ${1:-} == --pci-start ]]; then
    awk -v display="$display" -v input="$input" '
        function step(n) { if (++order != n) bad=1 }
        /IPM accepted dedicated Data volume/ { step(1) }
        /input device active for Driver 6/ { if (order != 1 || keyboard++) bad=1 }
        /display device active for Driver 5/ { if (order != 1 || gpu++) bad=1 }
        /input mappings revoked: System and Driver/ { if (!gpu || !keyboard) bad=1; step(2) }
        /display mappings revoked: System and Driver/ { step(3) }
        /PCI DMA detached before reset:/ { if ($NF + 0 != 3) bad=1; step(4) }
        /PCI requester .* retired until reboot;/ { if (order != 4 || seen[$4]++) bad=1; retired++ }
        /simulated Data bus master before DMA start/ { step(5) }
        /protected PCI quarantine lost before activation; DMA revoked/ {
            if (retired != 3 || !seen[display] || !seen[input] || !seen["0018"]) bad=1
            step(6)
        }
        /Data delivery withheld serial=1 operation=1/ { if (order != 6 || groups || withheld++) bad=1 }
        /IPM quarantined group/ { if (order != 6) bad=1; groups = groups ($NF + 0) }
        /IPM quarantined Data volume/ { if (groups != "35") bad=1; step(7) }
        /IPM confirmed device quarantine/ { step(8) }
        /PCI requester 0018 active|IPM confirmed Data operation|unconfirmed|reported panic/ { bad=1 }
        /stopped at PCI quarantine lost before activation/ { step(9) }
        END { if (bad || order != 9 || withheld != 1) exit 1 }
    ' "$SERIAL_LOG" || { tail -40 "$SERIAL_LOG"; exit 1; }
    echo 'PCI activation: PASS (Data DMA refused and all devices quarantined)'
    exit 0
fi

if [[ ${1:-} == --window-event || ${1:-} == --data-slot || ${1:-} == --late-event ]]; then
    fault='AMD-Vi event'
    reason='IOMMU event or monitoring failure'
    if [[ $1 == --data-slot || $1 == --late-event ]]; then
        fault='Data PCI read failure'
        reason='Data PCI slot changed or unreadable'
    fi
    awk -v suite="$1" -v fault="$fault" -v reason="$reason" -v display="$display" -v input="$input" '
        function step(n) { if (++order != n) bad=1 }
        /Driver 5 reported framebuffer ready/ { if (order || gpu++) bad=1 }
        /Driver 6 reported input ready/ { if (order || keyboard++) bad=1 }
        /IPM confirmed Data operation 1\r?$/ { data=1 }
        /simulated .* before Data delivery/ {
            if (!index($0, "simulated " fault " before Data delivery")) bad=1
            if (!gpu || !keyboard || !data || $(NF-1) !~ /^serial=[1-9][0-9]*$/) bad=1
            serial=$(NF-1)
            op=$NF
            step(1)
        }
        /Data delivery withheld/ {
            if (order != 6 || withheld++ || $(NF-1) != serial || $NF != op) bad=1
        }
        /input mappings revoked: System and Driver/ { step(2) }
        /display mappings revoked: System and Driver/ { step(3) }
        /PCI DMA detached before reset:/ { if ($NF + 0 != 3) bad=1; step(4) }
        /PCI requester .* retired until reboot;/ {
            if (order != 4 || seen[$4]++) bad=1
            retired++
        }
        /AMD-Vi event or monitoring failure; devices stopped|Data PCI slot changed or unreadable; devices stopped/ {
            if ((fault == "AMD-Vi event") != (index($0, "AMD-Vi event") > 0)) bad=1
            if (retired != 3 || !seen[display] || !seen[input] || !seen["0018"]) bad=1
            step(5)
        }
        index($0, "protected " reason "; DMA revoked") { step(6) }
        /IPM quarantined group/ { if (order != 6) bad=1; groups = groups ($NF + 0) }
        /simulated AMD-Vi event during quarantine/ {
            if (suite != "--late-event" || order != 6 || groups != "3" || late++) bad=1
        }
        /additional quarantine cause:/ {
            if (!late || order != 8 || !index($0, "IOMMU event or monitoring failure") || extra++) bad=1
        }
        /IPM quarantined Data volume/ { if (groups != "35") bad=1; step(7) }
        /IPM confirmed device quarantine/ { step(8) }
        index($0, "stopped at " reason) { step(9) }
        /IPM renewed device lease|IPM confirmed Data operation|device active for Driver/ {
            if (order) bad=1
        }
        /reported panic|signed device limit reached|device review timed out|unconfirmed/ { bad=1 }
        END {
            if (suite == "--late-event" && (late != 1 || extra != 1)) bad=1
            if (bad || order != 9 || withheld != 1) exit 1
        }
    ' "$SERIAL_LOG" || { tail -65 "$SERIAL_LOG"; exit 1; }
    echo "simulated $fault: PASS (display, input and Data quarantined)"
    exit 0
fi

if [[ ${1:-} == --window-moved ]]; then
    [[ $VERSION == 9 ]] || exit 2
    wait_for_quarantine
    awk '
        function step(n) { if (++order != n) bad=1 }
        /IPM renewed device lease/ { step(1) }
        /input mappings revoked: System and Driver/ { step(2) }
        /display mappings revoked: System and Driver/ { step(3) }
        /display lease expired; DMA revoked/ { step(4) }
        /device review denied/ { step(5) }
        /rejected quarantine receipt before confirmation/ {
            if (order != 5 || (probe != 0 && probe != 2)) bad=1
            probe++
        }
        /rejected unreviewed quarantine confirmation/ {
            if (order != 5 || (probe != 1 && probe != 3)) bad=1
            probe++
        }
        /IPM quarantined group/ {
            if (order != 5 || probe != 4) bad=1
            groups = groups ($NF + 0)
            probe=0
        }
        /IPM quarantined Data volume/ { if (groups != "35" || probe != 4) bad=1; step(6) }
        /IPM confirmed device quarantine/ { step(7) }
        /device review timed out|signed device limit reached|device inspection failed|reported panic/ { bad=1 }
        END { if (bad || order != 7) exit 1 }
    ' "$SERIAL_LOG" || { tail -65 "$SERIAL_LOG"; exit 1; }
    check_group_stop denied
    echo 'Input backing change: PASS (renewal denied, both mappings revoked)'
    exit 0
fi

if [[ ${1:-} == --window-stall ]]; then
    [[ $VERSION == 9 ]] || exit 2
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq '[mBoot] stopped at ' "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    awk '
        function step(n) { if (++order != n) bad=1 }
        /IPM renewed device lease/ { step(1) }
        /display device active for Driver 5/ { display++ }
        /input device active for Driver 6/ { input++ }
        /input mappings revoked: System and Driver/ { step(2) }
        /display mappings revoked: System and Driver/ { step(3) }
        /display lease expired; DMA revoked/ { step(4) }
        /device review timed out:/ { if ($NF != 2) bad=1; step(5) }
        /stopped at IPM quarantine unconfirmed/ { step(6) }
        /IPM quarantined|IPM confirmed device quarantine|signed device limit reached/ { bad=1 }
        /device inspection failed|device review denied|reported panic|protected peer/ { bad=1 }
        END { if (bad || order != 6 || display != 1 || input != 1) exit 1 }
    ' "$SERIAL_LOG" || { tail -65 "$SERIAL_LOG"; exit 1; }
    check_group_stop
    echo 'IPM review stall: PASS (DMA revoked, quarantine unconfirmed)'
    exit 0
fi

if [[ ${1:-} == --window-timeout || ${1:-} == --window-idle ]]; then
    [[ $VERSION == 9 ]] || exit 2
    wait_for_quarantine '[mBoot] stopped at lease expired'
    if [[ $1 == --window-idle ]]; then
        awk '
            /IPM reserved display device/ { reserved=1 }
            /IPM renewed device lease/ { renewed=reserved }
            /^\[mBoot\] idle wakes before first review: [1-9][0-9]*\r?$/ {
                if (!renewed || wakes++) bad=1
            }
            /device active for Driver/ { if (!wakes) bad=1 }
            END { if (bad || wakes != 1) exit 1 }
        ' "$SERIAL_LOG" || { tail -65 "$SERIAL_LOG"; exit 1; }
    fi
    awk '
        function step(n) { if (++order != n) bad=1 }
        /IPM reserved display device/ { step(1) }
        /IPM renewed device lease/ { step(2) }
        /device inspection failed|device review denied|reported panic/ { bad=1 }
        /display device active for Driver 5/ { display++ }
        /input device active for Driver 6/ { input++ }
        /input mappings revoked: System and Driver/ { step(3) }
        /display mappings revoked: System and Driver/ { step(4) }
        /display lease expired; DMA revoked/ { step(5) }
        /device review timed out:/ { bad=1 }
        /signed device limit reached/ { if (order != 5) bad=1; limit++ }
        /IPM quarantined group/ { if (order != 5) bad=1; groups = groups ($NF + 0) }
        /IPM quarantined Data volume/ { if (groups != "35") bad=1; step(6) }
        /IPM confirmed device quarantine/ { step(7) }
        /\] renewal serial=/ {
            sub(/\r$/, "")
            if (order != 7 || totals || $0 !~ /^\[mBoot\] renewal serial=[1-9][0-9]* elapsed=[1-9][0-9]* ipm=[1-9][0-9]*$/) bad=1
            split($3, ticket, "="); split($4, elapsed, "="); split($5, ipm, "=")
            if (ticket[2] + 0 != ++reviews || ipm[2] + 0 > elapsed[2] + 0) bad=1
        }
        /\] renewals ticks/ {
            sub(/\r$/, "")
            if (order != 7 || totals++ || !reviews || $3 !~ /^ticks\/ms=[1-9][0-9]*$/ ||
                $4 != "accepted=" reviews || $5 != "saved=" reviews) bad=1
        }
        END { if (bad || order != 7 || display != 1 || input != 1 || limit != 1 || totals != 1) exit 1 }
    ' "$SERIAL_LOG" || { tail -65 "$SERIAL_LOG"; exit 1; }
    check_group_stop
    check_shutdown_time
    echo 'signed device renewal and expiry: PASS'
    exit 0
fi

if [[ ${1:-} == --window-replay ]]; then
    [[ $VERSION == 9 && -n ${MBOOT_PRIOR_WINDOW_EPOCH:-} ]] || exit 2
    wait_for_quarantine
    printf -v display '%04x' "$((slot << 3))"
    printf -v input '%04x' "$((input_slot << 3))"
    awk -v display="$display" -v input="$input" -v prior="$MBOOT_PRIOR_WINDOW_EPOCH:1" '
        function step(n) { if (++order != n) bad=1 }
        { sub(/\r$/, "") }
        /IPM reserved display device/ { step(1) }
        /input device active for Driver 6/ { input_active++ }
        /display device active for Driver 5/ { display_active++ }
        /device renewal approval/ { if (display_active != 1 || input_active != 1 || $NF == prior || $NF !~ /^[1-9][0-9]*:1$/) bad=1; step(2) }
        /replaying device renewal/ { if ($NF != prior) bad=1; step(3) }
        /input mappings revoked: System and Driver/ { step(4) }
        /display mappings revoked: System and Driver/ { step(5) }
        /PCI DMA detached before reset:/ { count=$NF+0; if (count < 2 || count > 3) bad=1; step(6) }
        /PCI requester .* retired until reboot;/ { if (order != 6 || seen[$4]++) bad=1; retired++ }
        /display lease expired; DMA revoked/ {
            if (retired != count || !seen[display] || !seen[input] || (count == 3 && !seen["0018"])) bad=1
            step(7)
        }
        /device review denied/ { step(8) }
        /IPM quarantined group/ { if (order != 8) bad=1; groups = groups ($NF + 0) }
        /IPM quarantined Data volume/ { if (groups != "35") bad=1; step(9) }
        /IPM confirmed device quarantine/ { step(10) }
        /IPM renewed device lease|device review timed out|signed device limit reached|reported panic/ { bad=1 }
        END { if (bad || order != 10) exit 1 }
    ' "$SERIAL_LOG" || { tail -60 "$SERIAL_LOG"; exit 1; }
    exit 0
fi

if [[ ${1:-} == --data-replay || ${1:-} == --data-readonly ]]; then
    [[ $VERSION == 9 ]] || exit 2
    prior=${MBOOT_PRIOR_DATA_DECISION:-}
    [[ $1 == --data-readonly || -n $prior ]] || exit 2
    wait_for_quarantine
    printf -v display '%04x' "$((slot << 3))"
    printf -v input '%04x' "$((input_slot << 3))"
    awk -v display="$display" -v input="$input" -v prior="$prior" -v mode="$1" '
        function step(n) { if (++order != n) bad=1 }
        { sub(/\r$/, "") }
        /IPM accepted dedicated Data volume/ { step(1) }
        BEGIN {
            split(prior, id, ":")
            stage = "approval"
            if (split(id[3], parts, "-") == 2) stage = parts[1]
            op = parts[2] ? parts[2] + 0 : id[3] + 0
            report = stage == "report"
            frame = stage == "submit" || stage == "complete"
            # 最初の読み取りを申請時に拒否すると、ストレージ VM は機器取得前に止まる。
            devices = (stage == "submit" && op == 1 ? 2 : 3)
            issued_target = report || stage == "complete" || (stage == "approval" && op == 1)
            quarantine = (op && !issued_target ? 8 : 9)
            serial = report ? id[2] : 1
        }
        /^\[mBoot\] Data pending exchange=/ {
            if (!frame || order != 1 || pending++) bad=1
            split($4, current, "=")
            split($5, issued_id, "=")
            serial = issued_id[2]
            if (current[2] < 1 || serial < 1) bad=1
        }
        /^\[mBoot\] Data (report|approval|submit|complete) [0-9]+:/ {
            if (mode != "--data-replay") bad=1
            if ($5 == "operation=" op && $3 == stage) {
                if ($4 == id[1] ":" id[2]) bad=1
                if (frame && pending != 1) bad=1
                step(2)
            }
        }
        /replaying Data frame/ { if (!frame || $NF != prior) bad=1; step(3) }
        /IPM refused Data at exchange/ {
            if (order != 3 || !frame || $(NF-1) + 1 != current[2] || refused++) bad=1
            if ($NF != (devices == 2 ? "claimed=false" : "claimed=true")) bad=1
        }
        /replaying Data report/ { if (!report || $NF != prior) bad=1; step(3) }
        /Data issue operation=/ {
            if (mode != "--data-replay" || order > 1 || ++issued[$NF] != 1) bad=1
        }
        /replaying Data approval/ { if (mode != "--data-replay" || $NF != prior) bad=1; step(3) }
        /Data destination read-only serial=1$/ { if (mode != "--data-readonly") bad=1; step(2) }
        /Data destination unchanged bytes=4096$/ { if (mode != "--data-readonly") bad=1; step(3) }
        /input mappings revoked: System and Driver/ { step(4) }
        /display mappings revoked: System and Driver/ { step(5) }
        /PCI DMA detached before reset:/ { if ($NF != devices) bad=1; step(6) }
        /PCI requester .* retired until reboot;/ { if (order != 6 || seen[$4]++) bad=1; retired++ }
        /Data (decision|report) identity mismatch|Data transfer validation failed/ {
            if (report != ($0 ~ /Data report identity mismatch/)) bad=1
            if ((mode == "--data-replay" && !report) != ($0 ~ /Data decision identity mismatch/)) bad=1
            if (retired != devices || !seen[display] || !seen[input]) bad=1
            if (seen["0018"] != (devices == 3)) bad=1
            step(7)
        }
        /protected peer stopped; DMA revoked/ { step(8) }
        /Data delivery withheld/ {
            if (quarantine != 9 || $(NF-1) != "serial=" serial) bad=1
            if ($NF != "operation=" (op ? op : 1)) bad=1
            step(9)
        }
        /IPM quarantined group/ { if (order != quarantine) bad=1; groups = groups ($NF + 0) }
        /IPM quarantined Data volume/ { if (groups != "35") bad=1; step(quarantine + 1) }
        /IPM confirmed device quarantine/ { step(quarantine + 2) }
        /IPM confirmed Data operation/ {
            if (order != 1 || $NF >= op || ++confirmed[$NF] != 1) bad=1
        }
        /IPM rejected Data completion|protected peer [0-9]+ Stopped/ { bad=1 }
        END {
            if (frame && refused != 1) bad=1
            if (issued["operation=1"] != (op > 1 || (issued_target && op == 1))) bad=1
            if (issued["operation=4"] != (issued_target && op == 4)) bad=1
            if (confirmed[1] != (op > 1) || confirmed[2] != (op == 4)) bad=1
            if (issued["operation=2"] != (op == 4 || (issued_target && op == 2))) bad=1
            if (bad || order != quarantine + 2) exit 1
        }
    ' "$SERIAL_LOG" || { tail -60 "$SERIAL_LOG"; exit 1; }
    exit 0
fi

if [[ ${1:-} == --file-stale ]]; then
    wait_for_quarantine
    awk '
        function step(n) { if (++order != n) bad=1 }
        { sub(/\r$/, "") }
        /IPM accepted dedicated Data volume/ { step(1) }
        /PCI DMA detached before reset:/ { if ($NF != 1) bad=1; step(2) }
        /PCI requester 0018 retired until reboot/ { step(3) }
        /IPM rejected Data metadata/ { step(4) }
        /IPM quarantined Data volume/ { step(5) }
        /IPM confirmed device quarantine/ { step(6) }
        /IPM verified Data metadata|IPM confirmed Data operation|IPM published Data test file|Data write lba=/ { bad=1 }
        END { if (bad || order != 6) exit 1 }
    ' "$SERIAL_LOG" || { tail -40 "$SERIAL_LOG"; exit 1; }
    exit 0
fi

if [[ ${1:-} == --directory-unbound ]]; then
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq 'stopped at Protected device peer unavailable' "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    awk '
        function step(n) { if (++order != n) bad=1 }
        /PCI bus masters disabled before protected dispatch/ { step(1) }
        /DMA remapping: AmdVi/ { step(2) }
        /IPM refused unbound Data directory/ { step(3) }
        /protected peer 4 Stopped/ { step(4) }
        /stopped at Protected device peer unavailable/ { step(5) }
        /IPM ready|System Domain 1 ready|PCI requester 0018 active|IPM confirmed Data operation/ { bad=1 }
        END { if (bad || order != 5) exit 1 }
    ' "$SERIAL_LOG" || { tail -30 "$SERIAL_LOG"; exit 1; }
    exit 0
fi

if [[ ${1:-} == --mask-deny ]]; then
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq '[mBoot] IPM denied Data request before issue' "$SERIAL_LOG" && exit 0
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    tail -40 "$SERIAL_LOG"
    exit 1
fi

if [[ ${1:-} == --file-metadata ]]; then
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq '[mBoot] IPM denied Data request before issue' "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    awk '
        /IPM accepted dedicated Data volume/ { accepted++ }
        /IPM verified Data metadata ranges=3/ { verified++ }
        /IPM published Data test file version 2 and verified readback/ { published++ }
        /measured Data metadata bytes=/ { measured=1; next }
        /IPM confirmed Data operation/ { measured=0 }
        /IPM denied Data request before issue/ {
            if (accepted != 1 || verified != 1 || published != 1 || !measured) bad=1
            rejected=1
            exit
        }
        END { if (bad || !rejected) exit 1 }
    ' "$SERIAL_LOG" || { tail -40 "$SERIAL_LOG"; exit 1; }
    exit 0
fi

if [[ ${1:-} == --file-flush-failure || ${1:-} == --file-moved || ${1:-} == --file-restart ||
      ${1:-} == --file-directory-readback-mismatch || ${1:-} == --file-directory-disclosure-mismatch ||
      ${1:-} == --file-directory-restart || -n $directory_fault ]]; then
    wait_for_quarantine
    awk -v mode="$1" '
        BEGIN {
            directory = (mode ~ /^--file-directory-/)
            restart = (mode == "--file-restart" || mode == "--file-directory-restart")
            mismatch = (mode == "--file-directory-readback-mismatch" || mode == "--file-directory-disclosure-mismatch")
            rejected_contents = restart || mismatch
            ranges = directory ? 4 : 2
            unlink_failure = (mode == "--file-directory-unlink-failure")
            bind_failure = (mode == "--file-directory-bind-failure")
            readback = (mode == "--file-directory-readback-failure")
            disclosure = (mode == "--file-directory-disclosure-failure" || mode == "--file-directory-disclosure-mismatch")
            content_failure = (mode == "--file-directory-content-failure" || readback || disclosure || mismatch)
            flush_serial = ranges + 4 + (unlink_failure ? 4 : content_failure ? 6 : bind_failure ? 3 : 0)
        }
        function step(n) { if (++order != n) bad=1 }
        { sub(/\r$/, "") }
        /IPM accepted dedicated Data volume/ { step(1) }
        /IPM verified Data metadata/ {
            if (order != 1 || $NF != "ranges=" ranges) bad=1
            verified++
        }
        /IPM approved executable slot/ {
            if (directory && ($6 != ++approved || approved > 6 || order != 1)) bad=1
        }
        /IPM confirmed Data operation 1$/ { if (order != 1 || verified != 1) bad=1; reads++ }
        /Data directory epoch requested$/ { if (++epochs != 1 || requests || order != 1) bad=1 }
        /Data directory submitted$/ { if (epochs != 1 || order != 1) bad=1; requests++ }
        /Data write lba=262136 sectors=8$/ {
            if (directory && (order != 1 || requests != (writes ? 4 : 2))) bad=1
            writes++
        }
        /Data write lba=262128 sectors=8$/ {
            if (directory && (order != 1 || requests != 5 || ++bindings != 1)) bad=1
        }
        /Data write lba=262128 sectors=1$/ {
            if (directory && (order != 1 || requests != 8 || ++updates != 1)) bad=1
        }
        /PCI DMA detached before reset:/ {
            if (verified != 1 || $NF != 1 || reads + 0 != (mode == "--file-moved" ? 0 : 1)) bad=1
            step(2)
        }
        /PCI requester 0018 retired until reboot/ { step(3) }
        /IPM rejected Data completion/ { if (rejected_contents) bad=1; step(4) }
        /IPM rejected Data file contents/ { if (!rejected_contents) bad=1; step(4) }
        /Data delivery withheld/ {
            if (readback || disclosure) {
                if ($(NF-1) != "serial=" (disclosure ? 16 : 15) || $NF != "operation=1") bad=1
            } else if (mode == "--file-moved") {
                if ($(NF-1) != "serial=3" || $NF != "operation=1") bad=1
            } else if (restart || $(NF-1) != "serial=" flush_serial || $NF != "operation=4") bad=1
            step(5)
        }
        /IPM quarantined Data volume/ { step(rejected_contents ? 5 : 6) }
        /IPM confirmed device quarantine/ { step(rejected_contents ? 6 : 7) }
        /IPM published Data test file|IPM confirmed Data operation [24]$/ { bad=1 }
        END {
            if (bad || order != (rejected_contents ? 6 : 7)) exit 1
            if (directory && (approved != 6 || epochs != 1 || requests != (unlink_failure ? 4 : disclosure ? 13 : content_failure ? 8 : bind_failure ? 5 : 2) ||
                bindings + 0 != (bind_failure || content_failure) || updates + 0 != content_failure ||
                writes + 0 != (restart ? 0 : unlink_failure ? 2 : 1))) exit 1
        }
    ' "$SERIAL_LOG" || { tail -40 "$SERIAL_LOG"; exit 1; }
    exit 0
fi

if [[ ${1:-} == --flush-failure ]]; then
    wait_for_quarantine
    awk '
        function step(n) { if (++order != n) bad=1 }
        { sub(/\r$/, "") }
        /IPM accepted dedicated Data volume/ { step(1) }
        /IPM confirmed Data operation 1$/ { step(2) }
        /IPM confirmed Data operation 2$/ { step(3) }
        /IPM approved executable slot 13 / { step(4) }
        /display mappings revoked: System and Driver/ { step(5) }
        /PCI DMA detached before reset:/ { if ($NF + 0 != 2) bad=1; step(6) }
        /PCI requester 0018 retired until reboot/ { if (order != 6 || disk++) bad=1 }
        /PCI requester 0028 retired until reboot/ { if (order != 6 || display++) bad=1 }
        /IPM rejected Data completion/ { if (!disk || !display) bad=1; step(7) }
        /protected peer stopped; DMA revoked/ { step(8) }
        /Data delivery withheld/ {
            if ($(NF-1) !~ /^serial=[1-9][0-9]*$/ || $NF != "operation=4") bad=1
            step(9)
        }
        /IPM quarantined group/ { if ($NF != 3) bad=1; step(10) }
        /IPM quarantined Data volume/ { step(11) }
        /IPM confirmed device quarantine/ { step(12) }
        /IPM confirmed Data operation 4$|IPM approved executable slot 15 |IPM denied executable slot/ { bad=1 }
        END { if (bad || order != 12) exit 1 }
    ' "$SERIAL_LOG" || { tail -60 "$SERIAL_LOG"; exit 1; }
    exit 0
fi

if [[ ${1:-} == --peer-failure || ${1:-} == --write-failure ]]; then
    wait_for_quarantine
    check_shutdown_time
    awk -v mode="$1" '
        function step(n) { if (++order != n) bad=1 }
        /IPM accepted dedicated Data volume/ { step(1) }
        /input mappings revoked: System and Driver/ { step(2) }
        /display mappings revoked: System and Driver/ { step(3) }
        /PCI DMA detached before reset:/ { if (detached++ || $NF + 0 < 1) bad=1 }
        /protected peer 2 Stopped/ { if (mode != "--peer-failure" || !detached) bad=1; step(4) }
        /IPM rejected Data completion/ { if (mode != "--write-failure" || !read_ok || !detached) bad=1; step(4) }
        /protected peer stopped; DMA revoked/ { step(5) }
        /IPM quarantined group/ { if (order != 5) bad=1; groups = groups ($NF + 0) }
        /IPM quarantined Data volume/ { if (groups != "35") bad=1; step(6) }
        /IPM confirmed device quarantine/ { step(7) }
        # 最初の書き込みより先に読み取り済みの Data をフラッシュする場合がある。
        /IPM confirmed Data operation/ {
            if (mode != "--write-failure" || order != 1) bad=1
            if ($NF ~ /^1\r?$/ && !read_ok) read_ok=1
            else if ($NF ~ /^4\r?$/ && read_ok && !flushed) flushed=1
            else bad=1
        }
        /Data delivery withheld/ {
            if (order != 5 || $(NF-1) !~ /^serial=[1-9][0-9]*$/) bad=1
            if (mode == "--peer-failure" && ($(NF-1) != "serial=1" || $NF !~ /^operation=1\r?$/)) bad=1
            if (mode == "--write-failure" && $NF !~ /^operation=2\r?$/) bad=1
            withheld++
        }
        END {
            if (bad || order != 7 || groups != "35") exit 1
            if (withheld != 1) exit 1
        }
    ' "$SERIAL_LOG" || { tail -60 "$SERIAL_LOG"; exit 1; }
    exit 0
fi

if [[ ${1:-} == --display-failure ]]; then
    [[ $VERSION == 8 || $VERSION == 9 ]] || exit 2
    wait_for_quarantine
    awk -v version="$VERSION" -v requester="$(printf '%04x' "$((slot << 3))")" '
        function step(n) { if (++order != n) bad=1 }
        /IPM approved display surface/ { step(1) }
        /display device active for Driver 5/ { step(2) }
        /Driver 5 reported panic/ { step(3) }
        index($0, "PCI requester " requester " retired until reboot") { step(4) }
        /IPM approved input: System RO, Driver RW, DMA excluded/ { input++ }
        /input mappings revoked: System and Driver/ { if (order != 4) bad=1; revoked++ }
        /IPM quarantined group/ { if (order != 6) bad=1; groups = groups ($NF + 0) }
        /display mappings revoked: System and Driver/ { step(5) }
        /display driver crashed; DMA revoked/ { step(6) }
        /IPM quarantined Data volume/ { step(7) }
        /IPM confirmed device quarantine/ { step(8) }
        /Driver reported first display update/ { bad=1 }
        END {
            if (bad || order != 8) exit 1
            if (version == 9 && (input != 1 || revoked != 1 || groups != "35")) exit 1
        }
    ' "$SERIAL_LOG" || { tail -100 "$SERIAL_LOG"; exit 1; }
    echo 'display quarantine: PASS'
    exit 0
fi

if [[ ${1:-} == --reject-profile || ${1:-} == --reject-window-size || ${1:-} == --reject-group ]]; then
    case "$1:${2:-display}:$VERSION" in
        --reject-profile:display:8|--reject-profile:input:9)
            marker='[mBoot] PCI contract rejected: UnsupportedDomainConfig' ;;
        --reject-window-size:input:9|--reject-group:input:9)
            marker='[mBoot] PCI contract rejected: InvalidManifest' ;;
        *) exit 2 ;;
    esac
    for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
        grep -Fq "$marker" "$SERIAL_LOG" && break
        kill -0 "$QEMU_PID" 2>/dev/null || break
        sleep 0.1
    done
    grep -F "$marker" "$SERIAL_LOG"
    ! grep -Eq 'boot services exited|\[Domain |IPM reserved|device active' "$SERIAL_LOG" || exit 1
    exit 0
fi

debug_expected=
if [[ $SYSTEM_IMAGE == mochios-system ]]; then
    expected='[Domain 1] [BOOT] Kernel initialization complete. Entering idle loop...'
    debug_expected='[Domain 1] [INFO]  Kernel initialization complete. Entering idle loop...'
elif [[ $SYSTEM_IMAGE == mochios ]]; then
    expected='[mBoot] mochiOS System Domain 1 ready'
else
    expected="[mBoot] bootstrap complete; $DOMAIN_COUNT Domain"
fi
reached_expected_state() {
    grep -Fq -e "$expected" -e "${debug_expected:-$expected}" "$SERIAL_LOG"
}

for ((attempt = 0; attempt < TIMEOUT_SECONDS * 10; attempt++)); do
    if grep -Fq '[mBoot] stopped at ' "$SERIAL_LOG" 2>/dev/null; then
        if [[ ($VERSION == 10 || $VERSION == 11) ]]; then
            tail -24 "$SERIAL_LOG" >&2
            exit 1
        fi
        break
    fi
    marker_ready=1
    if [[ -n $DESKTOP_MARKER ]] \
        && ! grep -Fq "$DESKTOP_MARKER" "$SERIAL_LOG" 2>/dev/null; then
        marker_ready=0
    fi
    if [[ $VERSION == 8 || $VERSION == 9 ]] && ! grep -Fq '[mBoot] Driver reported first display update' "$SERIAL_LOG"; then
        marker_ready=0
    fi
    if [[ $VERSION == 8 || $VERSION == 9 || ($VERSION == 10 || $VERSION == 11) ]] && ! grep -Fq '[mBoot] IPM renewed device lease' "$SERIAL_LOG"; then
        marker_ready=0
    fi
    if [[ $VERSION == 9 || ($VERSION == 10 || $VERSION == 11) ]] && ! grep -Fq '[mBoot] input page queried by Domain 6' "$SERIAL_LOG"; then
        marker_ready=0
    fi
    if reached_expected_state 2>/dev/null \
        && { [[ $HARDWARE_BOOTSTRAP_ID == 0 ]] \
            || grep -Fq "[mBoot] Hardware Domain $HARDWARE_BOOTSTRAP_ID ready" "$SERIAL_LOG" 2>/dev/null; } \
        && [[ $marker_ready == 1 ]]; then
        break
    fi
    kill -0 "$QEMU_PID" 2>/dev/null || break
    sleep 0.1
done
reached_expected_state || {
    sed -n '1,200p' "$SERIAL_LOG" >&2
    echo "hypervisor image did not reach its expected Domain state" >&2
    exit 1
}
if [[ $PROTECTED == 1 ]]; then
    grep -Fq '[mBoot] PCI bus masters disabled before protected dispatch' "$SERIAL_LOG" || {
        echo 'PCI isolation was not confirmed' >&2
        exit 1
    }
    readiness='[mBoot] IPM ready; protected dispatch enabled'
    if [[ $SYSTEM_IMAGE == mochios-system ]]; then
        readiness='[mBoot] IPM ready; device dispatch disabled'
        if [[ $("$ROOT/scripts/config-value.pl" "$CONFIG" process_create) == 3 ]]; then
            readiness='[mBoot] IPM ready; protected dispatch enabled'
            control=$("$ROOT/scripts/config-value.pl" "$CONFIG" process_control)
            if [[ ${HV_TEST_SYSTEM_PROCESS:-0} == @(4|9) ]]; then
                source "$ROOT/scripts/nested-fault.sh"
                fault=$(grep -F '[mBoot] Domain 3 crashed and was isolated:' "$SERIAL_LOG" | tr -d '\r')
                target=0x31000
                if [[ -n $("$ROOT/scripts/config-value.pl" "$CONFIG" application_share) ]]; then
                    target=0x32000
                fi
                nested_page_fault "$fault" write "$target"
            fi
            awk -v application="$application" -v control="$control" -v process_test="${HV_TEST_SYSTEM_PROCESS:-0}" '
                BEGIN {
                    fault = process_test == 4 || process_test == 9
                    voluntary = process_test == 3 || process_test == 8
                    retry = process_test >= 7 && process_test <= 9
                }
                index($0, "[mBoot] EA process manifest verified") { signed++ }
                index($0, "[mBoot] Application 3 created, execution held") { if (signed != 1) exit 1; created++ }
                index($0, "[mBoot] Application 3 initial thread admitted") { if (created != 1) exit 1; admitted++ }
                index($0, "[mBoot] Domain 3 crashed and was isolated:") {
                    if (!fault || admitted != 1) exit 1
                    isolated++
                }
                /IPM approved Linux executable pages count=[1-9][0-9]* Application 3/ {
                    if (admitted != 1) exit 1
                    approved++
                }
                index($0, "[Domain 3] mochiOS Linux application init started") {
                    if (admitted != 1 || approved != 1) exit 1
                    started++
                }
                index($0, "[mBoot] Application 3 completed") { if (admitted != 1) exit 1; completed++ }
                index($0, "[Domain 1] IPM initial thread committed") { if (admitted != 1) exit 1; confirmed++ }
                index($0, "[mBoot] Application 3 execution stopped") { if (admitted != 1) exit 1; stopped++ }
                index($0, "[mBoot] Application 3 terminated") { if (stopped != 1) exit 1; ended++ }
                index($0, "[Domain 4] IPM application record retired") {
                    if ((fault ? isolated : voluntary ? completed : ended) != 1) exit 1
                    retired++
                }
                index($0, "[Domain 1] IPM process control committed") {
                    if (retry ? (ended + completed + isolated != 1 || retired) : retired != 1) exit 1
                    committed++
                }
                END {
                    if (signed != 1 || created != 1 || admitted != 1 || confirmed != 1) exit 1
                    if (application == "linux-application") {
                        if (control != 3 || process_test || isolated || completed || stopped || ended || retired || committed || started != 1) exit 1
                    } else if (fault) {
                        if (control != 3 || isolated != 1 || completed || stopped || ended || retired != 1 || committed != 1) exit 1
                    } else if (voluntary) {
                        if (control != 3 || completed != 1 || stopped || ended || retired != 1 || committed != 1) exit 1
                    } else if (control == 3) {
                        if (completed || stopped != 1 || ended != 1 || retired != 1 || committed != 1) exit 1
                    } else if (completed != 1 || stopped || ended || retired || committed) exit 1
                }
            ' "$SERIAL_LOG"
        fi
        window_operation=
        if [[ -n $("$ROOT/scripts/config-value.pl" "$CONFIG" memory_allocate) ]]; then
            window_operation=allocation
            window_event='EA reserved window initialized'
        elif [[ -n $("$ROOT/scripts/config-value.pl" "$CONFIG" memory_transfer) ]]; then
            window_operation=transfer
            window_event='EA transfer window cleared'
        fi
        if [[ -n $window_operation ]]; then
            readiness='[mBoot] IPM ready; protected dispatch enabled'
            awk -v op="$window_operation" -v event="$window_event" '
                index($0, "[mBoot] EA " op " manifest verified") { signed++ }
                index($0, "[mBoot] " event) { if (signed != 1) exit 1; cleared++ }
                index($0, "[Domain 1] IPM memory " op " committed") { if (cleared != 1) exit 1; committed++ }
                END { if (signed != 1 || cleared != 1 || committed != 1) exit 1 }
            ' "$SERIAL_LOG"
        fi
        if [[ -n $("$ROOT/scripts/config-value.pl" "$CONFIG" mnu_queries) ||
              -n $("$ROOT/scripts/config-value.pl" "$CONFIG" mnu_effects) ]]; then
            grep -Fq '[mBoot] IPM query port 17 ready; memory dispatch disabled' "$SERIAL_LOG"
            grep -Fq '[Domain 1] IPM query channel verified' "$SERIAL_LOG"
            if [[ ${HV_TEST_SYSTEM_EFFECT:-0} == 1 ]]; then
                grep -Fq '[Domain 1] IPM signed effect verified' "$SERIAL_LOG"
            elif grep -Fq '[Domain 1] IPM signed effect verified' "$SERIAL_LOG"; then
                echo 'unexpected effect execution during normal startup' >&2
                exit 1
            fi
            if [[ ${HV_TEST_SYSTEM_QUERY:-0} == 1 ]]; then
                grep -Fq '[Domain 1] IPM signed query verified' "$SERIAL_LOG"
            elif grep -Fq '[Domain 1] IPM signed query verified' "$SERIAL_LOG"; then
                echo 'unexpected query execution during normal startup' >&2
                exit 1
            fi
        fi
        if [[ $DATA_PROFILE == 1 ]]; then
            readiness='[mBoot] IPM ready; protected dispatch enabled'
            grep -Fq '[mBoot] DMA remapping: AmdVi' "$SERIAL_LOG"
            grep -Fq '[mBoot] IPM accepted dedicated Data volume' "$SERIAL_LOG"
            grep -Fq '[mBoot] IPM confirmed Data operation 1' "$SERIAL_LOG"
        fi
        if grep -Fq '[mBoot] IPM accepted mediated PCI inventory' "$SERIAL_LOG"; then
            echo 'unexpected device inventory in the isolated System profile' >&2
            exit 1
        fi
        if [[ $VERSION == 8 || $VERSION == 9 ]]; then
            grep -Fq '[mBoot] IPM approved display surface: System RW, Driver RO, DMA excluded' "$SERIAL_LOG"
            if [[ $VERSION == 9 ]]; then
                grep -Fq '[mBoot] IPM approved input: System RO, Driver RW, DMA excluded' "$SERIAL_LOG"
                for event in 'input device active for Driver 6' 'Driver 6 reported input ready' \
                    'input page queried by Domain 1' 'input page queried by Domain 6'; do
                    grep -Fq "[mBoot] $event" "$SERIAL_LOG" || { tail -60 "$SERIAL_LOG"; exit 1; }
                done
            fi
            grep -Fq '[mBoot] IPM renewed device lease' "$SERIAL_LOG"
            grep -Fq '[mBoot] IPM reserved display device' "$SERIAL_LOG"
            # 署名した全ページの公開後に限って機器の準備完了を認める。
            awk '
                /Driver [56]/ { id = substr($0, index($0, "Driver ") + 7, 1) }
                /Linux executable list verified: .* pages for Driver [56]/ {
                    if (state[id] || $6 <= 0) bad=1
                    remaining[id]=$6
                    state[id]=1
                }
                /IPM approved code page .* for Driver [56] count=/ {
                    if (state[id] != 1) bad=1
                    state[id]=2
                }
                /Linux executable pages frozen count=.* Driver [56]/ {
                    if (state[id] != 2 || ++programs[id] > (id == 5 ? 2 : 1)) bad=1
                    pending[id]=pages()
                    if (!pending[id] || pending[id] > remaining[id]) bad=1
                    state[id]=3
                }
                /IPM approved Linux executable pages count=.* Driver [56]/ {
                    if (state[id] != 3 || pending[id] != pages()) bad=1
                    remaining[id]-=pending[id]
                    state[id]=2
                }
                /Driver 5 reported framebuffer ready|Driver 6 reported input ready/ {
                    if (state[id] != 2 || remaining[id]) bad=1
                    state[id]=4
                }
                function pages() {
                    if (!match($0, /count=[0-9]+/)) return 0
                    return substr($0, RSTART+6, RLENGTH-6)+0
                }
                END { exit (bad || state[5] != 4 || state[6] != expected) }
            ' expected=$(( (VERSION - 8) * 4 )) "$SERIAL_LOG"
            grep -Fq '[mBoot] display device active for Driver 5' "$SERIAL_LOG"
            grep -Fq '[mBoot] Driver reported first display update' "$SERIAL_LOG"
            grep -Fq '[mBoot] Driver 5 reported framebuffer ready' "$SERIAL_LOG"
        elif [[ ($VERSION == 10 || $VERSION == 11) && ${HV_USB_BOOT:-0} == 1 ]]; then
            readiness='[mBoot] IPM ready; protected dispatch enabled'
            if [[ $IOMMU_TEST == intel ]]; then
                grep -Fq '[mBoot] VT-d interrupt remapping ready' "$SERIAL_LOG"
            fi
            printf -v selected '%04x' "$((input_slot << 3))"
            if [[ $VERSION == 11 ]]; then
                if [[ ${HV_USB_PEER_MSI:-0} == 1 ]]; then
                    grep -Fq '[mBoot] PCI 0030 bytes=16384 single MSI reserved' "$SERIAL_LOG"
                else
                    grep -Fq '[mBoot] xHCI 0030 BAR0 offset=0 bytes=12288 interrupts=2 MSI-X reserved' "$SERIAL_LOG"
                fi
                grep -Fq '[mBoot] input device active for Driver 5' "$SERIAL_LOG"
                grep -Fq '[mBoot] Driver 5 reported input ready' "$SERIAL_LOG"
                grep -Fq '[mBoot] input page queried by Domain 5' "$SERIAL_LOG"
                [[ $(grep -Fc '[mBoot] input page queried by Domain 1' "$SERIAL_LOG") == 2 ]]
            else
                grep -Fxq "[mBoot] selected signed input requester $selected"$'\r' "$SERIAL_LOG"
            fi
            if [[ ${HV_USB_INPUT_MSI:-0} == 1 ]]; then
                grep -Fxq "[mBoot] PCI $selected bytes=16384 single MSI reserved"$'\r' "$SERIAL_LOG"
                grep -Fq "[mBoot] PCI IRQ $selected Driver 6 Msi base=" "$SERIAL_LOG"
            else
                grep -Fxq "[mBoot] xHCI $selected BAR0 offset=0 bytes=12288 interrupts=2 MSI-X reserved"$'\r' "$SERIAL_LOG"
            fi
            python3 -B "$ROOT/scripts/usb_handoff.py" "$SERIAL_LOG" "$selected" "$media_bus" "$VERSION"
            grep -Fq '[mBoot] starting mDriver Linux' "$SERIAL_LOG"
            grep -Fq '[mBoot] input device active for Driver 6' "$SERIAL_LOG"
            grep -Fq '[mBoot] Driver 6 reported input ready' "$SERIAL_LOG"
            grep -Fq '[mBoot] IPM renewed device lease' "$SERIAL_LOG"
        elif grep -Fq '[mBoot] starting mDriver Linux' "$SERIAL_LOG"; then
            echo 'unexpected mDriver launch in the isolated System profile' >&2
            exit 1
        fi
    fi
    grep -Fq "$readiness" "$SERIAL_LOG" || {
        echo "protected boot did not confirm IPM readiness" >&2
        exit 1
    }
fi
if [[ ${HV_USB_BOOT:-0} == 1 ]]; then
    grep -Fq "[mBoot] virtualization: $backend" "$SERIAL_LOG"
    grep -Fq "[mBoot] DMA remapping: $remapper" "$SERIAL_LOG"
    grep -Fq '[Domain 1] [BOOT] init registered' "$SERIAL_LOG"
    grep -Fq '[mBoot] System snapshot verified at LBA ' "$SERIAL_LOG"
    grep -Fq '[mBoot] System snapshot payload read' "$SERIAL_LOG"
    awk '
        /IPM approved executable slot/ && $6 <= 17 { if ($6 != ++slot) bad=1 }
        /IPM denied executable slot/ { bad=1 }
        END { if (bad || slot != 17) exit 1 }
    ' "$SERIAL_LOG" || { echo 'USB boot did not admit all services through Binder' >&2; exit 1; }
    if [[ ${HV_USB_HID:-0} == 1 ]]; then
        for marker in 'IPM reserved input device' 'IPM approved input: System RO, Driver RW, DMA excluded' \
                      'input page queried by Domain 1' 'input page queried by Domain 6'; do
            grep -Fxq "[mBoot] $marker"$'\r' "$SERIAL_LOG" || {
                echo "missing USB input evidence: $marker" >&2
                exit 1
            }
        done
        if grep -Fq '[mBoot] i8042 polling ready=true' "$SERIAL_LOG"; then
            echo 'unexpected legacy input during USB HID test' >&2
            exit 1
        fi
    else
        grep -Fq '[mBoot] i8042 polling ready=true' "$SERIAL_LOG"
    fi
    if (( secure_boot )); then
        grep -Fq '[mBoot] UEFI SecureBoot=1 SetupMode=0' "$SERIAL_LOG"
    fi
    grep -Fq '[mBoot] live console first display update' "$SERIAL_LOG"
    if [[ ${HV_USB_HID:-0} == 1 ]]; then
        hid_mode=--live-hid
        if [[ ${HV_USB_DISCONNECT:-0} == 1 ]]; then hid_mode=--live-disconnect; fi
        python3 "$ROOT/scripts/check-display.py" "$WORK/display.qmp" "$hid_mode" | tee "$evidence/input.log"
    else
        python3 "$ROOT/scripts/check-display.py" "$WORK/display.qmp" --live
    fi
fi
if [[ -n $DESKTOP_MARKER ]]; then
    grep -Fq "$DESKTOP_MARKER" "$SERIAL_LOG" || {
        sed -n '1,260p' "$SERIAL_LOG" >&2
        echo "desktop marker was not reached: $DESKTOP_MARKER" >&2
        exit 1
    }
fi
if [[ $HARDWARE_BOOTSTRAP_ID != 0 ]]; then
    grep -Fq "[mBoot] Hardware Domain $HARDWARE_BOOTSTRAP_ID ready" "$SERIAL_LOG" || {
        sed -n '1,200p' "$SERIAL_LOG" >&2
        echo 'Hardware Domain did not query devices and become ready' >&2
        exit 1
    }
fi
if [[ $GPU_TEST == 1 && $PROTECTED != 1 ]]; then
    grep -Eq '\[mBoot\].*(display|Display).*(Hardware Domain|Domain 2|handed off)|mboot-pci.*display' "$SERIAL_LOG" || {
        sed -n '1,240p' "$SERIAL_LOG" >&2
        echo 'mDriver did not claim an automatically discovered display controller' >&2
        exit 1
    }
fi
grep -E '\[mBoot\]|\[Domain' "$SERIAL_LOG"
if [[ $VERSION == 8 || $VERSION == 9 ]]; then
    python3 "$ROOT/scripts/check-display.py" "$WORK/display.qmp" || {
        tail -12 "$SERIAL_LOG" >&2
        exit 1
    }
    if [[ -n ${HV_ACCOUNT_SLOT:-} ]]; then
        case $HV_ACCOUNT_SLOT in
            15) screen=--login ;;
            17)
                screen=--desktop
                # 追加の読み取り専用起動では警告が入力を受け取る。通常の 2 回は両方で操作を確認する。
                if [[ $VERSION == 9 && ${HV_SYSTEM_TRIAL:-} != unclean ]]; then screen=--input; fi
                ;;
            *) exit 2 ;;
        esac
        ready="[mBoot] IPM approved executable slot $HV_ACCOUNT_SLOT count="
        for ((probe=0; probe < TIMEOUT_SECONDS * 10; probe++)); do
            grep -Fq "$ready" "$SERIAL_LOG" && break
            grep -Fq '[mBoot] stopped at ' "$SERIAL_LOG" && break
            kill -0 "$QEMU_PID" 2>/dev/null || break
            sleep 0.1
        done
        tail -10 "$SERIAL_LOG"
        grep -Fq "$ready" "$SERIAL_LOG"
        python3 "$ROOT/scripts/check-display.py" "$WORK/display.qmp" "$screen" || {
            if [[ -n ${HV_SYSTEM_EVIDENCE:-} && -f $WORK/display.ppm ]]; then
                cp "$WORK/display.ppm" "$HV_SYSTEM_EVIDENCE/failed-display.ppm"
            fi
            tail -15 "$SERIAL_LOG" >&2
            exit 1
        }
    fi
    ! grep -Fq '[mBoot] stopped at ' "$SERIAL_LOG" || exit 1
fi
if [[ ${HV_USB_BOOT:-0} == 1 && ${HV_USB_HID:-0} == 1 ]]; then
    sha256sum --check "$evidence/inputs.sha256"
    cp "$SERIAL_LOG" "$evidence/serial.log"
    (cd "$evidence" && sha256sum inputs.sha256 environment.txt input.log serial.log > SHA256SUMS)
fi
echo 'test-disk-image: PASS'
