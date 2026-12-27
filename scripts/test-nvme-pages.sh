#!/usr/bin/env bash
set -euo pipefail

make=$1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

if [[ -z $MDRIVER_KERNEL || -z $MDRIVER_INITRAMFS ]]; then
    "$make" -C mdriver build
fi
export MDRIVER_KERNEL=${MDRIVER_KERNEL:-$PWD/mdriver/output/artifacts/vmlinux}
export MDRIVER_INITRAMFS=${MDRIVER_INITRAMFS:-$PWD/mdriver/output/artifacts/initramfs.cpio}

single=config/qemu-isolated-nvme.toml
build=("$make" OUTPUT_DIR="$work" IMAGE="$work/mochiOS.img" MDRIVER_KERNEL="$MDRIVER_KERNEL" MDRIVER_INITRAMFS="$MDRIVER_INITRAMFS")
"${build[@]}" image CONFIG="$single" MOCHIOS_SYSTEM_ELF=
export MOCHIOS_SYSTEM_ELF="$MOCHIOS_SYSTEM_DIR/target/x86_64-unknown-none/release/mochios-system"
export HV_EXPECT_EXEC_PAGES=1

# 署名ごとにイメージを作り直し、同じ構成での障害と期限切れも調べる。
run_cases() {
    local mode=$1 config=$2 scenario
    shift 2
    bash scripts/development-image.sh "$mode" "${build[@]}" image CONFIG="$config" MOCHIOS_SYSTEM_ELF="$MOCHIOS_SYSTEM_ELF"
    for scenario in "$@"; do
        echo "Testing $scenario"
        bash scripts/test-device-io.sh "$scenario" "$work/mochiOS.img"
    done
}

run_cases nvme-code-batch-pages "$single" nvme-code-batch nvme-release nvme-failure nvme-timeout
run_cases system-pages config/qemu-isolated-pair.toml nvme-pair nvme-pair-release nvme-pair-timeout nvme-pair-timeout-reverse nvme-pair-failure
run_cases nvme-pages-reject "$single" nvme-pages-reject
