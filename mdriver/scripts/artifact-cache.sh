#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
artifacts=output/artifacts
sources=(board/mdriver/patches init package/mdriver-init scripts Makefile external.mk external.desc Config.in)
case "$2" in
    generic) sources+=(board/mdriver/linux.config gpu package/mdriver-gpu configs/mdriver_x86_64_defconfig) ;;
    input)
        artifacts+=/input
        sources+=(board/mdriver/input.config configs/mdriver_input_x86_64_defconfig)
        ;;
    *) exit 2 ;;
esac

digest() {
    find "${sources[@]}" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
}

verify_files() (
    cd "$artifacts" || exit 1
    # 一覧の欠落や余分なパスも拒否する。検査対象は一覧から取得しない。
    sha256sum vmlinux initramfs.cpio linux.config | cmp -s - SHA256SUMS
)

case "$1" in
    digest) digest ;;
    prepare)
        # Buildroot は構成から外れたパッケージを自動で取り除かない。
        [[ $2 == generic ]]
        state=output/.generic-config
        sources=(configs/mdriver_x86_64_defconfig Config.in external.mk external.desc
            scripts/setup-buildroot.sh board/mdriver/patches/linux-headers
            package/mdriver-init/Config.in package/mdriver-gpu/Config.in)
        config=$(digest)
        if [[ ! -f $state || "$config" != "$(cat "$state")" ]]; then
            if [[ -d output/build ]]; then
                scripts/buildroot-make.sh clean
            fi
            printf '%s\n' "$config" >"$state"
        fi
        ;;
    verify)
        test -s "$artifacts/inputs"
        printf '%s\n' "$3" | cmp -s - "$artifacts/inputs"
        verify_files
        ;;
    record)
        current=$(digest)
        if [[ $current != "$3" ]]; then
            echo "mDriver inputs changed during build" >&2
            exit 1
        fi
        verify_files
        printf '%s\n' "$current" >"$artifacts/inputs.new"
        mv "$artifacts/inputs.new" "$artifacts/inputs"
        ;;
    *) exit 2 ;;
esac
