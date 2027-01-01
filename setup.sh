#!/usr/bin/env bash
set -euo pipefail

root_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mdriver_dir="$root_dir/mdriver"
config_file="${MBOOT_CONFIG:-$root_dir/config/qemu.toml}"
mnu_dir="${MNU_DIR:-$root_dir/../core}"

need_command() {
    command -v "$1" >/dev/null 2>&1 || {
        printf 'mBoot setup: %s was not found\n' "$1" >&2
        exit 1
    }
}

if (( $# > 1 )) || [[ $# == 1 && $1 != --image ]]; then
    echo "usage: setup.sh [--image]" >&2
    exit 2
fi

for command_name in bash make perl sha256sum rustup cargo; do
    need_command "$command_name"
done

toolchain=$(perl "$root_dir/scripts/config-value.pl" "$config_file" toolchain)

# イメージ組み立てには指定済みのカーネルと initramfs を使う。
if [[ $# == 0 ]]; then
    need_command curl
    need_command tar
    "$mdriver_dir/scripts/setup-buildroot.sh"
    make -C "$mdriver_dir" defconfig
    make -C "$mdriver_dir" source
fi

if ! rustup run "$toolchain" rustc --version >/dev/null 2>&1; then
    rustup toolchain install "$toolchain" --profile minimal --component rust-src
elif ! rustup component list --toolchain "$toolchain" --installed \
        | grep -Fxq rust-src; then
    rustup component add --toolchain "$toolchain" rust-src
fi
cargo "+$toolchain" fetch --manifest-path "$root_dir/Cargo.toml"
if [[ -f "$mnu_dir/Cargo.toml" ]]; then
    cargo "+$toolchain" fetch --manifest-path "$mnu_dir/Cargo.toml"
fi

if [[ $# != 0 ]]; then
    exit 0
fi

mkdir -p "$mdriver_dir/.cache"
{
    printf 'buildroot=2025.02.16\n'
    printf 'toolchain=%s\n' "$toolchain"
    printf 'config=%s\n' "$config_file"
} >"$mdriver_dir/.cache/setup-complete.new"
mv "$mdriver_dir/.cache/setup-complete.new" "$mdriver_dir/.cache/setup-complete"

printf 'mBoot setup complete\n'
