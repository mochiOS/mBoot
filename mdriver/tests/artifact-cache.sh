#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp -R board configs gpu init package scripts Makefile external.mk external.desc Config.in "$work"
cd "$work"

cache=scripts/artifact-cache.sh
reject() {
    if "$@" >/dev/null 2>&1; then
        echo "unexpected cache hit: $*" >&2
        exit 1
    fi
}

for profile in generic input; do
    directory=output/artifacts
    if [[ $profile == input ]]; then directory+=/input; fi
    mkdir -p "$directory"
    digest=$("$cache" digest "$profile")
    (
        cd "$directory"
        for name in vmlinux initramfs.cpio linux.config; do
            printf '%s\n' "$name" >"$name"
        done
        sha256sum vmlinux initramfs.cpio linux.config >SHA256SUMS
    )
    "$cache" record "$profile" "$digest"
    "$cache" verify "$profile" "$digest"

    for name in vmlinux initramfs.cpio linux.config; do
        mv "$directory/$name" "$directory/$name.saved"
        reject "$cache" verify "$profile" "$digest"
        echo changed >"$directory/$name"
        reject "$cache" verify "$profile" "$digest"
        mv "$directory/$name.saved" "$directory/$name"
    done
    mv "$directory/SHA256SUMS" "$directory/checksums"
    head -2 "$directory/checksums" >"$directory/SHA256SUMS"
    reject "$cache" verify "$profile" "$digest"
    mv "$directory/checksums" "$directory/SHA256SUMS"

    # 入力を変えたまま以前の成果物を確定できないことも確認する。
    touch init/new-source.c
    reject "$cache" verify "$profile" "$("$cache" digest "$profile")"
    reject "$cache" record "$profile" "$digest"
    rm init/new-source.c
    "$cache" verify "$profile" "$("$cache" digest "$profile")"
done

touch output/.artifacts-ready
make --no-print-directory build build-offline input
"$cache" prepare generic
test "$(wc -l <output/.generic-config)" = 1
mkdir output/input-build
"$cache" prepare input output/input-build
cp output/input-build/.input-config before
echo '# toolchain change' >>scripts/buildroot-make.sh
"$cache" prepare input output/input-build
reject cmp before output/input-build/.input-config
sed -i '$d' scripts/buildroot-make.sh
touch gpu/test.c
reject "$cache" verify generic "$("$cache" digest generic)"
"$cache" verify input "$("$cache" digest input)"
touch board/mdriver/patches/linux/new.patch
reject "$cache" verify input "$("$cache" digest input)"
echo 'artifact-cache: PASS'
