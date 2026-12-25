#!/usr/bin/env bash
set -euo pipefail

# CI では仮想化環境を必要としない小さな ELF で署名経路を検査する。
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work" MDRIVER_KERNEL="$work/kernel"
unset MBOOT_CODE_RULE_KEY MBOOT_CODE_RULE
printf '.text\n.fill 12288,1,0xcc\n' | as --64 -o "$MDRIVER_KERNEL"
script=scripts/development-image.sh

for run in first second; do
    bash "$script" nvme-code-batch bash -eu -c '
        cp "$MBOOT_CODE_RULE_KEY" "$TMPDIR/$1.der"
        cp "$MBOOT_CODE_RULE" "$TMPDIR/$1.rule"
    ' _ "$run"
done

head -c -64 "$work/first.rule" > "$work/body"
tail -c 64 "$work/first.rule" > "$work/signature"
verify() {
    openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$work/$1.der" \
        -in "$work/body" -sigfile "$work/signature"
}
verify first
if verify second >/dev/null 2>&1; then exit 1; fi

# 外部指定との混在、ビルド失敗、失敗後の一時ファイル残留を検出する。
if MBOOT_CODE_RULE_KEY="$work/first.der" bash "$script" nvme-code true 2>/dev/null; then exit 1; fi
if MBOOT_CODE_RULE="$work/first.rule" bash "$script" nvme-code true 2>/dev/null; then exit 1; fi
if bash "$script" nvme-code false; then exit 1; fi
test -z "$(find "$work" -mindepth 1 -type d -print -quit)"
echo 'development-key: PASS'
