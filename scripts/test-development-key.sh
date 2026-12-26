#!/usr/bin/env bash
set -euo pipefail

# CI では仮想化環境を必要としない小さな ELF で署名経路を検査する。
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work" MDRIVER_KERNEL="$work/kernel"
unset MBOOT_CODE_RULE_KEY MBOOT_CODE_RULE MBOOT_DEVELOPMENT_WINDOW_MS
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

# PCI 契約と実行ページは同じ一時鍵で署名する。
mkdir "$work/window-test"
printf 'pages' > "$work/window-test/pages.body"
python3 scripts/sign-development-rule.py "$work/window-test" --pages-only --window config/qemu-system-display.toml
for name in pages window; do
    tail -c 64 "$work/window-test/$name" > "$work/signature"
    openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$work/window-test/rule.der" \
        -in "$work/window-test/$name.body" -sigfile "$work/signature"
done
test "$(wc -c < "$work/window-test/window.body")" -eq 66
if MBOOT_PCI_WINDOW="$work/window-test/window" bash "$script" nvme-code true 2>/dev/null; then exit 1; fi
# 画面用と入力用の署名は同じ起動鍵で作り、内容を交換できないことを確認する。
python3 - "$work" <<'PYTHON'
from pathlib import Path
import os
import runpy
import sys

work = Path(sys.argv[1])
window = (work / "window-test/window.body").read_bytes()
assert window[26:30] == (3_600_000).to_bytes(4, "little")

original = Path("config/qemu-system-input.toml").read_text()
config = work / "input.toml"
bodies = runpy.run_path("scripts/sign-development-rule.py")["window_bodies"]
for field, before, after in [("domain", 6, 5), ("group", 5, 3), ("requester", "0x38", "0x28"),
                             ("requester", "0x38", "0x18")]:
    config.write_text(original.replace(f"{field} = {before}", f"{field} = {after}"))
    try:
        bodies(config, False)
    except ValueError:
        continue
    raise AssertionError(field)
config.write_text(original)

# 版 9 の拒否試験では入力の用途番号以外を変えない。
valid = bodies(config, False)
invalid = bodies(config, True)
assert valid["window"] == invalid["window"]
assert valid["input"][19] == 5
assert invalid["input"] == valid["input"][:19] + b"\xff" + valid["input"][20:]

for value in ("", "0", "-1", "1.5", "3600001", "86400001"):
    os.environ["MBOOT_DEVELOPMENT_WINDOW_MS"] = value
    try:
        bodies(config, False)
    except ValueError:
        continue
    raise AssertionError(value)
PYTHON

# 短期の利用期限も両方の署名対象に含める。
MBOOT_DEVELOPMENT_WINDOW_MS=1234 python3 scripts/sign-development-rule.py "$work/window-test" \
    --pages-only --window "$work/input.toml"
python3 - "$work/window-test" <<'PYTHON'
from pathlib import Path
import sys

for name in ("window", "input"):
    body = (Path(sys.argv[1]) / (name + ".body")).read_bytes()
    assert body[26:30] == (1234).to_bytes(4, "little")
PYTHON
cat "$work/window-test/window" "$work/window-test/input" | cmp - "$work/window-test/windows"
for name in window input; do
    tail -c 64 "$work/window-test/$name" > "$work/signature"
    openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$work/window-test/rule.der" \
        -in "$work/window-test/$name.body" -sigfile "$work/signature"
done
if openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$work/window-test/rule.der" \
    -in "$work/window-test/window.body" -sigfile "$work/signature" >/dev/null 2>&1; then exit 1; fi
rm -r -- "$work/window-test"

# 外部指定との混在、ビルド失敗、失敗後の一時ファイル残留を検出する。
if MBOOT_CODE_RULE_KEY="$work/first.der" bash "$script" nvme-code true 2>/dev/null; then exit 1; fi
if MBOOT_CODE_RULE="$work/first.rule" bash "$script" nvme-code true 2>/dev/null; then exit 1; fi
if bash "$script" nvme-code false; then exit 1; fi
test -z "$(find "$work" -mindepth 1 -type d -print -quit)"
echo 'development-key: PASS'
