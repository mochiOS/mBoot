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

# アプリの一覧は System と同じ鍵で署名し、機器用の一覧との混在を拒否する。
(
    signer="$PWD/scripts/sign-development-rule.py"
    cd "$work"
    mkdir application-test
    cd application-test
    printf 'pages' > pages.body
    printf 'mBoot-LinuxExec1\001\000\000\000\001\000\000\000' > application.body
    head -c 104 /dev/zero >> application.body
    python3 "$signer" . --pages-only
    test "$(od -An -tu1 -j24 -N1 application | tr -d ' ')" = 3
    head -c -64 application > body
    tail -c 64 application > signature
    openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey rule.der -in body -sigfile signature
    cp application.body driver.body
    if python3 "$signer" . --pages-only 2>/dev/null; then exit 1; fi
)
rm -r "$work/application-test"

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
# 実命令の規則は ELF の仮想番地と物理番地を区別し、元命令も照合する。
if bash "$script" nvme-code-alt true 2>/dev/null; then exit 1; fi
as --64 -o "$work/call.o" <<'ASM'
.text
.global mboot_hypercall, mboot_call_slow, mboot_call_svm
mboot_call_slow:
    ret
mboot_call_svm:
    ret
.balign 4096, 0xcc
    # 呼び出し方式の切替より前にも、署名対象となる変更を置く。
14: .byte 0x90,0x90,0x90
    .pushsection .altinstructions,"a"
    .long 14b - .,15f - .,308
    .byte 3,3
    .popsection
    .pushsection .altinstr_replacement,"ax"
15: .byte 0x0f,0x01,0xcb
    .popsection
.balign 4096,0xcc
    .fill 16,1,0x90
mboot_hypercall:
    endbr64
    jmp mboot_call_slow
.balign 4096, 0xcc
    .fill 416*4096,1,0xcc
    .pushsection .rodata,"a"
    .balign 8
__start_static_call_sites:
    .popsection
.macro probe_page id
    .set feature,\id
1:  jmp __x86_return_thunk
3:  .quad 0x0123456789abcdef
4:  jmp 5f
    .fill 8,1,0x90
6:  nop
9:  lock incl (%rax)
10: call __x86_indirect_thunk_array
11: call __SCT__probe
12: call *pv_ops(%rip)
    .pushsection .altinstr_replacement,"ax"
13: call BUG_func
    .popsection
    .pushsection .altinstructions,"a"
    .long 12b - .,13b - .,131189
    .byte 6,5
    .popsection
    .pushsection .rodata,"a"
    .long 11b - ., __SCK__probe - .
    .popsection
    .pushsection .retpoline_sites,"a"
    .long 10b - .
    .popsection
    .pushsection .smp_locks,"a"
    .long 9b - .
    .popsection
    .pushsection .altinstr_aux,"ax"
5:  .byte 0xf6,0x05
    .long boot_cpu_data + 48 + (feature >> 3) - . - 5
    .byte (1 << (feature & 7)),0x0f,0x85
    .long 4b + 5 - . - 4
    jmp 6b
    .popsection
    .pushsection .altinstr_replacement,"ax"
7:  jmp 6b
8:
    .popsection
    .pushsection .altinstructions,"a"
    .long 4b - .,7b - .,117
    .byte 5,5
    .long 4b - .,8b - .,feature
    .byte 5,0
    .popsection
    .pushsection runtime_ptr_USER_PTR_MAX,"a"
    .long 3b - .
    .popsection
    .pushsection .return_sites,"a"
    .long 1b - .
    .popsection
    .balign 4096,0xcc
.endm

.set probes,0
.irp id,288,714,686,514,519,547,591,12,13,27,145,214,218,234,252,323,324,380,382,383,402,440,441,443,515,585,596,600,607,672
    probe_page \id
    .set probes,probes+1
.endr
.rept 415-probes
    probe_page 528
.endr
.global __x86_return_thunk
__x86_return_thunk:
    ret
.balign 32
.global __x86_indirect_thunk_array
__x86_indirect_thunk_array:
    ret
.global mboot_keep_static_call, __SCT__probe, __SCK__probe
mboot_keep_static_call:
    ret
.balign 8
__SCT__probe:
    jmp mboot_call_slow
    .byte 0x0f,0xb9,0xcc
.global BUG_func, native_io_delay, pv_ops
BUG_func:
    ud2
.set native_io_delay,mboot_call_slow
.section .data,"aw"
pv_ops:
    .quad native_io_delay
.global boot_cpu_data
boot_cpu_data:
    .zero 160
.section .rodata,"a"
.global __start_static_call_sites, __stop_static_call_sites
__stop_static_call_sites:
__SCK__probe:
    .quad mboot_call_slow
.section .retpoline_sites,"a"
    .long mboot_call_slow - .
.section .smp_locks,"a"
    .long mboot_call_slow - .
.section .altinstructions,"a"
    .long mboot_hypercall + 4 - .
    .long 2f - .
    .long 271
    .byte 5,5
    # 同じページの重複と、別の変更表と重なる対象外ページ。
    .rept 2
    .long mboot_call_slow - .
    .long 2f - .
    .long 271
    .byte 5,5
    .endr
.section .altinstr_replacement,"ax"
2:  jmp mboot_call_svm
.section .ibt_endbr_seal,"a"
    .long mboot_hypercall - .
ASM
ld -e mboot_hypercall -o "$MDRIVER_KERNEL" "$work/call.o" -T /dev/stdin <<'LD'
SECTIONS {
    .text 0xffffffff81000000 : AT(0x1000000) { *(.text) }
    .data ALIGN(4096) : { *(.data) }
}
LD
bash "$script" nvme-code-alt bash -eu -c '
    cp "$MBOOT_CODE_RULE" "$TMPDIR/call.rule"
    cp "$MBOOT_CODE_RULE_KEY" "$TMPDIR/call.der"
'
head -c -64 "$work/call.rule" > "$work/body"
tail -c 64 "$work/call.rule" > "$work/signature"
verify call
python3 - "$work/body" <<'CHECK'
import struct
import sys

with open(sys.argv[1], 'rb') as body:
    actual = body.read()[80:]
expected = struct.pack('<QIIHHBiBi', 0x1002000, 5, 1, 20, 5,
                       0xe9, -8217, 0xe9, -8216)
if actual != expected:
    raise SystemExit('invalid alternative rule')
CHECK
for mode in nvme-code-alt-list nvme-code-alt-list-reject nvme-code-alt-linux nvme-code-alt-linux-reject; do
    bash "$script" "$mode" bash -eu -c '
        cp "$MBOOT_CODE_RULE" "$TMPDIR/$1.rule"
        cp "$MBOOT_CODE_RULE_KEY" "$TMPDIR/$1.der"
    ' _ "$mode" > "$work/$mode.log"
    if [[ $mode == nvme-code-alt-linux* ]]; then
        grep -Fq '417/418 .text pages with CPU alternatives' "$work/$mode.log"
        grep -Fq '0 unchanged in generator, 1 excluded, 0 omitted by list limits' "$work/$mode.log"
    fi
    head -c -64 "$work/$mode.rule" > "$work/body"
    tail -c 64 "$work/$mode.rule" > "$work/signature"
    verify "$mode"
done
# 末尾以外の不一致でも、署名される差分は指定した1件の CPU 識別値だけに限る。
MBOOT_TEST_REJECT_MEMBER=32 bash "$script" nvme-code-alt-linux-reject bash -eu -c '
    cp "$MBOOT_CODE_RULE" "$TMPDIR/linux-interior.rule"
    cp "$MBOOT_CODE_RULE_KEY" "$TMPDIR/linux-interior.der"
'
head -c -64 "$work/linux-interior.rule" > "$work/body"
tail -c 64 "$work/linux-interior.rule" > "$work/signature"
verify linux-interior

for member in 0 418; do
    if MBOOT_TEST_REJECT_MEMBER=$member bash "$script" nvme-code-alt-linux-reject true 2>"$work/reason"; then exit 1; fi
    grep -Fq 'invalid Linux rejection member' "$work/reason"
done
if MBOOT_TEST_REJECT_MEMBER=32 bash "$script" nvme-code-alt-linux true 2>"$work/reason"; then exit 1; fi
grep -Fq 'invalid Linux rejection member' "$work/reason"

objcopy --dump-section .text="$work/original.text" "$MDRIVER_KERNEL" "$work/original.elf"
python3 - "$work" <<'CHECK'
import runpy
import struct
import sys
from pathlib import Path

rules = runpy.run_path("scripts/linux-code-list.py")
encode = rules["encode_changes"]
for gap in range(4):
    original = b"ab" + bytes(gap) + b"cd"
    count, body = encode(original, [(0, b"ab", b"aB"), (2 + gap, b"cd", b"Cd")])
    if gap <= 2:
        expected = struct.pack("<HH", 1, gap + 2) + original[1:-1] + b"B" + bytes(gap) + b"C"
    else:
        expected = struct.pack("<HH2sHH2s", 1, 1, b"bB", 5, 1, b"cC")
    if count != 1 + (gap > 2) or body != expected:
        raise SystemExit("incorrect Linux edit interval")

for invalid in ([(0, b"ab", b"Ab"), (1, b"b", b"B")], [(0, b"ab", b"a")],
                [(0, b"ac", b"Ab")], [(0, b"ab", b"ab")]):
    try:
        encode(b"ab", invalid)
    except ValueError:
        continue
    raise SystemExit("invalid Linux patch accepted")

# CPU 別の変更表にないページも、上限値と LOCK 接頭辞をまとめて検査する。
def bound_page(prefix):
    page = bytearray(4096)
    page[0] = prefix
    struct.pack_into("<Q", page, 8, 0x0123456789abcdef)
    image = page + struct.pack("<ii", -4096, 8 - 4100)
    table = {name: (0, 0, 0, 0) for name in (
        ".altinstructions", ".altinstr_replacement", ".return_sites",
        ".ibt_endbr_seal", ".retpoline_sites", ".rodata")}
    table[".text"] = (4096, 0x1000, 0x1000, 0)
    table[".smp_locks"] = (4, 0x2000, 0, 4096)
    table["runtime_ptr_USER_PTR_MAX"] = (4, 0x2004, 0, 4100)
    names = {"__start_static_call_sites": 0, "__stop_static_call_sites": 0}
    return list(rules["edits"](image, table, names, 0x3000, set()))

body = struct.pack("<HHBBHHQQ", 0, 1, 0xf0, 0x3e, 8, 8, 0x0123456789abcdef, (1 << 47) - 4096)
if bound_page(0xf0) != [(0x1000, 2, body, False, True)] or bound_page(0x90):
    raise SystemExit("incorrect user limit page outside CPU alternatives")

def crossing_limits(offsets, support=True, excluded=None):
    image = bytearray(3 * 4096)
    table = {name: (0, 0, 0, 0) for name in (
        ".altinstructions", ".altinstr_replacement", ".return_sites", ".smp_locks",
        ".ibt_endbr_seal", ".retpoline_sites", ".rodata")}
    table[".text"] = (len(image), 0x1000, 0x1000, 0)
    table["runtime_ptr_USER_PTR_MAX"] = (len(offsets)*4, 0x4000, 0, len(image))
    for offset in offsets:
        struct.pack_into("<Q", image, offset, 0x0123456789abcdef)
        image += struct.pack("<i", offset - len(image))
    if excluded is not None:
        table[".smp_locks"] = (4, 0x1000 + len(image), 0, len(image))
        image += struct.pack("<i", excluded*4096 - len(image))
    names = {"__start_static_call_sites": 0, "__stop_static_call_sites": 0}
    if support:
        names["mboot_read_code"] = 0x1400
    return list(rules["edits"](image, table, names, 0x5000, set()))

for cut in range(1, 8):
    items = crossing_limits([4096 - cut])
    if [entry[0] for entry in items] != [0x1000, 0x2000]:
        raise SystemExit("incomplete split user limit")
    table = {".text": (8192, 0x5000, 0x1000, 0),
             "runtime_ptr_USER_PTR_MAX": (4, 0x7000, 0, 0)}
    image = struct.pack("<i", -4096 - cut)
    rules["require_user_bounds"](image, table, items)
    for half in items:
        try:
            rules["require_user_bounds"](image, table, [half])
        except ValueError as error:
            if str(error) != "missing signed Linux user address limit page":
                raise
        else:
            raise SystemExit("accepted partial signed user limit")

    old = struct.pack("<Q", 0x0123456789abcdef)
    new = struct.pack("<Q", (1 << 47) - 4096)
    for item, offset, a, b in ((items[0], 4096-cut, 0, cut), (items[1], 0, cut, 8)):
        if not (item[3] or item[4]) or item[2] != struct.pack("<HH", offset, b-a) + old[a:b] + new[a:b]:
            raise SystemExit("incorrect split user limit")

chain = [4091, 8189]
if len(crossing_limits(chain)) != 3 or crossing_limits(chain, support=False):
    raise SystemExit("invalid adjacent page support")
for index in range(3):
    if crossing_limits(chain, excluded=index):
        raise SystemExit("partial Linux code group")

# 分岐先を保持する命令は、両側ともほかの変更と重ねない。
for prefix in (b"", b"\x2e"):
    width = 5 + len(prefix)
    for first in range(1, width + 1):
        offset = 4096 - first
        image = bytearray(8192)
        image[offset:offset + width] = prefix + struct.pack("<Bi", 0xe8, 0x1100-offset-width)
        image += struct.pack("<i", offset-8192)
        table = {".text": (8192, 0x1000, 0, 0), ".retpoline_sites": (4, 0x3000, 0, 8192),
                 ".rodata": (0, 0, 0, 0)}
        names = {"__start_static_call_sites": 0, "__stop_static_call_sites": 0,
                 "__x86_indirect_thunk_array": 0x2100, "mboot_read_code": 0x1200}
        links = set(rules["branch_boundaries"](image, table, names))
        if links != ({1} if first < width else set()):
            raise SystemExit("incorrect branch boundary")
        for delta in (-1, 0, width-1, width):
            index, at = divmod(0x1000 + offset + delta, 4096)
            excluded = set()
            changes = {index: [(at, b"a", b"b")]}
            rules["preserve_retpolines"](image, table, names, changes, excluded, {1, 2})
            if (1 in excluded) != (0 <= delta < width):
                raise SystemExit("incorrect branch overlap")

# 第3版の追加分岐は旧版に混ぜない。検査する機能の位置も照合する。
for feature in (124, 158, 226, 235, 236, 247, 248, 297, 298, 306, 366, 372, 449, 455, 456, 463, 677, 710, 712):
    test = struct.pack("<2siB2siBi", b"\xf6\x05", 0x3000 + 48 + feature // 8 - 0x2007,
                       1 << (feature % 8), b"\x0f\x85", 0x1005 - 0x200d, 0xe9, 0x1010 - 0x2012)
    table = {".altinstr_aux": (18, 0x2000, 0, 0), ".text": (4096, 0x1000, 0, 0)}
    names = {"boot_cpu_data": 0x3000}
    args = (0x1000, struct.pack("<Bi", 0xe9, 0xffb), 0x4000, struct.pack("<Bi", 0xe9, 0x1010-0x4005), feature)
    branch = rules["cpu_branch"]
    if branch(test, table, names, *args) is not None:
        raise SystemExit("changed legacy Linux branch coverage")
    names["mboot_saved_rules"] = 0x5000
    names["__x86_return_thunk"] = 0x6000
    expected = "0f1f440000" if feature in (710, 712) else "eb0ecccccc"
    if branch(test, table, names, *args) != bytes.fromhex(expected):
        raise SystemExit("wrong saved Linux branch")
    names["boot_cpu_data"] += 1
    if branch(test, table, names, *args) is not None:
        raise SystemExit("wrong Linux capability location accepted")

warning = rules["return_warning"]
names = {"__x86_return_thunk": 0x6000, "mboot_saved_rules": 0x5000, "warn_thunk_thunk": 0x4000}
original = b"\xc3" + b"\x90" * 4 + b"\xcc" * 4091
jump = struct.pack("<Bi", 0xe9, 0x4000 - 0x9005)
if warning(original, 0x6000, 0x9000, jump, names) != struct.pack("<Bi", 0xe9, 0x4000 - 0x6005):
    raise SystemExit("incorrect Linux return warning")
for data, offset, source in ((original[:-1] + b"x", 0x6000, 0x9000),
                             (original, 0x6001, 0x9000), (original, 0x6000, 0x9001)):
    if warning(data, offset, source, jump, names) is not None:
        raise SystemExit("unverified Linux return warning")

for (feature, old), new in rules["SAVED_ALTERNATIVES"].items():
    before, after = bytes.fromhex(old), bytes.fromhex(new)
    expected = bytes.fromhex("0f1f440000") if feature == 308 else before
    if rules["replacement"](feature, before, after, 0, 0, names) != expected:
        raise SystemExit("incorrect saved Linux alternative")
    for i in range(len(after)):
        changed = after[:i] + bytes([after[i] ^ 1]) + after[i + 1:]
        if rules["replacement"](feature, before, changed, 0, 0, names) is not None:
            raise SystemExit("incorrect Linux alternative operand accepted")

saved = rules["select_saved_pages"]
required = [(i * 4096, 1, bytes(6), True, False) for i in range(446)]
optional = (446 * 4096, 1, bytes(6), False, False)
budget = 446 * 106
if saved(required + [optional], budget) != required:
    raise SystemExit("wrong candidate reservation")
for entries, space in ((required + [required[0]], budget + 106), (required, budget - 1)):
    try:
        saved(entries, space)
    except ValueError:
        continue
    raise SystemExit("accepted oversized candidate list")

select = rules["select_pages"]
required = (1, 1, bytes(10), False, True)
small = (2, 1, bytes(6), True, False)
large = (3, 1, bytes(12), True, False)
other = (4, 1, bytes(8), False, False)
choices = [required, small, large, other]
budget = 4 * (4096 + 100) + 36
if select(choices, 4, budget) != choices or select(choices, 4, budget - 1) != choices[:3]:
    raise SystemExit("incorrect rule budget")
try:
    select(choices, 4, 3 * (4096 + 100) + 27)
except ValueError:
    pass
else:
    raise SystemExit("missing mandatory CPU page")

symbols = {"clear_page_orig": 0x1000, "clear_page_rep": 0x2000, "clear_page_erms": 0x3000}
original = struct.pack("<Bi", 0xe8, -0x1005)
for feature, target in ((112, 0x2000), (297, 0x3000)):
    alternative = struct.pack("<Bi", 0xe8, target - 0x1005)
    for site, source in ((0x2000, 0x1000), (0x2001, 0x1000), (0x2000, 0x1001)):
        result = rules["replacement"](feature, original, alternative, site, source, symbols)
        expected = original if (site, source) == (0x2000, 0x1000) else None
        if result != expected:
            raise SystemExit("incorrect clear_page target")

def check_entry_pairs():
    names = {"__x86_return_thunk": 0x6000, "mboot_saved_rules": 0x7000,
             "__entry_text_start": 0x1000, "__entry_text_end": 0x2000,
             "entry_ibpb": 0x4100, "pcpu_hot": 0x5000,
             "entry_untrain_ret": 0x4000, "srso_alias_untrain_ret": 0x4200}
    pair = rules["entry_pair"]
    for prefix in ("b0fc48c1e03865488905", "31c0480fbae83f65488905", "e8"):
        width = len(bytes.fromhex(prefix)) + 4
        unret = width == 5
        first = b"\xe8" + struct.pack("<i", (0x4000 if unret else 0x4100) - 0x3005)
        second = bytes.fromhex(prefix) + struct.pack("<i", (0x4200 if unret else 0x5010) - 0x3100 - width)
        args = [367 if unret else 362, 0x1100, b"\x90" * width, 0x3000, first, 0x3100, second, names]
        want = bytes.fromhex("0f1f440000") if unret else bytes([0xeb, width - 2]) + b"\xcc" * (width - 2)
        if pair(*args) != want:
            raise SystemExit("wrong Linux entry padding")
        for index in (2, 4, 6):
            data = args[index]
            for i in range(len(data)):
                bad = args.copy()
                bad[index] = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
                if pair(*bad) is not None:
                    raise SystemExit("accepted altered Linux entry operand")
        args[1] = 0x1ffc
        if pair(*args) is not None:
            raise SystemExit("accepted branch outside Linux entry text")


check_entry_pairs()


def check_memory_branches():
    names = {"__x86_return_thunk": 0x6000, "mboot_saved_rules": 0x7000,
             "__memmove": 0x1c20, "__memset": 0x1de0, "memset_orig": 0x1e10,
             "__memcpy": 0x1aa0, "memcpy_orig": 0x1ad0}
    for feature, site in ((580, 0x1aa4), (395, 0x1de4)):
        for at in (site, site + 1):
            branch = b"\xeb\x2a"
            result = rules["replacement"](feature, branch, b"", at, 0, names)
            if result != (branch if at == site else None):
                raise SystemExit("incorrect memory function branch")

    site = 0x1c3b
    old = bytes.fromhex("4883fa200f8201010000") + b"\x90" * 10
    first = old[:6] + struct.pack("<i", 0x1d46 - 0x300a)
    copy = bytes.fromhex("4889d1f3a4e9")
    first += copy + struct.pack("<i", 0x6000 - 0x3014)
    second = copy + struct.pack("<i", 0x6000 - 0x301e)
    move = rules["move_padding"]
    if move(site, old, 0x3000, first, 0x3014, second, names) != old[:10] + bytes.fromhex("662e0f1f840000000000"):
        raise SystemExit("incorrect memmove padding")
    for index, data in enumerate((old, first, second)):
        for i in range(len(data)):
            inputs = [old, first, second]
            inputs[index] = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
            if move(site, inputs[0], 0x3000, inputs[1], 0x3014, inputs[2], names) is not None:
                raise SystemExit("changed memmove operand accepted")


check_memory_branches()


def check_indirect_returns():
    names = {"__x86_return_thunk": 0x6000, "mboot_saved_rules": 0x5000,
             "__x86_indirect_thunk_array": 0x3ae0, "entry_untrain_ret": 0x50e0,
             "retbleed_untrain_ret": 0x50bf, "srso_untrain_ret": 0x503e}
    untrain = rules["untrain_branch"]
    branch = struct.pack("<Bi", 0xe9, 0x503e - 0x9005)
    original = bytes.fromhex("ebd9909090")
    if untrain(0x50e4, original, 0x9000, branch, names) != bytes.fromhex("ebd90f1f00"):
        raise SystemExit("wrong Linux untrain padding")
    for site, source in ((0x50e5, 0x9000), (0x50e4, 0x9001)):
        if untrain(site, original, source, branch, names) is not None:
            raise SystemExit("unverified Linux untrain target")

    indirect = rules["indirect_return"]
    for site, opcode, jump in ((0x3ae0, "48890424", "ffe0"), (0x3be0, "4c890424", "41ffe0"),
                               (0x3cc0, "4c893c24", "41ffe7")):
        before = bytes.fromhex("e801000000cc" + opcode) + struct.pack("<Bi", 0xe9, 0x6000 - site - 15)
        first = bytes.fromhex("0faee8" + jump + "cc")
        second = bytes.fromhex(jump)
        if indirect(site, before, first, second, names) != before:
            raise SystemExit("wrong indirect return")
        for index, data in enumerate((before, first, second)):
            for i in range(len(data)):
                inputs = [before, first, second]
                inputs[index] = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
                if indirect(site, *inputs, names) is not None:
                    raise SystemExit("changed indirect return accepted")


check_indirect_returns()

padding = rules["return_buffer_padding"]
before = b"\xeb\x29" + b"\x90" * 41
first = bytes.fromhex("48c7c010000000e801000000cce801000000cc4883c41048ffc875eb0faee86548c7053d82827cffffffff")
second = bytes.fromhex("9090e801000000cc4883c4080faee8")
source = 0xffffffff837f9568
names = {"pcpu_hot": 0x217c0}
if padding(before, first, second, source, names) != bytes.fromhex("eb29eb27") + b"\xcc" * 39:
    raise SystemExit("incorrect return buffer padding")
for index, data in enumerate((before, first, second)):
    for at in range(len(data)):
        inputs = [before, first, second]
        inputs[index] = data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
        if padding(*inputs, source, names) is not None:
            raise SystemExit("altered return buffer sequence accepted")

switch = bytes.fromhex("49c7c410000000e801000000cce801000000cc4883c41049ffcc75eb0faee86548c7053d82827cffffffff")
site = 0xffffffff8100190b
expected = switch[:35] + struct.pack("<I", 0x217d0 - (site - (1 << 64)) - 43) + switch[-4:]
if padding(before, switch, second, source, names, site) != expected:
    raise SystemExit("incorrect return buffer relocation")
for index, data in enumerate((before, switch, second)):
    for at in range(len(data)):
        inputs = [before, switch, second]
        inputs[index] = data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
        if padding(*inputs, source, names, site) is not None:
            raise SystemExit("changed return buffer accepted")
if padding(before, switch, second, source, names, 0x90000000) is not None:
    raise SystemExit("out of range return buffer relocation")

depth = bytes.fromhex("6548c13db781827c05")
for at in range(10):
    code = depth if at == 9 else depth[:at] + bytes([depth[at] ^ 1]) + depth[at + 1:]
    result = rules["replacement"](371, b"\x90" * 9, code, 0, 0xffffffff837f9610, names)
    if result != (bytes.fromhex("2e0f1f840000000000") if at == 9 else None):
        raise SystemExit("incorrect call depth alternative")

for feature, old, new, expected in ((271, "0f01c1", "0f01d9", "0f01d9"),
                                    (65915, "0faef00faee8", "", "660f1f440000"),
                                    (709, "89042510d35fff", "87042510d35fff", "89042510d35fff"),
                                    (145, "9090909090", "480fbae83f", "0f1f440000"),
                                    (245, "9090", "0f30", "6690"),
                                    (311, "3e0fae38", "660fae38", "3e0fae38"),
                                    (312, "3e0fae38", "660fae30", "3e0fae38")):
    result = rules["replacement"](feature, bytes.fromhex(old), bytes.fromhex(new), 0, 0, {})
    if result != bytes.fromhex(expected):
        raise SystemExit("incorrect fixed CPU alternative")
    for index, data in enumerate((bytes.fromhex(old), bytes.fromhex(new))):
        for at in range(len(data)):
            inputs = [bytes.fromhex(old), bytes.fromhex(new)]
            inputs[index] = data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
            if rules["replacement"](feature, *inputs, 0, 0, {}) is not None:
                raise SystemExit("altered CPU alternative accepted")

copy = rules["copy_branch"]
symbols = {"copy_page": 0x1000, "copy_page_regs": 0x1030, "__x86_return_thunk": 0x1100}
branch = b"\xeb\x2a"
if copy(112, branch, b"", 0x1004, symbols) != branch or copy(112, b"\xeb\x29", b"", 0x1004, symbols):
    raise SystemExit("incorrect copy_page branch")
code = bytes.fromhex("eb05e9f9000000488b06488907")
if copy(297, code, b"\xf3\xa4", 0x1000, symbols) != code[:2]:
    raise SystemExit("missing register copy loop")
for at in (1, 3, 12):
    changed = bytearray(code)
    changed[at] ^= 1
    if copy(297, changed, b"\xf3\xa4", 0x1000, symbols) is not None:
        raise SystemExit("invalid register copy loop")
xrstor = bytes.fromhex("480fae2f")
for alt in ("480fc71f", "480fc71e"):
    result = rules["replacement"](323, xrstor, bytes.fromhex(alt), 0, 0, {})
    if result != (xrstor if alt == "480fc71f" else None):
        raise SystemExit("incorrect XRSTOR operand")

original = struct.pack("<Bi", 0xe8, 0x1000 - 0x2005)
cx16 = bytes.fromhex("65480fc70e")
for address in (0x1000, 0x1001):
    result = rules["replacement"](141, original, cx16, 0x2000, 0, {"this_cpu_cmpxchg16b_emu": address})
    if result != (original if address == 0x1000 else None):
        raise SystemExit("incorrect CX16 emulation target")

names = {"__sw_hweight32": 0x9000, "__sw_hweight64": 0x1000}
for width, instruction in ((32, "f30fb8c7"), (64, "f3480fb8c7")):
    site = 0x4000
    target = names[f"__sw_hweight{width}"]
    call = struct.pack("<Bi", 0xe8, target - site - 5)
    patch = bytes.fromhex(instruction)
    replace = rules["replacement"]
    if replace(151, call, patch, site, 0, names) != call:
        raise SystemExit("wrong Linux population count call")
    for bad in ({}, {"__sw_hweight32": 0x1000, "__sw_hweight64": 0x9000}):
        if replace(151, call, patch, site, 0, bad) is not None:
            raise SystemExit("incorrect population count target accepted")
    for data in (call, patch):
        for i in range(len(data)):
            altered = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
            before, after = (altered, patch) if data == call else (call, altered)
            if replace(151, before, after, site, 0, names) is not None:
                raise SystemExit("altered population count instruction accepted")


def check_timestamp(entries, valid):
    source = bytes.fromhex("0f31909090")
    patch = bytes.fromhex("0faee80f310f01f9")
    table = {".text": (5, 0x1000, 0, 0), ".altinstr_replacement": (8, 0x2000, 0, 5),
             ".altinstructions": (len(entries) * 14, 0x3000, 0, 13)}
    image = source + patch
    for i, (feature, offset, width) in enumerate(entries):
        image += struct.pack("<iiIBB", -0x2000 - i*14, offset - 0x1004 - i*14, feature, 5, width)
    changes, excluded = {1: []}, set()
    rules["alternatives"](image, table, {}, changes, excluded, set(), set())
    if valid and (excluded or changes[1] != [(0, source, patch[:5])]):
        raise SystemExit("LFENCE before RDTSC not preserved")
    if not valid and 1 not in excluded:
        raise SystemExit("invalid timestamp sequence accepted")

check_timestamp([(642, 0, 5), (59, 5, 3)], True)
check_timestamp([(59, 5, 3)], False)
check_timestamp([(642, 0, 5), (59, 4, 3)], False)

for feature, source, replacement in (
    (642, "909090", "0faee8"),
    (642, "0f31909090", "0faee80f31"),
    (200, "0f1808", "0f0d08"),
    (200, "410f184d00", "410f0d4d00"),
    (200, "0f188c06c0feffff", "0f0d8c06c0feffff"),
):
    before, after = bytes.fromhex(source), bytes.fromhex(replacement)
    if rules["replacement"](feature, before, after, 0, 0, {}) != after:
        raise SystemExit("missing AMD alternative")
    if rules["replacement"](feature, before, after[:-1] + b"x", 0, 0, {}) is not None:
        raise SystemExit("changed AMD operand accepted")

for source in ("0f18c8", "0f1800", "0f180d00000000", "0f180c", "0f180c05", "0f1848", "0f180890"):
    before = bytes.fromhex(source)
    after = before.replace(b"\x18", b"\x0d")
    if rules["replacement"](200, before, after, 0, 0, {}) is not None:
        raise SystemExit("invalid prefetch addressing accepted")

for opcode in (0xb8, 0xb9, 0xba, 0xbe, 0xbf):
    before = struct.pack('<BBQ', 0x48, opcode, (1 << 47) - 4096)
    after = struct.pack('<BBQ', 0x48, opcode, (1 << 56) - 4096)
    if rules["replacement"](528, before, after, 0, 0, {}) != before:
        raise SystemExit("unexpected LA57 replacement")
    if rules["replacement"](528, before, after[:-1] + b"x", 0, 0, {}) is not None:
        raise SystemExit("invalid LA57 bound accepted")

def members(name):
    body = (Path(sys.argv[1]) / (name + '.rule')).read_bytes()[:-64]
    if struct.unpack_from('<16sI', body) != (b'mBoot-CodeList-2', 417):
        raise SystemExit('invalid code list')
    cursor = 20
    for index in range(417):
        size, = struct.unpack_from('<I', body, cursor)
        cursor += 4
        rule = body[cursor:cursor + size]
        page = 0x1002000 + index * 4096
        if 'linux' in name:
            page = 0x1001000 + (index + (416 if index >= 2 else 0)) * 4096
        if struct.unpack_from('<Q', rule, 80)[0] != page:
            raise SystemExit('invalid target order')
        yield rule
        cursor += size
    if cursor != len(body):
        raise SystemExit('invalid list length')

for mode in ('nvme-code-alt-list', 'nvme-code-alt-linux'):
    good = list(members(mode))
    bad = list(members(mode + '-reject'))
    expected = bytearray(good[-1])
    expected[48] ^= 1
    if good[:-1] != bad[:-1] or bad[-1] != expected:
        raise SystemExit('unexpected change outside final CPU profile')
    if mode.endswith('linux'):
        interior = list(members("linux-interior"))
        expected = bytearray(good[31])
        expected[48] ^= 1
        if interior != good[:31] + [expected] + good[32:]:
            raise SystemExit("unexpected change outside Linux profile 32")
        if good[0][92:] != struct.pack('<IHH', 1, 0, 3) + bytes.fromhex('90 90 90 0f 1f 00'):
            raise SystemExit('invalid rule before dispatch')
        if good[1] != list(members('nvme-code-alt-list'))[0]:
            raise SystemExit('dispatch rule changed during ordering')
        text = (Path(sys.argv[1]) / 'original.text').read_bytes()
        for i, rule in enumerate(good[2:]):
            start = (419 + i) * 4096
            original_page = text[start:start + 4096]
            expected = bytearray(original_page)
            if expected[:5] != struct.pack('<Bi', 0xe9, (415 - i) * 4096 - 5):
                raise SystemExit('invalid Linux return site')
            expected[:5] = bytes.fromhex('c3 cc cc cc cc')
            expected[5:13] = struct.pack('<Q', (1 << 47) - 4096)
            expected[13:18] = bytes.fromhex('0f 1f 44 00 00' if i < 2 else 'eb 0b cc cc cc')
            expected[27] = 0x3e
            expected[40:46] = struct.pack('<BiB', 0xe8, -(419 + i) * 4096 - 45, 0x90)

            count, = struct.unpack_from('<I', rule, 92)
            if count != 3:
                raise SystemExit('adjacent Linux edits not combined')
            actual = bytearray(original_page)
            cursor, end = 96, 0
            for _ in range(count):
                at, length = struct.unpack_from('<HH', rule, cursor)
                cursor += 4
                if at < end or not length or at + length > 4096:
                    raise SystemExit('invalid Linux edit range')
                end = at + length
                if rule[cursor:cursor + length] != original_page[at:end]:
                    raise SystemExit('invalid original bytes')
                cursor += length
                actual[at:end] = rule[cursor:cursor + length]
                cursor += length
            if cursor != len(rule) or actual != expected:
                raise SystemExit('incorrect reconstructed Linux page')
CHECK
# 分岐先、LOCK 接頭辞、間接呼び出し、静的呼び出しの中継先が異なるページで件数を埋めてはならない。
for at in 14 $((419*4096+27)) $((419*4096+30)) $((419*4096+38)) $((834*4096+45)); do
    section=.text
    if [[ $at == 14 ]]; then section=.altinstr_aux; fi
    objcopy --dump-section "$section=$work/data" "$MDRIVER_KERNEL" "$work/copy"
    printf '\x00' | dd of="$work/data" bs=1 seek="$at" conv=notrunc status=none
    objcopy --update-section "$section=$work/data" "$MDRIVER_KERNEL" "$work/bad-site"
    if MDRIVER_KERNEL="$work/bad-site" bash "$script" nvme-code-alt-linux true 2>"$work/reason"; then exit 1; fi
    if [[ $at == $((834*4096+45)) ]]; then
        grep -Fq 'no signed user address limit' "$work/reason"
    else
        grep -Fq 'too few eligible Linux code pages' "$work/reason"
    fi
done

# 判定ビットが合っていても、別の機能のバイトを読む命令は採用しない。
objcopy --dump-section .altinstr_aux="$work/aux" "$MDRIVER_KERNEL" "$work/copy"
python3 - "$work/aux" <<'CHECK'
import sys
from pathlib import Path
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
data[2] ^= 1
path.write_bytes(data)
CHECK
objcopy --update-section .altinstr_aux="$work/aux" "$MDRIVER_KERNEL" "$work/bad-feature"
if MDRIVER_KERNEL="$work/bad-feature" bash "$script" nvme-code-alt-linux true 2>"$work/reason"; then exit 1; fi
grep -Fq 'too few eligible Linux code pages' "$work/reason"

# 間接呼び出しの表が期待する関数と異なる場合、直接呼び出しを署名しない。
printf '\x01\x00\x00\x81\xff\xff\xff\xff' > "$work/wrong-pointer"
objcopy --update-section .data="$work/wrong-pointer" "$MDRIVER_KERNEL" "$work/bad-slot"
if MDRIVER_KERNEL="$work/bad-slot" bash "$script" nvme-code-alt-linux true 2>"$work/reason"; then exit 1; fi
grep -Fq 'no signed user address limit' "$work/reason"

# 対応していない Linux では従来どおり静的呼び出しを含むページを除外する。
objcopy --strip-symbol mboot_keep_static_call "$MDRIVER_KERNEL" "$work/legacy"
if MDRIVER_KERNEL="$work/legacy" bash "$script" nvme-code-alt-linux true 2>"$work/reason"; then exit 1; fi
grep -Fq 'no signed user address limit' "$work/reason"

# 署名の前に上限の仮値と変更表の構造を検査する。
objcopy --dump-section .text="$work/text" "$MDRIVER_KERNEL" "$work/unchanged"
printf '\x00' | dd of="$work/text" bs=1 seek=$((419*4096+5)) conv=notrunc status=none
objcopy --update-section .text="$work/text" "$MDRIVER_KERNEL" "$work/bad-limit"
if MDRIVER_KERNEL="$work/bad-limit" bash "$script" nvme-code-alt-linux true 2>"$work/reason"; then exit 1; fi
grep -Fq 'unexpected user address limit placeholder' "$work/reason"
printf '\x00' > "$work/bad-section"
objcopy --update-section runtime_ptr_USER_PTR_MAX="$work/bad-section" "$MDRIVER_KERNEL" "$work/bad-table"
if MDRIVER_KERNEL="$work/bad-table" bash "$script" nvme-code-alt-linux true 2>"$work/reason"; then exit 1; fi
grep -Fq 'invalid Linux patch table' "$work/reason"

objcopy --redefine-sym mboot_call_slow=tmp_call --redefine-sym mboot_call_svm=mboot_call_slow "$MDRIVER_KERNEL"
objcopy --redefine-sym tmp_call=mboot_call_svm "$MDRIVER_KERNEL"
if bash "$script" nvme-code-alt true 2>/dev/null; then exit 1; fi
test -z "$(find "$work" -mindepth 1 -type d -print -quit)"
echo 'development-key: PASS'
