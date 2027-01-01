#!/usr/bin/env python3
"""開発用の AMD SVM / Intel VMX 構成で Linux の起動時変更表から規則を作る。"""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import struct
import sys


PAGE = 4096
WINDOW_PAGES = 448
TARGET_PAGES = 417
ENDBR = bytes.fromhex("f3 0f 1e fa")
SEALED = bytes.fromhex("66 0f 1f 00")
RETURN = bytes.fromhex("c3 cc cc cc cc")


def sections(path):
    result = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if not fields or not fields[0].isdigit():
            continue
        if fields[1] in result:
            raise ValueError("duplicate section")
        result[fields[1]] = tuple(int(x, 16) for x in fields[2:6])
    return result


# この開発用 Linux で使う pv_ops の先頭からの順序。別の配置を推測しない。
PV_CALLS = (
    "native_io_delay", "pv_native_safe_halt", "native_halt", "native_flush_tlb_local",
    "native_flush_tlb_global", "native_flush_tlb_one_user", "native_flush_tlb_multi",
    "native_tlb_remove_table", "nop_func",
)


def symbols(path):
    names = {"__x86_return_thunk", "__start_static_call_sites", "__stop_static_call_sites"}
    optional = {"__sw_hweight32", "__sw_hweight64", "__memcpy", "__memmove", "__memset",
                "memcpy_orig", "memset_orig", "copy_page", "copy_page_regs", "rep_movs_alternative", "rep_stos_alternative",
                "__entry_text_start", "__entry_text_end", "error_entry", "xen_error_entry", "x86_verw_sel", "entry_ibpb",
                "srso_alias_untrain_ret", "clear_bhb_loop", "swapgs_restore_regs_and_return_to_usermode",
                "entry_untrain_ret", "retbleed_untrain_ret", "srso_untrain_ret",
                "__x86_indirect_thunk_array", "__x86_indirect_jump_thunk_r11", "x86_return_thunk",
                "mboot_keep_static_call", "boot_cpu_data",
                "alt_reloc_selftest", "__alt_reloc_selftest", "__alt_reloc_selftest_addr",
                "this_cpu_cmpxchg16b_emu", "mboot_read_code", "mboot_saved_rules", "pcpu_hot", "warn_thunk_thunk",
                "clear_page_orig", "clear_page_rep", "clear_page_erms",
                "pv_ops", "BUG_func", *PV_CALLS}
    result = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) != 3:
            continue
        if fields[2] not in names | optional and not fields[2].startswith(("__SCT__", "__SCK__")):
            continue
        if fields[2] in result:
            raise ValueError("duplicate Linux symbol")
        result[fields[2]] = int(fields[0], 16)
    if not names <= result.keys():
        raise ValueError("missing Linux symbols")
    return result


def sites(elf, section, stride):
    size, address, _, offset = section
    if size % stride or offset + size > len(elf):
        raise ValueError("invalid Linux patch table")
    for i in range(0, size, stride):
        delta, = struct.unpack_from("<i", elf, offset + i)
        yield address + i + delta


def static_table(table, names):
    size, address, _, offset = table[".rodata"]
    start = names["__start_static_call_sites"]
    end = names["__stop_static_call_sites"]
    if not address <= start <= end <= address + size:
        raise ValueError("invalid static call table")
    return end - start, start, 0, offset + start - address


def branch_boundaries(elf, table, names):
    # 直接分岐は5バイト。間接分岐では接頭辞を含めて範囲を決める。
    size, text, _, code = table[".text"]
    if ".main.text" not in table and not immutable_static_calls(elf, table, names):
        for site in sites(elf, static_table(table, names), 8):
            if text <= site < text + size and site % PAGE + 5 > PAGE:
                yield site // PAGE
    for site in sites(elf, table[".retpoline_sites"], 4):
        if text <= site < text + size and site % PAGE + 6 > PAGE:
            width = 6 if elf[code + site - text] == 0x2e else 5
            if site % PAGE + width > PAGE:
                yield site // PAGE


def overlaps_change(changes, site, width):
    # 命令の後半だけを更新する規則も拒否する。
    for index in range(site // PAGE, (site + width - 1) // PAGE + 1):
        at = site - index * PAGE
        if any(p < at + width and at < p + len(b) for p, b, _ in changes.get(index, ())):
            return True
    return False


def immutable_static_calls(elf, table, names):
    # mBoot 専用 Linux は命令を固定し、.data のキーと復帰先だけを更新する。
    trampolines = [(name, address) for name, address in names.items()
                   if name.startswith("__SCT__")]
    if not trampolines:
        return False

    _, text, _, code = table[".text"]
    _, data, _, _ = table[".data"]
    data_end = data + table[".data"][0]
    _, rodata, _, _ = table[".rodata"]
    rodata_end = rodata + table[".rodata"][0]
    first = min(address for _, address in trampolines)
    if elf[code + first - text:code + first - text + 3] != bytes.fromhex("4c 8b 1d"):
        return False

    indirect = names.get("__x86_indirect_jump_thunk_r11")
    returned = names.get("x86_return_thunk")
    if (indirect is None or returned is None or
            not rodata <= returned <= rodata_end - 8):
        raise ValueError("missing immutable Linux static call target")

    for name, address in trampolines:
        key = names.get("__SCK__" + name[7:])
        start = code + address - text
        insn = elf[start:start + 27]
        if (key is None or not data <= key <= data_end - 8 or
                not text <= address <= text + table[".text"][0] - 27 or
                insn[:3] != bytes.fromhex("4c 8b 1d") or
                address + 7 + struct.unpack_from("<i", insn, 3)[0] != key):
            raise ValueError("invalid immutable Linux static call key")

        valid = (insn[7:12] == bytes.fromhex("4d 85 db 75 07")
                 and insn[12:15] == bytes.fromhex("4c 8b 1d")
                 and address + 19 + struct.unpack_from("<i", insn, 15)[0] == returned
                 and insn[19] == 0xe9
                 and address + 24 + struct.unpack_from("<i", insn, 20)[0] == indirect
                 and insn[24:27] == bytes.fromhex("0f b9 cc"))
        if not valid:
            raise ValueError("invalid immutable Linux static call branch")
    return True


def static_calls(elf, table, names, changes, excluded, targets):
    if immutable_static_calls(elf, table, names):
        return

    # 静的呼び出しは同じキーの中継先を指す元の命令だけを残す。
    # 中継先は Linux が更新するため、この一括公開には含めない。
    static = static_table(table, names)
    start = static[1]
    length, text, _, code = table[".text"]
    trampolines = {}
    for symbol, target in names.items():
        if not symbol.startswith("__SCT__"):
            continue
        excluded.update((target // PAGE, (target + 7) // PAGE))
        key = names.get("__SCK__" + symbol[7:])
        if key is None or not text <= target <= text + length - 8:
            continue
        pos = code + target - text
        if elf[pos] == 0xe9 and elf[pos + 5:pos + 8] == bytes.fromhex("0f b9 cc"):
            trampolines[key] = target

    for i, site in enumerate(sites(elf, static, 8)):
        index, at = divmod(site, PAGE)
        if at + 6 > PAGE and ("mboot_read_code" not in names or
                              not text <= site < text + length or
                              elf[code + site - text] not in (0xe8, 0xe9)):
            excluded.update((index, index + 1))
            continue
        if index not in targets or "mboot_keep_static_call" not in names:
            excluded.add(index)
            continue
        if not text <= site <= text + length - 5:
            excluded.add(index)
            continue
        delta, = struct.unpack_from("<i", elf, static[3] + 8 * i + 4)
        key = start + 8 * i + 4 + delta
        opcode, distance = struct.unpack_from("<Bi", elf, code + site - text)
        expected = 0xe9 if key & 1 else 0xe8
        if opcode != expected or key & 2 or site + 5 + distance != trampolines.get(key & ~3):
            excluded.add(index)
            continue
        if overlaps_change(changes, site, 5):
            excluded.add(index)


def excluded_pages(elf, table):
    excluded = set()
    for name, section in table.items():
        if name.startswith(("runtime_ptr_", "runtime_shift_")) and name != "runtime_ptr_USER_PTR_MAX":
            excluded.update(site // PAGE for site in sites(elf, section, 4))
    return excluded


def preserve_retpolines(elf, table, names, changes, excluded, targets):
    # この構成では間接分岐の保護命令を変更しない。既知の分岐先を指し、
    # 他の変更と重ならない命令だけを原本のまま IPM に照合させる。
    size, text, _, offset = table[".text"]
    base = names.get("__x86_indirect_thunk_array")
    for site in sites(elf, table[".retpoline_sites"], 4):
        index, at = divmod(site, PAGE)
        if not text <= site < text + size:
            continue
        pos = offset + site - text
        width = 6 if elf[pos] == 0x2e else 5
        if site + width > text + size or (at + width > PAGE and "mboot_read_code" not in names):
            excluded.update((index, index + 1))
            continue
        if index not in targets or base is None or elf[pos + width - 5] not in (0xe8, 0xe9):
            excluded.add(index)
            continue
        target = site + width + struct.unpack_from("<i", elf, pos + width - 4)[0]
        reg, remainder = divmod(target - base, 32)
        if remainder or not 0 <= reg < 16 or reg == 4 or not text <= target < text + size:
            excluded.add(index)
            continue
        if overlaps_change(changes, site, width):
            excluded.add(index)


# Linux 6.12 の x86 機能番号。対象は development-image.sh の固定 CPU 構成だけ。
ALWAYS = 117
DIRECT_CALL = (2 << 16) | ALWAYS
MTRR = 12
PGE = 13
CLFLUSH = 19
SELFSNOOP = 27
NX = 52
RDTSCP = 59
REP_GOOD = 112
APERFMPERF = 124
CX16 = 141
CLEAR_CPU_BUF = 114
PCID = 145
XMM4_1 = 147
POPCNT = 151
XSAVE = 154
RDRAND = 158
HYPERVISOR = 159
PREFETCHW = 200
TOPOEXT = 214
BPEXT = 218
CPB = 226
XCOMPACTED = 234
PTI = 235
KERNEL_IBRS = 236
RSB_CTXSW = 243
USE_IBPB = 245
SSBD = 247
LS_CFG_SSBD = 248
ZEN = 252
VMMCALL = 271
VMCALL = 274
VMW_VMMCALL = 275
FSGSBASE = 288
XENPV = 272
ERMS = 297
INVPCID = 298
AVX512F = 304
RDSEED = 306
SMAP = 308
CLFLUSHOPT = 311
CLWB = 312
XSAVEOPT = 320
XSAVEC = 321
XSAVES = 323
XFD = 324
ENTRY_IBPB = 362
RETPOLINE = 364
RETPOLINE_LFENCE = 365
INDIRECT_THUNK_ITS = 21 * 32 + 6
UNRET = 367
RETHUNK = 366
CALL_DEPTH = 371
MSR_TSX_CTRL = 372
SRSO = 376
SRSO_ALIAS = 377
ZEN2 = 380
ZEN4 = 382
ZEN1 = 383
FSRS = 395
LKGS = 402
AMD_SSBD = 440
VIRT_SSBD = 441
CPPC = 443
IDA = 449
HWP = 455
HWP_NOTIFY = 456
HWP_HIGHEST_PERF_CHANGE = 463
UMIP = 514
PKU = 515
OSPKE = 516
SHSTK = 519
WAITPKG = 517
LA57 = 528
TSC = 4
PAT = 16
MWAIT = 131
MSR_SPEC_CTRL = 240
TSC_ADJUST = 289
ZEN3 = 381
ZEN5 = 101
SMCA = 547
FSRM = 580
SRBDS_CTRL = 585
SERIALIZE = 590
HYBRID_CPU = 591
ARCH_LBR = 595
IBT = 596
AMX_TILE = 600
SPEC_CTRL_SSBD = 607
LFENCE_RDTSC = 642
AMD_LBR_PMC_FREEZE = 672
FAST_CPPC = 677
CLEAR_BHB_LOOP = 673
IBPB_EXIT_TO_USER = 686
BUG_11AP = 22 * 32 + 5
BUG_FXSAVE_LEAK = 22 * 32 + 6
BUG_CLFLUSH_MONITOR = 22 * 32 + 7
BUG_SYSRET_SS_ATTRS = 22 * 32 + 8
BUG_NULL_SEG = 22 * 32 + 10
BUG_SWAPGS_FENCE = 22 * 32 + 11
FENCE_SWAPGS_USER = 11 * 32 + 4
FENCE_SWAPGS_KERNEL = 11 * 32 + 5
BUG_MONITOR = 22 * 32 + 12
BUG_DIV0 = 23 * 32 + 1
BUG_IBPB_NO_RET = 23 * 32 + 4
NOT_APIC_MSRS_FENCE = (1 << 16) | 379
NOT_RETPOLINE = (1 << 16) | 364
NOT_ALWAYS = (1 << 16) | ALWAYS
NOT_FSRS = (1 << 16) | FSRS
NOT_FSRM = (1 << 16) | FSRM


def direct_call(elf, table, names, site, before, source, alternative):
    # alt_replace_call は BUG_func を示す仮命令を pv_ops の実際の呼び出し先に置換する。
    if len(before) != 6 or before[:2] != b"\xff\x15":
        return None
    if len(alternative) != 5 or alternative[0] != 0xe8:
        return None
    if source + 5 + struct.unpack_from("<i", alternative, 1)[0] != names.get("BUG_func"):
        return None

    base = names.get("pv_ops")
    if base is None or ".data" not in table:
        return None
    size, start, _, offset = table[".data"]
    slot = site + 6 + struct.unpack_from("<i", before, 2)[0]
    index, remainder = divmod(slot - base, 8)
    if remainder or not 0 <= index < len(PV_CALLS):
        return None
    if not start <= base <= slot <= start + size - 8 or offset + size > len(elf):
        return None

    target, = struct.unpack_from("<Q", elf, offset + slot - start)
    spans = [table[".text"]]
    if ".main.text" in table:
        spans.append(table[".main.text"])
    if target != names.get(PV_CALLS[index]) or not any(start <= target < start + size for size, start, _, _ in spans):
        return None
    if target == names.get("nop_func"):
        return bytes.fromhex("66 0f 1f 44 00 00")
    return struct.pack("<BiB", 0xe8, target - site - 5, 0x90)


# mBoot の CPUID では leaf 7 の EBX bit 0 だけが立つ。
# Linux 6.12 x86_64 の CONFIG_X86_VMX_FEATURE_NAMES 有効時の配置に限る。
CAPABILITY_OFFSET = 48
# NULL_SEL_CLR_BASE を公開しない x86_64 ゲストでは Linux が NULL_SEG を設定する。
PRESENT = (NX, HYPERVISOR, FSGSBASE, BUG_NULL_SEG, TSC)
# 署名する AMD family 6 の CPU 構成に限定する。XSAVE は未提供で、
# 基本リーフの上限は 0x0b、拡張リーフは 0x80000008 まで。
ABSENT = (
    MTRR, PGE, CLFLUSH, SELFSNOOP, PAT, MWAIT, MSR_SPEC_CTRL, TSC_ADJUST, ZEN3, ZEN5, XSAVEC, PCID, XMM4_1, XSAVE, TOPOEXT, BPEXT,
    XCOMPACTED, ZEN, AVX512F, SMAP, XSAVES, XFD, ZEN2, ZEN4, ZEN1, LKGS,
    IBPB_EXIT_TO_USER,
    AMD_SSBD, VIRT_SSBD, CPPC, UMIP, PKU, OSPKE, WAITPKG, SHSTK, LA57, SMCA, SRBDS_CTRL,
    SERIALIZE, HYBRID_CPU, ARCH_LBR, IBT, AMX_TILE, SPEC_CTRL_SSBD, AMD_LBR_PMC_FREEZE,
)


# 第3版では退避した規則の領域にも候補を置ける。旧版の署名対象は変えない。
# AMD ゲストの leaf 6 は空、leaf 7 は FSGSBASE のみ。PTI は Linux の
# AMD 既定値、SYSRET の属性処理は Xen PV 以外での init_amd に従う。
SAVED_ABSENT = (
    APERFMPERF, RDRAND, CPB, PTI, KERNEL_IBRS, SSBD, LS_CFG_SSBD, ERMS,
    INVPCID, RDSEED, RETHUNK, RETPOLINE_LFENCE, INDIRECT_THUNK_ITS, CALL_DEPTH, MSR_TSX_CTRL, IDA, HWP, HWP_NOTIFY, HWP_HIGHEST_PERF_CHANGE, FAST_CPPC,
    BUG_MONITOR,
)


def isolated_return(names):
    return "mboot_saved_rules" in names and names.get("__x86_return_thunk", 1) % PAGE == 0


def return_warning(page, site, source, alternative, names):
    # 未変更の復帰命令が残っている間に警告先へ飛ばないよう、専用ページごと切り替える。
    if not isolated_return(names) or site != names["__x86_return_thunk"]:
        return None
    if page != b"\xc3" + b"\x90" * 4 + b"\xcc" * (PAGE - 5):
        return None
    if len(alternative) != 5 or alternative[0] != 0xe9:
        return None
    target = source + 5 + struct.unpack_from("<i", alternative, 1)[0]
    if target != names.get("warn_thunk_thunk"):
        return None
    return struct.pack("<Bi", 0xe9, target - site - 5)


def relocation_selftest(site, before, source, alternative, names):
    # Linux 自身の相対 LEA/CALL 試験も、実行前に署名済みの内容へ切り替える。
    if (site != names.get("alt_reloc_selftest") or before != bytes([0x90]) * 12
            or len(alternative) != 12 or alternative[:3] != bytes.fromhex("488d3d")
            or alternative[7] != 0xe8):
        return None
    data = source + 7 + struct.unpack_from("<i", alternative, 3)[0]
    call = source + 12 + struct.unpack_from("<i", alternative, 8)[0]
    if data != names.get("__alt_reloc_selftest_addr") or call != names.get("__alt_reloc_selftest"):
        return None
    return alternative[:3] + struct.pack("<i", data - site - 7) + bytes([0xe8]) + struct.pack("<i", call - site - 12)


def cpu_branch(elf, table, names, site, before, source, alternative, feature, vmx=False):
    # static_cpu_has は同じ位置に既定の分岐と、機能が有効な場合の空命令を重ねる。
    saved = isolated_return(names)
    enabled = feature in PRESENT or (saved and feature in (BUG_SYSRET_SS_ATTRS, BUG_FXSAVE_LEAK, RETPOLINE))
    disabled = feature in ABSENT or (saved and feature in SAVED_ABSENT)
    if vmx and saved:
        if feature == PTI:
            enabled, disabled = True, False
        elif feature in (BUG_SYSRET_SS_ATTRS, BUG_FXSAVE_LEAK):
            enabled, disabled = False, True
    if not (enabled or disabled) or "boot_cpu_data" not in names:
        return None
    if len(before) != 5 or before[0] != 0xe9 or len(alternative) != 5 or alternative[0] != 0xe9:
        return None

    size, start, _, offset = table[".altinstr_aux"]
    aux = site + 5 + struct.unpack_from("<i", before, 1)[0]
    if not start <= aux <= start + size - 18 or offset + size > len(elf):
        return None
    pos = offset + aux - start
    test = elf[pos:pos + 18]
    if test[:2] != b"\xf6\x05" or test[6] != 1 << (feature % 8):
        return None
    # ビット番号の下位3ビットだけでなく、検査する機能のバイト位置も確認する。
    operand = aux + 7 + struct.unpack_from("<i", test, 2)[0]
    if operand != names["boot_cpu_data"] + CAPABILITY_OFFSET + feature // 8:
        return None
    if test[7:9] != b"\x0f\x85" or test[13] != 0xe9:
        return None

    # 機能がない場合の行き先を、変更前の判定コードと置換命令の両方で照合する。
    length, text, _, _ = table[".text"]
    target = source + 5 + struct.unpack_from("<i", alternative, 1)[0]
    if target != aux + 18 + struct.unpack_from("<i", test, 14)[0]:
        return None
    if not text <= target < text + length:
        return None
    if enabled:
        return bytes.fromhex("0f 1f 44 00 00")

    # Linux の __apply_relocation と同じく、届く場合だけ短い分岐に変換する。
    distance = target - site - 2
    if -128 <= distance <= 127:
        return struct.pack("<Bb", 0xeb, distance) + b"\xcc" * 3
    return struct.pack("<Bi", 0xe9, target - site - 5)


def prefetch_write(before, alternative):
    # PREFETCHT0 と PREFETCHW は同じメモリオペランド (/1) を取る。
    # 開発用イメージにある REX.B 以外の接頭辞や RIP 相対参照は対象外。
    start = int(before.startswith(b"\x41"))
    if before[start:start + 2] != b"\x0f\x18" or len(before) < start + 3:
        return None
    if alternative != before[:start + 1] + b"\x0d" + before[start + 2:]:
        return None

    modrm = before[start + 2]
    mode, base = modrm >> 6, modrm & 7
    if mode == 3 or (modrm & 0x38) != 8:
        return None
    size = start + 3
    if base == 4:
        if len(before) <= size:
            return None
        base = before[size] & 7
        size += 1
    if not mode and base == 5:
        return None
    return alternative if len(before) == size + (0, 1, 4)[mode] else None


def calls_symbol(code, address, target):
    if len(code) != 5 or code[0] != 0xe8:
        return False
    return address + 5 + struct.unpack_from("<i", code, 1)[0] == target


def copy_branch(feature, code, alternative, site, names, vmx=False):
    # Intel family 6 は REP_GOOD を使う。ERMS はどちらも未提供。
    if feature == REP_GOOD and not alternative and code[:1] == b"\xeb":
        if len(code) < 2 or names.get("copy_page") != site - len(ENDBR):
            return None
        target = site + 2 + struct.unpack_from("<b", code, 1)[0]
        return (b"\x66\x90" if vmx else code[:2]) if target == names.get("copy_page_regs") else None

    if (feature == ERMS and site == names.get("rep_movs_alternative", 0) + 0x4a
            and alternative == bytes.fromhex("f3a4") and code[:2] == bytes.fromhex("eb01")):
        return code[:2]

    if feature == ERMS and alternative == b"\xf3\xa4" and code[:3] == b"\xeb\x05\xe9":
        if code[7:13] != b"\x48\x8b\x06\x48\x89\x07":
            return None
        target = site + 7 + struct.unpack_from("<i", code, 3)[0]
        if target == names.get("__x86_return_thunk"):
            return code[:2]
    return None


# 第3版の固定プロファイルで、選択されない命令も元の命令と対にして検査する。
SAVED_ALTERNATIVES = {
    # mBoot は VMware の呼び出し方式を公開しない。
    (VMCALL, "66ba5856ed"): "0f01c1",
    (VMW_VMMCALL, "66ba5856ed"): "0f01d9",
    # CPUID の拡張状態保存・キャッシュ消去・SMAP の各機能は未提供。
    (XSAVEOPT, "480fae27"): "480fae37",
    (XSAVEC, "480fae27"): "480fc727",
    (XSAVES, "480fae27"): "480fc72f",
    (CLFLUSHOPT, "3e0fae3f"): "660fae3f",
    (CLFLUSHOPT, "3e0fae7eff"): "660fae7eff",
    (SMAP, "9090909090"): "9c580f01ca",
    # APIC の書き込み先とレジスタが一致する組だけを保持する。
    (BUG_11AP, "89342500d35fff"): "87342500d35fff",
    (BUG_11AP, "89b700d05fff"): "87b700d05fff",
    (BUG_11AP, "890425b0d05fff"): "870425b0d05fff",
}


def replacement(feature, before, alternative, site, source, names, vmx=False):
    if isolated_return(names):
        expected = SAVED_ALTERNATIVES.get((feature, before.hex()))
        if expected is not None:
            if alternative.hex() != expected:
                return None
            return bytes.fromhex("0f1f440000") if feature == SMAP else before

    if isolated_return(names) and feature in (FSRM, FSRS):
        entry, target = ("__memcpy", "memcpy_orig") if feature == FSRM else ("__memset", "memset_orig")
        if site - 4 != names.get(entry) or alternative or len(before) != 2 or before[0] != 0xeb:
            return None
        dest = site + 2 + struct.unpack_from("<b", before, 1)[0]
        return before if dest == names.get(target) else None

    # family 6 の AMD ゲストは Intel の MONITOR と Zen 1 の DIV0 回避処理を選択しない。
    if isolated_return(names) and feature == BUG_CLFLUSH_MONITOR:
        if before == b"\x90" * 3 and alternative == bytes.fromhex("0fae38"):
            return bytes.fromhex("0f1f00")
    if isolated_return(names) and feature == BUG_DIV0:
        if before == b"\x90" * 2 and alternative == bytes.fromhex("f7f1"):
            return bytes.fromhex("6690")

    # この CPU では呼び出し深さの追跡は未選択。9バイトの NOP だけが残る。
    if feature == CALL_DEPTH and before == b"\x90" * 9 and len(alternative) == 9:
        if (alternative[:4] == bytes.fromhex("6548c13d") and alternative[-1] == 5
                and call_depth_operand(alternative, source, 4, names)):
            return bytes.fromhex("2e0f1f840000000000")
        return None

    # 仮想 CPU は family 6 で ERMS も未提供。clear_page の元の呼び出しと
    # 各代替命令の行き先がそろっているときだけ変更なしと判定する。
    if feature in (REP_GOOD, ERMS):
        name = "clear_page_rep" if feature == REP_GOOD else "clear_page_erms"
        if not calls_symbol(before, site, names.get("clear_page_orig")):
            return None
        if not calls_symbol(alternative, source, names.get(name)):
            return None
        if vmx and feature == REP_GOOD:
            return struct.pack("<Bi", 0xe8, names[name] - site - 5)
        return before

    # init_amd は VMMCALL を選び、APIC_MSRS_FENCE を解除する。
    if feature == VMMCALL and before == b"\x0f\x01\xc1" and alternative == b"\x0f\x01\xd9":
        return before if vmx else alternative
    if feature == NOT_APIC_MSRS_FENCE and before == b"\x0f\xae\xf0\x0f\xae\xe8" and not alternative:
        return before if vmx else b"\x66\x0f\x1f\x44\x00\x00"

    # 11AP の回避を必要としない仮想 CPU。書き込み先とレジスタが同じ場合に限る。
    if feature == BUG_11AP and len(before) == 7 and before[0] == 0x89:
        if (before[1] in (0x04, 0x2c, 0x3c) and before[2:] in (b"\x25\x00\xd3\x5f\xff", b"\x25\x10\xd3\x5f\xff")
                and alternative == b"\x87" + before[1:]):
            return before
        return None

    # PCID が無効なので CR3 の最上位ビットを設定しない。
    if feature == PCID and before == b"\x90" * 5 and alternative in (
        b"\x48\x0f\xba\xe8\x3f", b"\x48\x0f\xba\xea\x3f",
        b"\x48\x0f\xba\xec\x3f", b"\x48\x0f\xba\xef\x3f",
    ):
        return b"\x0f\x1f\x44\x00\x00"

    # この固定構成は SPEC_CTRL と AMD_IBPB を公開しない。Linux の
    # 未選択命令のパディングは optimize_nops と同じ結果に限定する。
    if feature == USE_IBPB and before == b"\x90\x90" and alternative == b"\x0f\x30":
        return b"\x66\x90"

    if before == b"\x3e\x0f\xae\x38":
        if feature == CLFLUSHOPT and alternative == b"\x66\x0f\xae\x38":
            return before
        if feature == CLWB and alternative == b"\x66\x0f\xae\x30":
            return before

    if feature == XSAVES and before == b"\x48\x0f\xae\x2f" and alternative == b"\x48\x0f\xc7\x1f":
        return before

    if feature == CX16 and alternative == b"\x65\x48\x0f\xc7\x0e":
        return before if calls_symbol(before, site, names.get("this_cpu_cmpxchg16b_emu")) else None

    # AMD の仮想 CPU は SSE2 とロングモードを公開する。Linux 6.12 の
    # init_amd が有効にする LFENCE_RDTSC と 3DNOWPREFETCH に対応する。
    if feature == LFENCE_RDTSC:
        if (before, alternative) in (
            (b"\x90\x90\x90", b"\x0f\xae\xe8"),
            (b"\x0f\x31\x90\x90\x90", b"\x0f\xae\xe8\x0f\x31"),
        ):
            return alternative
        return None
    if feature == PREFETCHW:
        checked = prefetch_write(before, alternative)
        return before if vmx and checked is not None else checked

    if feature == LA57 and before[:2] in (b"\x48\xb8", b"\x48\xb9", b"\x48\xba",
                                             b"\x48\xbe", b"\x48\xbf", b"\x48\xbd"):
        if before[2:] == struct.pack("<Q", (1 << 47) - PAGE) and alternative == before[:2] + struct.pack("<Q", (1 << 56) - PAGE):
            return before

    # POPCNT は未提供。代替命令の幅に対応するソフトウェア関数への呼び出しだけを残す。
    if feature == POPCNT:
        if alternative == b"\xf3\x0f\xb8\xc7":
            target = names.get("__sw_hweight32")
        elif alternative == b"\xf3\x48\x0f\xb8\xc7":
            target = names.get("__sw_hweight64")
        else:
            return None
        return before if calls_symbol(before, site, target) else None

    # SMAP が無効の場合も Linux は NOP を正規化する。
    if feature == SMAP and before == bytes.fromhex("90 90 90"):
        return bytes.fromhex("0f 1f 00")

    calls = {
        NOT_FSRS: ("rep_stos_alternative", "f3 aa 90 90 90"),
        NOT_FSRM: ("rep_movs_alternative", "f3 a4 90 90 90"),
    }
    if feature not in calls or len(alternative) != 5 or alternative[0] != 0xe8:
        return None
    name, expected = calls[feature]
    target = source + 5 + struct.unpack_from("<i", alternative, 1)[0]
    if before != bytes.fromhex(expected) or target != names.get(name):
        return None
    return struct.pack("<Bi", 0xe8, target - site - 5)


def entry_site(site, size, names):
    start = names.get("__entry_text_start", site + 1)
    end = names.get("__entry_text_end", 0)
    # Linux の entry_64.S は IRQ 入口の終端後も同じページに続く。
    return isolated_return(names) and start <= site and site + size <= (end + PAGE - 1) // PAGE * PAGE


def entry_call(code, source, target):
    return (len(code) == 5 and code[0] == 0xe8
            and source + 5 + struct.unpack_from("<i", code, 1)[0] == target)


def entry_pair(feature, site, before, source, first, second, fallback, names):
    # 同じ位置の候補を Linux は長い方の幅で処理する。仮想 family 6 では
    # いずれも非選択。長い NOP 列は短いジャンプと INT3 に正規化される。
    size = len(before)
    if not entry_site(site, size, names) or before != b"\x90" * size:
        return None
    if feature == UNRET:
        if (size == 5 and entry_call(first, source, names.get("entry_untrain_ret"))
                and entry_call(fallback, second, names.get("srso_alias_untrain_ret"))):
            return bytes.fromhex("0f1f440000")
        return None

    prefixes = {14: "b0fc48c1e03865488905", 15: "31c0480fbae83f65488905"}
    if feature != ENTRY_IBPB or not entry_call(first, source, names.get("entry_ibpb")):
        return None
    if size not in prefixes or len(fallback) != size or fallback[:-4] != bytes.fromhex(prefixes[size]):
        return None
    if not call_depth_operand(fallback, second, size - 4, names):
        return None
    return bytes([0xeb, size - 2]) + b"\xcc" * (size - 2)


def entry_branch(feature, site, before, source, alt, names, vmx=False):
    if not entry_site(site, len(before), names):
        return None
    if feature == PTI and before == bytes([0x90]) * 5 and len(alt) == 5 and alt[0] == 0xe9:
        target = source + 5 + struct.unpack_from("<i", alt, 1)[0]
        if not site < target < (site & ~(PAGE - 1)) + PAGE:
            return None
        if vmx:
            if 0 <= target - site - 2 < 128:
                return struct.pack("<Bb", 0xeb, target - site - 2) + b"\xcc" * 3
            return struct.pack("<Bi", 0xe9, target - site - 5)
        return bytes.fromhex("0f1f440000")
    if feature == FSGSBASE and len(before) == 2 and before[0] == 0xeb and not alt:
        target = site + 2 + struct.unpack_from("<b", before, 1)[0]
        return bytes.fromhex("6690") if site < target < (site & ~(PAGE - 1)) + PAGE else None
    if feature == BUG_SWAPGS_FENCE and before == bytes([0x90]) * 3 and alt == bytes.fromhex("0faef0"):
        # この AMD ゲストでは元の NOP が Linux の共通処理で 3 バイトへ整形される。
        return bytes.fromhex("0f1f00") if isolated_return(names) else alt
    if feature == BUG_NULL_SEG and before == bytes([0x90]) * 7 and alt == bytes.fromhex("b82b0000008ee8"):
        return alt
    if feature in (FENCE_SWAPGS_USER, FENCE_SWAPGS_KERNEL):
        if before == bytes([0x90]) * 3 and alt == bytes.fromhex("0faee8"):
            return bytes.fromhex("0f1f00") if feature == FENCE_SWAPGS_USER else alt
    if feature in (PTI, KERNEL_IBRS, PCID):
        if len(before) == 2 and before[0] == 0xeb and not alt and 0 < before[1] < 128:
            if not entry_site(site + 2 + before[1], 1, names):
                return None
            return bytes.fromhex("6690") if vmx and feature == PTI else before
    if feature == CLEAR_CPU_BUF and before == b"\x90" * 7 and len(alt) == 7:
        if alt[:3] == b"\x0f\x00\x2d" and source + 7 + struct.unpack_from("<i", alt, 3)[0] == names.get("x86_verw_sel"):
            if vmx:
                return alt[:3] + struct.pack("<i", names["x86_verw_sel"] - site - 7)
            return bytes.fromhex("0f1f8000000000")
    if feature == CLEAR_BHB_LOOP and before == b"\x90" * 5 and entry_call(alt, source, names.get("clear_bhb_loop")):
        return bytes.fromhex("0f1f440000")
    if feature == XENPV and len(before) == 8 and len(alt) == 5:
        if (before[0] == 0xe8 and before[5:] == bytes.fromhex("4889c4")
                and entry_call(before[:5], site, names.get("error_entry"))
                and entry_call(alt, source, names.get("xen_error_entry"))):
            return before
        if before[:4] == bytes.fromhex("84c00f84") and alt[0] == 0xe9:
            old = site + 8 + struct.unpack_from("<i", before, 4)[0]
            new = source + 5 + struct.unpack_from("<i", alt, 1)[0]
            return before if old == new == names.get("swapgs_restore_regs_and_return_to_usermode") else None
    return None


def move_padding(site, before, source, first, second, fallback, names):
    # ERMS と FSRM のどちらも未提供。元の短いコピーへの分岐は両方で一致させる。
    if not isolated_return(names) or "__memmove" not in names or "__memset" not in names:
        return None
    compare = bytes.fromhex("4883fa200f82")
    width = len(before)
    if width not in (16, 20) or not before.startswith(compare) or before[10:] != bytes([0x90]) * (width - 10):
        return None
    if len(first) != width or not first.startswith(compare) or len(fallback) != width - 10:
        return None
    small = site + 10 + struct.unpack_from("<i", before, 6)[0]
    if not names["__memmove"] <= site < site + width <= small < names["__memset"]:
        return None
    if small != source + 10 + struct.unpack_from("<i", first, 6)[0]:
        return None
    if width == 16:
        if first[10:] != bytes.fromhex("4889d1f3a4c3") or fallback != first[10:]:
            return None
        return before[:10] + bytes.fromhex("660f1f440000")

    for code, origin in ((first, source), (fallback, second)):
        if code[-10:-4] != bytes.fromhex("4889d1f3a4e9"):
            return None
        target = origin + len(code) + struct.unpack_from("<i", code, len(code) - 4)[0]
        if target != names["__x86_return_thunk"]:
            return None
    return before[:10] + bytes.fromhex("662e0f1f840000000000")


def indirect_return(site, before, first, second, names):
    # この CPU では Linux が retpoline を保持する。末尾の復帰命令の変更は
    # .return_sites から別に照合するため、ここでは元の命令列を要求する。
    base = names.get("__x86_indirect_thunk_array")
    if base is None or not isolated_return(names):
        return None
    register, offset = divmod(site - base, 32)
    if offset or not 0 <= register < 16 or len(before) not in (11, 15):
        return None

    low = register & 7
    store = bytes((0x48 if register < 8 else 0x4c, 0x89, 4 + low * 8, 0x24))
    prefix = bytes.fromhex("e801000000cc") + store
    if len(before) == 11:
        if before != prefix + bytes([0xc3]):
            return None
    else:
        if before[:11] != prefix + bytes([0xe9]):
            return None
        if site + 15 + struct.unpack_from("<i", before, 11)[0] != names["__x86_return_thunk"]:
            return None

    jump = (b"" if register < 8 else b"\x41") + bytes((0xff, 0xe0 + low))
    if first != b"\x0f\xae\xe8" + jump + b"\xcc" or second != jump:
        return None
    return before


def untrain_branch(site, before, source, alternative, names):
    # 仮想 family 6 では SRSO の置換を選ばない。両方の分岐先と NOP を照合する。
    if not isolated_return(names) or site - 4 != names.get("entry_untrain_ret"):
        return None
    if len(before) != 5 or before[0] != 0xeb or before[2:] != b"\x90" * 3:
        return None
    if len(alternative) != 5 or alternative[0] != 0xe9:
        return None
    old = site + 2 + struct.unpack_from("<b", before, 1)[0]
    new = source + 5 + struct.unpack_from("<i", alternative, 1)[0]
    if old != names.get("retbleed_untrain_ret") or new != names.get("srso_untrain_ret"):
        return None
    return before[:2] + bytes.fromhex("0f1f00")


def call_depth_operand(instruction, source, offset, names):
    if "pcpu_hot" not in names:
        return False
    distance, = struct.unpack_from("<i", instruction, offset)
    target = (source + len(instruction) + distance) % (1 << 64)
    return target == names["pcpu_hot"] + 16


def return_buffer_padding(before, first, second, source, names, switch_site=None):
    # FILL_RETURN_BUFFER の二つの候補を順番に検査する。コンテキスト切替は
    # r12、未選択の IBPB 用は rax をカウンタに使う。
    if before != b"\xeb\x29" + b"\x90" * 41:
        return None
    slot = bytes.fromhex("e8 01 00 00 00 cc")
    counter = "48 c7 c0" if switch_site is None else "49 c7 c4"
    loop = bytes.fromhex(counter + " 10 00 00 00") + slot * 2
    decrement = "48 ff c8" if switch_site is None else "49 ff cc"
    loop += bytes.fromhex("48 83 c4 10 " + decrement + " 75 eb 0f ae e8 65 48 c7 05")
    if len(first) != 43 or first[:-8] != loop or first[-4:] != b"\xff" * 4:
        return None
    if second != b"\x90\x90" + slot + bytes.fromhex("48 83 c4 08 0f ae e8"):
        return None
    # この構成で呼び出し深さを記録する pcpu_hot 内の位置を確認する。
    if not call_depth_operand(first, source, len(loop), names):
        return None
    if switch_site is None:
        return before[:2] + b"\xeb\x27" + b"\xcc" * 39

    # retpoline を使う固定 AMD 構成では Linux が RSB_CTXSW を有効にする。
    # ループ内の相対分岐は保存し、外部の CPU 別変数への参照だけを再配置する。
    distance = (names["pcpu_hot"] + 16 - switch_site - len(first)) % (1 << 64)
    if (1 << 31) <= distance < (1 << 64) - (1 << 31):
        return None
    return loop + struct.pack("<I", distance & 0xffffffff) + first[-4:]


def alternatives(elf, table, names, changes, excluded, targets, links, vmx=False):
    size, base, _, offset = table[".altinstructions"]
    text_size, text, _, code = table[".text"]
    length, start, _, data = table[".altinstr_replacement"]
    if size % 14 or offset + size > len(elf) or data + length > len(elf):
        raise ValueError("invalid alternative sections")

    entries = iter(range(0, size, 14))
    for i in entries:
        old, new, feature, n, m = struct.unpack_from("<iiIBB", elf, offset + i)
        site = base + i + old
        source = base + i + 4 + new
        index, at = divmod(site, PAGE)
        if text <= site < text + text_size:
            targets.add(index)
            if at + n > PAGE and (index + 1) * PAGE < text + text_size:
                targets.add(index + 1)
        if at + n > PAGE:
            links.add(index)
        if site < text or site + n > text + text_size:
            excluded.add(index)
            continue
        if not start <= source <= source + m <= start + length or not n or m > n:
            excluded.add(index)
            continue
        pos = code + site - text
        before = elf[pos:pos + n]
        pos = data + source - start
        alternative = elf[pos:pos + m]
        # RDTSCP は無効。直前に同じ位置の LFENCE + RDTSC が確定した場合だけ
        # その内容を保持する。単独の RDTSC の NOP 列とは区別する。
        if feature == RDTSCP:
            prior = struct.unpack_from("<iiIBB", elf, offset + i - 14) if i else None
            previous = (at, b"\x0f\x31\x90\x90\x90", b"\x0f\xae\xe8\x0f\x31")
            if not (prior and prior[0] == old + 14 and prior[2:] == (LFENCE_RDTSC, 5, 5)
                    and before == previous[1] and alternative == b"\x0f\x01\xf9"
                    and changes[index][-1:] == [previous]):
                excluded.add(index)
            continue
        if feature == DIRECT_CALL:
            after = direct_call(elf, table, names, site, before, source, alternative)
        elif feature in (REP_GOOD, ERMS) and n == 2:
            offset_in_text = code + site - text
            window = elf[offset_in_text:min(offset_in_text + 13, code + text_size)]
            after = copy_branch(feature, window, alternative, site, names, vmx)
        elif feature == SRSO:
            after = untrain_branch(site, before, source, alternative, names)
        elif feature in (UNRET, ENTRY_IBPB) and entry_site(site, n, names):
            if i + 28 > size:
                excluded.add(index)
                continue
            other, repl, condition, width, count = struct.unpack_from("<iiIBB", elf, offset + i + 14)
            second = base + i + 18 + repl
            expected = SRSO_ALIAS if feature == UNRET else CALL_DEPTH
            if (base + i + 14 + other != site or condition != expected or n != 5
                    or not start <= second <= second + count <= start + length
                    or width != count or site + width > text + text_size or at + width > PAGE):
                excluded.add(index)
                continue
            fallback = elf[data + second - start:data + second - start + count]
            before = elf[code + site - text:code + site - text + width]
            after = entry_pair(feature, site, before, source, alternative, second, fallback, names)
            next(entries)
        elif i + 28 <= size and (feature in (BUG_IBPB_NO_RET, RETPOLINE_LFENCE) or
                                (isolated_return(names) and (feature == RSB_CTXSW or (feature == ERMS and n in (16, 20))))):
            other, repl, condition, width, count = struct.unpack_from("<iiIBB", elf, offset + i + 14)
            second = base + i + 18 + repl
            expected = {RETPOLINE_LFENCE: NOT_RETPOLINE, ERMS: FSRM}.get(feature, NOT_ALWAYS)
            if (base + i + 14 + other != site or condition != expected or width != n
                    or not start <= second <= second + count <= start + length):
                excluded.add(index)
                continue
            at_second = data + second - start
            fallback = elf[at_second:at_second + count]
            if feature == ERMS:
                after = move_padding(site, before, source, alternative, second, fallback, names)
            elif feature == RETPOLINE_LFENCE:
                after = indirect_return(site, before, alternative, fallback, names)
            else:
                switch = site if feature == RSB_CTXSW else None
                after = return_buffer_padding(before, alternative, fallback, source, names, switch)
            next(entries)
        elif feature == ALWAYS and site == names.get("alt_reloc_selftest"):
            after = relocation_selftest(site, before, source, alternative, names)
        elif feature == ALWAYS and site == names["__x86_return_thunk"] and n == 5:
            page = code + site - text
            after = return_warning(elf[page:page + PAGE], site, source, alternative, names)
        elif feature == ALWAYS and i + 28 <= size:
            other, repl, condition, width, count = struct.unpack_from("<iiIBB", elf, offset + i + 14)
            if base + i + 14 + other != site or width != n or count:
                excluded.add(index)
                continue
            if not start <= base + i + 18 + repl <= start + length:
                excluded.add(index)
                continue
            after = cpu_branch(elf, table, names, site, before, source, alternative, condition, vmx)
            next(entries)
        else:
            after = replacement(feature, before, alternative, site, source, names, vmx)
            if after is None:
                after = entry_branch(feature, site, before, source, alternative, names, vmx)
        if after is None:
            excluded.add(index)
            continue
        if before != after:
            add_change(changes, links, site, before, after)


def encode_changes(original, changes):
    # 命令の重なりは圧縮前に拒否する。各区間は原本と候補を対で保持するため、
    # 間の同一バイトが2個までなら4バイトの区間ヘッダーを増やさずに済む。
    spans = []
    candidate = bytearray(original)
    end = 0
    for at, before, after in sorted(changes):
        if at < end:
            raise ValueError("overlapping Linux patches")
        end = at + len(before)
        if len(before) != len(after) or before != original[at:end] or before == after:
            raise ValueError("invalid Linux patch")

        candidate[at:end] = after
        for pos in range(at, end):
            if original[pos] == candidate[pos]:
                continue
            if spans and pos - spans[-1][1] <= 2:
                spans[-1][1] = pos + 1
            else:
                spans.append([pos, pos + 1])

    body = bytearray()
    for start, end in spans:
        body += struct.pack("<HH", start, end - start)
        body += original[start:end]
        body += candidate[start:end]
    return len(spans), body


def add_change(changes, links, site, before, after):
    index, at = divmod(site, PAGE)
    if at + len(before) <= PAGE:
        changes[index].append((at, before, after))
        return

    # 命令全体を検査した後に分割する。一方だけを署名対象にしてはならない。
    links.add(index)
    cut = PAGE - at
    if before[:cut] != after[:cut]:
        changes[index].append((at, before[:cut], after[:cut]))
    if before[cut:] != after[cut:]:
        changes[index + 1].append((0, before[cut:], after[cut:]))


def linked_pages(links):
    # 境界が連続するときは3ページ以上でも一組として扱う。
    group = set()
    for index in sorted(links):
        if group and index not in group:
            yield group
            group = set()
        group.update((index, index + 1))
    if group:
        yield group


def address_limits(elf, table, changes, excluded, links):
    size, address, _, offset = table[".text"]

    # Linux 6.12 は CPU 別の命令を選んだ後でユーザーアドレスの上限を埋める。
    # 開発用プロファイルのページテーブルは4段。ゲストの申告値は使用しない。
    limits = set()
    for site in sites(elf, table["runtime_ptr_USER_PTR_MAX"], 4):
        index = site // PAGE
        if site < address or site + 8 > address + size:
            excluded.update((index, (site + 7) // PAGE))
            continue
        pos = offset + site - address
        before = elf[pos:pos + 8]
        if before != struct.pack("<Q", 0x0123456789abcdef):
            raise ValueError("unexpected user address limit placeholder")
        limits.add(index)
        add_change(changes, links, site, before, struct.pack("<Q", (1 << 47) - PAGE))

    return limits


def complete_group(group, excluded, encoded, changes, address, size, split_reads):
    # Unmodified neighbours can be read directly from the verified image.
    # Never treat a missing rule for an actual edit as an immutable page.
    if group & excluded:
        return False
    for index in group - encoded.keys():
        if not split_reads or changes.get(index):
            return False
        if index * PAGE < address or (index + 1) * PAGE > address + size:
            return False
    return True


def edits(elf, table, names, dispatch_page, targets, unchanged=None, section=".text", vmx=False):
    if section != ".text":
        table = {**table, ".main.text": table[".text"], ".text": table[section]}
    size, address, physical, offset = table[".text"]
    if (physical | address) % PAGE or offset + size > len(elf):
        raise ValueError("invalid text mapping")

    excluded = excluded_pages(elf, table)
    changes = defaultdict(list)
    links = set()
    alternatives(elf, table, names, changes, excluded, targets, links, vmx)
    limits = address_limits(elf, table, changes, excluded, links)

    tables = [(".return_sites", RETURN)]
    if not isolated_return(names):
        tables.append((".ibt_endbr_seal", SEALED))
    for name, after in tables:
        if name not in table:
            continue
        for site in sites(elf, table[name], 4):
            index = site // PAGE
            if site < address or site + len(after) > address + size:
                excluded.update((index, (site + len(after) - 1) // PAGE))
                continue
            pos = offset + site - address
            before = elf[pos:pos + len(after)]
            if name == ".return_sites":
                # Linux の通常の戻り先に対する分岐だけを対象にする。
                destination = site + 5 + struct.unpack_from("<i", before, 1)[0]
                valid = before[0] == 0xe9 and destination == names["__x86_return_thunk"]
            else:
                valid = before == ENDBR
            if not valid:
                excluded.update((index, (site + len(after) - 1) // PAGE))
                continue
            add_change(changes, links, site, before, after)

    review = targets | limits
    if "mboot_read_code" in names:
        links.update(branch_boundaries(elf, table, names))
    groups = list(linked_pages(links))
    for group in groups:
        if "mboot_read_code" in names and review & group:
            review.update(group)
        else:
            excluded.update(group)

    # 単一 CPU の専用 VM で Linux が解除する LOCK 接頭辞だけを照合する。
    for site in (() if isolated_return(names) else sites(elf, table[".smp_locks"], 4)):
        index, at = divmod(site, PAGE)
        if site < address or (index + 1) * PAGE > address + size:
            continue
        if index not in review or elf[offset + site - address] != 0xf0:
            excluded.add(index)
            continue
        changes[index].append((at, b"\xf0", b"\x3e"))

    if section == ".text":
        static_calls(elf, table, names, changes, excluded, review)
    preserve_retpolines(elf, table, names, changes, excluded, review)
    encoded = {}
    for index in sorted(changes.keys() - excluded):
        page = physical + index * PAGE - address
        start = offset + index * PAGE - address
        if page == dispatch_page or start + PAGE > offset + size:
            continue
        count, body = encode_changes(elf[start:start + PAGE], changes[index])
        if 0 < count <= 256 and 96 + len(body) <= PAGE:
            encoded[index] = page, count, body

    for group in groups:
        if not complete_group(group, excluded, encoded, changes, address, size, "mboot_read_code" in names):
            excluded.update(group)
    # 未対応や一部だけの変更を「変更なし」に含めない。
    if unchanged is not None:
        for index in targets - excluded:
            page = physical + index * PAGE - address
            if page != dispatch_page and not changes.get(index) and (index + 1) * PAGE <= address + size:
                unchanged.add(page)

    for index, (page, count, body) in encoded.items():
        if index not in excluded:
            yield page, count, body, index in review and index not in limits, index in limits


def select_pages(choices, count, budget):
    # 1件につき候補ページと規則の両方が必要。CPU 別の変更とアドレス上限は
    # 必ず含め、空きに収まる範囲でほかの変更を短い規則から追加する。
    if len(choices) < count:
        raise ValueError("too few eligible Linux code pages")

    selected = []
    for entry in choices:
        cost = PAGE + 4 + 96 + len(entry[2])
        if entry[3] or entry[4]:
            if cost > budget:
                raise ValueError("Linux rules exceed staging area")
        elif len(selected) >= count or cost > budget:
            break
        budget -= cost
        selected.append(entry)
    return selected


def select_saved_pages(choices, budget):
    # 第3版では転送領域を再利用する。切替命令の1枚と長さ欄の1枚を確保する。
    selected = [entry for entry in choices if entry[3] or entry[4]]
    if len(selected) > WINDOW_PAGES - 2 or sum(100 + len(entry[2]) for entry in selected) > budget:
        raise ValueError("Linux rules exceed staging area")
    return selected


def require_user_bounds(elf, table, selected):
    # 切替命令の専用規則は上限値を変更しない。通常の規則だけで両端を覆う。
    length, virtual, physical, _ = table[".text"]
    pages = {entry[0] for entry in selected}
    for site in sites(elf, table["runtime_ptr_USER_PTR_MAX"], 4):
        if not virtual <= site <= virtual + length - 8:
            raise ValueError("Linux user address limit outside text")
        start = physical + site - virtual
        if start // PAGE * PAGE not in pages or (start + 7) // PAGE * PAGE not in pages:
            raise ValueError("missing signed Linux user address limit page")


def code_profile(vmx):
    # CPUID leaf 0 は EBX, ECX, EDX 順で保存する。src/cpuid.rs に対応する。
    backend, vendor = (1, b"GenuntelineI") if vmx else (2, b"AuthcAMDenti")
    edx = sum(1 << bit for bit in (0, 4, 5, 6, 8, 9, 15, 23, 24, 25, 26))
    cpu = struct.pack("<II12s16I", backend, 11, vendor, 0x6a0, 1 << 16, 0x80200000, edx,
                      0, 1, 0, 0, 0, 0, 0, 0x20100800, 0x3024, 0, 0, 0)
    return sha256(b"mBoot-x86-code-v1" + cpu).digest()


def build(elf, table, names, dispatch, reject, member=None, vmx=False):
    if dispatch[:16] != b"mBoot-CodeRule-1" or dispatch[16:48] != sha256(elf).digest():
        raise ValueError("wrong dispatch image")
    dispatch_page, domain, count = struct.unpack_from("<QII", dispatch, 80)
    if dispatch_page % PAGE or domain != 5 or count != 1:
        raise ValueError("wrong dispatch target")

    if dispatch[48:80] != code_profile(False):
        raise ValueError("unexpected source CPU profile")
    if vmx:
        if not isolated_return(names):
            raise ValueError("Intel requires isolated Linux return and saved rules")
        dispatch = dispatch[:48] + code_profile(True) + dispatch[80:]

    # CPU 別の変更対象を優先し、同条件なら小さな規則を選ぶ。
    targets = set()
    unchanged = set()
    main_targets = set()
    choices = list(edits(elf, table, names, dispatch_page, main_targets, unchanged, vmx=vmx))
    target_pages = {table[".text"][2] + index * PAGE - table[".text"][1] for index in main_targets}
    for section in (".init.text",):
        if section not in table:
            continue
        section_targets = set()
        choices.extend(edits(elf, table, names, dispatch_page, section_targets, unchanged, section, vmx))
        _, virtual, physical, _ = table[section]
        target_pages.update(physical + index * PAGE - virtual for index in section_targets)
    choices.sort(key=lambda entry: (not entry[4], not entry[3], len(entry[2]), entry[0]))
    limits = sum(entry[4] for entry in choices)
    if not limits:
        raise ValueError("no signed user address limit")

    # 一覧ヘッダー、各規則の長さと固定部、切替命令の本文を先に確保する。
    budget = (WINDOW_PAGES - 1) * PAGE - 8 - 20 - 4 - len(dispatch)
    saved = "mboot_saved_rules" in names
    if saved:
        selected = select_saved_pages(choices, budget)
        if isolated_return(names) and ".return_sites" in table:
            _, text, physical, _ = table[".text"]
            thunk = physical + names["__x86_return_thunk"] - text
            if not any(entry[0] == thunk for entry in selected):
                raise ValueError("missing Linux return warning")
    else:
        selected = select_pages(choices, TARGET_PAGES - 1, budget)
    if "mboot_read_code" in names:
        require_user_bounds(elf, table, selected)

    # 呼び出し方式の切替も一つの規則として、全体を物理ページ順に並べる。
    if vmx:
        # 専用ページの mboot_call_slow はそのまま VMCALL を選ぶ。書換えを許可しない。
        target_pages.discard(dispatch_page)
    else:
        selected.append((dispatch_page, count, dispatch[96:], False, False))
    selected.sort(key=lambda entry: entry[0])
    page_count = len(selected)
    # 拒否試験の位置は署名する一覧の先頭を1とする。既定は従来どおり末尾。
    if member is not None and (not reject or not 1 <= member <= page_count):
        raise ValueError("invalid Linux rejection member")
    limit = (WINDOW_PAGES - (1 if saved else page_count)) * PAGE - 8
    version = b"mBoot-CodeList-3" if saved else b"mBoot-CodeList-2"
    result = bytearray(struct.pack("<16sI", version, page_count))
    total = 0
    for i, (page, number, body, _, _) in enumerate(selected):
        rule = bytearray(dispatch[:80]) + struct.pack("<QII", page, domain, number) + body
        if len(result) + 4 + len(rule) > limit:
            raise ValueError("Linux rules exceed staging area")
        total += number
        if reject and i + 1 == (member or page_count):
            rule[48] ^= 1
        result += struct.pack("<I", len(rule)) + rule

    _, address, physical, _ = table[".text"]
    eligible = {entry[0] for entry in choices} | {dispatch_page}
    covered = len({entry[0] for entry in selected} & target_pages)
    unavailable = len(target_pages - eligible - unchanged)
    omitted = len(target_pages & eligible) - covered
    if omitted:
        raise ValueError("missing eligible Linux CPU alternatives")
    print(f"Linux code list: {page_count} pages, {total} changes, {len(result)} bytes, "
          f"{covered}/{len(target_pages)} .text pages with CPU alternatives, "
          f"{limits} pages with user bounds")
    print(f"Linux CPU alternatives: {len(unchanged)} unchanged in generator, {unavailable} excluded, "
          f"{omitted} omitted by list limits, {limit - len(result)} rule bytes free")
    return result


if __name__ == "__main__":
    work = Path(sys.argv[1])
    body = work / "body"
    elf = Path(sys.argv[2]).read_bytes()
    table = sections(work / "sections")
    names = symbols(work / "symbols")
    dispatch = body.read_bytes()
    result = build(elf, table, names, dispatch, sys.argv[3].endswith("-reject"),
                   int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] else None)
    if sys.argv[3] == "system-disk-images-live":
        intel = build(elf, table, names, dispatch, False, vmx=True)
        (work / "vmx.body").write_bytes(intel)
    body.write_bytes(result)
