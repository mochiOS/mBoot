#!/usr/bin/env python3
"""開発用の AMD SVM 構成で Linux の起動時変更表から規則を作る。"""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import struct
import sys


PAGE = 4096
COUNT = 417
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


def symbols(path):
    names = {"__x86_return_thunk", "__start_static_call_sites", "__stop_static_call_sites"}
    result = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) != 3 or fields[2] not in names | {"rep_movs_alternative", "rep_stos_alternative", "__x86_indirect_thunk_array"}:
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


def excluded_pages(elf, table, names):
    # 同じ命令が複数回変わり得る部分は、変更順を確定できるまで署名しない。
    size, address, _, offset = table[".rodata"]
    start = names["__start_static_call_sites"]
    end = names["__stop_static_call_sites"]
    if not address <= start <= end <= address + size:
        raise ValueError("invalid static call table")
    static = (end - start, start, 0, offset + start - address)
    excluded = set()
    for site in sites(elf, static, 8):
        excluded.add(site // PAGE)
        excluded.add((site + 7) // PAGE)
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
        if at + width > PAGE or site + width > text + size:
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
        if any(p < at + width and at < p + len(b) for p, b, _ in changes.get(index, ())):
            excluded.add(index)


# Linux 6.12 の x86 機能番号。対象は development-image.sh の固定 CPU 構成だけ。
ALWAYS = 117
POPCNT = 151
HYPERVISOR = 159
OSPKE = 516
LA57 = 528
SERIALIZE = 590
ARCH_LBR = 595
SMAP = 308
NOT_FSRS = (1 << 16) | 395
NOT_FSRM = (1 << 16) | 580


def cpu_branch(elf, table, site, before, source, alternative, feature):
    # static_cpu_has は同じ位置に既定の分岐と、機能が有効な場合の空命令を重ねる。
    if feature not in (HYPERVISOR, OSPKE, LA57, SERIALIZE, ARCH_LBR):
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
    if test[7:9] != b"\x0f\x85" or test[13] != 0xe9:
        return None

    # 機能がない場合の行き先を、変更前の判定コードと置換命令の両方で照合する。
    length, text, _, _ = table[".text"]
    target = source + 5 + struct.unpack_from("<i", alternative, 1)[0]
    if target != aux + 18 + struct.unpack_from("<i", test, 14)[0]:
        return None
    if not text <= target < text + length:
        return None
    if feature == HYPERVISOR:
        return bytes.fromhex("0f 1f 44 00 00")

    # Linux の __apply_relocation と同じく、届く場合だけ短い分岐に変換する。
    distance = target - site - 2
    if -128 <= distance <= 127:
        return struct.pack("<Bb", 0xeb, distance) + b"\xcc" * 3
    return struct.pack("<Bi", 0xe9, target - site - 5)


def replacement(feature, before, alternative, site, source, names):
    if feature == LA57 and before[:2] in (b"\x48\xb8", b"\x48\xbe"):
        if before[2:] == struct.pack("<Q", (1 << 47) - PAGE) and alternative == before[:2] + struct.pack("<Q", (1 << 56) - PAGE):
            return before

    # POPCNT と SMAP はこの構成では無効。Linux が行う NOP の正規化も照合する。
    if feature == POPCNT and len(before) == 5 and before[0] == 0xe8:
        return before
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


def alternatives(elf, table, names, changes, excluded, targets):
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
            excluded.update((index, index + 1))
            continue
        if site < text or site + n > text + text_size:
            continue
        if not start <= source <= source + m <= start + length or not n or m > n:
            excluded.add(index)
            continue
        pos = code + site - text
        before = elf[pos:pos + n]
        pos = data + source - start
        alternative = elf[pos:pos + m]
        if feature == ALWAYS and i + 28 <= size:
            other, repl, condition, width, count = struct.unpack_from("<iiIBB", elf, offset + i + 14)
            if base + i + 14 + other != site or width != n or count:
                excluded.add(index)
                continue
            if not start <= base + i + 18 + repl <= start + length:
                excluded.add(index)
                continue
            after = cpu_branch(elf, table, site, before, source, alternative, condition)
            next(entries)
        else:
            after = replacement(feature, before, alternative, site, source, names)
        if after is None:
            excluded.add(index)
            continue
        if before != after:
            changes[index].append((at, before, after))


def edits(elf, table, names, first, targets):
    size, address, physical, offset = table[".text"]
    if (physical | address) % PAGE or offset + size > len(elf):
        raise ValueError("invalid text mapping")

    excluded = excluded_pages(elf, table, names)
    changes = defaultdict(list)
    alternatives(elf, table, names, changes, excluded, targets)
    # 単一 CPU の専用 VM で Linux が解除する LOCK 接頭辞だけを照合する。
    for site in sites(elf, table[".smp_locks"], 4):
        index, at = divmod(site, PAGE)
        if site < address or (index + 1) * PAGE > address + size:
            continue
        if index not in targets or elf[offset + site - address] != 0xf0:
            excluded.add(index)
            continue
        changes[index].append((at, b"\xf0", b"\x3e"))

    for name, after in ((".return_sites", RETURN), (".ibt_endbr_seal", SEALED)):
        for site in sites(elf, table[name], 4):
            index, at = divmod(site, PAGE)
            if at + len(after) > PAGE:
                excluded.update((index, index + 1))
                continue
            if site < address or (index + 1) * PAGE > address + size:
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
                excluded.add(index)
                continue
            changes[index].append((at, before, after))

    # Linux 6.12 は CPU 別の命令を選んだ後でユーザーアドレスの上限を埋める。
    # 開発用プロファイルのページテーブルは4段。ゲストの申告値は使用しない。
    limits = set()
    for site in sites(elf, table["runtime_ptr_USER_PTR_MAX"], 4):
        index, at = divmod(site, PAGE)
        if at + 8 > PAGE:
            excluded.update((index, index + 1))
            continue
        if site < address or site + 8 > address + size:
            continue
        pos = offset + site - address
        before = elf[pos:pos + 8]
        if before != struct.pack("<Q", 0x0123456789abcdef):
            raise ValueError("unexpected user address limit placeholder")
        limits.add(index)
        changes[index].append((at, before, struct.pack("<Q", (1 << 47) - PAGE)))

    preserve_retpolines(elf, table, names, changes, excluded, targets)
    for index in sorted(changes.keys() - excluded):
        page = physical + index * PAGE - address
        if page <= first:
            continue
        ordered = sorted(changes[index])
        if len(ordered) > 256:
            continue
        body = bytearray()
        end = 0
        for at, before, after in ordered:
            if at < end:
                raise ValueError("overlapping Linux patches")
            body += struct.pack("<HH", at, len(before)) + before + after
            end = at + len(before)
        if 96 + len(body) <= PAGE:
            yield page, len(ordered), body, index in targets, index in limits


def build(elf, table, names, dispatch, reject):
    if dispatch[:16] != b"mBoot-CodeRule-1" or dispatch[16:48] != sha256(elf).digest():
        raise ValueError("wrong dispatch image")
    first, domain, count = struct.unpack_from("<QII", dispatch, 80)
    if first % PAGE or domain != 5 or count != 1:
        raise ValueError("wrong dispatch target")

    # 規則用の領域は候補と同じ変換表に収める。使用量は長さの語を含めて数える。
    limit = (448 - COUNT) * PAGE - 8
    result = bytearray(struct.pack("<16sII", b"mBoot-CodeList-2", COUNT, len(dispatch)) + dispatch)
    pages = 1
    total = 1
    # CPU 別の変更対象を優先し、同条件なら小さな規則を選ぶ。送信順は物理ページ順。
    targets = set()
    choices = sorted(edits(elf, table, names, first, targets),
                     key=lambda entry: (not entry[4], not entry[3], len(entry[2]), entry[0]))
    selected = sorted(choices[:COUNT - 1])
    # 一覧の件数と、CPU 別の変更表に載るページの網羅率は別に集計する。
    _, address, physical, _ = table[".text"]
    selected_pages = {first, *(entry[0] for entry in selected)}
    target_pages = {physical + index * PAGE - address for index in targets}
    covered = len(selected_pages & target_pages)
    limits = sum(entry[4] for entry in selected)
    if not limits:
        raise ValueError("no signed user address limit")
    for page, number, body, _, _ in selected:
        rule = bytearray(dispatch[:80]) + struct.pack("<QII", page, domain, number) + body
        if len(result) + 4 + len(rule) > limit:
            continue
        pages += 1
        total += number
        if reject and pages == COUNT:
            rule[48] ^= 1
        result += struct.pack("<I", len(rule)) + rule
        if pages == COUNT:
            print(f"Linux code list: {pages} pages, {total} changes, {len(result)} bytes, "
                  f"{covered}/{len(target_pages)} .text pages with CPU alternatives, "
                  f"{limits} pages with user bounds")
            return result
    raise ValueError("too few eligible Linux code pages")


if __name__ == "__main__":
    work = Path(sys.argv[1])
    body = work / "body"
    result = build(Path(sys.argv[2]).read_bytes(), sections(work / "sections"),
                   symbols(work / "symbols"), body.read_bytes(), sys.argv[3].endswith("-reject"))
    body.write_bytes(result)
