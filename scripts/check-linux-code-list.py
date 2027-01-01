from hashlib import sha256
from pathlib import Path
import os
import re
import runpy
import struct
import sys


def restore_page(rule, original):
    count, = struct.unpack_from("<I", rule, 92)
    if not 1 <= count <= 256 or len(original) != 4096:
        raise SystemExit("invalid Linux page changes")

    result = bytearray(original)
    cursor = 96
    end = 0
    for _ in range(count):
        offset, size = struct.unpack_from("<HH", rule, cursor)
        cursor += 4
        if not size or offset < end or offset + size > 4096:
            raise SystemExit("invalid Linux change range")
        end = offset + size
        before = rule[cursor:cursor + size]
        after = rule[cursor + size:cursor + 2 * size]
        if before != original[offset:end] or len(after) != size or before == after:
            raise SystemExit("incorrect Linux instruction bytes")
        result[offset:end] = after
        cursor += 2 * size

    if cursor != len(rule):
        raise SystemExit("trailing Linux change data")
    return result


def check_population_counts(elf, table, names, pages, unchanged):
    # 代替命令表を直接読み、元の相対呼び出しと署名一覧に含まれる変更後の命令を調べる。
    length, text, physical, code = table[".text"]
    size, base, _, offset = table[".altinstructions"]
    span, data, _, body = table[".altinstr_replacement"]
    widths = {b"\xf3\x0f\xb8\xc7": 32, b"\xf3\x48\x0f\xb8\xc7": 64}
    total = 0
    unmodified = 0
    for i in range(0, size, 14):
        old, new, feature, n, m = struct.unpack_from("<iiIBB", elf, offset + i)
        site = base + i + old
        if feature != 151 or not text <= site < text + length:
            continue
        source = base + i + 4 + new - data
        if n != 5 or site + n > text + length or not 0 <= source <= span - m:
            raise SystemExit("invalid Linux population count entry")
        width = widths.get(elf[body + source:body + source + m])
        pos = code + site - text
        target = site + n + struct.unpack_from("<i", elf, pos + 1)[0]
        if not width or elf[pos] != 0xe8 or target != names.get(f"__sw_hweight{width}"):
            raise SystemExit("invalid Linux population count call")

        start = physical + site - text
        for j in range(n):
            address = start + j
            candidate = pages.get(address & ~4095)
            if candidate is not None and candidate[address % 4096] != elf[pos + j]:
                raise SystemExit("changed Linux population count call")
        total += 1
        if start & ~4095 in unchanged:
            unmodified += 1
    print(f"verified {total} Linux population count calls in ELF, "
          f"{unmodified} on pages without edits", file=sys.stderr)


def check_copy_branches(elf, table, names, pages):
    # 署名一覧から復元した命令で、短いコピーの分岐と従来の実装への分岐を確認する。
    length, text, physical, code = table[".text"]
    size, base, _, offset = table[".altinstructions"]
    pending = {"__memcpy": (580, "memcpy_orig"), "__memset": (395, "memset_orig")}
    moves = 0
    for i in range(0, size, 14):
        old, _, feature, n, m = struct.unpack_from("<iiIBB", elf, offset + i)
        site = base + i + old
        if not text <= site < text + length:
            continue
        entry = next((key for key in pending if names[key] + 4 == site), None)
        move = feature == 297 and n in (16, 20) and names["__memmove"] <= site < names["__memset"]
        if not entry and not move:
            continue
        address = physical + site - text
        start = address % 4096
        actual = pages.get(address - start, b"")[start:start + n]
        pos = code + site - text
        if not actual or len(actual) != n:
            raise SystemExit(f"missing signed Linux copy branch at {site:#x} feature {feature}")
        if move:
            moves += 1
            if actual[:10] != elf[pos:pos + 10] or actual[10:] != bytes.fromhex("660f1f440000" if n == 16 else "662e0f1f840000000000"):
                raise SystemExit("incorrect Linux memmove branch")
            continue
        expected, target = pending.pop(entry)
        if (feature, n, m) != (expected, 2, 0) or actual[0] != 0xeb:
            raise SystemExit("incorrect Linux copy instruction")
        if site + 2 + struct.unpack_from("<b", actual, 1)[0] != names[target]:
            raise SystemExit("incorrect Linux copy destination")
    if pending or moves != 1:
        raise SystemExit("incomplete Linux copy branch checks")
    print("verified Linux memcpy, memset and memmove branches", file=sys.stderr)


def check_user_bounds(elf, table, pages):
    # 生成器のページ選択とは独立に、元の相対アドレス表から8バイトずつ復元する。
    length, virtual, physical, code = table[".text"]
    size, base, _, offset = table["runtime_ptr_USER_PTR_MAX"]
    if not size or size % 4:
        raise SystemExit("invalid Linux user bound table")

    covered = set()
    for i in range(0, size, 4):
        delta, = struct.unpack_from("<i", elf, offset + i)
        site = base + i + delta - virtual
        if not 0 <= site <= length - 8:
            raise SystemExit("Linux user bound outside text")
        if elf[code + site:code + site + 8] != struct.pack("<Q", 0x0123456789abcdef):
            raise SystemExit("incorrect Linux user bound placeholder")

        value = bytearray()
        for address in range(physical + site, physical + site + 8):
            page = address & ~4095
            if page not in pages:
                raise SystemExit(f"missing Linux user bound page {page:#x}")
            covered.add(page)
            value.append(pages[page][address - page])
        if value != struct.pack("<Q", (1 << 47) - 4096):
            raise SystemExit(f"incorrect Linux user bound at {virtual + site:#x}")

    print(f"verified {size // 4} Linux user bounds across {len(covered)} pages", file=sys.stderr)


work = Path(sys.argv[1])
image = (work / "mboot.efi").read_bytes()
elf = Path(sys.argv[2]).read_bytes()
digest = sha256(elf).digest()
dispatch = int(sys.argv[3], 16)
rules = runpy.run_path(str(Path(__file__).with_name("linux-code-list.py")))
table = rules["sections"](work / "sections")
names = rules["symbols"](work / "symbols")
unchanged = set()
entries = list(rules["edits"](elf, table, names, dispatch, set(), unchanged))
if ".init.text" in table:
    entries.extend(rules["edits"](elf, table, names, dispatch, set(), unchanged, ".init.text"))
required = set()
optional = []
for page, _, body, cpu, limit in entries:
    if cpu or limit:
        required.add(page)
    else:
        optional.append((len(body), page))

# EFI 内の件数を信用せず、元の ELF から必須ページと追加可能なページを確認する。
headers = list(re.finditer(b"mBoot-CodeList-[23].{8}mBoot-CodeRule-1", image, re.DOTALL))
pair = len(sys.argv) > 4 and sys.argv[4].startswith("nvme-code-alt-linux-pair")
if pair:
    catalogs = list(re.finditer(b"mBoot-ExecSet-1\x00", image))
    if len(catalogs) != 1:
        raise SystemExit("missing or ambiguous Linux executable set")
    cursor = catalogs[0].start() + 16
    if struct.unpack_from("<I", image, cursor)[0] != 2:
        raise SystemExit("invalid Linux executable set count")
    cursor += 4
    catalogs = []
    for owner in (5, 6):
        domain, length = struct.unpack_from("<II", image, cursor)
        cursor += 8
        if domain != owner or not 196 <= length <= 20636:
            raise SystemExit("invalid Linux executable member")
        member = image[cursor:cursor + length]
        version, initial, logger, signed_owner = struct.unpack_from("<IHHI", member, 16)
        pages = initial + logger
        tag = b"mBoot-LinuxExec3" if logger else b"mBoot-LinuxExec2"
        if (len(member) != length or not member.startswith(tag)
                or version != 1 or not initial or pages > 512
                or length != 92 + pages * 40 + 64 or signed_owner != owner):
            raise SystemExit("Linux executable owner is not signed")
        catalogs.append(member)
        cursor += length
    if catalogs[0][:24] != catalogs[1][:24]:
        raise SystemExit("Linux executable member layouts differ")
    alternate_archive = os.environ.get("MBOOT_MDRIVER_INITRAMFS_ALT")
    if alternate_archive:
        first_archive = os.environ["MDRIVER_INITRAMFS"]
        if (catalogs[0][28:60] != catalogs[1][28:60]
                or catalogs[0][92:-64] != catalogs[1][92:-64]
                or catalogs[0][60:92] != sha256(Path(first_archive).read_bytes()).digest()
                or catalogs[1][60:92] != sha256(Path(alternate_archive).read_bytes()).digest()
                or catalogs[0][60:92] == catalogs[1][60:92]):
            raise SystemExit("Linux executable members do not match their signed archives")
    elif catalogs[0][28:-64] != catalogs[1][28:-64]:
        raise SystemExit("Linux executable members differ")
    sets = list(re.finditer(b"mBoot-CodeSet-1\x00", image))
    if len(sets) != 1 or len(headers) != 2:
        raise SystemExit("missing or ambiguous Linux code set")
    cursor = sets[0].start() + 16
    size, = struct.unpack_from("<I", image, cursor)
    if size != 2:
        raise SystemExit("invalid Linux code set count")
    cursor += 4
    files = []
    for expected in (5, 6):
        domain, length = struct.unpack_from("<II", image, cursor)
        cursor += 8
        if domain != expected or not 166 <= length <= 448 * 4096:
            raise SystemExit("invalid Linux code set member")
        files.append((cursor, image[cursor:cursor + length]))
        cursor += length
    if [header.start() for header in headers] != [file[0] for file in files]:
        raise SystemExit("Linux code set is not embedded in full")
    left, right = (file[1][:-64] for file in files)
    if len(left) != len(right) or left[:20] != right[:20]:
        raise SystemExit("Linux code set members differ")
    copy = bytearray(left)
    at = 20
    for _ in range(struct.unpack_from("<I", left, 16)[0]):
        length, = struct.unpack_from("<I", left, at)
        at += 4
        if struct.unpack_from("<I", left, at + 88)[0] != 5:
            raise SystemExit("incorrect first Linux code owner")
        copy[at + 88:at + 92] = struct.pack("<I", 6)
        at += length
    if at != len(left) or copy != right:
        raise SystemExit("Linux code set changed more than the owner")
    start = files[0][0]
else:
    if len(headers) != 1:
        raise SystemExit("missing or ambiguous Linux code list")
    start = headers[0].start()
saved = image[start:start + 16] == b"mBoot-CodeList-3"
if saved != ("mboot_saved_rules" in names):
    raise SystemExit("Linux rule version mismatch")
count, = struct.unpack_from("<I", image, start + 16)
if not 2 <= count < 448:
    raise SystemExit("invalid Linux page count")
# 生成処理から独立に固定 CPU の識別値を計算し、拒否試験での相違が
# 指定位置の1件だけであることを実際の起動イメージから確認する。
edx = sum(1 << bit for bit in (0, 4, 5, 6, 8, 9, 15, 23, 24, 25, 26))
cpu = struct.pack("<II12s16I", 2, 11, b"AuthcAMDenti", 0x6a0, 1 << 16, 0x80200000, edx,
                  0, 1, 0, 0, 0, 0, 0, 0x20100800, 0x3024, 0, 0, 0)
profile = sha256(b"mBoot-x86-code-v1" + cpu).digest()
reject = len(sys.argv) > 4 and sys.argv[4] == "nvme-code-alt-linux-reject"
position = sys.argv[5] if len(sys.argv) > 5 else ""
member = int(position) if position else count
if not 1 <= member <= count or (position and not reject):
    raise SystemExit("invalid Linux rejection member")
cursor = start + 20
length, _, physical, code = table[".text"]
restored = {}
pages = []
for _ in range(count):
    size, = struct.unpack_from("<I", image, cursor)
    rule = image[cursor + 4:cursor + 4 + size]
    if not 102 <= size <= 4096 or len(rule) != size or rule[:48] != b"mBoot-CodeRule-1" + digest:
        raise SystemExit("invalid Linux code rule")
    expected = bytearray(profile)
    if reject and len(pages) + 1 == member:
        expected[0] ^= 1
    if rule[48:80] != expected:
        raise SystemExit("incorrect signed Linux CPU profile")
    page, domain = struct.unpack_from("<QI", rule, 80)
    if domain != 5 or page % 4096 or (pages and page <= pages[-1]):
        raise SystemExit("invalid Linux code target")
    source = next((section for name in (".text", ".init.text")
                   if (section := table.get(name)) is not None
                   and section[2] <= page <= section[2] + section[0] - 4096), None)
    if source is None:
        raise SystemExit("Linux page outside executable sections")
    pos = source[3] + page - source[2]
    restored[page] = restore_page(rule, elf[pos:pos + 4096])
    pages.append(page)
    cursor += 4 + size
required.add(dispatch)
remaining = (447 if saved else 448 - count) * 4096 - 8 - (cursor - start)
extra = count - len(required)
optional.sort()
if remaining < 0 or extra < 0 or set(pages) != required | {p for _, p in optional[:extra]}:
    raise SystemExit("incorrect Linux page selection")
if saved and extra:
    raise SystemExit("unexpected optional Linux page")
if not saved and count < 417 and (extra >= len(optional) or remaining >= 4096 + 100 + optional[extra][0]):
    raise SystemExit("Linux list omitted a page that fits")
# 復帰先が専用ページなら、ELF の構成に合った復帰命令を確かめる。
thunk = names["__x86_return_thunk"]
if saved and thunk % 4096 == 0:
    check_copy_branches(elf, table, names, restored)
    target = physical + thunk - table[".text"][1]
    branch = restored.get(target)
    if ".return_sites" in table:
        if not branch or branch[0] != 0xe9 or branch[5:] != bytes([0xcc]) * 4091:
            raise SystemExit("missing isolated Linux return warning")
        if thunk + 5 + struct.unpack_from("<i", branch, 1)[0] != names["warn_thunk_thunk"]:
            raise SystemExit("wrong Linux return warning target")
    else:
        offset = table[".text"][3] + thunk - table[".text"][1]
        if elf[offset] != 0xc3 or (branch and branch[0] != 0xc3):
            raise SystemExit("missing fixed Linux return")

# 隣接ページをまとめて変更できるカーネルでは、境界を含む全件を要求する。
if "mboot_read_code" in names:
    check_user_bounds(elf, table, restored)
    check_population_counts(elf, table, names, restored, unchanged)
if reject:
    print(f"verified Linux profile mismatch only at member {member}/{count}", file=sys.stderr)
print(hex(pages[0]), count)
