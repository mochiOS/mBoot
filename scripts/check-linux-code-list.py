from hashlib import sha256
from pathlib import Path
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
entries = rules["edits"](elf, table, names, dispatch, set())
required = set()
optional = []
for page, _, body, cpu, limit in entries:
    if cpu or limit:
        required.add(page)
    else:
        optional.append((len(body), page))

# EFI 内の件数を信用せず、元の ELF から必須ページと追加可能なページを確認する。
headers = list(re.finditer(b"mBoot-CodeList-[23].{8}mBoot-CodeRule-1", image, re.DOTALL))
if len(headers) != 1:
    raise SystemExit("missing or ambiguous Linux code list")
start = headers[0].start()
saved = image[start:start + 16] == b"mBoot-CodeList-3"
if saved != ("mboot_saved_rules" in names):
    raise SystemExit("Linux rule version mismatch")
count, = struct.unpack_from("<I", image, start + 16)
if not 2 <= count < 448:
    raise SystemExit("invalid Linux page count")
cursor = start + 20
length, _, physical, code = table[".text"]
restored = {}
pages = []
for _ in range(count):
    size, = struct.unpack_from("<I", image, cursor)
    rule = image[cursor + 4:cursor + 4 + size]
    if not 102 <= size <= 4096 or len(rule) != size or rule[:48] != b"mBoot-CodeRule-1" + digest:
        raise SystemExit("invalid Linux code rule")
    page, domain = struct.unpack_from("<QI", rule, 80)
    if domain != 5 or page % 4096 or (pages and page <= pages[-1]):
        raise SystemExit("invalid Linux code target")
    if not physical <= page <= physical + length - 4096:
        raise SystemExit("Linux page outside text")
    pos = code + page - physical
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
# 復帰先が専用ページなら、警告処理への実際の分岐先も ELF のシンボルから確かめる。
thunk = names["__x86_return_thunk"]
if saved and thunk % 4096 == 0:
    target = physical + thunk - table[".text"][1]
    branch = restored.get(target)
    if not branch or branch[0] != 0xe9 or branch[5:] != b"\xcc" * 4091:
        raise SystemExit("missing isolated Linux return warning")
    if thunk + 5 + struct.unpack_from("<i", branch, 1)[0] != names["warn_thunk_thunk"]:
        raise SystemExit("wrong Linux return warning target")

# 隣接ページをまとめて変更できるカーネルでは、境界を含む全件を要求する。
if "mboot_read_code" in names:
    check_user_bounds(elf, table, restored)
print(hex(pages[0]), count)
