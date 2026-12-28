"""停止中の Data イメージから、固定ファイル用の署名対象を作る。"""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import subprocess


BLOCK = 4096
BLOCKS = 32768
INODE = 256
LIMIT = 95


def inspect_image(image, *command):
    # 検査中にパスが差し替わっても、開いた媒体だけを参照する。
    fd = image.fileno()
    result = subprocess.run(
        [*command, f"/proc/self/fd/{fd}"], pass_fds=(fd,), capture_output=True,
        env={**os.environ, "LC_ALL": "C"}, check=True,
    )
    return result.stdout.decode("ascii")


def debugfs(image, query):
    return inspect_image(image, "debugfs", "-R", query)


def geometry(image):
    info = os.fstat(image.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_size != BLOCKS * BLOCK:
        raise ValueError("expected a 128 MiB Data image")

    inspect_image(image, "e2fsck", "-fn")
    stats = debugfs(image, "stats")
    fields = dict(re.findall(r"^([^:\n]+):[ \t]+(.+)$", stats, re.M))
    required = {
        "Filesystem state": "clean", "Block size": str(BLOCK), "Block count": str(BLOCKS),
        "Blocks per group": str(BLOCKS), "Inode size": str(INODE), "Group descriptor size": "64",
    }
    if any(fields.get(key) != value for key, value in required.items()):
        raise ValueError("unsupported Data geometry")

    features = set(fields.get("Filesystem features", "").split())
    if not {"extent", "64bit", "filetype"} <= features or features & {"has_journal", "bigalloc", "meta_bg"}:
        raise ValueError("unsupported Data features")

    # 単一グループの配置と UUID を固定し、空き数やマウント時刻は除く。
    return {(1024, 12), (1044, 24), (1080, 2), (1100, 44), (1278, 2), (1360, 4),
            (BLOCK, 12), (BLOCK + 32, 12)}


def inode_offset(image, number):
    location = debugfs(image, f"imap <{number}>")
    match = re.search(r"located at block (\d+), offset (0x[0-9a-f]+)", location)
    if not match:
        raise ValueError("unknown inode location")
    block, offset = int(match[1]), int(match[2], 16)
    if not 0 < block < BLOCKS or offset >= BLOCK or offset % INODE:
        raise ValueError("invalid inode location")
    return block * BLOCK + offset


def blocks(image, number, size):
    # 外部の extent 木、穴、未初期化領域は全経路を固定できないため受け付けない。
    lines = debugfs(image, f"dump_extents <{number}>").splitlines()
    logical = 0
    for line in lines[1:]:
        row = re.fullmatch(r"\s*0/\s*0\s+\d+/\s*\d+\s+(\d+)\s*-\s*(\d+)\s+(\d+)\s*-\s*(\d+)\s+(\d+)\s*", line)
        if not row:
            raise ValueError("expected initialized inline extents")
        start, end, first, last, length = map(int, row.groups())
        if start != logical or length != end - start + 1 or length != last - first + 1:
            raise ValueError("non-contiguous logical blocks")
        if not 0 < first <= last < BLOCKS or end >= LIMIT:
            raise ValueError("invalid or oversized extent")
        logical = end + 1
        yield from range(first, last + 1)
    if logical != (size + BLOCK - 1) // BLOCK:
        raise ValueError("incomplete extent map")


def allocation_maps(image):
    # geometry で確認済みの単一グループ。上位 32 ビットを含む配置を読む。
    group = os.pread(image.fileno(), 64, BLOCK)
    if len(group) != 64 or int.from_bytes(group[18:20], "little") & 3:
        raise ValueError("uninitialized allocation map")

    def location(at):
        low = int.from_bytes(group[at:at + 4], "little")
        high = int.from_bytes(group[32 + at:36 + at], "little")
        if high or not 1 < low < BLOCKS:
            raise ValueError("invalid allocation map")
        return low * BLOCK

    blocks_at, inodes_at = location(0), location(4)
    if blocks_at == inodes_at:
        raise ValueError("overlapping allocation maps")
    return blocks_at, inodes_at


def reserve_bit(masks, base, bit):
    if not 0 <= bit < BLOCK * 8:
        raise ValueError("allocation outside group")
    offset = base + bit // 8
    masks[offset] = masks.get(offset, 0) | (1 << (bit % 8))


def node_ranges(image, path, directory, maps, masks):
    entry = debugfs(image, f"stat {path}")
    header = re.match(r"Inode: (\d+)\s+Type: (\w+)\s+Mode:\s+\d+\s+Flags: 0x80000\b", entry)
    if not header or header[2] != ("directory" if directory else "regular"):
        raise ValueError(f"unsupported inode: {path}")
    if not directory and not re.search(r"^Links: 1\s", entry, re.M):
        raise ValueError(f"multiple links: {path}")
    if not re.search(r"^File ACL: 0$", entry, re.M):
        raise ValueError(f"external attributes: {path}")

    number = int(header[1])
    field = re.search(r"^User:.*\bSize: (\d+)$", entry, re.M)
    if not field:
        raise ValueError(f"missing file size: {path}")
    size = int(field[1])
    if not size or size > BLOCK * LIMIT:
        raise ValueError(f"unsupported size: {path}")

    # ディレクトリ項目、inode、末尾の余白を含む割当ブロックを一緒に固定する。
    reserve_bit(masks, maps[1], number - 1)
    yield inode_offset(image, number), INODE
    for block in blocks(image, number, size):
        reserve_bit(masks, maps[0], block)
        yield block * BLOCK, BLOCK


def path_nodes(path):
    parts = path.split("/")
    if parts[0] or len(parts) < 2 or len(parts) > LIMIT:
        raise ValueError(f"invalid absolute path: {path}")

    yield "/", True
    current = ""
    for index, part in enumerate(parts[1:], 1):
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,255}", part) or part in (".", ".."):
            raise ValueError(f"invalid path component: {part}")
        current += "/" + part
        yield current, index < len(parts) - 1


def collect_ranges(image, paths):
    ranges = list(geometry(image))
    maps = allocation_maps(image)
    masks = {}
    seen = set()
    for path in paths:
        for node in path_nodes(path):
            if node in seen:
                continue
            ranges.extend(node_ranges(image, *node, maps, masks))
            seen.add(node)
            if len(ranges) + len(masks) > LIMIT:
                raise ValueError("too many Data metadata ranges")
    ranges.extend((offset, 1) for offset in masks)
    return checked_ranges(ranges), masks


def checked_ranges(ranges):
    # 同じパスは一度だけたどるが、別の割り当てが同じ位置を指した場合は拒否する。
    ordered = sorted(ranges)
    end = 0
    for offset, size in ordered:
        if offset < end or size <= 0 or offset + size > BLOCKS * BLOCK:
            raise ValueError("overlapping or invalid Data range")
        end = offset + size
    return ordered


def policy(image, paths):
    before = os.fstat(image.fileno())
    rows = []
    ranges, masks = collect_ranges(image, paths)
    for offset, size in ranges:
        data = os.pread(image.fileno(), size, offset)
        if len(data) != size:
            raise ValueError("short read")
        suffix = ""
        if offset in masks:
            mask = masks[offset]
            if data[0] & mask != mask:
                raise ValueError("unallocated file or directory")
            data = bytes([mask])
            suffix = f":{mask:02x}"
        rows.append(f"{offset}:{size}:{sha256(data).hexdigest()}{suffix}")

    after = os.fstat(image.fileno())
    if (before.st_ctime_ns, before.st_mtime_ns) != (after.st_ctime_ns, after.st_mtime_ns):
        raise ValueError("Data image changed during inspection")
    return 'data_metadata = "' + ",".join(rows) + '"'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    try:
        with args.image.open("rb") as image:
            print(policy(image, args.paths))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
