"""開発用の起動モジュールから、ELF の実行ページをロード時の内容で列挙する。"""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
import os
import sys
import zlib


def executable_pages(image, limit=512):
    if image[:6] != b"\x7fELF\x02\x01" or len(image) < 64:
        raise ValueError("expected ELF64 little-endian")
    offset, = unpack_from("<Q", image, 32)
    stride, count = unpack_from("<HH", image, 54)
    if stride != 56 or offset + count * stride > len(image):
        raise ValueError("invalid program headers")

    entries = {}
    for index in range(count):
        kind, flags, source, address, _, size, memory, _ = unpack_from(
            "<II6Q", image, offset + index * stride)
        if kind != 1 or not flags & 1:
            continue
        if flags != 5 or address % 4096 or not 0 < size == memory or source + size > len(image):
            raise ValueError("unsupported executable segment")
        for pos in range(0, size, 4096):
            if address + pos in entries or len(entries) >= limit:
                raise ValueError("overlapping or excessive executable pages")
            page = image[source + pos:source + min(pos + 4096, size)].ljust(4096, b"\0")
            entries[address + pos] = sha256(page).digest()
    if not entries:
        raise ValueError("missing executable pages")
    return b"".join(pack("<Q32s", addr, digest) for addr, digest in sorted(entries.items()))


def system_disk(path, start, count, reject, adapter, *, partition=False):
    # 指定された System だけを公開する。元の GPT や他のパーティションは渡さない。
    source = 0 if partition else start
    if partition and path.stat().st_size != count * 512:
        raise ValueError("unaligned System partition")
    if start < 34 or not 1 <= count <= 4194304 or (source + count) * 512 > path.stat().st_size:
        raise ValueError("invalid System extent")
    digest = sha256()
    with path.open("rb") as stream:
        stream.seek(source * 512)
        remaining = count * 512
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError("truncated System extent")
            digest.update(chunk)
            remaining -= len(chunk)
    value = digest.digest()
    if reject:
        value = bytes([value[0] ^ 1]) + value[1:]

    kind = bytes.fromhex("68636f6d4f69005380006d5061727401")
    last = 2048 + count - 1
    entry = pack("<16s16sQQQ72s", kind, value[:16], 2048, last, 0, "System".encode("utf-16-le"))
    if adapter:
        # Data は別の専用媒体。元のディスクの Data は読み書きしない。
        first = last + 1
        last += 262144
        entry += pack("<16s16sQQQ72s", kind[:-1] + bytes([2]), adapter[:16],
                      first, last, 0, "Data".encode("utf-16-le"))
    crc = zlib.crc32(entry.ljust(128 * 128, b"\0"))
    header = pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 65536, 92, 0, 0,
                  1, last + 33, 34, last, value[16:], 2, 128, 128, crc)
    header = header[:16] + pack("<I", zlib.crc32(header)) + header[20:]
    return pack("<QQ32s", start, count, value) + header + entry + adapter


def additional_images(initial):
    paths = os.environ["MBOOT_EXEC_IMAGES"].split(os.pathsep)
    if not 1 <= len(paths) <= 32:
        raise ValueError("expected 1 to 32 executable images")
    seen = {sha256(initial).digest()}
    out = bytearray(pack("<I", len(paths)))
    for path in paths:
        data = Path(path).read_bytes()
        digest = sha256(data).digest()
        if digest in seen:
            raise ValueError("duplicate executable image")
        seen.add(digest)
        rows = executable_pages(data, limit=2048)
        out += pack("<32sI", digest, len(rows) // 40) + rows
    return out


def manifest(system, module, mode):
    with module.open("rb") as stream:
        header = stream.read(64)
        if header[:16] != pack("<8sII", b"MNUBMOD\0", 5, 64):
            raise ValueError("expected boot module version 5")
        offset, size = unpack_from("<QQ", header, 24)
        if offset < 64 or offset + size != module.stat().st_size:
            raise ValueError("invalid initial image range")
        stream.seek(offset)
        image = stream.read(size)
    entries = executable_pages(image)
    disk = b""
    adapter = b""
    if mode in ("system-disk-data", "system-disk-display", "system-disk-input",
                "system-disk-profile-reject", "system-disk-input-profile-reject",
                "system-disk-input-dma-reject", "system-disk-input-mmio-reject",
                "system-disk-input-offset-reject", "system-disk-input-group-reject"):
        adapter = sha256(Path(os.environ["MBOOT_DATA_ADAPTER"]).read_bytes()).digest()
    if mode.startswith("system-disk"):
        disk = system_disk(Path(os.environ["MBOOT_SYSTEM_DISK"]),
                           int(os.environ["MBOOT_SYSTEM_LBA"]), int(os.environ["MBOOT_SYSTEM_SECTORS"]),
                           mode == "system-disk-reject", adapter, partition=mode == "system-disk-images-live")
    tag = b"mBoot-ExecPage-2" if disk else b"mBoot-ExecPage-1"
    extra = b""
    if adapter or mode.startswith("system-disk-images"):
        tag = b"mBoot-ExecPage-4" if adapter else b"mBoot-ExecPage-3"
        extra = additional_images(image)
        if mode == "system-disk-images-reject":
            extra[4 + 36 + 8] ^= 1
        elif mode == "system-disk-images-last-reject":
            extra[-1] ^= 1
    return pack("<16sII32s32s", tag, 1, len(entries) // 40,
                sha256(system.read_bytes()).digest(), sha256(image).digest()) + disk + entries + extra


def linux_program(image):
    rows = executable_pages(image)
    offset, = unpack_from("<Q", image, 32)
    stride, count = unpack_from("<HH", image, 54)
    if unpack_from("<HH", image, 16) != (2, 62) or any(
            unpack_from("<I", image, offset + i * stride)[0] == 3 for i in range(count)):
        raise ValueError("expected a static x86-64 executable")
    addresses = [unpack_from("<Q", rows, i)[0] for i in range(0, len(rows), 40)]
    entry, = unpack_from("<Q", image, 24)
    if entry // 4096 * 4096 not in addresses:
        raise ValueError("Linux entry outside executable pages")
    if any(address != addresses[0] + i * 4096 for i, address in enumerate(addresses)):
        raise ValueError("Linux executable pages are not contiguous")
    return rows


def linux_init_manifest(kernel, archive, initial, logger=None):
    rows = linux_program(initial.read_bytes())
    extra = linux_program(logger.read_bytes()) if logger else b""
    if len(rows) + len(extra) > 512 * 40:
        raise ValueError("too many Linux executable pages")
    tag = b"mBoot-LinuxExec3" if extra else b"mBoot-LinuxExec1"
    return pack("<16sIHH32s32s", tag, 1, len(rows) // 40, len(extra) // 40,
                sha256(kernel.read_bytes()).digest(), sha256(archive.read_bytes()).digest()) + rows + extra


if __name__ == "__main__":
    if sys.argv[4] == "linux-init":
        body = linux_init_manifest(Path(sys.argv[1]), Path(sys.argv[2]),
                                   Path(os.environ["MBOOT_LINUX_INIT"]),
                                   Path(sys.argv[5]) if len(sys.argv) >= 6 else None)
        if sys.argv[6:] == ["--reject-logger"]:
            # 最後のページだけを不一致にし、先行バッチが公開されないことを確認する。
            body = body[:-1] + bytes([body[-1] ^ 1])
    else:
        body = manifest(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[4])
    if sys.argv[4] in ("system-code-page-reject", "nvme-pages-reject", "system-disk-pages-reject"):
        body = body[:-1] + bytes([body[-1] ^ 1])
    Path(sys.argv[3]).write_bytes(body)
