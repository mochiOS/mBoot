"""汎用 Linux VM の署名対象を、モジュールと再配置後の参照ページから作る。"""

import argparse
from hashlib import sha256
from pathlib import Path
import re
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory


def module_name(value):
    if not re.fullmatch(rb"[A-Za-z0-9_-]+", value):
        raise ValueError("invalid module name")
    return value.replace(b"-", b"_")


def metadata(image):
    if image[:6] != b"\x7fELF\x02\x01" or image[16:20] != pack("<HH", 1, 62):
        raise ValueError("expected uncompressed x86-64 kernel module")

    # ハッシュを計算するバイト列と同じ内容を modinfo に渡す。
    with TemporaryDirectory() as directory:
        path = Path(directory) / "image.ko"
        path.write_bytes(image)
        output = subprocess.check_output(["modinfo", "-0", path])

    fields = {}
    for record in output.split(b"\0"):
        key, _, value = record.partition(b"=")
        if key not in (b"name", b"depends", b"vermagic"):
            continue
        if key in fields:
            raise ValueError("duplicate module metadata")
        fields[key] = value

    if len(fields) != 3 or not fields[b"vermagic"].strip():
        raise ValueError("missing module metadata")
    names = fields[b"depends"]
    dependencies = [module_name(item) for item in names.split(b",")] if names else []
    return module_name(fields[b"name"]), dependencies, fields[b"vermagic"]


def dependency_mask(names, slots):
    mask = 0
    for name in names:
        if name not in slots or mask & (1 << slots[name]):
            raise ValueError("missing, late or duplicate dependency")
        mask |= 1 << slots[name]
    return mask


def measure(path, expected):
    digest = sha256()
    count = 0
    with path.open("rb") as stream:
        while record := stream.read(8 + 4096):
            address = int.from_bytes(record[:8], "little")
            if (len(record) != 4104 or count == 512 or address % 4096
                    or address != expected or address >= 1 << 52):
                raise ValueError("invalid or overlapping execution page")
            expected += 4096
            digest.update(record)
            count += 1
    if not count:
        raise ValueError("empty execution image")
    return digest.digest(), count


def catalog(owner, kernel_digest, start, modules):
    if not 0 < owner < 1 << 32 or not 1 <= len(modules) <= 32 or len(kernel_digest) != 32:
        raise ValueError("invalid module list header")
    if not 0 < start < 1 << 52 or start % 4096:
        raise ValueError("invalid module region")
    body = bytearray(b"mBoot-LinuxMod-2" + pack("<II", owner, len(modules)) + kernel_digest)
    slots = {}
    body.extend(pack("<Q", start))
    version = None

    for module, pages in modules:
        image = module.read_bytes()
        name, dependencies, magic = metadata(image)
        if name in slots or version not in (None, magic):
            raise ValueError("duplicate module or incompatible vermagic")
        version = magic
        mask = dependency_mask(dependencies, slots)
        digest, count = measure(pages, start)
        start += count * 4096
        body.extend(sha256(image).digest() + digest + pack("<II", count, mask))
        slots[name] = len(slots)
    return body


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("owner", type=int)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("--start", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--module", nargs=2, action="append", required=True,
                        metavar=("FILE", "PAGES"), type=Path)
    args = parser.parse_args()
    sys.stdout.buffer.write(catalog(args.owner, sha256(args.kernel.read_bytes()).digest(), args.start, args.module))
