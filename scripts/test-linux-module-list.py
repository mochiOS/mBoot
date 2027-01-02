"""依存先と利用側の実物の .ko を使い、実行ページだけを試験データで置き換える。"""

from pathlib import Path
import runpy
from struct import pack
import sys
from tempfile import TemporaryDirectory


catalog = runpy.run_path(str(Path(__file__).with_name("linux-module-list.py")))["catalog"]
kernel = bytes([8]) + bytes(31)


def rejected(modules):
    try:
        catalog(5, kernel, 0x1000, modules)
    except ValueError:
        return
    raise AssertionError("accepted invalid module list")


def page(address, value):
    return pack("<Q", address) + bytes([value]) * 4096


def fixture(base, child):
    with TemporaryDirectory() as directory:
        first = Path(directory) / "base.pages"
        second = Path(directory) / "child.pages"
        first.write_bytes(page(0x1000, 1))
        second.write_bytes(page(0x2000, 2) + page(0x3000, 3))
        modules = [(base, first), (child, second)]
        body = catalog(5, kernel, 0x1000, modules)
        rejected([(child, first)])
        rejected(modules[::-1])
        rejected([(base, first), (base, second)])

        for data in (b"", page(0x1000, 2), page(0x2000, 2)[:-1], page(0x2001, 2),
                     page(0x3000, 3) + page(0x2000, 2)):
            second.write_bytes(data)
            rejected(modules)
        return body


if __name__ == "__main__":
    sys.stdout.buffer.write(fixture(*map(Path, sys.argv[1:])))
