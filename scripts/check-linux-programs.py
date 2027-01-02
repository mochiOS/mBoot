"""実際の EFI と起動ログを照合し、VM ごとに凍結、審査、公開の順序を検査する。"""
from hashlib import sha256
from pathlib import Path
from struct import pack
import os
import re
import runpy
import subprocess
import sys


def archive_rows(archive, path):
    program = runpy.run_path(str(Path(__file__).with_name("exec-pages.py")))["linux_program"]
    with archive.open("rb") as stream:
        compressed = stream.read(2) == bytes.fromhex("1f8b")
    reader = ["gzip", "-dc"] if compressed else ["cat"]
    with subprocess.Popen(reader + [archive], stdout=subprocess.PIPE) as source:
        data = subprocess.check_output(["cpio", "-i", "--quiet", "--to-stdout", path],
                                       stdin=source.stdout)
        if source.wait():
            raise SystemExit("invalid Linux archive")
    return program(data) if data else b""


def expected(image, kernel, archive, owner, reject):
    initial = archive_rows(archive, "init")
    extra = archive_rows(archive, "usr/libexec/mdriver-log")
    if not initial or (reject and not extra):
        raise SystemExit("missing Linux executable")
    if reject:
        extra = extra[:-1] + bytes([extra[-1] ^ 1])
    tag = b"mBoot-LinuxExec3" if extra else b"mBoot-LinuxExec2"
    counts = [len(initial) // 40, len(extra) // 40]
    header = pack("<16sIHHI32s32s", tag, 1, *counts, owner, kernel, sha256(archive.read_bytes()).digest())
    if image.count(header + initial + extra) != 1:
        raise SystemExit(f"Driver {owner}: EFI does not contain the expected executable list")
    return [count for count in counts if count]


def inspect(lines, programs, code_pages, reject):
    verified, approved = set(), set()
    # init の承認後に同じ所有者が追加プログラムを一度だけ申請する。
    loggers = {owner for owner, rows in programs.items() if len(rows) == 2}
    mappings = 0
    pending = None
    denied = crashed = quarantined = False
    ready = 0
    for line in lines:
        if match := re.search(r"Linux executable list verified: (\d+) pages for Driver (\d+)", line):
            total, owner = map(int, match.groups())
            if owner in verified or owner not in programs or sum(programs[owner]) != total:
                raise SystemExit("incorrect Linux program list")
            verified.add(owner)
        elif match := re.search(r"IPM approved code page .* for Driver (\d+) count=(\d+)", line):
            owner, count = map(int, match.groups())
            if owner not in verified or owner in approved or count != code_pages:
                raise SystemExit("incorrect Linux kernel approval")
            approved.add(owner)
        elif match := re.search(r"code mappings verified before claim count=(\d+)", line):
            if int(match[1]) != code_pages:
                raise SystemExit("incorrect Linux kernel mapping count")
            mappings += 1
        elif match := re.search(r"Linux logger requested count=(\d+) Driver (\d+)", line):
            count, owner = map(int, match.groups())
            if owner not in loggers or programs[owner] != [count]:
                raise SystemExit("unexpected Linux logger request")
            loggers.remove(owner)
        elif match := re.search(r"Linux executable pages frozen count=(\d+) Driver (\d+)", line):
            count, owner = map(int, match.groups())
            if pending or owner not in approved or not programs[owner] or programs[owner][0] != count:
                raise SystemExit("unexpected Linux page freeze")
            if owner in loggers and len(programs[owner]) == 1:
                raise SystemExit("missing Linux logger request")
            pending = (count, owner)
        elif match := re.search(r"IPM approved Linux executable pages count=(\d+) Driver (\d+)", line):
            count, owner = map(int, match.groups())
            if pending != (count, owner) or (reject and len(programs[owner]) == 1):
                raise SystemExit("unexpected executable publication")
            programs[owner].pop(0)
            pending = None
        elif "Linux executable pages denied; NX retained" in line:
            if not reject or denied or not pending or pending[1] != 5 or len(programs[5]) != 1:
                raise SystemExit("unexpected executable denial")
            programs[5].pop(0)
            pending = None
            denied = True
        elif "isolated NVMe driver ready; DMA revoked" in line:
            ready += 1
            if reject or ready > sum(not rows for rows in programs.values()):
                raise SystemExit("early Linux readiness")
        elif "isolated NVMe driver crashed; DMA revoked" in line:
            if not denied:
                raise SystemExit("unexpected driver failure")
            crashed = True
        elif "IPM confirmed device quarantine" in line:
            quarantined = crashed if reject else ready == len(programs)
    if (pending or any(programs.values()) or mappings != len(programs)
            or not quarantined or denied != reject):
        raise SystemExit("incomplete Linux executable admission evidence")


if __name__ == "__main__":
    work, kernel, archive = map(Path, sys.argv[1:4])
    image = (work / "mboot.efi").read_bytes()
    digest = sha256(kernel.read_bytes()).digest()
    reject = os.environ.get("MBOOT_TEST_REJECT_LOGGER") == "1"
    programs = {5: expected(image, digest, archive, 5, reject)}
    if sys.argv[5].startswith("nvme-code-alt-linux-pair"):
        alternate = Path(os.environ.get("MBOOT_MDRIVER_INITRAMFS_ALT", archive))
        programs[6] = expected(image, digest, alternate, 6, False)
    print("Linux executable pages per driver:", programs)
    inspect((work / "serial.log").read_text(errors="replace").splitlines(),
            programs, int(sys.argv[4]), reject)
