# Copyright (C) 2026 tas0dev
# SPDX-License-Identifier: GPL-3.0-only
"""EA-T32。開発鍵で署名する前に boot_pass の第2関数だけを試験用の命令列にする。"""

from hashlib import sha256
from pathlib import Path
import struct
import sys


def function(case):
    # 引数0は View。ローカル1は PolicyResult。
    passed = "83 01 07 00"
    ret = "81 18 33"
    branch = "83 01 01 f5 82 18 31 04"
    bodies = {
        "valid": f"80 07 83 82 18 30 01 {passed} {ret}",
        "opcode": f"80 07 83 82 18 2f 01 {passed} {ret}",
        "branch": f"80 07 83 82 18 30 03 {passed} {ret}",
        "stack": f"80 07 88 {branch} {passed} 82 18 30 05 83 01 00 00 81 07 {passed} {ret}",
        "local": f"81 07 07 86 {branch} {passed} 82 03 01 82 02 01 {ret}",
    }
    return bytes.fromhex(bodies[case])


def replace_body(path, case):
    module = path.read_bytes()
    payload = module[128:-64]
    if (module[:4] != b"EAM1" or module[-64:] != bytes(64)
            or struct.unpack_from("<Q", module, 16)[0] != len(payload)
            or module[24:56] != sha256(payload).digest()):
        raise ValueError("expected unsigned boot_pass module")

    entry = b"ea_boot_Rules_secondary_invariant" + bytes.fromhex("81 0e")
    old = entry + bytes.fromhex("80 07 82 83 01 07 00 81 18 33")
    if payload.count(old) != 1:
        raise ValueError("unexpected boot_pass function")
    payload = payload.replace(old, entry + function(case))
    header = bytearray(module[:128])
    struct.pack_into("<Q", header, 16, len(payload))
    header[24:56] = sha256(payload).digest()
    path.write_bytes(header + payload + bytes(64))


if __name__ == "__main__":
    replace_body(Path(sys.argv[1]), sys.argv[2])
