"""開発用の署名を一回だけ作る。秘密鍵はプロセスのメモリとパイプだけに置く。"""
from pathlib import Path
from struct import pack
import os
import subprocess
import sys


DEFAULT_WINDOW_MS = 3_600_000


def development_window_ms():
    # 期限切れの試験に限り、開発用の利用時間を短縮できる。
    value = os.environ.get("MBOOT_DEVELOPMENT_WINDOW_MS")
    if value is None:
        return DEFAULT_WINDOW_MS
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= DEFAULT_WINDOW_MS:
        raise ValueError("invalid MBOOT_DEVELOPMENT_WINDOW_MS")
    return int(value)


def openssl(*args, data=None):
    return subprocess.run(
        ["openssl", *args], input=data, stdout=subprocess.PIPE, check=True,
    ).stdout


def window_bodies(config, unregistered, input_fault=None):
    import tomllib

    with config.open("rb") as stream:
        manifest = tomllib.load(stream)
    version = manifest["version"]
    if input_fault and version not in (9, 10):
        raise ValueError("input window test requires the input profile")
    if version not in (8, 9, 10, 11) or manifest["protected"] is not True:
        raise ValueError("expected protected device configuration")

    # 署名の用途は機器の列挙順に依存させない。
    # 拒否試験では最後の契約だけを未登録にし、先行する表示の署名と用途を保つ。
    expected = {} if version in (10, 11) else {"display": ("window", 255 if unregistered and version == 8 else 4)}
    if version in (9, 10, 11):
        expected["usb"] = ("input", 255 if unregistered else 5)

    devices = [d for d in manifest["devices"] if d["profile"] == "isolated-passthrough"]
    if len(devices) != len(expected) + (version == 11) or {d["kind"] for d in devices} != expected.keys():
        raise ValueError("unexpected device roles")
    adapters = [d for d in manifest["devices"] if d["profile"] == "mediated"]
    if version == 11:
        if (len(manifest["devices"]) != 2 or [d["domain"] for d in devices] != [5, 6]
                or (devices[0]["requester"] == "auto") != (devices[1]["requester"] == "auto")
                or any("input_slots" in d for d in devices)):
            raise ValueError("expected two independent input controllers")
    elif version == 10:
        if len(manifest["devices"]) != 1 or devices[0]["domain"] != 6:
            raise ValueError("expected only an isolated input controller")
    elif len(adapters) != 1 or len(manifest["devices"]) != len(devices) + 1 or adapters[0]["kind"] != "block":
        raise ValueError("expected one storage adapter")
    for field in ("domain", "group", "requester"):
        values = [device[field] for device in devices]
        if version == 11 and field == "requester" and values == ["auto", "auto"]:
            continue
        if len(set(values)) != len(values) or any(a.get(field) in values for a in adapters):
            raise ValueError(f"shared PCI {field}")

    lifetime_ms = development_window_ms()
    bodies = {}
    for device in devices:
        kind = device["kind"]
        name, profile = expected[kind]
        if version == 11 and device["domain"] == 6:
            name = "input-peer"
        driver, = [d for d in manifest["domains"] if d["id"] == device["domain"]]
        if driver["role"] != "driver" or device["segment"] != 0:
            raise ValueError("expected dedicated PCI owner")
        # 入力の一項目だけを変更してから署名する。別スロットの番号も正規の範囲内から選ぶ。
        if kind == "usb" and input_fault == "group":
            other = next(g for g in range(2, 29) if all(d["group"] != g for d in devices))
            device = dict(device, group=other)
        if kind == "usb" and input_fault == "mmio":
            device = dict(device, mmio_bytes=256 * 1024 + 4096)
        if kind == "usb" and input_fault == "offset":
            device = dict(device, mmio_offset=256 * 1024 + 4096 - device["mmio_bytes"])
        dma_bytes = driver["memory_mib"] << 20
        if kind == "usb" and input_fault == "dma":
            dma_bytes = 512 * 1024 * 1024 + 4096
        if device["requester"] == "auto":
            if (version not in (10, 11) or kind != "usb" or device.get("bar") != 0
                    or device.get("mmio_offset") != 0 or device["interrupts"] != 2
                    or not 4096 <= device["mmio_bytes"] <= 262144 or device["mmio_bytes"] % 4096
                    or any(k in device for k in ("placement", "input_slots", "input_msi_bytes", "bar_windows", "interrupt_mode"))):
                raise ValueError("invalid discovered input contract")
            device = dict(device, requester=0xffff)
            bodies[name] = window_body(driver, device, profile, lifetime_ms, dma_bytes)
            bodies[name + "-msi"] = window_body(driver, dict(device, interrupt_mode="msi", interrupts=1),
                                              profile, lifetime_ms, dma_bytes)
            continue
        bodies[name] = window_body(driver, device, profile, lifetime_ms, dma_bytes)
        if version == 10 and "input_slots" in device:
            slots = device["input_slots"]
            base = device["requester"] >> 3
            if (type(slots) is not int or not 4 <= base <= 30 or device["requester"] & 7
                    or slots & ~0x7ffffff0 or not slots & (1 << base)):
                raise ValueError("invalid live input slots")
            sizes = []
            if "input_msi_bytes" in device:
                sizes = [int(n) for n in device["input_msi_bytes"].split(",")]
                if (not 1 <= len(sizes) <= 2 or sizes != sorted(set(sizes))
                        or any(n < 4096 or n > 262144 or n & (n - 1) for n in sizes)
                        or device.get("interrupt_mode", "msix") != "msix"
                        or device.get("bar") != 0 or device.get("mmio_offset") != 0):
                    raise ValueError("invalid input MSI alternatives")
                # Each placement is followed immediately by its own signed alternatives.
            for slot in [base] + [i for i in range(4, 31) if i != base and slots & (1 << i)]:
                label = name if slot == base else f"input-{slot}"
                placement = device if slot == base else dict(device, requester=slot << 3, group=slot - 2)
                if slot != base:
                    bodies[label] = window_body(driver, placement, profile, lifetime_ms, dma_bytes)
                for size in sizes:
                    variant = dict(placement, interrupt_mode="msi", interrupts=1, mmio_bytes=size)
                    bodies[f"{label}-msi-{size}"] = window_body(
                        driver, variant, profile, lifetime_ms, dma_bytes)
    return bodies


def window_body(driver, device, profile, lifetime_ms, dma_bytes):
    # 列挙番号は実機で決まる。所有者、資源範囲、起動からの期限を署名する。
    version = 6 if device.get("placement") == "physical" else 5
    mode = device.get("interrupt_mode", "msix")
    if mode not in ("msi", "msix") or (mode == "msi" and device["interrupts"] != 1):
        raise ValueError("invalid PCI interrupt mode")
    scope = 1 | (0x40 if mode == "msi" else 0)

    regions = b""
    if "bar_windows" in device:
        if any(key in device for key in ("bar", "mmio_offset", "mmio_bytes")):
            raise ValueError("ambiguous PCI window")
        entries = device["bar_windows"].split(",")
        if not 2 <= len(entries) <= 6:
            raise ValueError("invalid PCI region count")
        total = next_index = 0
        for entry in entries:
            index, width, cache, usage, offset, length = entry.split(":")
            index, width, offset, length = map(int, (index, width, offset, length))
            if (width not in (32, 64) or cache != "uc" or index < next_index
                    or offset < 0 or length <= 0 or (offset | length) & 4095
                    or offset + length > 1 << 32):
                raise ValueError("invalid PCI region")
            next_index = index + width // 32
            total += length
            if next_index > 6 or total > 256 * 1024:
                raise ValueError("invalid PCI region bounds")
            purpose = {"registers": 1, "buffer": 2}[usage]
            regions += pack("<4BII", index, width, 1, purpose, offset, length)
        version += 2
        device = dict(device, bar=len(entries), mmio_offset=0, mmio_bytes=total)
    return b"mBoot-PCI-Window-1" + pack(
        "<4BHHIIQQQ4BI", version, profile, 0x30 if device["requester"] == 0xffff else 0, scope, device["requester"], device["group"], lifetime_ms,
        driver["id"], 1, dma_bytes, device["mmio_bytes"],
        device["bar"], device["interrupts"], 3, 0, device["mmio_offset"],
    ) + regions


def executable_member(directory, owner, candidate, *, input_driver=False):
    tag = b"mBoot-LinuxExec2"
    if candidate.startswith(b"mBoot-LinuxExec3"):
        if input_driver:
            # 同じアーカイブでも入力専用 VM には init のページだけを許可する。
            count = int.from_bytes(candidate[20:22], "little")
            candidate = candidate[:22] + bytes(2) + candidate[24:88 + count * 40]
        else:
            tag = b"mBoot-LinuxExec3"
    elif not candidate.startswith(b"mBoot-LinuxExec1"):
        raise ValueError("expected a Linux executable list")
    member = directory / f"driver-{owner}.unsigned"
    member.write_bytes(tag + candidate[16:24] + pack("<I", owner) + candidate[24:])
    return member


def sign(directory, pages_only=False, config=None, unregistered=False, input_fault=None,
         driver_pair=False):
    body = directory / "body"
    public = directory / "rule.der"
    key = openssl("genpkey", "-algorithm", "ED25519")
    public.write_bytes(openssl("pkey", "-pubout", "-outform", "DER", data=key))
    pages = directory / "pages.body"
    names = ["pages"] if pages.exists() else []
    if (directory / "driver.body").exists():
        names.append("driver")
    if (directory / "modules.body").exists():
        if "driver" not in names or driver_pair or config is not None or pages_only:
            raise ValueError("module reservation test requires a single generic driver")
        names.append("modules")
    data = directory / "data.body"
    if data.exists() and data.stat().st_size:
        names.append("data")
    if config is not None:
        for name, contents in window_bodies(config, unregistered, input_fault).items():
            (directory / (name + ".body")).write_bytes(contents)
            names.append(name)
    if (directory / "application.body").exists():
        if names != ["pages"] or not pages_only or driver_pair or config is not None:
            raise ValueError("application Linux requires an isolated System page list")
        names.append("application")
    input_only = "input" in names and "window" not in names
    paired_input = "input-peer" in names
    if paired_input:
        if driver_pair or pages_only or "data" in names or "driver" not in names or not pages.exists():
            raise ValueError("two input controllers require a live System image")
        driver_pair = True
    elif input_only:
        if driver_pair or pages_only or "data" in names or "driver" not in names or not pages.exists():
            raise ValueError("live input requires System and one Linux driver without Data")

    for name in names:
        source = directory / (name + ".body")
        if name == "application":
            candidate = source.read_bytes()
            if not candidate.startswith(b"mBoot-LinuxExec1"):
                raise ValueError("application Linux must contain only the initial program")
            source = executable_member(directory, 3, candidate)
        if name == "driver":
            if driver_pair:
                continue
            source = executable_member(directory, 6 if input_only else 5, source.read_bytes(),
                                       input_driver=input_only)
        signed = openssl("pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin",
                         "-in", source, data=key)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                "-inkey", public, "-in", source, "-sigfile", "/dev/stdin", data=signed)
        (directory / name).write_bytes(source.read_bytes() + signed)
    if input_only:
        records = [directory / n for n in names if n == "input" or n.startswith("input-")]
        (directory / "input").write_bytes(b"".join(p.read_bytes() for p in records))
    if "input" in names and "window" in names:
        windows = (directory / "window").read_bytes() + (directory / "input").read_bytes()
        (directory / "windows").write_bytes(windows)
    if driver_pair:
        original = (directory / "driver.body").read_bytes()
        bundle = b"mBoot-ExecSet-1\0" + pack("<I", 2)
        alternate = directory / "driver-6.body"
        second = alternate.read_bytes() if alternate.exists() else original
        for owner, candidate in ((5, original), (6, second)):
            member = executable_member(directory, owner, candidate,
                                       input_driver=input_only or (owner == 6 and "input" in names))
            signature = openssl(
                "pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin", "-in", member,
                data=key,
            )
            openssl(
                "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                "-inkey", public, "-in", member, "-sigfile", "/dev/stdin", data=signature,
            )
            file = member.read_bytes() + signature
            bundle += pack("<II", owner, len(file)) + file
        (directory / "driver").write_bytes(bundle)
    if pages_only:
        if not pages.exists():
            raise ValueError("missing executable page list")
        return

    signature = openssl(
        "pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin", "-in", body, data=key,
    )
    # ビルド開始前に今回の公開鍵で署名を確認する。
    openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
            "-inkey", public, "-in", body, "-sigfile", "/dev/stdin", data=signature)
    first = body.read_bytes() + signature
    if not driver_pair and not input_only:
        (directory / "rule").write_bytes(first)
        return

    second = sign_input_code(directory, body, public, key)
    if input_only and not paired_input:
        intel = sign_input_code(directory, directory / "vmx.body", public, key)
        # 同じ公開鍵で署名した独立の一覧。IPM は稼働中の CPUID と各規則を照合する。
        pair = b"mBoot-CpuPair-1\0" + pack("<II", len(second), len(intel))
        (directory / "rule").write_bytes(pair + second + intel)
        return
    bundle = b"mBoot-CodeSet-1\0" + pack("<I", 2)
    bundle += pack("<II", 5, len(first)) + first
    bundle += pack("<II", 6, len(second)) + second
    (directory / "rule").write_bytes(bundle)


def sign_input_code(directory, body, public, key):
    original = body.read_bytes()
    updated = bytearray(original)
    if original.startswith(b"mBoot-CodeRule-1"):
        members = [0]
    elif original.startswith((b"mBoot-CodeList-2", b"mBoot-CodeList-3")):
        count = int.from_bytes(original[16:20], "little")
        cursor, members = 20, []
        for _ in range(count):
            if cursor + 4 > len(original):
                raise ValueError("invalid driver code list")
            length = int.from_bytes(original[cursor:cursor + 4], "little")
            cursor += 4
            if length < 102 or cursor + length > len(original):
                raise ValueError("invalid driver code member")
            members.append(cursor)
            cursor += length
        if cursor != len(original):
            raise ValueError("trailing driver code members")
    else:
        raise ValueError("driver pair requires a signed code rule or list")
    for offset in members:
        owner = int.from_bytes(original[offset + 88:offset + 92], "little")
        if not original[offset:].startswith(b"mBoot-CodeRule-1") or owner != 5:
            raise ValueError("driver pair rule belongs to another domain")
        updated[offset + 88:offset + 92] = pack("<I", 6)
    second_body = directory / "second.body"
    second_body.write_bytes(updated)
    second_signature = openssl(
        "pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin", "-in", second_body, data=key,
    )
    openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
            "-inkey", public, "-in", second_body, "-sigfile", "/dev/stdin",
            data=second_signature)
    second = second_body.read_bytes() + second_signature
    return second


if __name__ == "__main__":
    import argparse
    args = argparse.ArgumentParser()
    args.add_argument("directory", type=Path)
    args.add_argument("--pages-only", action="store_true")
    args.add_argument("--driver-pair", action="store_true")
    args.add_argument("--window", type=Path)
    fault = args.add_mutually_exclusive_group()
    fault.add_argument("--unregistered-profile", action="store_true")
    fault.add_argument("--oversized-window", choices=("dma", "mmio", "offset"))
    fault.add_argument("--wrong-group", action="store_true")
    options = args.parse_args()
    if options.unregistered_profile and not options.window:
        args.error("--unregistered-profile requires --window")
    input_fault = "group" if options.wrong_group else options.oversized_window
    if input_fault and not options.window:
        args.error("input window test requires --window")
    sign(options.directory, options.pages_only, options.window, options.unregistered_profile,
         input_fault, options.driver_pair)
