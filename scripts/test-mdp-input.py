"""Real MDP boundary checks for mBoot's externally built System Domain."""
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tools/mdp/src'))
from mdp.cli import digest, lock_project, pack, verify, Error
spec=importlib.util.spec_from_file_location('mboot_mdp',Path(__file__).with_name('build-mdp.py'))
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)


class DomainInputs(unittest.TestCase):
    def test_measured_domain_is_used_and_changed_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'.mdp').mkdir()
            (root/'domain').write_bytes(b'measured System Domain')
            project=root/'mdp.toml'
            project.write_text('format=1\n[package]\nname="boot-hardware"\nversion="1"\ntarget="x86_64-mochios"\nabi="mochios-1"\n[[files]]\nsource="domain"\narea="hardware-domains"\ndestination="mochios-system"\nmode=420\n')
            lock_project(project);archive=root/'domain.tar.mdp';pack(project,archive);manifest=verify(archive)
            (root/'.mdp/builds.json').write_text(json.dumps({'boot-hardware':dict(artifact=archive.name,sha256=digest(archive),package=manifest['package'])}))
            destination=root/'output/domain'
            with patch.dict(os.environ,MDP_REQUIRES='["boot-hardware"]'):
                builder.domain_input(root,destination)
                self.assertEqual(destination.read_bytes(),b'measured System Domain')
                archive.write_bytes(archive.read_bytes()+b'changed')
                with self.assertRaisesRegex(Error,'artifact changed'):builder.domain_input(root,destination)
                self.assertEqual(destination.read_bytes(),b'measured System Domain')
            with patch.dict(os.environ,MDP_REQUIRES='[]'):
                with self.assertRaisesRegex(Error,'declared prerequisite'):builder.domain_input(root,destination)


class InputPolicy(unittest.TestCase):
    def test_cross_page_instruction_requires_every_changed_fragment(self):
        import runpy
        rules = runpy.run_path(str(Path(__file__).with_name("linux-code-list.py")))
        check = rules["complete_group"]
        page = rules["PAGE"]
        for edited, immutable in ((0, 1), (1, 0)):
            group = {edited, immutable}
            encoded = {edited: b"rule"}
            changes = {edited: [(0, b"a", b"b")]}
            self.assertTrue(check(group, set(), encoded, changes, 0, 2 * page, True))
            self.assertFalse(check(group, {immutable}, encoded, changes, 0, 2 * page, True))
            self.assertFalse(check(group, set(), encoded, changes, 0, 2 * page, False))
            changes[immutable] = [(0, b"b", b"c")]
            self.assertFalse(check(group, set(), encoded, changes, 0, 2 * page, True))

    def test_isolated_input_requires_xhci_and_a_protected_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = Path(__file__).resolve().parents[1]
            settings = root / ".config"
            for setting, expected in (("DRIVER_XHCI=y", 10), ("DRIVER_XHCI=n", 6),
                                      ("DRIVER_XHCI=y\nDEVELOPMENT_ISOLATED_USB_INPUT=n", 6)):
                settings.write_text(setting + "\n")
                self.assertEqual(builder.hardware_profile(root, project)[1]["version"], expected)
            for value in ("", "yes", "n\nDEVELOPMENT_ISOLATED_USB_INPUT=y"):
                settings.write_text(f"DRIVER_XHCI=y\nDEVELOPMENT_ISOLATED_USB_INPUT={value}\n")
                with self.assertRaisesRegex(ValueError, "DEVELOPMENT_ISOLATED_USB_INPUT"):
                    builder.hardware_profile(root, project)
            settings.write_text("DEVELOPMENT_ISOLATED_USB_INPUT=y\nDRIVER_XHCI=n\n")
            with self.assertRaisesRegex(ValueError, "DRIVER_XHCI"):
                builder.hardware_profile(root, project)
            settings.write_text("DEVELOPMENT_ISOLATED_USB_INPUT=y\nDRIVER_XHCI=y\n")
            _, config = builder.hardware_profile(root, project)
            self.assertTrue(config["protected"])
            self.assertEqual([d["kind"] for d in config["devices"]], ["usb"])


    def test_input_publication_rejects_storage_and_missing_hid(self):
        source = Path(__file__).resolve().parents[1] / "mdriver"
        with tempfile.TemporaryDirectory() as tmp:
            driver = Path(tmp)
            script = driver / "scripts/publish-artifacts.sh"
            script.parent.mkdir()
            shutil.copyfile(source / "scripts" / script.name, script)
            build = driver / "build-input"
            config = build / "build/linux-test/.config"
            config.parent.mkdir(parents=True)
            images = build / "images"
            images.mkdir()
            for name in ("vmlinux", "rootfs.cpio.gz"):
                (images / name).write_bytes(b"fixture")
            required = ("MBOOT_GUEST", "X86_MBOOT_GUEST", "USB_XHCI_PCI", "USB_HID", "HID_GENERIC")
            valid = "".join(f"CONFIG_{name}=y\n" for name in required)
            run = ["bash", script, build, "input"]
            artifacts = driver / "output/artifacts/input"
            for option in ("USB_STORAGE", "USB_UAS", "ATA", "SCSI", "BLK_DEV_NVME", "MODULES", "DRM"):
                config.write_text(valid + f"CONFIG_{option}=y\n")
                self.assertNotEqual(subprocess.run(run, capture_output=True).returncode, 0)
            for option in required:
                config.write_text(valid.replace(f"CONFIG_{option}=y\n", ""))
                self.assertNotEqual(subprocess.run(run, capture_output=True).returncode, 0)
            self.assertFalse(artifacts.exists())
            config.write_text(valid)
            subprocess.run(run, check=True)
            subprocess.run(["sha256sum", "--check", "--status", "SHA256SUMS"], cwd=artifacts, check=True)
            self.assertFalse((artifacts.parent / "vmlinux").exists())

            sums = artifacts / "SHA256SUMS"
            original = sums.read_text()
            self.assertEqual(len(builder.verified_input(artifacts)), 3)
            for bad in (original.splitlines()[0], original + original, original[::-1]):
                sums.write_text(bad)
                with self.assertRaises(ValueError):
                    builder.verified_input(artifacts)

            sums.write_text(original)
            kernel = artifacts / "vmlinux"
            kernel.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                builder.verified_input(artifacts)
            kernel.unlink()
            kernel.symlink_to(images / "vmlinux")
            with self.assertRaises(ValueError):
                builder.verified_input(artifacts)

    def test_signed_bar_list_and_single_msi(self):
        import runpy
        from struct import pack

        encode = runpy.run_path(str(Path(__file__).with_name("sign-development-rule.py")))["window_body"]
        device = dict(requester=0x38, group=5, interrupts=1,
                      bar_windows="0:32:uc:registers:0:4096,2:64:uc:buffer:4096:8192")

        def policy(**changes):
            body = encode({"id": 6}, dict(device, **changes), 5, 1000, 256 << 20)
            return body[len(b"mBoot-PCI-Window-1"):]

        default = policy()
        self.assertEqual(default, policy(interrupt_mode="msix"))
        self.assertEqual(default[0:4], bytes([7, 5, 0, 1]))
        self.assertEqual(default[32:40], pack("<Q", 12288))
        self.assertEqual(default[48:], pack("<4BII4BII", 0, 32, 1, 1, 0, 4096, 2, 64, 1, 2, 4096, 8192))
        self.assertEqual(policy(interrupt_mode="msi")[3], 0x41)
        with self.assertRaises(ValueError):
            policy(interrupt_mode="msi", interrupts=2)
        with self.assertRaises(ValueError):
            policy(interrupt_mode="auto")

    def test_input_pair_requires_independent_signed_endpoints(self):
        import runpy

        scripts = Path(__file__).resolve().parent
        bodies = runpy.run_path(str(scripts / "sign-development-rule.py"))["window_bodies"]
        config = scripts.parent / "config/qemu-input-pair.toml"
        records = bodies(config, False)
        self.assertEqual(list(records), ["input", "input-peer"])
        for index, body in enumerate(records.values()):
            policy = body[len(b"mBoot-PCI-Window-1"):]
            self.assertEqual(policy[1], 5)
            self.assertEqual(int.from_bytes(policy[12:16], "little"), 5 + index)

        with tempfile.TemporaryDirectory() as tmp:
            altered = Path(tmp) / "config.toml"
            for old, new in (("domain = 6", "domain = 5"), ("group = 5", "group = 4"),
                             ("0x38", "0x30"), ("version = 11", "version = 10"),
                             ("group = 5", "group = 5\ninput_slots = 240")):
                altered.write_text(config.read_text().replace(old, new))
                with self.assertRaises(ValueError):
                    bodies(altered, False)
                result = subprocess.run([scripts / "config-value.pl", altered, "input_slot"],
                                        capture_output=True)
                self.assertNotEqual(result.returncode, 0)

    def test_interrupt_remapping_is_specific_to_each_controller(self):
        def delivery(owner, index, vector):
            return [
                f"amdvi_ir_remap_msi_req addr 0xfee00000 data {index:#x} devid {owner:#x}",
                f"amdvi_ir_remap_msi (addr 0xfee00000, data {index:#x}) -> (addr 0xfee00000, data {vector:#x})",
            ]

        pointer = delivery(0x30, 0, 0x4050)
        keyboard = delivery(0x38, 0, 0x4052) + delivery(0x38, 1, 0x4053)
        second = delivery(0x30, 1, 0x4051)
        routes = ['[mBoot] PCI IRQ 0030 Driver 5 Msi base=0x50',
                  '[mBoot] PCI IRQ 0038 Driver 6 MsixSplit base=0x52']
        builder.check_input_interrupts(pointer + keyboard, True, routes)
        split = [routes[0].replace('Msi ', 'MsixSplit '), routes[1]]
        builder.check_input_interrupts(pointer + second + keyboard, False, split)
        for invalid in (pointer, keyboard, pointer + second + keyboard,
                        delivery(0x30, 0, 0x4052) + keyboard, pointer + keyboard[:-1],
                        pointer[:1] + keyboard + pointer[1:], pointer[1:] + keyboard):
            with self.assertRaises(ValueError):
                builder.check_input_interrupts(invalid, True, routes)

    def test_msi_pair_changes_only_the_pointer_contract(self):
        import runpy
        scripts = Path(__file__).parent
        bodies = runpy.run_path(str(scripts / "sign-development-rule.py"))["window_bodies"]
        source = scripts.parent / "config/qemu-input-pair.toml"
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "mixed.toml"
            builder.input_msi_profile(source, target)
            mixed = bodies(target, False)
            self.assertEqual(mixed["input-peer"], bodies(source, False)["input-peer"])
            policy = mixed["input"][len(b"mBoot-PCI-Window-1"):]
            self.assertEqual(policy[3], 0x41)
            self.assertEqual(int.from_bytes(policy[32:40], "little"), 16384)
            self.assertEqual(policy[41], 1)

    def test_live_input_slots_only_change_requester_and_group(self):
        import runpy
        bodies = runpy.run_path(str(Path(__file__).with_name("sign-development-rule.py")))["window_bodies"]
        source = Path(__file__).resolve().parents[1] / "config/x86_64-hardware-input.toml"
        records = bodies(source, False)
        tag = b"mBoot-PCI-Window-1"
        self.assertEqual(set(records), {"input", "input-msi"})
        for name, record in records.items():
            p = record[len(tag):]
            self.assertEqual(p[:6], bytes([5, 5, 0x30, 1 if name == "input" else 65, 255, 255]))
            self.assertEqual(int.from_bytes(p[32:40], "little"), 262144)
            self.assertEqual(p[41], 2 if name == "input" else 1)
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            fixed = Path(folder) / "fixed.toml"
            fixed.write_text(source.read_text().replace('requester = "auto"',
                'requester = 0x38\ninput_slots = 0x7ffffff0\ninput_msi_bytes = "16384,65536"').replace('262144', '12288'))
            records = bodies(fixed, False)
        template = records["input"][len(tag):]
        observed = set()
        self.assertEqual(len(records), 27 * 3)
        for name, record in records.items():
            if "-msi-" in name:
                continue
            for size in (16384, 65536):
                alt = records[f"{name}-msi-{size}"][len(tag):]
                expected = bytearray(record[len(tag):])
                expected[3] |= 0x40
                expected[32:40] = size.to_bytes(8, "little")
                expected[41] = 1
                self.assertEqual(alt, expected)
            self.assertTrue(record.startswith(tag))
            body = record[len(tag):]
            self.assertEqual(body[:4] + body[8:], template[:4] + template[8:])
            requester = int.from_bytes(body[4:6], "little")
            self.assertEqual(int.from_bytes(body[6:8], "little"), (requester >> 3) - 2)
            observed.add(requester)
        self.assertEqual(observed, {slot << 3 for slot in range(4, 31)})
        self.assertEqual(len(observed) * 3, len(records))

    def test_linux_vmx_keeps_apic_fences_and_vmcall(self):
        import runpy
        linux = runpy.run_path(str(Path(__file__).with_name("linux-code-list.py")))
        for feature, old, amd in (("VMMCALL", "0f01c1", "0f01d9"),
                                  ("NOT_APIC_MSRS_FENCE", "0faef00faee8", "660f1f440000"),
                                  ("PREFETCHW", "0f1808", "0f0d08")):
            before, after = bytes.fromhex(old), bytes.fromhex(amd)
            args = linux[feature], before, after if feature != "NOT_APIC_MSRS_FENCE" else b"", 0, 0, {}
            self.assertEqual(linux["replacement"](*args, vmx=False), after)
            self.assertEqual(linux["replacement"](*args, vmx=True), before)
        entry = {"__entry_text_start": 0, "__entry_text_end": 4096,
                 "mboot_saved_rules": 8192, "__x86_return_thunk": 12288}
        for vmx, expected in ((True, b"\x66\x90"), (False, b"\xeb\x12")):
            self.assertEqual(linux["entry_branch"](linux["PTI"], 32, b"\xeb\x12", 0, b"", entry, vmx), expected)

    def test_program_review_rejects_early_publication_and_missing_denial(self):
        import runpy
        inspect = runpy.run_path(str(Path(__file__).with_name("check-linux-programs.py")))["inspect"]
        start = [
            "Linux executable list verified: 52 pages for Driver 5",
            "IPM approved code page 0x1000 for Driver 5 count=2",
            "code mappings verified before claim count=2",
            "Linux executable pages frozen count=1 Driver 5",
            "IPM approved Linux executable pages count=1 Driver 5",
            "Linux logger requested count=51 Driver 5",
            "Linux executable pages frozen count=51 Driver 5",
        ]
        accepted = [
            "IPM approved Linux executable pages count=51 Driver 5",
            "isolated NVMe driver ready; DMA revoked",
            "IPM confirmed device quarantine",
        ]
        denied = [
            "Linux executable pages denied; NX retained",
            "isolated NVMe driver crashed; DMA revoked",
            "IPM confirmed device quarantine",
        ]
        inspect(start + accepted, {5: [1, 51]}, 2, False)
        inspect(start + denied, {5: [1, 51]}, 2, True)
        for invalid in (start + accepted, start + denied[1:], start[:-1] + denied,
                        start + [accepted[0]] + denied, start + [accepted[1]] + denied):
            with self.assertRaises(SystemExit):
                inspect(invalid, {5: [1, 51]}, 2, True)

        for request in ([], [start[-2]] * 2, ["Linux logger requested count=51 Driver 6"],
                        ["Linux logger requested count=50 Driver 5"]):
            for result, reject in ((accepted, False), (denied, True)):
                with self.assertRaises(SystemExit):
                    inspect(start[:-2] + request + start[-1:] + result, {5: [1, 51]}, 2, reject)

    def test_logger_is_signed_only_for_generic_driver(self):
        import runpy
        from struct import pack, pack_into

        scripts = Path(__file__).parent
        pages = runpy.run_path(str(scripts / "exec-pages.py"))
        signing = runpy.run_path(str(scripts / "sign-development-rule.py"))

        def program(value):
            image = bytearray(8192)
            image[:6] = bytes.fromhex("7f454c460201")
            pack_into("<HHIQQ", image, 16, 2, 62, 1, 0x401000, 64)
            pack_into("<HH", image, 54, 56, 1)
            pack_into("<II6Q", image, 64, 1, 5, 4096, 0x401000, 0, 4096, 4096, 4096)
            image[4096] = value
            return image

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            initial, logger = work / "init", work / "mdriver-log"
            initial.write_bytes(program(1))
            logger.write_bytes(program(2))
            body = pages["linux_init_manifest"](initial, logger, initial, logger)
            (work / "driver.body").write_bytes(body)
            (work / "body").write_bytes(b"rule")
            signing["sign"](work)
            signed = (work / "driver").read_bytes()
            self.assertEqual(signed[:28], pack("<16sIHHI", b"mBoot-LinuxExec3", 1, 1, 1, 5))
            self.assertEqual(signed[92:-64], body[88:])
            self.assertNotEqual(signed[100:132], signed[140:172])

            for owner in (5, 6):
                member = signing["executable_member"](work, owner, body, input_driver=True)
                self.assertEqual(member.read_bytes()[:28], pack("<16sIII", b"mBoot-LinuxExec2", 1, 1, owner))
                self.assertEqual(member.read_bytes()[92:], body[88:128])

            dynamic = program(3)
            pack_into("<H", dynamic, 56, 2)
            pack_into("<I", dynamic, 120, 3)
            with self.assertRaisesRegex(ValueError, "static"):
                pages["linux_program"](dynamic)

    def test_single_driver_signs_owner_without_rewriting_source(self):
        import runpy
        sign = runpy.run_path(str(Path(__file__).with_name("sign-development-rule.py")))["sign"]
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            original = b"mBoot-LinuxExec1" + bytes(112)
            (work / "driver.body").write_bytes(original)
            (work / "body").write_bytes(b"rule")
            sign(work)
            signed = (work / "driver").read_bytes()
            self.assertEqual(signed[:16], b"mBoot-LinuxExec2")
            self.assertEqual(signed[24:28], (5).to_bytes(4, "little"))
            self.assertEqual((work / "driver.body").read_bytes(), original)

    def test_input_signatures_have_one_owner_and_no_storage(self):
        import runpy
        sign = runpy.run_path(str(Path(__file__).with_name("sign-development-rule.py")))["sign"]
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            config = work / "live.toml"
            config.write_text("""version=10
protected=true
[[domains]]
id=6
role="driver"
memory_mib=512
[[devices]]
kind="usb"
profile="isolated-passthrough"
segment=0
domain=6
requester=56
group=5
bar=0
mmio_offset=0
mmio_bytes=12288
interrupts=2
""")
            import struct
            linux = runpy.run_path(str(Path(__file__).with_name("linux-code-list.py")))
            profiles = [linux["code_profile"](vmx) for vmx in (False, True)]
            self.assertNotEqual(*profiles)
            for name, profile in zip(("body", "vmx.body"), profiles):
                rule = b"mBoot-CodeRule-1" + bytes(32) + profile + bytes(8) + struct.pack("<I", 5) + bytes(12)
                (work / name).write_bytes(rule)
            (work / "pages.body").write_bytes(b"test pages")
            (work / "driver.body").write_bytes(b"mBoot-LinuxExec1" + bytes(112))
            sign(work, config=config)
            pair = (work / "rule").read_bytes()
            self.assertEqual(pair[:16], b"mBoot-CpuPair-1\0")
            cursor = 24
            for size, profile in zip(struct.unpack_from("<II", pair, 16), profiles):
                file = pair[cursor:cursor + size]
                cursor += size
                self.assertEqual(file[48:80], profile)
                self.assertEqual(file[88:92], struct.pack("<I", 6))
                (work / "check.body").write_bytes(file[:-64])
                subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                                "-inkey", work / "rule.der", "-in", work / "check.body", "-sigfile", "/dev/stdin"],
                               input=file[-64:], check=True, capture_output=True)
            self.assertEqual(cursor, len(pair))
            driver = (work / "driver").read_bytes()
            self.assertEqual(driver[:16], b"mBoot-LinuxExec2")
            self.assertEqual(driver[24:28], (6).to_bytes(4, "little"))
            self.assertTrue((work / "input").is_file())
            self.assertFalse((work / "window").exists())
            with config.open("a") as stream:
                stream.write('\n[[devices]]\nkind="block"\nprofile="mediated"\n')
            with self.assertRaisesRegex(ValueError, "only an isolated input"):
                sign(work, config=config)


if __name__=='__main__':unittest.main()
