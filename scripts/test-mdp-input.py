"""Real MDP boundary checks for mBoot's externally built System Domain."""
import importlib.util
import json
import os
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
            rule = b"mBoot-CodeRule-1" + bytes(72) + (5).to_bytes(4, "little") + bytes(12)
            (work / "body").write_bytes(rule)
            (work / "pages.body").write_bytes(b"test pages")
            (work / "driver.body").write_bytes(b"mBoot-LinuxExec1" + bytes(112))
            sign(work, config=config)
            self.assertEqual((work / "rule").read_bytes()[88:92], (6).to_bytes(4, "little"))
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
