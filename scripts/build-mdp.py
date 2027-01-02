#!/usr/bin/env python3
"""Consume boot's verified System Domain, then build only mBoot-owned products."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib


def domain_input(root, destination):
    """Materialize the exact domain from the declared, verified MDP prerequisite."""
    sys.path.insert(0,str(root/'tools/mdp/src'))
    from mdp.cli import require
    require('boot-hardware' in json.loads(os.environ['MDP_REQUIRES']), 'boot-hardware must be a declared prerequisite')
    return verified_domain(root, destination)


def verified_domain(root, destination):
    from mdp.cli import digest, require, verify, relative
    receipt=json.loads((root/'.mdp/builds.json').read_text())['boot-hardware']
    archive=root/relative(receipt['artifact'])
    require(digest(archive)==receipt['sha256'], 'boot-hardware artifact changed')
    manifest=verify(archive)
    require(manifest['package']==receipt['package'] and manifest['package']['name']=='boot-hardware', 'wrong hardware-domain producer')
    records=[f for f in manifest['files'] if f['area']=='hardware-domains' and f['destination']=='mochios-system']
    require(len(records)==1 and len(manifest['files'])==1, 'expected one hardware System Domain')
    record=records[0]
    destination.parent.mkdir(parents=True,exist_ok=True)
    temporary=destination.with_suffix('.new')
    try:
        with tarfile.open(archive) as source, temporary.open('wb') as output:
            with source.extractfile(record['source']) as stream:shutil.copyfileobj(stream,output)
        require(temporary.stat().st_size==record['size'] and digest(temporary)==record['sha256'], 'hardware System Domain changed during extraction')
        temporary.chmod(record['mode']);temporary.replace(destination)
    finally:temporary.unlink(missing_ok=True)
    return destination


def hardware_profile(root, project):
    # Older workspaces have no isolated-input key. Follow xHCI unless explicitly disabled.
    flags = {}
    for line in (root / '.config').read_text().splitlines():
        key, _, value = line.strip().partition('=')
        if key not in ('DRIVER_XHCI', 'DEVELOPMENT_ISOLATED_USB_INPUT'):
            continue
        if value not in ('y', 'n') or key in flags:
            raise ValueError(f'invalid or duplicate {key}')
        flags[key] = value == 'y'
    xhci = flags.get('DRIVER_XHCI', False)
    isolated = flags.get('DEVELOPMENT_ISOLATED_USB_INPUT', xhci)
    if isolated and not xhci:
        raise ValueError('isolated USB input requires DRIVER_XHCI')
    name = 'x86_64-hardware-input.toml' if isolated else 'x86_64-hardware.toml'
    profile = project / 'config' / name
    config = tomllib.loads(profile.read_text())
    if config['version'] != (10 if isolated else 6) or config['protected'] is not True:
        raise ValueError('unexpected live hardware profile')
    return profile, config


def live_media(root, project, domain, work, profile, config):
    """Use the existing IPM execution catalog and a private boot-time Data copy."""
    env = os.environ.copy()
    for name in ('MBOOT_EXEC_PAGES', 'MBOOT_CODE_RULE_KEY', 'MBOOT_CODE_RULE',
                 'MBOOT_DATA_POLICY', 'MBOOT_PCI_WINDOW', 'MBOOT_LINUX_EXEC', 'MBOOT_LIVE_DATA'):
        if name in env:
            raise ValueError(f'unexpected signing input: {name}')
    image = root / 'out/build/os/image'
    system = image / 'rootfs.img'
    data = image / 'data.img'
    if not data.stat().st_size or data.stat().st_size % 512:
        raise ValueError('unaligned Data partition')
    env['MBOOT_LIVE_DATA'] = str(data)
    if 'DEVELOPMENT_SYSTEM_SIGNATURES=y' not in (root / '.config').read_text().splitlines():
        raise ValueError('live media requires a signed boot catalog; development keys are disabled')
    env['MBOOT_SYSTEM_LBA'] = str((1 + config['esp_size_mib']) * 2048)
    env['MBOOT_SYSTEM_DISK'] = str(system)
    env['MBOOT_SYSTEM_SECTORS'] = str(system.stat().st_size // 512)
    base = image / 'rootfs/system'
    paths = (project / 'config/live-executables.txt').read_text().splitlines()
    images = [base / name for name in paths if name and not name.startswith('#')]
    if any(not p.resolve().is_relative_to(base.resolve()) or not p.is_file() for p in images):
        raise ValueError('missing or escaping live executable')
    env['MBOOT_EXEC_IMAGES'] = os.pathsep.join(map(str, images))
    scripts = project / 'scripts'
    if config['version'] in (10, 11):
        env.update(HV_CONFIG=str(profile),
                   MOCHIOS_SYSTEM_ELF=str(domain),
                   MOCHIOS_INITFS=str(root / 'out/images/system/initfs.img'))
        return env
    subprocess.run([sys.executable, scripts / 'exec-pages.py', domain,
                    root / 'out/images/system/initfs.img', work / 'pages.body',
                    'system-disk-images-live'], check=True, env=env)
    subprocess.run([sys.executable, scripts / 'sign-development-rule.py', work,
                    '--pages-only'], check=True, env=env)
    env['MBOOT_EXEC_PAGES'] = str(work / 'pages')
    env['MBOOT_CODE_RULE_KEY'] = str(work / 'rule.der')
    return env


def signing_material(root):
    settings = (root / '.config').read_text().splitlines()
    if 'DEVELOPMENT_UEFI_SIGNING=y' not in settings:
        key = os.environ.get('MOCHIOS_UEFI_SIGNING_KEY')
        cert = os.environ.get('MOCHIOS_UEFI_SIGNING_CERT')
        if not key or not cert:
            raise ValueError('Set MOCHIOS_UEFI_SIGNING_KEY and MOCHIOS_UEFI_SIGNING_CERT')
        return Path(key).resolve(strict=True), Path(cert).resolve(strict=True)

    # Never enroll the public OVMF test key on hardware. Keep this machine's
    # development identity outside the workspace, stable across clean builds.
    home = Path.home() / '.local/share/mochiOS'
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    identity = home / 'uefi-development'
    if not identity.exists():
        with tempfile.TemporaryDirectory(dir=home) as temp:
            stage = Path(temp)
            subprocess.run(['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:3072',
                            '-sha256', '-nodes', '-days', '1825',
                            '-subj', '/CN=mochiOS Local USB Development/',
                            '-addext', 'basicConstraints=critical,CA:FALSE',
                            '-addext', 'keyUsage=critical,digitalSignature',
                            '-addext', 'extendedKeyUsage=codeSigning',
                            '-keyout', stage / 'key.pem', '-out', stage / 'cert.pem'],
                           check=True, stderr=subprocess.PIPE)
            (stage / 'key.pem').chmod(0o600)
            stage.rename(identity)
    key, cert = identity / 'key.pem', identity / 'cert.pem'
    for path in (identity, key, cert):
        if path.is_symlink() or path.stat().st_uid != os.getuid():
            raise ValueError('Unexpected UEFI identity owner or symbolic link')
    if (identity.stat().st_mode | key.stat().st_mode) & 0o077:
        raise ValueError('UEFI development identity must be private')
    return key, cert


def verified_input(artifacts):
    """署名前に、入力用の成果物が欠けずに揃っていることを確認する。"""
    names = ('vmlinux', 'initramfs.cpio', 'linux.config')
    checksums = artifacts / 'SHA256SUMS'
    if checksums.is_symlink() or not checksums.is_file():
        raise ValueError('missing input VM checksums')

    expected = []
    for name in names:
        path = artifacts / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f'invalid input VM artifact: {name}')
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        expected.append(f'{digest}  {name}')

    if checksums.read_text().splitlines() != expected:
        raise ValueError('incomplete or stale input VM checksums')
    return expected


def main():
    """Keep compilation of boot's binaries outside the mBoot producer."""
    root=Path(os.environ['MDP_CONTEXT']).resolve()
    project=Path(__file__).resolve().parents[1]
    domain=domain_input(root,project/'out/mdp/inputs/mochios-system')
    profile, config = hardware_profile(root, project)
    build_image(root, project, domain, profile, config, project / 'out/mdp')


def input_msi_profile(source, destination):
    # ポインター側だけを MSI 1 本にする。起動用の xHCI は MSI-X のまま。
    text = source.read_text()
    parts = text.split('[[devices]]')
    if len(parts) != 3 or parts[1].count('interrupts = 2') != 1:
        raise ValueError('unexpected input pair layout')
    parts[1] = parts[1].replace('interrupts = 2', 'interrupt_mode = "msi"\ninterrupts = 1')
    # MSI-X テーブルのない仮想機器では BAR 0 の 16 KiB 全体がレジスター領域。
    parts[1] = parts[1].replace('mmio_bytes = 12288', 'mmio_bytes = 16384')
    config = tomllib.loads('[[devices]]'.join(parts))
    if [(d['domain'], d['requester']) for d in config['devices']] != [(5, 0x30), (6, 0x38)]:
        raise ValueError('unexpected input pair owners')
    destination.write_text('[[devices]]'.join(parts))
    return config


def check_input_interrupts(lines, msi, serial):
    from interrupt_routes import assigned_routes, deliveries

    expected = {0x30: (5, 'Msi' if msi else 'MsixSplit'), 0x38: (6, 'MsixSplit')}
    routes = assigned_routes(serial, expected)
    counts = deliveries(lines, routes)
    if {device for device, _ in counts} != routes.keys():
        raise ValueError('missing interrupt delivery')


def input_pair_test(msi=False, media_loss=False, discovered=False):
    project = Path(__file__).resolve().parents[1]
    root = project.parent
    sys.path.insert(0, str(root / 'tools/mdp/src'))
    profile = project / 'config' / ('x86_64-hardware-input-pair.toml' if discovered else 'qemu-input-pair.toml')
    config = tomllib.loads(profile.read_text())
    if config['version'] != 11 or config['protected'] is not True:
        raise ValueError('expected protected input pair')

    reports = root / 'out/reports/mboot'
    reports.mkdir(parents=True, exist_ok=True)
    report = Path(tempfile.mkdtemp(prefix='input-pair.', dir=reports))
    print(f'Input pair evidence: {report}', flush=True)
    with tempfile.TemporaryDirectory() as work:
        output = Path(work)
        if msi and not discovered:
            target = output / 'input-msi.toml'
            config = input_msi_profile(profile, target)
            profile = target
        domain = verified_domain(root, output / 'mochios-system')
        build_image(root, project, domain, profile, config, output)
        env = dict(os.environ, HV_USB_BOOT='1', HV_USB_HID='1', HV_ACCEL='kvm',
                   HV_TIMEOUT_SECONDS='150', HV_MEMORY_MIB='4096', HV_CONFIG=str(profile),
                   HV_DISK_IMAGE=str(output / 'hardware/mochiOS.img'),
                   HV_SERIAL_LOG=str(report / 'serial.log'))
        env['HV_USB_PEER_MSI'] = '1' if msi else '0'
        env.setdefault('HV_CPUS', '2')
        test = ['bash', project / 'scripts/test-image.sh']
        if not discovered:
            # 逆の割り込み方式では、Linux の起動前に機器の割り当てを拒否する。
            mismatch = report / 'irq-mismatch'
            mismatch.mkdir()
            rejected = dict(env, HV_USB_PEER_MSI='0' if msi else '1',
                            HV_SERIAL_LOG=str(mismatch / 'serial.log'))
            subprocess.run([*test, '--reject-input-irq'], env=rejected, check=True)

        if media_loss:
            loss = report / 'media-loss'
            loss.mkdir()
            env_loss = dict(env, HV_USB_MEDIA_LOSS='1', HV_SERIAL_LOG=str(loss / 'serial.log'))
            subprocess.run(test, env=env_loss, check=True)

        # 同じ署名済みイメージで正常起動と割り込みの配送も検査する。
        env['HV_USB_MEDIA_LOSS'] = '0'
        subprocess.run(test, env=env, check=True)

    # QEMU の終了後に末尾まで検査し、入力操作と同じ記録先に残す。
    trace, = report.glob('usb-hid.*/interrupts.log')
    with trace.open() as stream, (trace.parent / 'serial.log').open(errors='replace') as serial:
        check_input_interrupts(stream, msi, serial)
    with (trace.parent / 'SHA256SUMS').open('a') as sums:
        sums.write(f'{hashlib.sha256(trace.read_bytes()).hexdigest()}  {trace.name}\n')
    print('input interrupt routing: PASS')


def build_image(root, project, domain, profile, config, output):
    command = ['make','-C',str(project),'image',
        f'CONFIG={profile}',f'MNU_DIR={root}/core',
        f'MOCHIOS_SYSTEM_DIR={root}/boot',f'MOCHIOS_SYSTEM_ELF={domain}',
        f'IMAGE={output}/hardware/mochiOS.img',f'PXE_DIR={output}/pxe',
        f'UEFI_NET_DIR={output}/uefi-net' if config['version'] != 11 else 'UEFI_NET_DIR=',
        f'MOCHIOS_INITFS={root}/out/images/system/initfs.img',
        f'MOCHIOS_ROOTFS={root}/out/build/os/image/rootfs.img']
    with tempfile.TemporaryDirectory() as work:
        env = live_media(root, project, domain, Path(work), profile, config)
        key, cert = signing_material(root)
        settings = (root / '.config').read_text().splitlines()
        policy = '1' if 'REQUIRE_UEFI_SECURE_BOOT=y' in settings else '0'
        if policy == '1' and 'DEVELOPMENT_UEFI_SIGNING=y' in settings:
            policy = 'development-warning'
        env.update(MBOOT_UEFI_SIGNING_DIR=work, MBOOT_SIGN_KEY=str(key),
                   MBOOT_SIGN_CERT=str(cert), MBOOT_REQUIRE_SECURE_BOOT=policy)
        if config['version'] not in (10, 11):
            subprocess.run(command, check=True, env=env)
            return

        # 同じ Buildroot 出力を並行して更新しない。
        driver = project / 'mdriver'
        directory = os.open(driver, os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            subprocess.run(['make', '-C', driver, 'input'], check=True)
            artifacts = driver / 'output/artifacts/input'
            expected = verified_input(artifacts)
            env.update(MDRIVER_KERNEL=str(artifacts / 'vmlinux'),
                       MDRIVER_INITRAMFS=str(artifacts / 'initramfs.cpio'))
            command.extend(f'{name}={env[name]}' for name in ('MDRIVER_KERNEL', 'MDRIVER_INITRAMFS'))
            command = ['bash', project / 'scripts/development-image.sh',
                       'system-disk-images-live', *command]
            subprocess.run(command, check=True, env=env)
            if config['version'] == 11:
                shutil.copyfile(Path(work) / 'mochiOS.cer', output / 'hardware/mochiOS.cer')
            if verified_input(artifacts) != expected:
                raise ValueError('input VM changed during image assembly')
        finally:
            os.close(directory)


if __name__ == '__main__':
    if sys.argv[1:] == ['--hardware-profile']:
        project = Path(__file__).resolve().parents[1]
        print(hardware_profile(project.parent, project)[0])
    elif sys.argv[1:] == ['--discovered-input-test']:
        input_pair_test(msi=True, discovered=True)
    elif sys.argv[1:] == ['--input-pair-test']:
        input_pair_test()
    elif sys.argv[1:] == ['--input-msi-test']:
        input_pair_test(msi=True)
    elif sys.argv[1:] == ['--input-media-loss-test']:
        input_pair_test(media_loss=True)
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit('usage: build-mdp.py [--hardware-profile | --discovered-input-test | --input-pair-test | --input-msi-test | --input-media-loss-test]')
