#!/usr/bin/env python3
"""Consume boot's verified System Domain, then build only mBoot-owned products."""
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
    from mdp.cli import digest, require, verify, relative
    require('boot-hardware' in json.loads(os.environ['MDP_REQUIRES']), 'boot-hardware must be a declared prerequisite')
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
    if config['version'] == 10:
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


def main():
    """Keep compilation of boot's binaries outside the mBoot producer."""
    root=Path(os.environ['MDP_CONTEXT']).resolve()
    project=Path(__file__).resolve().parents[1]
    domain=domain_input(root,project/'out/mdp/inputs/mochios-system')
    profile, config = hardware_profile(root, project)
    command = ['make','-C',str(project),'image',
        f'CONFIG={profile}',f'MNU_DIR={root}/core',
        f'MOCHIOS_SYSTEM_DIR={root}/boot',f'MOCHIOS_SYSTEM_ELF={domain}',
        f'IMAGE={project}/out/mdp/hardware/mochiOS.img',f'PXE_DIR={project}/out/mdp/pxe',
        f'UEFI_NET_DIR={project}/out/mdp/uefi-net',
        f'MOCHIOS_INITFS={root}/out/images/system/initfs.img',
        f'MOCHIOS_ROOTFS={root}/out/build/os/image/rootfs.img']
    with tempfile.TemporaryDirectory() as work:
        env = live_media(root, project, domain, Path(work), profile, config)
        if config['version'] == 10:
            driver = project / 'mdriver'
            subprocess.run(['make', '-C', driver, 'input'], check=True)
            artifacts = driver / 'output/artifacts/input'
            env.update(MDRIVER_KERNEL=str(artifacts / 'vmlinux'),
                       MDRIVER_INITRAMFS=str(artifacts / 'initramfs.cpio'))
            command.extend(f'{name}={env[name]}' for name in ('MDRIVER_KERNEL', 'MDRIVER_INITRAMFS'))
            command = ['bash', project / 'scripts/development-image.sh',
                       'system-disk-images-live', *command]
        subprocess.run(command, check=True, env=env)


if __name__ == '__main__':
    if sys.argv[1:] == ['--hardware-profile']:
        project = Path(__file__).resolve().parents[1]
        print(hardware_profile(project.parent, project)[0])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit('usage: build-mdp.py [--hardware-profile]')
