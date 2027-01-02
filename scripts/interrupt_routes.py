"""QEMU の AMD-Vi 要求と変換結果を順番に照合する。"""

from collections import Counter
import re
import sys


def assigned_routes(serial, expected):
    # 機器取得の順序は VM ごとに異なる。QEMU の配送結果とは独立に割り当てを確定する。
    available = {0x50 + 2 * i for i in range(len(expected))}
    routes = {}
    for line in serial:
        if not line.startswith('[mBoot] PCI IRQ '):
            continue
        match = re.fullmatch(r'\[mBoot\] PCI IRQ ([0-9a-f]{4}) Driver (\d+) (Msi|MsixSplit) base=(0x[0-9a-f]+)', line.strip())
        if not match:
            raise ValueError('invalid PCI IRQ assignment')
        device, driver, mode, base = match.groups()
        device, base = int(device, 16), int(base, 16)
        if device in routes or base not in available or expected.get(device) != (int(driver), mode):
            raise ValueError('unexpected PCI IRQ assignment')
        available.remove(base)
        routes[device] = (base,) if mode == 'Msi' else (base, base + 1)
    if available:
        raise ValueError('incomplete PCI IRQ assignments')
    return routes


def deliveries(lines, routes):
    counts = Counter()
    pending = None
    for line in lines:
        if line.startswith('amdvi_ir_remap_msi_req '):
            if pending is not None:
                raise ValueError('unresolved interrupt request')
            request = re.fullmatch(r'amdvi_ir_remap_msi_req addr 0xfee00000 data (0x[01]) devid (0x[0-9a-f]+)', line.strip())
            if not request:
                raise ValueError('invalid interrupt request')
            index, requester = (int(value, 16) for value in request.groups())
            if requester not in routes:
                raise ValueError('unexpected interrupt source')
            if index >= len(routes[requester]):
                raise ValueError('unsigned interrupt index')
            pending = requester, index
        elif line.startswith('amdvi_ir_remap_msi '):
            if pending is None:
                raise ValueError('interrupt result without a source')
            requester, index = pending
            target = routes[requester][index]
            # ビット14はレベル指定。配送ベクターと宛先の変更は許可しない。
            pattern = (rf'amdvi_ir_remap_msi \(addr 0xfee00000, data {index:#x}\) -> '
                       rf'\(addr 0xfee00000, data 0x(?:40)?{target:x}\)')
            if not re.fullmatch(pattern, line.strip()):
                raise ValueError(f'wrong interrupt destination for {requester:#x} index {index}')
            counts[pending] += 1
            pending = None
    if pending is not None:
        raise ValueError('missing interrupt result')
    return counts


def check_nvme(lines, requester, pair, serial):
    expected = {requester: (5, 'MsixSplit')}
    if pair:
        if requester == 0x28:
            raise ValueError('duplicate NVMe requester')
        expected[0x28] = (6, 'MsixSplit')
    routes = assigned_routes(serial, expected)

    counts = deliveries(lines, routes)
    for device in routes:
        # 管理キューと I/O キューの両方が実際に割り込みを発生させたことを確認する。
        for index in range(len(routes[device])):
            if not counts[device, index]:
                raise ValueError(f'missing NVMe interrupt for {device:#x} index {index}')
    return counts


if __name__ == '__main__':
    path, requester, pair, log = sys.argv[1:]
    with open(path) as trace, open(log, errors='replace') as serial:
        counts = check_nvme(trace, int(requester, 16), int(pair), serial)
    for (device, index), count in sorted(counts.items()):
        print(f'NVMe interrupt requester={device:04x} index={index} count={count}')
