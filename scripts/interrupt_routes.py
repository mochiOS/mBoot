"""QEMU の AMD-Vi 要求と変換結果を順番に照合する。"""

from collections import Counter
import re
import sys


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


def check_nvme(lines, requester, pair):
    routes = {requester: (0x50, 0x51)}
    if pair:
        if requester == 0x28:
            raise ValueError('duplicate NVMe requester')
        routes[0x28] = (0x52, 0x53)

    counts = deliveries(lines, routes)
    for device in routes:
        # 管理キューと I/O キューの両方が実際に割り込みを発生させたことを確認する。
        for index in range(len(routes[device])):
            if not counts[device, index]:
                raise ValueError(f'missing NVMe interrupt for {device:#x} index {index}')
    return counts


if __name__ == '__main__':
    path, requester, pair = sys.argv[1:]
    with open(path) as trace:
        counts = check_nvme(trace, int(requester, 16), int(pair))
    for (device, index), count in sorted(counts.items()):
        print(f'NVMe interrupt requester={device:04x} index={index} count={count}')
