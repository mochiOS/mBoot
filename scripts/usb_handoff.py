"""同じ起動で両領域を読み終え、媒体を解放してから入力を開始したことを検査する。"""
import re
import sys


def check(lines, selected, dedicated, pair):
    media = '0018' if dedicated else selected
    mode = 'dedicated' if dedicated else 'shared'
    first = '0030' if pair and dedicated else selected
    handoff = (f'USB handoff {mode} media={media} root-port=0 input={first} '
               'System+Data verified; firmware released')
    expected = iter(('Reading Data', 'Reading System', 'System+Data BlockIO released',
                     'boot services exited; PCI isolation', 'System snapshot verified at LBA',
                     'USB handoff', 'PCI bus masters disabled before protected dispatch'))
    stage = next(expected)
    # VM 間の順序は固定せず、各所有者について有効化、準備完了、ページ照会を照合する。
    drivers = dict.fromkeys(('5', '6') if pair else ('6',), 'activate')
    started = False
    for line in lines:
        if not line.startswith('[mBoot] '):
            continue
        message = line[8:].rstrip()
        if message.startswith('UEFI SecureBoot='):
            if started:
                raise ValueError('multiple boots')
            started = True
        if match := re.fullmatch(r'input device active for Driver (\d+)', message):
            driver = match[1]
            if stage is not None or drivers.get(driver) != 'activate':
                raise ValueError('early or unexpected input activation')
            drivers[driver] = 'ready'
            continue
        if match := re.fullmatch(r'Driver (\d+) reported input ready', message):
            if drivers.get(match[1]) != 'ready':
                raise ValueError('unexpected input readiness')
            drivers[match[1]] = 'query'
            continue
        if match := re.fullmatch(r'input page queried by Domain (\d+)', message):
            # System は初回起動時に読み取り位置を先に取得できる。
            if match[1] == '1':
                continue
            if drivers.get(match[1]) != 'query':
                raise ValueError('unexpected input page query')
            drivers[match[1]] = 'complete'
            continue

        if not message.startswith(('Reading Data:', 'Reading System:', 'System+Data BlockIO',
                                   'boot services exited', 'System snapshot verified at LBA',
                                   'USB handoff', 'PCI bus masters disabled')):
            continue
        if not started or stage is None or not message.startswith(stage):
            raise ValueError(f'unexpected USB handoff stage: {message}')
        if stage.startswith('Reading '):
            if not re.fullmatch(stage + r': ([1-9][0-9]*)/\1 bytes fetched', message):
                raise ValueError('incomplete USB read')
        elif stage == 'USB handoff':
            if message != handoff:
                raise ValueError('wrong USB controller or port')
        elif stage == 'System snapshot verified at LBA':
            if not re.fullmatch(stage + r' [0-9]+ sectors [1-9][0-9]*', message):
                raise ValueError('missing System snapshot geometry')
        elif message != stage:
            raise ValueError('incomplete USB handoff')
        stage = next(expected, None)

    if stage is not None or any(state != 'complete' for state in drivers.values()):
        raise ValueError('unfinished USB handoff')


if __name__ == '__main__':
    path, selected, bus, version = sys.argv[1:]
    with open(path, errors='replace') as serial:
        check(serial, selected, bus == 'media', version == '11')
