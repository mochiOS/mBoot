"""表示 VM の出力先から、起動画面のロゴとアニメーションを確認する。"""
import json
from pathlib import Path
import socket
import sys
import time


def execute(stream, name, **options):
    request = {"execute": name, "arguments": options}
    stream.write(json.dumps(request).encode() + b"\n")
    while True:
        reply = json.loads(stream.readline())
        if "error" in reply:
            raise RuntimeError(reply["error"])
        if "return" in reply:
            return reply["return"]


def scanout(path):
    with path.open("rb") as image:
        if image.readline().strip() != b"P6":
            raise ValueError("expected a PPM scanout")
        width, height = map(int, image.readline().split())
        if width < 1024 or height < 768 or image.readline().strip() != b"255":
            raise ValueError(f"unexpected display mode {width}x{height}")
        data = image.read()
    if len(data) != width * height * 3:
        raise ValueError("incomplete scanout")

    def crop(cx, cy, radius):
        return b"".join(data[(y * width + cx - radius) * 3:(y * width + cx + radius) * 3]
                        for y in range(cy - radius, cy + radius))

    crop.size = width, height
    return crop


def sample(path):
    crop = scanout(path)
    # bootui の LoadingScreen と同じ座標。別のコンソールや静止した黒画面は除く。
    return crop(512, 768 * 38 // 100, 48), crop(512, 768 * 3 // 5, 12)


def verify(stream, path):
    last = None
    seen = set()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        execute(stream, "screendump", filename=str(path), device="scanout", head=0)
        logo, spinner = sample(path)
        seen.add((len(set(logo)), max(logo), max(spinner), len(set(spinner))))
        if len(set(logo)) >= 8 and max(spinner) > 128:
            if last and logo == last[0] and spinner != last[1]:
                print("display: stable logo and changing spinner on assigned GPU")
                return
            last = logo, spinner
        time.sleep(0.1)
    print("display: logo and spinner samples", sorted(seen)[:12])
    raise RuntimeError("no moving boot screen observed on the assigned display")


def account_frame(crop, desktop):
    # 開発用画像の 1024×768。起動ロゴだけの画面や、壁紙だけの途中フレームを除く。
    if len(set(crop(140, 384, 80))) < 8:
        return None, None

    if desktop:
        # Binder の上部バーのロゴ・状態表示、下部 Dock のアイコンを別々に確認する。
        logo = crop(27, 27, 24)
        status = crop(920, 27, 26)
        dock = crop(512, 732, 32)
        # 状態表示の文字色はテーマで変わる。背景との輝度差を使う。
        contrast = max(status[1::3]) - min(status[1::3])
        metrics = (logo.count(b"\xff\xff\xff"), contrast, len(set(dock)))
        ready = metrics[0] > 100 and contrast > 60 and metrics[2] > 120
        return (dock if ready else None), metrics

    form = crop(512, 384, 160)
    clock = crop(512, 100, 90)
    metrics = (clock.count(b"\xff\xff\xff"), form.count(b"\xff\xff\xff"))
    ready = metrics[0] > 500 and metrics[1] > 500
    return (form if ready else None), metrics


def verify_account(stream, path, desktop):
    deadline = time.monotonic() + 45
    previous = None
    seen = set()
    while time.monotonic() < deadline:
        execute(stream, "screendump", filename=str(path), device="scanout", head=0)
        frame, metrics = account_frame(scanout(path), desktop)
        if frame is not None and frame == previous:
            print("display: desktop bar and dock" if desktop else "display: login clock and form")
            return
        if metrics:
            seen.add(metrics)
        previous = frame
        time.sleep(0.3)
    print("display: account samples", sorted(seen)[:12])
    raise RuntimeError("no desktop observed" if desktop else "no login screen observed")


def replace_usb(stream, name, driver):
    execute(stream, "device_del", id=name)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        children = execute(stream, "qom-list", path="/machine/peripheral")
        if not any(child["name"] == name for child in children):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError(f"{name} still attached")
    execute(stream, "device_add", driver=driver, id=name, bus="stick.0")
    time.sleep(2)


def verify_input(stream, path, live=False, disconnect=False):
    # 起動直後の描画と時計を避け、検索欄の位置だけを比較する。
    def capture():
        if live:
            execute(stream, "screendump", filename=str(path))
            frame = scanout(path)
            return frame(frame.size[0] // 2, 154, 96)
        execute(stream, "screendump", filename=str(path), device="scanout", head=0)
        return scanout(path)(512, 154, 96)

    def send(*events):
        execute(stream, "input-send-event", events=events)

    def key(code, down):
        return {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": code}}}

    def wait_for_panel(opened):
        # デスクトップの初回描画と同じ上限を設ける。連続して一致した最初の時刻を使う。
        deadline = time.monotonic() + 45
        first = None
        stable = 0
        while time.monotonic() < deadline:
            current = capture()
            changed = sum(abs(a - b) > 20 for a, b in zip(initial, current))
            match = changed > len(initial) // 8 if opened else changed < len(initial) // 100
            if match and stable == 0:
                first = time.monotonic()
            stable = stable + 1 if match else 0
            if stable == 3:
                return first
            time.sleep(0.2)
        raise RuntimeError(f"search panel open={opened} not observed, changed channels={changed}")

    initial = capture()
    send(key("alt", True))
    time.sleep(0.35)
    pressed = time.monotonic()
    send(key("spc", True))
    time.sleep(0.15)
    send(key("spc", False))
    time.sleep(0.2)
    if disconnect:
        # Alt の解放イベントを送らず、切断だけで修飾状態が消えることを確認する。
        wait_for_panel(True)
        replace_usb(stream, "keyboard", "usb-kbd")
    else:
        send(key("alt", False))
    opened = wait_for_panel(True)
    print(f"input: Alt+Space opened desktop search ({opened - pressed:.3f} s)", flush=True)

    if live:
        # Alt が押されたままなら、次の Space で検索パネルが閉じる。
        send(key("spc", True))
        time.sleep(0.15)
        send(key("spc", False))
        time.sleep(0.5)
        wait_for_panel(True)
        send(key("esc", True))
        time.sleep(0.15)
        send(key("esc", False))
        wait_for_panel(False)
        if disconnect:
            print("input: unplug with Alt held, new keyboard Space kept search open and Esc closed it")
        else:
            print("input: Space after Alt release kept search open, Esc closed it")
        return

    # USB マウスでパネル左外へ移動。押下前に表示を再確認する。
    for _ in range(10):
        send({"type": "rel", "data": {"axis": "x", "value": -100}})
        time.sleep(0.04)
    wait_for_panel(True)
    clicked = time.monotonic()
    send({"type": "btn", "data": {"button": "left", "down": True}})
    time.sleep(0.15)
    send({"type": "btn", "data": {"button": "left", "down": False}})
    closed = wait_for_panel(False)
    print(f"input: pointer click outside closed desktop search ({closed - clicked:.3f} s)", flush=True)


def verify_live(stream, path, disconnect=False):
    """Exercise Binder through the standard VGA scanout and ordinary input."""
    def capture():
        execute(stream, "screendump", filename=str(path))
        return scanout(path)

    def wait(predicate, reason):
        deadline = time.monotonic() + 45
        stable = 0
        while time.monotonic() < deadline:
            crop = capture()
            stable = stable + 1 if predicate(crop) else 0
            if stable == 3:
                return crop
            time.sleep(.3)
        raise RuntimeError(reason)

    def desktop(crop):
        width, height = crop.size
        logo = crop(27, 27, 20)
        dock = crop(width // 2, height - 28, 21)
        return max(logo) - min(logo) > 100 and max(dock) - min(dock) > 100

    initial = wait(desktop, "no live desktop with loaded Dock")
    width, height = initial.size
    def panel(crop):
        return crop(174, height - 300, 90)
    before = panel(initial)

    def changed(crop):
        return sum(abs(a - b) > 24 for a, b in zip(before, panel(crop)))

    def monitor(command):
        error = execute(stream, "human-monitor-command", **{"command-line": command})
        if error:
            raise RuntimeError(error)

    monitor(f"mouse_move {30 - width // 2} {height - 30 - height // 2}")
    time.sleep(1)
    monitor("mouse_button 1")
    time.sleep(.2)
    if disconnect:
        # クリックは解放時に確定する。新しい機器に解放を送る前に判定する。
        replace_usb(stream, "pointer", "usb-mouse")
        wait(lambda c: changed(c) > len(before) // 3, "unplug did not release pointer")
    monitor("mouse_button 0")
    wait(lambda c: changed(c) > len(before) // 3, "click did not open App Library")
    monitor("sendkey esc")
    wait(lambda c: desktop(c) and changed(c) < len(before) // 100, "Esc did not restore desktop")
    if disconnect:
        monitor("mouse_button 1")
        time.sleep(.2)
        monitor("mouse_button 0")
        wait(lambda c: changed(c) > len(before) // 3, "second mouse click ignored")
        monitor("sendkey esc")
        wait(lambda c: desktop(c) and changed(c) < len(before) // 100, "second Esc ignored")
        print("input: replaced mouse while pressed and clicked again")
    print("live USB: Binder, App Library click and Esc confirmed")


if __name__ == "__main__":
    endpoint = Path(sys.argv[1]).resolve()
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(5)
        connection.connect(str(endpoint))
        with connection.makefile("rwb", buffering=0) as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise RuntimeError("invalid QMP greeting")
            execute(stream, "qmp_capabilities")
            path = endpoint.with_suffix(".ppm")
            if sys.argv[2:] == ["--remove-boot-media"]:
                execute(stream, "device_del", id="boot-media")
                print("USB: requested boot media removal during System read")
            elif len(sys.argv) == 2:
                verify(stream, path)
            elif sys.argv[2:] in (["--live"], ["--live-hid"], ["--live-disconnect"]):
                disconnect = sys.argv[2] == "--live-disconnect"
                verify_live(stream, path, disconnect)
                if sys.argv[2] != "--live":
                    verify_input(stream, path, live=True, disconnect=disconnect)
            elif sys.argv[2:] == ["--input"]:
                verify_account(stream, path, True)
                verify_input(stream, path)
            elif sys.argv[2:] in (["--login"], ["--desktop"]):
                verify_account(stream, path, sys.argv[2] == "--desktop")
            else:
                raise ValueError("unknown display check")
