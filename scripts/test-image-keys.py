"""配布イメージと展開した initramfs に開発用の PEM 秘密鍵がないことを確認する。"""

import gzip
import re
import sys

HEADER = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")


def check(stream, name):
    # 読み込み境界にまたがるヘッダーも検出する。
    tail = b""
    while chunk := stream.read(1024 * 1024):
        data = tail + chunk
        if HEADER.search(data):
            raise SystemExit(f"private key in {name}")
        tail = data[-64:]


if __name__ == "__main__":
    image, archive = sys.argv[1:]
    with open(image, "rb") as raw:
        check(raw, image)
    with gzip.open(archive, "rb") as unpacked:
        check(unpacked, archive)
