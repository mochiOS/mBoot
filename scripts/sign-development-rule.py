"""開発用の署名を一回だけ作る。秘密鍵はプロセスのメモリとパイプだけに置く。"""
from pathlib import Path
import subprocess
import sys


def openssl(*args, data=None):
    return subprocess.run(
        ["openssl", *args], input=data, stdout=subprocess.PIPE, check=True,
    ).stdout


def sign(directory):
    body = directory / "body"
    public = directory / "rule.der"
    key = openssl("genpkey", "-algorithm", "ED25519")
    public.write_bytes(openssl("pkey", "-pubout", "-outform", "DER", data=key))
    signature = openssl(
        "pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin", "-in", body, data=key,
    )
    del key

    # ビルド開始前に今回の公開鍵で署名を確認する。
    openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
            "-inkey", public, "-in", body, "-sigfile", "/dev/stdin", data=signature)
    (directory / "rule").write_bytes(body.read_bytes() + signature)


if __name__ == "__main__":
    sign(Path(sys.argv[1]))
