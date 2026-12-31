# mBoot の構成と mDriver の開発

## ディレクトリ

| 場所 | 内容 |
|---|---|
| `mboot/` | ハイパーバイザー本体です |
| `config/` | Domain、メモリ、Capability、PCI割り当てを記述します |
| `scripts/` | Launch Manifestと起動イメージを作り、QEMUで検査します |
| `firmware/` | QEMUテストで使うOVMFです。実機イメージには入りません |

`mboot-protocol`と`mbootd`はありません。どちらもLinuxホストからmochiOSのQEMUを操作するためのコードだったため、Type-1 mBootには不要です。

### Linux のコード変更を開発用の一時鍵で試す

Linux 上で Python 3、OpenSSL 3、GNU binutils、Perl（Digest::SHA）を使います。
CI では `make development-key-test` で鍵の更新、別鍵での拒否、後片付けを検査できます。
この試験は `make test` にも含まれ、KVM や署名用のシークレットは不要です。

```sh
make -C mdriver build
make development-image MOCHIOS_INITFS=../out/images/system/initfs.img
```

専用 NVMe VM 用の `output/development/mochiOS.img` を作ります。
毎回 Ed25519 の鍵を生成し、対象の Linux ELF の埋め草3ページ用に署名します。
秘密鍵はファイルに残しません。イメージには公開鍵と署名済み規則が入ります。
AMD-V での起動試験には `make isolated-nvme-code-batch-test` と
`make isolated-nvme-code-batch-reject-test` にも同じ `MOCHIOS_INITFS` を指定してください。

配布用の `make image` は一時鍵を生成しません。署名済みの変更を組み込む場合は
`MBOOT_CODE_RULE_KEY` に Ed25519 公開鍵（SPKI DER）、`MBOOT_CODE_RULE` に
署名済み規則を指定します。開発用ビルドはこれらの指定を拒否します。

## mDriver

通常の実機用構成と`qemu-system.toml`では、IPMを起動し、機器の割り当てを停止しています。専用VM経由の読み取り試験は `make protected-device-io-test` で実行できます。

mochiOS本体と同時に試験する場合は、ワークスペースで作成済みの初期ファイルを指定します。
AMD-VとKVMが利用できる環境ではホストCPUを使います。

```sh
make system-device-io-test MOCHIOS_INITFS="$PWD/../out/images/system/initfs.img"
```

対象は試験用virtioディスクの先頭512バイトです。実機のディスクは使用しません。

mDriverはmBootの外でビルドします。mBootは完成済みのkernelとinitramfsを受け取ります。

保護ストレージの開発用イメージでは、Linuxの起動時の命令変更とinitの実行ページ一覧に一時鍵で署名します。

```sh
make development-image DEVELOPMENT_CASE=protected-block \
  MDRIVER_KERNEL=/path/to/vmlinux \
  MDRIVER_INITRAMFS=/path/to/initramfs.cpio
```

規則の最後の1件が一致しない場合の停止は、標準のmDriverをビルドした後に
`scripts/test-device-io.sh protected-reject` で確認できます。
配布用には公開鍵と変更規則に加えて、署名済みのinitの一覧を `MBOOT_LINUX_EXEC` に指定します。

指定したファイルがない場合、mBootは代わりのLinuxを自動生成せず、その場でエラーにします。古いBuildrootの出力を黙って使うこともありません。

詳しい説明は、mochiOSリポジトリの[mBootについて](https://github.com/mochiOS/mochiOS/blob/master/docs/mboot/about.md)、[mDriver](https://github.com/mochiOS/mochiOS/blob/master/docs/mboot/mdriver.md)、[物理ストレージ](https://github.com/mochiOS/mochiOS/blob/master/docs/mboot/storage.md)、[OVMF](https://github.com/mochiOS/mochiOS/blob/master/docs/mboot/ovmf.md)にまとめています。

## 起動時の表示

mBootは画面とシリアルへ進行状況を出します。Intelでは`INTEL VMX`、AMDでは`AMD SVM`と表示します。mochiOS System Domainまで起動すると`MOCHIOS OK`、Hardware Domainの準備が終わると`Hardware OK`になります。

赤い画面に`ERROR`が出た場合は、番号と直前のシリアルログを確認してください。`VMCS`の後ろに出る4桁の値は、Intel VMCSへ書き込めなかったフィールド番号です。
