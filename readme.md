# mBoot

mBootは、mnuのABIを使ってmochiOSとmDriverを動かすx86_64向けType-1ハイパーバイザーです。UEFIから直接起動します。LinuxをホストOSとして起動する旧方式は、このリポジトリから削除しました。

Intel CPUではVMXとEPT、AMD CPUではSVMとNPTを使います。mBootが管理するのはCPU、RAM、IOMMU、PCIデバイス、割り込み、Domain間の共有ページです。ファイルシステム、ネットワーク、GUI、一般的なデバイスドライバは持ちません。

## ディレクトリ

| 場所 | 内容 |
|---|---|
| `mboot/` | ハイパーバイザー本体です |
| `config/` | Domain、メモリ、Capability、PCI割り当てを記述します |
| `scripts/` | Launch Manifestと起動イメージを作り、QEMUで検査します |
| `firmware/` | QEMUテストで使うOVMFです。実機イメージには入りません |

`mboot-protocol`と`mbootd`はありません。どちらもLinuxホストからmochiOSのQEMUを操作するためのコードだったため、Type-1 mBootには不要です。

## ビルド

mBoot単体リポジトリの隣にmnuを置いた場合は、次のコマンドで`output/mochiOS.img`を作れます。

```sh
make image
```

mnuが別の場所にある場合は明示します。

```sh
make image MNU_DIR=/path/to/mnu CONFIG=config/intel-hardware.toml
```

`mochiOS.img`は、USBメモリへそのまま書き込めるraw GPTディスクイメージです。EFI System PartitionにはmBoot、Launch Manifest、設定で選んだDomainイメージが入ります。

mochiOSワークスペースからは、ルートで`make mboot`を実行します。通常の出力先は`out/mochiOS.img`です。

## mDriver

通常の実機用構成と`qemu-system.toml`では、IPMを起動し、機器の割り当てを停止しています。専用VM経由の読み取り試験は `make protected-device-io-test` で実行できます。

mochiOS本体と同時に試験する場合は、ワークスペースで作成済みの初期ファイルを指定します。
AMD-VとKVMが利用できる環境ではホストCPUを使います。

```sh
make system-device-io-test MOCHIOS_INITFS="$PWD/../out/images/system/initfs.img"
```

対象は試験用virtioディスクの先頭512バイトです。実機のディスクは使用しません。

mDriverはmBootの外でビルドします。mBootは完成済みのkernelとinitramfsを受け取ります。

mDriverを含む設定でイメージを作る場合は、2つの成果物を渡します。

```sh
make image \
  CONFIG=config/qemu-protected-block.toml \
  MDRIVER_KERNEL=/path/to/vmlinux \
  MDRIVER_INITRAMFS=/path/to/initramfs.cpio
```

指定したファイルがない場合、mBootは代わりのLinuxを自動生成せず、その場でエラーにします。古いBuildrootの出力を黙って使うこともありません。

詳しい説明は、mochiOSリポジトリの[mBootについて](https://github.com/mochiOS/mochiOS/blob/master/docs/mboot/about.md)、[mDriver](https://github.com/mochiOS/mochiOS/blob/master/docs/mboot/mdriver.md)、[物理ストレージ](https://github.com/mochiOS/mochiOS/blob/master/docs/mboot/storage.md)、[OVMF](https://github.com/mochiOS/mochiOS/blob/master/docs/mboot/ovmf.md)にまとめています。

## 確認

ホスト上の単体テストは次のコマンドで実行します。

```sh
make test
```

QEMUで起動まで確認する場合は、CPU仮想化を使える環境で実行します。

```sh
make image-test MNU_DIR=/path/to/mnu
make qemu-test MNU_DIR=/path/to/mnu
make device-io-test MNU_DIR=/path/to/mnu
```

`config/intel-hardware.toml`はIntel実機向け、`config/qemu.toml`は通常のDomain起動試験向けです。`config/qemu-device-io.toml`はPCI、DMA、IOMMU、MSI-Xの試験に使います。

### IPMの起動モジュール

保護構成のIPMに `initramfs = "eam"` と `initramfs_path = '\EFI\MBOOT\IPM.EAM'` を指定し、
`make image` に `IPM_MODULES=/path/to/IPM.EAM` を渡します。`IPM.EAM` は `eac catalog` の
出力に、署名済みEAMをカタログ順で連結したものです。起動設定がファイル全体のハッシュを固定します。

`scripts/test-ea-status.sh modules` と `modules-reject` は一時鍵で署名した起動条件を検査します。
mBootが全署名を検証し、IPMが外部権限を持たない定数の不変条件を評価します。
未対応の命令や権限要求があれば、一般のDomainを起動しません。

### Effect ArchitectureのSTATUS・PUBLISH・ページマッピング試験

`scripts/test-ea-status.sh` は、CのIPMと2つの呼出し側を別々のDomainとして起動します。
mochiOSワークスペースの `mboot/` で実行します。単体リポジトリでは `IPM_DIR`、`MNU_ABI_DIR`、
`BOOTUI_DIR`、`MBOOT_UI_LOGO` で入力先を指定できます。

`ea-status-probe` を付けた診断ビルドでは、mBootがVM exitで要求をコピーし、送信元の
Domainと世代を付けます。返信は起動マニフェストで結び付けた相手の専用ページへコピーします。
試験構成は各Domainに1 vCPUを使い、PCIデバイスの割当とDomainの再起動を禁止します。
呼出し側は検査専用のELFです。IPMの記録は試験開始時に固定します。

`scripts/test-ea-status.sh reply-loss` はIPM本体を起動し、mBootが公開、登録、実行の
処理を終えた直後に各応答を破棄します。IPMが同じ要求を再発行せず、状態照会だけで
共有を完了することを確認します。応答の破棄と記録は `ea-reply-loss-test` 専用です。

`scripts/test-ea-status.sh publish-close` は公開直後にゲートを閉じ、応答を破棄します。
IPMが状態照会後に登録・発行せず、再送しても私有ページが保たれることを確認します。

VM試験も本体の制御処理を使います。`eap1-status` では返信先の世代と再送拒否を確認します。
`mapping` と `ea01-submit` では候補と強制射影を一緒に公開し、応答を失った後に
`STATE_STATUS` で両方の参照とダイジェストを照合します。操作と停止の確認には `STATUS` を使います。

IPMは `::ea::core::memory_map` の対象、共有範囲、委譲元を含む権限と利用回数を確認します。
mBootは起動時の登録内容と照合し、IPMの予約領域内で指定した連続ページをSystem Domainに読み取り専用・実行不可で一度だけ共有します。
`scripts/test-ea-status.sh revoke` では予約後、共有前に親の権限を失効させ、
子の許可が未使用のまま取り消されることを確認します。
ゲートが閉じるとmBootは元の物理ページを復元し、次の実行前に変換キャッシュを無効化します。
IPMが停止した場合も閉鎖を適用します。試験ではSystem Domainが同じアドレスから共有ページを
読み取り、閉鎖後は自分のページを読めることを確認します。
この構成は3ページの診断領域と各Domain 1 vCPUを対象とします。信頼時計が必要な期限付き要求は拒否します。

`scripts/test-ea-status.sh range` は後ろの2ページだけを共有し、先頭のページが非公開のまま保たれることと、
停止後に共有範囲が空になることを確認します。

`scripts/test-ea-status.sh write` と `scripts/test-ea-status.sh execute` はSystem Domainが同じ
共有ページに書き込む場合と、そこから命令を実行する場合を、別々の起動で確認します。それぞれ
対象アドレスとアクセス種別が一致するネストページ違反、IPM側の元データの保持、もう一つの
Application Domainの正常終了を合格条件とします。

### ARM64の参照環境

ARMのCPU・Stage-2・Domain実装はライブラリとして利用できます。製品のUEFI起動プログラムは現在もx86_64向けです。ARMの結合診断には`scripts/check-stage2.py`を使い、実際にビルドしたSystem ELF、最小initfs、mDriverのLinux Imageとinitramfsを明示します。

```sh
python3 scripts/check-stage2.py --production-library --cpu cortex-a53 \
  --system-elf /path/to/mochios-system --boot-module /path/to/initfs.img \
  --hardware-image /path/to/Image --hardware-initrd /path/to/initramfs.cpio.gz \
  --hardware-boot-disk --firmware-ramfb --qemu-firmware-dir /usr/share/seabios \
  --timeout 1800 --out /path/to/diagnostics
```

この構成は単一Cortex-A53のQEMU `virt-8.2`を使用します。`--hardware-boot-disk`は、実データ入りのディスクをinitramfsへ収録した明示的な診断構成専用です。製品インストール媒体や永続ストレージの代わりではありません。RAMFBとRTCは参照frontendがEL2に保持し、デバイス制御レジスタをゲストへ公開しません。物理GPU、入力、DMA隔離、対象タブレットでの動作は別途確認が必要です。

ビルドとシリアルログは出力先に保持します。RAMFB使用時は`monitor-path.txt`にQMPソケットの場所を記録します。長時間のGUI確認は`--timeout`で明示し、Ctrl-Cで中断できます。中断やタイムアウト、Domain単体のReadyをOS起動成功とは判定しません。

## 起動時の表示

mBootは画面とシリアルへ進行状況を出します。Intelでは`INTEL VMX`、AMDでは`AMD SVM`と表示します。mochiOS System Domainまで起動すると`MOCHIOS OK`、Hardware Domainの準備が終わると`Hardware OK`になります。

赤い画面に`ERROR`が出た場合は、番号と直前のシリアルログを確認してください。`VMCS`の後ろに出る4桁の値は、Intel VMCSへ書き込めなかったフィールド番号です。
