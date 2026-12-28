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

`config/qemu-system-query.toml` は、起動設定の `mnu_queries` に列挙した照会をmnuに許可します。
完全修飾名をカンマで区切ります。既定は許可なしです。設定例では `::ipm::Queries::count` のみを許可します。
指定した照会が署名済みモジュールになければ起動を中止します。

`config/qemu-system-effect.toml` の `mnu_effects` は、変更を許可する操作名と論理オブジェクトのIDを
`::ipm::Ops::set@32` の形式で指定します。複数の対象は32～95のIDを昇順で列挙します（例 `::ipm::Ops::duo@32+95`）。
生成には空きIDを小さい順に使います。1件でも拒否されると、同じ要求の変更はすべて破棄します。
関係を変更する操作には両端のIDが必要です。省略時は変更を許可しません。照会と変更は別々に停止できます。
`scripts/test-ea-status.sh modules-effect` で権限・対象・再送・停止を検証できます。

保護構成のメモリ割り当ては既定で1回です。起動設定の先頭に `mapping_limit = 2` または
`mapping_limit = 3` を指定すると、システムとIPMのポート11から3ページの窓内で重ならない範囲を
追加できます。解除後も消費した枠は戻りません。
`scripts/test-ea-status.sh multi-two` と `multi` はそれぞれ2件と3件の発行・一括遮断を、
`multi-loss` は3件の応答喪失時に発行を繰り返さないことを検証します。

`make system-transfer-test MOCHIOS_INITFS=/path/to/initfs.img` は一時鍵で起動設定と規則に署名し、
SystemからIPMへの移転を1回だけ確認します。`config/qemu-system-transfer.toml` 専用の構成です。
mBootが旧アクセスを止めて3ページ全体を消去し、IPMが確認した後にSystemがカーネル初期化へ進みます。

固定メモリの保護試験では、起動設定に recovery = "mapping-result-unavailable@2" を指定すると、
対象2の停止を確認した後に専用の非特権VMが再開を申請します。
発行済みの場合は、旧操作の引き渡し記録と実メモリの解除証拠の両方が必要です。
scripts/test-ea-status.sh recovery は1回分の権限を消費した後の拒否を検証します。
recovery-next は試験用に通常権限を2回分に設定し、新規要求での割り当てと失効を検証します。
modules-recovery と modules-recovery-budget は署名済みの規則による再開と拒否を検証します。
modules-recovery-issued は停止後の照会で旧発行を確認し、次世代での新規要求だけを許可します。
modules-recovery-unknown は照会応答を失い続けた場合に、旧要求の再発行と確認応答による破棄を拒否します。
複数件の設定では、全件の停止を確認し、残り枠がある場合に限り最後の要求と同じ範囲を
新しい要求で1回だけ申請できます。旧表への追加はできません。
`recovery-batch` は2件目の登録失敗、`recovery-batch-issued` は実行結果の照会応答の喪失、
`recovery-batch-budget` は2件で枠を使い切った場合の拒否を検証します。
`recovery-batch-unknown` は停止後も結果が不明な場合に記録を保持し、再発行しないことを検証します。
署名済み規則の試験は上限3件で行います。`modules-multi-reserve` は1回分を残す規則で
通常の3件目だけを拒否します。`modules-recovery-batch` と `modules-recovery-batch-reserve` は
同じ障害に対して、規則に応じて再申請の許可と拒否が分かれることを検証します。
障害がないまま申請元が終了した場合、IPMは復旧VMに購読の終了を伝え、切断を待ちます。
再開による権限の追加はありません。デスクトップと機器は対象外です。

```sh
make image-test CONFIG=config/qemu-system-query.toml IPM_MODULES=/path/to/IPM.EAM MOCHIOS_INITFS=/path/to/initfs.img
```

`scripts/test-ea-status.sh modules` と `modules-reject` は一時鍵で署名した起動条件を検査します。
mBootが署名を検証し、IPMが通信開始前に不変条件を評価します。
`modules-query` は署名済みの認可関数、操作制約、照会関数を実行し、型違い、再送、返却回数と累積バイト数の上限を検査します。
`modules-query-restricted` は一覧外の照会とメモリ用権限を拒否し、`modules-query-missing` は存在しない照会を指定して起動の中止を確認します。
`modules-state` は署名済み規則から実行主体と権限を照合します。
`modules-state-range` は範囲外の参照で起動が止まることを確認します。
`modules-budget-resource` は署名済みの資源制約で親権限の変更前と候補を比較し、最後の1回の消費を拒否します。
`modules-budget` は起動後に権限を使い切るメモリ共有要求を拒否し、再送・状態照会・停止を検査します。
`modules-budget-fault` は同じ申請で範囲外参照を起こし、規則が許可を返そうとしても評価エラーで発行を止めることを検査します。
`modules-budget-limit` は同じ申請で命令数の上限に達したとき、再送と状態照会でも上限到達の結果が保たれることを検査します。
未対応の命令や権限要求があれば、一般のDomainを起動しません。

### Effect ArchitectureのSTATUS・PUBLISH・ページマッピング試験

`scripts/test-ea-status.sh` は、CのIPMと2つの呼出し側を別々のDomainとして起動します。
mochiOSワークスペースの `mboot/` で実行します。単体リポジトリでは `IPM_DIR`、`MNU_ABI_DIR`、
`BOOTUI_DIR`、`MBOOT_UI_LOGO` で入力先を指定できます。

`ea-status-probe` を付けた診断ビルドでは、mBootがVM exitで要求をコピーし、送信元の
Domainと世代を付けます。返信は起動マニフェストで結び付けた相手の専用ページへコピーします。
試験構成は各Domainに1 vCPUを使い、PCIデバイスの割当とDomainの再起動を禁止します。
呼出し側は検査専用のELFです。IPMの記録は試験開始時に固定します。

`scripts/test-ea-status.sh query` は試験用の保護データを認可直後に非公開版へ更新します。
元の版を一度だけ返し、再送・状態照会・別ドメインからの要求で値を開示しないことを確認します。
分割送出では3件のうち2件を返した後に停止し、再送と状態照会でも残りを返さないことを検査します。

`scripts/test-ea-status.sh reply-loss` はIPM本体を起動し、mBootが公開、登録、実行の
処理を終えた直後に各応答を破棄します。IPMが同じ要求を再発行せず、状態照会だけで
共有を完了することを確認します。応答の破棄と記録は `ea-reply-loss-test` 専用です。

`scripts/test-ea-status.sh publish-close` は公開直後にゲートを閉じ、応答を破棄します。
IPM が実行前に停止を確認したときは、受理済みの操作を失敗として記録します。

`scripts/test-ea-status.sh execute-loss` は実行後の応答と引き渡し済みの照会結果を破棄します。
再送で二重発行せず、停止後も結果不明の記録を ACK で消せないことを確認します。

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
