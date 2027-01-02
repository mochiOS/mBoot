# 起動と Domain の検証

## 確認

ホスト上の単体テストは次のコマンドで実行します。

```sh
make test
```

## IOMMU と機器の割り当て

`make qemu-test` は Ubuntu の ovmf、openssl、sbsigntool、python3-virt-firmware を使います。試験用の EFI を一時鍵で署名し、試験専用の変数ストアに証明書を登録します。実機の鍵と起動設定には触れません。

| 構成 | 割り当て条件 | 確認した範囲 |
| --- | --- | --- |
| AMD-Vi 1基 | セグメント 0、IVHD と要求元の一致、予約と別名の検査 | KVM で初期遮断。仮想 USB 2台の入力、表示・入力の期限切れ時の割り込み停止と DMA 回収。実機は未検証 |
| AMD-Vi 複数 | 異なるレジスタ範囲が複数あれば拒否 | 合成 IVRS で拒否を確認。実機は未検証 |
| Intel VT-d | 入力1台。直接指定を優先し、残りを担当する DRHD は1基。予約対象や曖昧な担当範囲は拒否 | 合成 DMAR と割り込み表の単体試験。AMD SVM 上では CPU 不一致で拒否。Intel VMX 上の DMA と割り込みの回収は未検証 |
| PCI 複数セグメント | セグメント 0 以外の変換器があれば物理割り当てを拒否 | 合成 IVRS で複数基との理由の違いを確認。実機は未検証 |
| ARM64 SMMU | x86_64 の割り当て経路の対象外 | 対象機がなく未検証 |

AMD SVM 上での初期遮断は次の手順で確認します。PCI 一覧と DMA 遮断までを検査します。機器の使用後の回収は別途、期限切れ試験で確認します。

```sh
make qemu-test
HV_IOMMU_DEVICE=amd-iommu,intremap=on HV_EXPECT_IOMMU=AmdVi HV_IOMMU_PROBE_ONLY=1 scripts/test-qemu.sh
```

QEMUで起動まで確認する場合は、CPU仮想化を使える環境で実行します。

```sh
make image-test MNU_DIR=/path/to/mnu
make qemu-test MNU_DIR=/path/to/mnu
make device-io-test MNU_DIR=/path/to/mnu
```

`config/x86_64-hardware.toml`はAMD SVM / Intel VMX実機向け、`config/qemu.toml`は通常のDomain起動試験向けです。`config/qemu-device-io.toml`はPCI、DMA、IOMMU、MSI-Xの試験に使います。

### NVMe の実行許可と回収

AMD-V と KVM を利用できる環境で、System の initfs をビルドした後にルートから実行します。

```sh
make -C mboot isolated-nvme-pages-test MOCHIOS_INITFS="$PWD/out/images/system/initfs.img"
```

汎用 mDriver を既にビルドしている場合は、同じビルドの `MDRIVER_KERNEL` と `MDRIVER_INITRAMFS` を絶対パスで指定できます。比較の際は両ファイルと `linux.config` の SHA-256 を保存してください。

汎用版は `make -C mboot/mdriver build`、入力専用版は `make -C mboot/mdriver input` で作ります。
再利用時は両方とも入力のダイジェストと、`vmlinux`、`initramfs.cpio`、`linux.config` の
SHA-256 を照合します。ビルド中に入力が変わった場合は再実行してください。
この照合はローカルのキャッシュ用です。起動時の信頼性は署名で検証します。
起動イメージ試験ではディスク全体と展開した initramfs に PEM 秘密鍵のヘッダーがないことも検査します。DER 形式や独自形式の鍵はこの検査の対象外です。

同じ更新日時の initramfs とカーネルをそれぞれ差し替えたときの再構築と、署名必須への切り替えは次の手順で確認できます。汎用 mDriver のビルド後に実行してください。一時ディスクからカーネルと initramfs を読み戻し、指定した成果物と比較します。原本は変更しません。

```sh
make -C mboot driver-image-cache-test MOCHIOS_INITFS="$PWD/out/images/system/initfs.img" \
  MDRIVER_KERNEL="$PWD/mboot/mdriver/output/artifacts/vmlinux" \
  MDRIVER_INITRAMFS="$PWD/mboot/mdriver/output/artifacts/initramfs.cpio"
```

System の初期実行ページと Linux の命令変更規則を同じ試験鍵で署名します。EFI の署名には別の一時鍵を使用します。既存イメージを直接試験する場合は、同じディレクトリの `mochiOS.cer` を試験用の変数ストアに登録し、イメージは再署名しません。

- 1 台では通常読み取り、読み取り失敗、期限切れ、自主返却を検査します。自主返却では古い通知の拒否を確認するため、専用の IPM を組み込みます。
- 2 台では各 VM の実行一覧と変更規則の所有者を照合し、通常読み取り、返却、両順序の期限切れ、片側の障害を検査します。
- 最後に System の初期実行ページが一致しない場合、機器の有効化前に停止することを確認します。

有効化後の障害と期限切れでは、`PCI shutdown ticks/ms` が 1 回だけ出力され、割り込み停止、DMA 遮断、後続処理の順に時刻が並ぶことも確認します。irq と dma は遮断を開始した時点からの累積値です。各値を ticks/ms で割ると ms になります。NVMe の shared は表示や入力の共有解除を表しません。障害時はリセットを待ってからこの時刻を取得する場合があります。

分割検査の境界は、規則番号 32 の CPU 識別値だけを不一致にして確認します。汎用 mDriver の成果物がある状態で、ワークスペースのルートから実行します。

```sh
MOCHIOS_INITFS="$PWD/out/images/system/initfs.img" MBOOT_TEST_REJECT_MEMBER=32 \
  mboot/scripts/test-device-io.sh nvme-code-alt-linux-reject
```

EFI 内の規則を元の ELF と照合し、指定した1件だけが異なることを確認します。IPM の拒否後、元の全ページが維持され、NVMe 読み取りと割り込み配送がなく、DMA 遮断後に IPM が隔離を確認することが合格条件です。ページ数はカーネルによって変わります。

この試験で確認する回収の終点は隔離です。同じ機器の再割り当て、実機でのリセット、Linux の動的モジュールは対象外です。

### Linux の追加実行ファイル

汎用版の NVMe と表示 VM は、機器の準備完了を通知する前に
`/usr/libexec/mdriver-log --snapshot` を1回実行します。
ログは VM 内の `/run/mdriver.log` に最大256件保存します。入力専用版は収集しません。
通信先への転送、GPU の操作、永続ディスクへの保存はこの経路では行いません。

`mBoot-LinuxExec3` の署名には所有者、カーネル、アーカイブと2本分の実行一覧が含まれます。
オフセット20、22の各16ビット値は順に init とログ収集用のページ数です。
ページ数の合計は512以下です。それぞれ別のプロセスで同じ仮想アドレスを利用できます。
mBoot は DMA 対象外の保存領域を分割し、初回の公開後だけ次の申請を受け付けます。
IPM は各申請の最終ページまで検査します。

ワークスペースのルートから汎用版をビルドし、以下を実行します。

```sh
make -C mboot/mdriver build
export MOCHIOS_INITFS="$PWD/out/images/system/initfs.img"
mboot/scripts/test-device-io.sh nvme-code-alt-linux
MBOOT_TEST_REJECT_LOGGER=1 mboot/scripts/test-device-io.sh nvme-code-alt-linux
mboot/scripts/test-device-io.sh nvme-code-alt-linux-pair
```

拒否試験では、署名するログ収集プログラムの最終ページのハッシュだけを変更します。
実行一覧と起動ログを照合し、init の承認後、追加候補が実行不可のまま残り、
機器の準備完了を経ずに DMA が停止して隔離されたことを確認します。
ログ収集プログラムを含まない旧版ではこの拒否試験は実行できません。

### USB から起動してキーボードとマウスを確認する

署名設定済みの mochiOS ワークスペースでは、ルートで `mmake image` を実行します。xHCI が有効なら専用の USB 入力 VM を標準で組み込みます。古い設定に USB 入力の項目がなくても同じです。PS/2 専用にする場合だけ `DEVELOPMENT_ISOLATED_USB_INPUT=n` を指定します。署名鍵や UEFI の信頼設定は自動変更しません。検証を含めた手順は次の通りです。

```sh
mmake mboot-host-test
mmake image
mmake mboot-usb-hid-test-kvm
```

対象は `out/images/hardware/mochiOS.img` です。KVM 試験では USB ストレージから起動し、PS/2 を無効にして USB マウスとキーボードでデスクトップを操作します。ホストのディスクは接続しません。AMD の試験では Intel の動作を確認できません。Intel 機ではログに `IntelVmx`、`VT-d interrupt remapping ready`、入力用 Driver 6 の準備完了と IPM の利用許可更新が出ることを確認します。

`config/x86_64-hardware-input.toml` が指定するルートバス上の単独の xHCI と、管理側に分離できる MSI-X 表が必要です。起動時に署名済みの配置と照合し、該当機器が複数ある場合やストレージとの分離を確認できない場合は拒否します。入力用 VM に内蔵ストレージコントローラーを割り当てません。

Intel では VMX・EPT・FSGSBASE・RDTSCP に加え、4 段変換、コヒーレントな表参照、キューによる無効化、xAPIC 形式の割り込み再マッピングを使います。セグメント 0 の直接接続機器を担当するユニットと、残りを担当する 1 台のユニットを区別します。全ユニットで DMA と割り込みを遮断してから、署名と実機構成が一致した xHCI の担当ユニットだけに許可を設定します。利用許可の更新時も他のユニットの遮断を確認します。

他の機器が使う予約 DMA 領域（RMRR）は割り当てから除外し、起動メディアでは恒等マッピングを作りません。xHCI 自身の予約、保護ページとの重複、担当範囲の競合、未対応のブリッジ経路は拒否します。AMD と Intel の実行ページ許可は個別に署名し、別の CPU 用の許可で代用しません。

### 入力コントローラーを 2 台に分ける

AMD-V と KVM が使える環境で、上記の `mmake image` の後、ワークスペースのルートから実行します。

```sh
make -C mboot input-pair-test
```

`config/qemu-input-pair.toml` は試験専用の構成です。マウスは 00:06.0（Driver 5）、キーボードと起動媒体は 00:07.0（Driver 6）に接続します。通常の入力用 VM と同じ Linux を使い、実行一覧と変更規則は所有者別に署名します。各 VM は自分のページだけに書き込み、System は 2 枚とも読み取り専用で参照します。本人確認には使用しません。

既定は仮想 CPU 2 個、メモリ 4096 MiB です。`HV_CPUS=1` ではサービス起動中または Dock の表示待ちでタイムアウトすることがあります。両方の入力ページの取得、IPM の期限更新、キーボードとマウスによるデスクトップ操作を確認します。ログは `out/reports/mboot/input-pair.*` に残し、試験ディスクは終了時に削除します。現在は機器の隔離時に両方の共有を停止します。片方だけを停止してもう一方を継続する試験は含みません。

### USB の引き渡しと切断

入力 VM 2 台の試験でも、起動媒体を別の xHCI に接続できます。次の 2 回は入力用の割り込み設定を同じにし、接続先だけを変えます。

```sh
make -C mboot input-msi-test
HV_USB_SEPARATE_MEDIA=1 make -C mboot input-msi-test
```

共有時の起動媒体は 00:07.0、専用時は 00:03.0 の最初のポートです。UEFI のポート番号は 0 から始まります。専用時の `input=0030` は署名済みの先頭の入力機器です。どちらも Driver 5 と 6 の有効化を確認します。

mBoot は System と Data の BlockIO を両方とも排他的に開き、取得時の媒体 ID で読み取ります。両方を再確認してから解放します。占有できない場合や読み取り中に媒体が変わった場合は起動を中止します。試験では読み取り量、両方の解放、UEFI の終了、検証、引き渡し、DMA 停止確認の記録がこの順に揃う前に入力を有効化すると失敗します。実機で他の利用者が占有を継続した場合の拒否は別途確認が必要です。

Secure Boot を有効にした構成で、動作中の仮想 USB 媒体を取り外す試験も実行できます。

```sh
make -C mboot input-media-loss-test
```

Data の読み取り後、System の読み取りが終わる前に QEMU で起動媒体を取り外します。mBoot が読み取り失敗を報告し、引き渡しと入力 VM の起動に進まなかったことを確認します。UEFI が返す `TIMEOUT` は読み取りエラーです。試験側が応答を待ち切れなかった場合は失敗です。続いて同じ署名済みイメージを再起動し、通常の入力操作と割り込み配送を確認します。取り外し時の記録は同じ試験ディレクトリの `media-loss/` に分けて保存します。

通常の試験では起動媒体と入力機器が同じ xHCI を使います。次の試験では別々の xHCI に接続し、マウスボタンと Alt を押したまま機器を交換します。上記のイメージを作成後、ワークスペースのルートから実行します。

```sh
report=$(mktemp -d "$PWD/out/reports/mboot/dedicated.XXXXXX")
HV_USB_SEPARATE_MEDIA=1 HV_USB_DISCONNECT=1 HV_USB_BOOT=1 HV_USB_HID=1 \
HV_TIMEOUT_SECONDS=120 HV_ACCEL=kvm HV_MEMORY_MIB=4096 \
HV_CONFIG="$PWD/mboot/config/x86_64-hardware-input.toml" \
HV_DISK_IMAGE="$PWD/out/images/hardware/mochiOS.img" \
HV_SERIAL_LOG="$report/serial.log" bash mboot/scripts/test-image.sh
```

`USB handoff` の `shared` または `dedicated`、System と Data の検証、入力 VM の有効化の順序を確認します。切断試験では解放イベントを送る前の画面と再接続後の操作を照合します。一般操作の確認に限り、本人確認には使いません。

### 機器の準備完了と共有の確認

直接割り当てでは、予約、取得、有効化を経た機器の所有 VM だけが `Ready` を一度通知できます。再起動した VM や機器返却後の通知は受け付けません。通知は Linux の自己申告です。DMA 範囲の拡大や入力の本人確認には使いません。

| 機器 | Linux 側で通知前に確認すること | 通知後に確認すること |
| --- | --- | --- |
| 表示 | 32 ビットの画面が稼働し、fbdev の描画操作が使える | Driver が System の画素を読み、初回の画面更新を完了する |
| USB 入力 | コントローラーにドライバーと割り込みが割り当てられ、キーとポインターの処理を登録できる | Driver が自分の入力ページを照会し、System が読み取り専用で扱う |
| 隔離 NVMe 試験 | 専用試験ディスクの署名文字列と指定された読み取りを確認する | 通知時に機器を返却し、DMA を止める。System の Data 用ストレージとは別経路 |

IPM は初回入場前に両端と共有の向きを許可します。mBoot は System に画面の書き込みと初期値がゼロの入力ページの読み取りを許可し、Driver 側には空の変換表だけを用意します。System は入力 VM の準備中に読み取り位置を取得できます。

mBoot は所有者の最初の `Ready` を受理するときに、System、Driver、IPM の起動世代と Driver 側の全ページが未割り当てであることを確認します。表示 VM には読み取り、入力 VM には読み書きだけを許し、実行を禁止します。割り当てを照合してから次の入場までに変換キャッシュを無効にします。期限更新では準備中の空の変換表と公開済みの対応を区別して検査します。準備中に停止した場合も Driver 側の空きと System 側の解除を確認します。

次節の環境変数を設定して `make -C mboot system-input-test system-window-replay-test system-data-test` を実行します。入力と表示の起動、前の起動で得た再認可の拒否、Data の再起動後の読み取りを確認します。

デスクトップまで確認する場合は `make -C mboot system-input-desktop-test` を使います。デスクトップ試験の既定は仮想 CPU 2 個です。`HV_CPUS=1` では上部バーを表示しても Dock のアイコンが制限時間内に揃わない場合があります。`EA_EVIDENCE_DIR` を指定すると、画面判定の失敗時に試行別のディレクトリに最後のフレームを `failed-display.ppm` として保存します。

### 専用 RAM と機器の停止

System ディスク、サービスと mDriver のビルド後、ワークスペースのルートから実行します。試験はディスクのコピーを使い、失敗時も別の記録先に結果を残します。

```sh
export MBOOT_SYSTEM_DISK="$PWD/out/images/system/disk.img"
export MBOOT_SYSTEM_LBA=$(sgdisk -i 2 "$MBOOT_SYSTEM_DISK" | LC_ALL=C awk '/^First sector:/ {print $3}')
export MBOOT_SYSTEM_SECTORS=$(($(stat -c%s out/build/os/image/rootfs.img) / 512))
export MBOOT_SERVICE_DIR="$PWD/out/build/os/image/rootfs/system/services"
export MOCHIOS_INITFS="$PWD/out/images/system/initfs.img"
export MDRIVER_KERNEL="$PWD/mboot/mdriver/output/artifacts/vmlinux"
export MDRIVER_INITRAMFS="$PWD/mboot/mdriver/output/artifacts/initramfs.cpio"
export EA_EVIDENCE_DIR="$PWD/out/reports/mboot" HV_ACCEL=kvm

make -C mboot system-peer-failure-test system-window-timeout-test
HV_INPUT_MEMORY_MIB=480 make -C mboot system-window-timeout-test
```

最後の試験は表示 VM 512 MiB と入力 VM 480 MiB を同時に起動します。必要量はカーネルと初期ファイルシステムによって変わります。容量は 2 MiB 単位で設定し、起動時に署名した値と照合します。実行コード、変更案、機器窓と共有窓は DMA から除外します。

`PCI shutdown` の `irq`、`dma`、`shared` は停止処理の開始から各段階までの累積カウンター値です。各値を同じ行の `ticks/ms` で割るとミリ秒になります。合算はしません。最終判定では IPM の隔離確認と、障害試験で Data が変更されていないことも確認します。仮想機器での測定値を実機の停止保証には使えません。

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

### 複数の PCI BAR を割り当てる

表示・入力用の機器設定で、単一の `bar`、`mmio_offset`、`mmio_bytes` の代わりに以下の形式を使用します。値は書式例です。

```toml
bar_windows = "0:32:uc:registers:0:4096,2:64:uc:buffer:4096:8192"
```

各項目は BAR 番号、幅、キャッシュ属性、用途、開始位置、長さの順です。位置と長さはバイト単位で 4096 の倍数、合計は 256 KiB 以下です。番号は昇順で、64 ビット BAR の上位側は指定できません。現状は UC のみで、先読み不可は registers、先読み可は buffer に限定します。入力では先頭に BAR 0 が必要です。

mBoot は署名された各範囲を PCI の実測値と照合し、MSI-X テーブルと保留ビットのページを除外します。IPM は領域一覧の SHA-256 と合計量を初回と更新時に照合します。従来の単一 BAR 形式は変更ありません。

`make test` の混在試験では、4 GiB 以上にある BAR の一部と 32 ビット BAR を連続したゲスト領域に配置し、割り当ての削除後に両方が参照できなくなることを確認します。実機での割り込み配送と失効後のアクセス停止は別途確認が必要です。

### MSI と MSI-X

`make isolated-nvme-pages-test` は、稼働した各 NVMe の管理キューと I/O キューの
割り込みを別々に数えます。AMD-Vi の要求と変換結果を発生順に照合し、
0018 は Driver 5、0028 は Driver 6 に限定します。各機器の管理用は先頭のベクター、I/O 用はその次です。
送信元のない結果、結果のない要求、キュー単位の記録欠落、1 件でも誤った配送は失敗です。
この記録で確認できるのは QEMU の割り込み変換までです。実機での割り込み回収と再割り当ては別途検証します。


既存の設定と `interrupt_mode = "msix"` は MSI-X 専用です。MSI-X を持たず MSI に対応する機器だけ、`interrupt_mode = "msi"` と `interrupts = 1` を組み合わせて署名します。自動切り替えは行いません。現在の ABI は MSI-X を最大 2 本まで扱います。

ホスト試験では署名、本数、32/64 ビットのメッセージアドレス、配送先、
マスク中に停止した機器の未配信通知の取消と、同じスロットを使う新しい所有者への配送を検査します。

`make -C mboot input-msi-test` は QEMU の入力 2 台のうち、ポインター側だけを
MSI 専用にします。署名する BAR 0 は MSI-X テーブルを持たない 16 KiB です。
キーボードと起動媒体の側は MSI-X 2 本、12 KiB のままです。
`make -C mboot input-pair-test` は両方に MSI-X を使用します。

両試験とも、デスクトップ操作に加えて AMD-Vi の割り込み記録を確認します。
`0030` は Driver 5、`0038` は Driver 6 に限定します。
入力と NVMe の両試験で、mBoot の `PCI IRQ` 記録から各機器の先頭ベクターを取得します。
2 台では取得順に応じて `0x50` と `0x52` を使い、重複、欠落、所有者や割り込み方式の違いは拒否します。
両機器から最低 1 回の配送を要求し、許可された本数を超える要求や宛先違いを拒否します。
2 本の予約だけでは両キューの使用は確認できません。実機での再割り当ても別途検証が必要です。

### Linux に公開する PCI 設定

入力 VM の xHCI ドライバーは Linux 6.12.98 の `drivers/usb/host/xhci-pci.c` をそのまま使います。
`pci_alloc_irq_vectors` と `pci_irq_vector` に対し、共通の PCI 層が署名済みの割り込みだけを返します。
`input-msi-test` と `input-pair-test` では、同じ署名済みイメージで先に割り込み方式が異なる機器の拒否を確認し、次に正しい構成で入力と配送先を検査します。

この試験で確認するのは QEMU の xHCI です。USB コアの接続制限、NVMe の初期化診断、virtio の PCI 領域処理には引き続き変更があります。実機での動作や他の機器の対応は個別に確認してください。

保護起動では BAR の測定前に PCI の能力一覧を検査します。電源管理能力がある場合は PMCSR の下位 2 ビットが 0（D0）のときだけ先へ進みます。状態の読み出し失敗、能力の重複や重なり、D1～D3 は拒否します。電源管理能力がない機器は D0 固定として扱います。起動時の拒否はシリアルログの `probe rejected` を確認してください。DMA の開始前と利用期限の更新時にも D0 を検査します。

割り当て時に必要な能力や範囲を満たさない場合は、`PCI 0030 window rejected` のように PCI 要求元と理由を記録して停止します。ホストの BAR アドレスは記録しません。

| 理由 | 確認する項目 |
| --- | --- |
| MissingPcie、MissingFunctionReset | 物理機器の PCIe 能力と機能単位のリセット対応 |
| MissingMsi、MissingMsix | 署名が指定した割り込み方式の有無 |
| MsixOnMsiOnlyContract | MSI 専用の署名に対して機器に MSI-X 能力がある |
| MsiEnabled、InvalidCapability | 停止前提の MSI が有効、または能力の読み取り失敗や種別の不一致 |
| InterruptCountMismatch | 使える割り込み本数と署名の不一致 |
| DmaSizeMismatch | VM のメモリ量と署名の不一致 |
| InputRegisterRange、BarLayout、SignedRegionMismatch | xHCI の公開範囲、割り込み管理領域との重なり、複数 BAR の署名との照合 |
| RequesterMismatch、AlreadyAssigned | 要求元の不一致、または割り当て済み |

`make input-pair-test` と `make input-msi-test` は、同じ署名済みイメージでポインター側の割り込み方式が異なる機器を先に試します。前者は MissingMsix、後者は MsixOnMsiOnlyContract を記録し、Linux の起動前に停止することを確認します。拒否の記録は `irq-mismatch/` に保存し、続いて契約に合う機器で入力操作と割り込みの配送を確認します。

DMA 開始前と利用許可の更新時に、現在の PCI 能力一覧を先頭から読み直します。
電源管理、MSI、MSI-X、PCIe の位置、MSI の対応本数・アドレス幅・マスク機能、
公開する設定領域が変わった場合や、一覧を最後まで読めない場合は拒否します。
以前の位置に D0 が残っていても、現在の一覧から電源管理能力が消えていれば拒否します。

この検査は機器の個体識別や取り外しの即時通知を保証しません。
検査の間に同じ識別情報と資源構成の機器へ交換された場合を区別できません。
サスペンドからの再開と再接続後の再割り当ては未検証です。
実機試験では取り外し、同じ位置での機器交換、電源復帰を分け、
旧所有者への割り込み、DMA、共有ページへのアクセスが止まることを確認してください。


| Linux からの参照 | 保護起動の表示・入力 VM |
| --- | --- |
| BAR | 許可された範囲をゲストアドレスで表示。非公開の BAR は 0 |
| サイズ照会 | Linux の切り上げに合わせて配置を整列。余りのページは未マップ |
| 電源状態 | D0 のみ。設定書き込みはゲスト内に限定 |
| 拡張 ROM | アドレスは 0。読み出し用のマッピングなし |
| MSI と MSI-X | 設定は mBoot が保持。Linux は割り当て済みの IRQ を使用 |
| DMA | 専用 RAM 内の許可ページのみ。物理アドレスの上位ビットは機器に渡さない |
| リセット | Linux からの物理リセット要求は未対応。返却時の処理は mBoot が管理 |

`make system-window-timeout-test` で表示・入力の同時起動と期限切れを確認できます。Linux の通常の PCI 列挙は隔離 VM では使わず、mDriver の PCI ホストブリッジがゲスト用設定を Linux の PCI コアに渡します。実機の ROM や電源変更を必要とするドライバーの動作は保証していません。
