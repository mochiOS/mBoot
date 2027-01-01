# mBoot

mBootは、mnuのABIを使ってmochiOSとmDriverを動かすx86_64向けType-1ハイパーバイザーです。UEFIから直接起動します。LinuxをホストOSとして起動する旧方式は、このリポジトリから削除しました。

Intel CPUではVMXとEPT、AMD CPUではSVMとNPTを使います。mBootが管理するのはCPU、RAM、IOMMU、PCIデバイス、割り込み、Domain間の共有ページです。ファイルシステム、ネットワーク、GUI、一般的なデバイスドライバは持ちません。

## ビルド

mBoot単体リポジトリの隣にmnuを置いた場合は、次のコマンドで`output/mochiOS.img`を作れます。

```sh
make image
```

mnuが別の場所にある場合は明示します。

```sh
make image MNU_DIR=/path/to/mnu CONFIG=config/x86_64-hardware.toml
```

`mochiOS.img`は、USBメモリへそのまま書き込めるraw GPTディスクイメージです。EFI System PartitionにはmBoot、Launch Manifest、設定で選んだDomainイメージが入ります。

mochiOSワークスペースではルートで`mmake image`を実行します。実機用は`out/images/hardware/mochiOS.img`です。AMD SVMとIntel VMXの選択は起動時に行います。

- [mBoot の構成と mDriver の開発](docs/development.md)
- [起動と Domain の検証](docs/verification.md)
