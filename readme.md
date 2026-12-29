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
make image MNU_DIR=/path/to/mnu CONFIG=config/intel-hardware.toml
```

`mochiOS.img`は、USBメモリへそのまま書き込めるraw GPTディスクイメージです。EFI System PartitionにはmBoot、Launch Manifest、設定で選んだDomainイメージが入ります。

mochiOSワークスペースからは、ルートで`make mboot`を実行します。通常の出力先は`out/mochiOS.img`です。

- [mBoot の構成と mDriver の開発](docs/development.md)
- [起動と Domain の検証](docs/verification.md)
