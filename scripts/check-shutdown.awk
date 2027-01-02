# 遮断開始からの累積時間。割り込み停止、DMA 解除、共有解除の順で確認する。
/PCI shutdown ticks/ {
    sub(/\r$/, "")
    if (++samples != 1 || $0 !~ /^\[mBoot\] PCI shutdown ticks\/ms=[1-9][0-9]* start=[1-9][0-9]* irq=[0-9]+ dma=[0-9]+ shared=[0-9]+$/) bad=1
    sub(/^irq=/, "", $6)
    sub(/^dma=/, "", $7)
    sub(/^shared=/, "", $8)
    if ($6 + 0 > $7 + 0 || $7 + 0 > $8 + 0) bad=1
}
END { if (bad || samples != 1) exit 1 }
