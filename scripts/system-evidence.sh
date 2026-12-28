#!/usr/bin/env bash
# test-system-data.sh が起動ごとに確保したディレクトリに、実際の起動条件だけを残す。

system_hash() {
    local digest
    digest=$(sha256sum < "$2")
    printf '%s  %s\n' "${digest%% *}" "$1"
}

record_system_boot() {
    local dir=$1 image=$WORK/mochiOS.img first esp name item
    local files=(BOOT/BOOTX64.EFI MBOOT/LAUNCH.MF MBOOT/IPM.ELF MBOOT/MOCHIOS.ELF MBOOT/BLOCK.ELF MBOOT/INITFS.IMG)
    if [[ $VERSION == 8 || $VERSION == 9 ]]; then
        files+=(MBOOT/MDRIVER.ELF MBOOT/MDRIVER.CPIO)
    fi

    first=$(sgdisk -i 1 "$image" | awk '/^First sector:/ {print $3}')
    [[ $first =~ ^[0-9]+$ ]]
    esp="$image@@$((first * 512))"

    {
        date -u '+utc=%FT%TZ'
        printf 'machine=%s\naccelerator=%s\ncpu=%s\nvcpus=%s\nram_mib=%s\n' \
            "$QEMU_MACHINE" "$ACCEL" "$CPU" "${HV_CPUS:-1}" "$MEMORY_MIB"
        printf 'timeout_seconds=%s\nsystem_lba=%s\nsystem_sectors=%s\n' \
            "$TIMEOUT_SECONDS" "$MBOOT_SYSTEM_LBA" "$MBOOT_SYSTEM_SECTORS"
        printf 'iommu=%s\ndata_mode=%s\nversion=%s\n' "$iommu" "$data_mode" "$VERSION"
        printf 'rtc=%s\n' "$rtc"
        for item in "${SYSTEM_ARGS[@]}"; do
            if [[ $item == *-pci,* || $item == qemu-xhci,* || $item == usb-* ]]; then
                printf 'device=%s\n' "$item"
            fi
        done
        awk -F ': ' '/^model name/ {print "host_cpu=" $2; exit}' /proc/cpuinfo
        uname -srmo
        "$QEMU" --version
        source "$ROOT/scripts/source-evidence.sh"
        record_source_revision mboot "$ROOT"
        record_source_revision ipm "${IPM_DIR:-$ROOT/../ipm}"
        record_source_revision boot "$MOCHIOS_SYSTEM_DIR"

        # 秘密鍵や実データは記録せず、署名対象の範囲数と照合方法を残す。
        perl -I"$ROOT/scripts" -MMbootConfig=read_mboot_config -e '
            my $config = read_mboot_config(shift);
            if (exists $config->{data_directory}) {
                my (undef, undef, $actions) = split /:/, $config->{data_directory};
                print "data_directory_actions=$actions\n";
            }
            my @rows = split /,/, ($config->{data_metadata} // "");
            my $masked = grep { (tr/:/:/) == 3 } @rows;
            printf "data_metadata_ranges=%d\ndata_masked_ranges=%d\n", scalar(@rows), $masked;
        ' "$CONFIG"
        if mdir -i "$esp" ::/EFI/MBOOT/IPM.EAM >/dev/null 2>&1; then
            files+=(MBOOT/IPM.EAM)
            echo 'external_eam=IPM.EAM'
        else
            echo 'external_eam=none'
        fi
    } >> "$dir/environment"

    {
        system_hash config "$CONFIG"
        system_hash image "$image"
        system_hash OVMF_CODE.fd "$OVMF_CODE"
        system_hash OVMF_VARS.fd "$WORK/OVMF_VARS.fd"
        system_hash system-disk "$MBOOT_SYSTEM_DISK"
        system_hash data-before "$HV_DATA_VOLUME"
        if [[ -n ${MBOOT_SERVICE_DIR:-} ]]; then
            system_hash filesystem.service "$MBOOT_SERVICE_DIR/filesystem.service"
        fi
        if [[ $data_backend == blkdebug:* ]]; then
            local fault=${data_backend#blkdebug:}
            fault=${fault%%:*}
            system_hash "${fault##*/}" "$fault"
        fi
        for name in test-image.sh test-system-data.sh system-evidence.sh source-evidence.sh MbootConfig.pm data-file-policy.py check-data-mask.sh; do
            system_hash "$name" "$ROOT/scripts/$name"
        done
        # EFI 区画から読み出す。開発用秘密鍵やディスク本体は保存しない。
        for name in "${files[@]}"; do
            item=$(mcopy -i "$esp" "::/EFI/$name" - | sha256sum)
            printf '%s  %s\n' "${item%% *}" "${name##*/}"
        done
    } > "$dir/sha256"
}
