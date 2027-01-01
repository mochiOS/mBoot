# 試験用の鍵と変数ストアは呼び出し元の一時ディレクトリだけに置く。
OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
OVMF_VARS=/usr/share/OVMF/OVMF_VARS_4M.fd

create_test_identity() {
    openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 \
        -subj "/CN=mBoot QEMU test/" -keyout "$WORK/db.key" -out "$WORK/db.pem"
}

enroll_test_identity() {
    virt-fw-vars --input "$OVMF_VARS" --output "$WORK/OVMF_VARS.fd" \
        --enroll-generate "mochiOS disposable test platform" --no-microsoft \
        --add-db "$(cat /proc/sys/kernel/random/uuid)" "$WORK/db.pem" --secure-boot
}

# System の起動試験では出力先と別の場所に一時鍵を保持する。
prepare_signed_disk_test() {
    local WORK="$1/firmware-keys"
    mkdir -m 700 "$WORK"
    create_test_identity

    export MBOOT_UEFI_SIGNING_DIR="$WORK" MBOOT_SIGN_KEY="$WORK/db.key"
    export MBOOT_SIGN_CERT="$WORK/db.pem" MBOOT_REQUIRE_SECURE_BOOT=1
    export HV_TEST_SIGNED_DISK=1
}
