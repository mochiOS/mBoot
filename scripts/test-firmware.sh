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
