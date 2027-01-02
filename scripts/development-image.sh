#!/usr/bin/env bash
set -euo pipefail

if [[ -v MBOOT_DATA_POLICY || -v MBOOT_PCI_WINDOW || -v MBOOT_EXEC_PAGES || -v MBOOT_CODE_RULE_KEY || -v MBOOT_CODE_RULE || -v MBOOT_LINUX_EXEC || -v MBOOT_LINUX_MODULES ]]; then
    echo 'development-image: external keys and rules are not accepted' >&2
    exit 1
fi

mode=$1
shift
case $mode in
    system-disk-images-live|protected-block|protected-block-reject|system-disk-profile-reject|system-disk-input-profile-reject|system-disk-input-dma-reject|system-disk-input-mmio-reject|system-disk-input-offset-reject|system-disk-input-group-reject|system-disk-display|system-disk-input|system-disk-data|system-disk-images|system-disk-images-reject|system-disk-images-last-reject|system-disk|system-disk-reject|system-disk-pages-reject|nvme-pages-reject|nvme-code-batch-pages|nvme-code-alt-linux-pages|nvme-code-alt-linux-pair-pages|system-pages|system-code|system-code-reject|system-code-page-reject|nvme-code|nvme-code-alt|nvme-code-alt-linux|nvme-code-alt-linux-pair|nvme-code-alt-linux-pair-images|nvme-code-alt-linux-reject|nvme-code-alt-list|nvme-code-alt-list-reject|nvme-code-alt-reject|nvme-code-batch|nvme-code-reject|nvme-code-batch-reject) ;;
    *) exit 2 ;;
esac

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
trap 'exit 1' HUP INT TERM

linux_programs() {
    local archive=$1 output=$2 kernel=$3
    local -a extra=()
    local -a unpack=(cat)
    if [[ $(od -An -tx1 -N2 "$archive" | tr -d ' \n') == 1f8b ]]; then
        unpack=(gzip -dc)
    fi

    "${unpack[@]}" "$archive" | cpio -i --quiet --to-stdout init > "$WORK/driver-init"
    test -s "$WORK/driver-init"
    if [[ $mode != system-pages && $mode != system-disk-images-live && $mode != protected-block* ]]; then
        "${unpack[@]}" "$archive" | cpio -i --quiet --to-stdout usr/libexec/mdriver-log > "$WORK/driver-log"
        if [[ -s $WORK/driver-log ]]; then extra+=("$WORK/driver-log"); fi
    fi
    if [[ ${MBOOT_TEST_REJECT_LOGGER:-0} == 1 ]]; then
        [[ $mode == nvme-code-alt-linux && ${#extra[@]} == 1 ]] || exit 2
        extra+=(--reject-logger)
    fi
    MBOOT_LINUX_INIT="$WORK/driver-init" python3 "$ROOT/scripts/exec-pages.py" \
        "$kernel" "$archive" "$output" linux-init "${extra[@]}"
}

prepare_rule() {
    # 通常の試験は整列領域を使い、alt だけは Linux の命令切り替えを検査する。
    local sign_options=()
    local kernel=${MDRIVER_KERNEL:-$ROOT/mdriver/output/artifacts/vmlinux}
    if [[ $mode == system-* || $mode == nvme-*-pages || $mode == nvme-pages-reject ]]; then
        local system=${MOCHIOS_SYSTEM_ELF:?built System ELF required}
        if [[ $mode == system-code* || $mode == system-pages ]]; then kernel=$system; fi
        python3 "$ROOT/scripts/exec-pages.py" "$system" "$MOCHIOS_INITFS" "$WORK/pages.body" "$mode"
        export MBOOT_EXEC_PAGES="$WORK/pages"
        if [[ $mode == system-disk* || $mode == system-pages || $mode == nvme-pages-reject ]]; then
            local options=()
            if [[ $mode == system-pages && ( -n ${MBOOT_APPLICATION_KERNEL:-} || -n ${MBOOT_APPLICATION_INITRAMFS:-} ) ]]; then
                linux_programs "${MBOOT_APPLICATION_INITRAMFS:?application archive required}" \
                    "$WORK/application.body" "${MBOOT_APPLICATION_KERNEL:?application kernel required}"
                export MBOOT_LINUX_EXEC="$WORK/application"
            fi
            case "$mode" in
                *-profile-reject) options+=(--unregistered-profile) ;;
                system-disk-input-dma-reject) options+=(--oversized-window dma) ;;
                system-disk-input-group-reject) options+=(--wrong-group) ;;
                system-disk-input-offset-reject) options+=(--oversized-window offset) ;;
                system-disk-input-mmio-reject) options+=(--oversized-window mmio) ;;
            esac
            if [[ $mode == system-disk-images-live ]]; then
                options+=(--window "${HV_CONFIG:?live input configuration required}")
                export MBOOT_PCI_WINDOW="$WORK/input"
            elif [[ $mode == system-disk-input || $mode == system-disk-input-*-reject ]]; then
                options+=(--window "${HV_CONFIG:-$ROOT/config/qemu-system-input.toml}")
                export MBOOT_PCI_WINDOW="$WORK/windows"
            elif [[ $mode == system-disk-display || $mode == system-disk-profile-reject ]]; then
                options+=(--window "${HV_CONFIG:-$ROOT/config/qemu-system-display.toml}")
                export MBOOT_PCI_WINDOW="$WORK/window"
            fi
            case "$mode" in
                system-disk-data|system-disk-display|system-disk-input)
                    local config=${HV_CONFIG:-$ROOT/config/qemu-${mode/disk-/}.toml}
                    perl -I"$ROOT/scripts" -MMbootConfig=read_mboot_config,data_policy_body \
                        -e 'print data_policy_body(read_mboot_config(shift))' "$config" > "$WORK/data.body"
                    if [[ -s "$WORK/data.body" ]]; then export MBOOT_DATA_POLICY="$WORK/data"; fi
                    ;;
            esac
            if [[ $mode != system-disk-display && $mode != system-disk-input && $mode != system-disk-images-live ]]; then
                python3 "$ROOT/scripts/sign-development-rule.py" "$WORK" --pages-only "${options[@]}"
                return
            fi

            # System と機器 VM の規則を同じ開発鍵で署名する。
            sign_options=("${options[@]}")
            if [[ $mode == system-disk-input ]]; then sign_options+=(--driver-pair); fi
        fi
    fi
    read -r length base offset virtual < <(objdump -h "$kernel" | awk '$2 == ".text" {print $3,$5,$6,$4}')
    local linux_rules=false
    case "$mode" in
        nvme-code-alt-linux*|protected-block*|system-disk-display|system-disk-input|system-disk-images-live) linux_rules=true ;;
    esac
    if [[ $mode == nvme-code-alt* || $linux_rules == true ]]; then
        nm --defined-only "$kernel" > "$WORK/symbols"
        objdump -h "$kernel" > "$WORK/sections"
    fi
    perl -MDigest::SHA=sha256 -e '
        open my $f, "<:raw", shift or die $!;
        local $/;
        my $elf = <$f>;
        my ($size, $base, $offset) = map { hex($_) } @ARGV[0..2];
        my $i = 0;
        my $system = $ARGV[3] =~ /^system-code/;
        my $edx = 0;
        $edx |= 1 << $_ for (0,4,5,6,8,9,15,23,24,25,26);
        my $profile = sha256("mBoot-x86-code-v1" . pack("VVa12", 2, 11, "AuthcAMDenti") .
            pack("V*", 0x6a0, 1<<16, 0x80200000, $edx, 0,1,0,0,
                 0,0,0,0x20100800, 0x3024,0,0,0));
        my $extended = $ARGV[3] =~ /^nvme-code-alt-list/;
        my $count = $extended ? 417 : ($ARGV[3] =~ /batch/ ? 3 : 1);
        my $first = 1;
        my $digest = sha256($elf);
        if ($ARGV[3] =~ /^nvme-code-alt/ || $ARGV[7] eq "true") {
            open my $symbols, "<", $ARGV[4] or die $!;
            my %addr;
            for (split /\n/, <$symbols>) {
                next unless /^([0-9a-f]+) T (mboot_hypercall|mboot_call_slow|mboot_call_svm)$/;
                die "duplicate dispatch symbol" if exists $addr{$2};
                $addr{$2} = hex($1);
            }
            die "missing dispatch symbols" unless keys(%addr) == 3;
            my $site = $addr{mboot_hypercall};
            my $pos = $site - hex($ARGV[5]);
            my $at = $pos % 4096;
            my $page = $pos - $at;
            die "invalid dispatch page" if $pos < 0 || $page + 4096 > $size;
            my $endbr = pack("V", 0xfa1e0ff3);
            my $has_endbr = substr($elf, $offset + $pos, 4) eq $endbr;
            my $seal = 0;
            if ($has_endbr) {
                open my $sections, "<", $ARGV[6] or die $!;
                my ($bytes, $va, $file) = map { hex($_) }
                    (<$sections> =~ /^\s*\d+\s+\.ibt_endbr_seal\s+(\w+)\s+(\w+)\s+\w+\s+(\w+)/m);
                die "invalid IBT seal table" unless $bytes && $bytes % 4 == 0 && $file + $bytes <= length($elf);
                for (my $j = 0; $j < $bytes; $j += 4) {
                    my $delta = unpack("l<", substr($elf, $file + $j, 4));
                    $seal++ if $site - $va - $j == $delta;
                }
                die "duplicate IBT seal" if $seal > 1;
                $site += 4;
                $at += 4;
                $pos += 4;
            }
            my ($before, $after) = map {
                my $rel = $addr{$_} - $site - 5;
                die "invalid dispatch distance" if $rel < -2147483648 || $rel > 2147483647;
                pack("CV", 0xe9, $rel)
            } qw(mboot_call_slow mboot_call_svm);
            die "unexpected dispatch instruction" if $before eq $after ||
                substr($elf, $offset + $pos, 5) ne $before;
            $profile ^= chr(1) if $ARGV[3] eq "nvme-code-alt-reject";
            # この署名済み CPU プロファイルには IBT がないため、ENDBR は変更しない。
            die "dispatch crosses page" if $at + length($before) > 4096;
            my $rule = pack("a16 a32 a32 Q< V V v v", "mBoot-CodeRule-1",
                $digest, $profile, $base + $page, 5, 1, $at, length($before)) . $before . $after;
            if (!$extended) {
                print $rule;
                exit;
            }

            # 先頭は実命令、残りは整列ページ。拒否用の不一致は最後の一件だけに置く。
            print pack("a16 V V", "mBoot-CodeList-2", $count, length($rule)), $rule;
            $i = $page + 4096;
            $first = 2;
        }
        print pack("a16 V", "mBoot-CodeList-1", $count) if !$extended && $count > 1;
        for my $n ($first..$count) {
            my $at = (12*$n) % 4096;
            if ($system) {
                # System の関数間にある連続した整列用トラップの中央だけを使う。
                my $pos = index(substr($elf,$offset,$size), chr(0xcc)x12);
                die "no System padding" if $pos < 0;
                $i = ($pos + 5) & ~4095;
                $at = $pos + 5 - $i;
                die "padding crosses page" if $at > 4094;
            } else {
                $i += 4096 while $i + 4096 <= $size && substr($elf,$offset+$i,4096) ne chr(0xcc)x4096;
            }
            die "not enough complete padding pages" if $i + 4096 > $size;
            $profile ^= chr(1) if $n == $count && $ARGV[3] =~ /reject$/ && $ARGV[3] !~ /page-reject$/;
            my $rule = pack("a16 a32 a32 Q< V V v v C4", "mBoot-CodeRule-1",
                $digest, $profile, $base+$i, ($system ? 1 : 5), 1, $at, 2, 0xcc,0xcc,0x0f,0x0b);
            print pack("V", length $rule) if $count > 1;
            print $rule;
            $i += 4096;
        }
    ' "$kernel" "$length" "$base" "$offset" "$mode" "$WORK/symbols" "$virtual" "$WORK/sections" "$linux_rules" > "$WORK/body"
    if $linux_rules; then
        python3 "$ROOT/scripts/linux-code-list.py" "$WORK" "$kernel" "$mode" "${MBOOT_TEST_REJECT_MEMBER-}"
        if [[ -n ${MDRIVER_INITRAMFS:-} ]]; then
            linux_programs "$MDRIVER_INITRAMFS" "$WORK/driver.body" "$kernel"
            export MBOOT_LINUX_EXEC="$WORK/driver"
            if [[ -n ${MBOOT_MDRIVER_INITRAMFS_ALT:-} ]]; then
                linux_programs "$MBOOT_MDRIVER_INITRAMFS_ALT" "$WORK/driver-6.body" "$kernel"
            fi
        fi
    fi
    if [[ ${MBOOT_TEST_MODULE_RESERVATION:-0} != 0 ]]; then
        [[ $MBOOT_TEST_MODULE_RESERVATION == 1 || $MBOOT_TEST_MODULE_RESERVATION == reject ]] || exit 2
        [[ $mode == nvme-code-alt-linux && -s $WORK/driver.body ]] || exit 2
        # 512 MiB の試験 VM で、変更案の直前の 3 ページだけを予約する。実行はしない。
        python3 - "$kernel" "$MBOOT_TEST_MODULE_RESERVATION" > "$WORK/modules.body" <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack
import sys

start = (478 << 20) - 3 * 4096
pages = b"".join(pack("<Q", start + i * 4096) + bytes(4096) for i in range(3))
header = pack("<16sII32sQ", b"mBoot-LinuxMod-2", 5, 1, sha256(Path(sys.argv[1]).read_bytes()).digest(), start)
# 拒否試験は署名する前に自己依存を設定し、署名検査後の IPM の判定を確認する。
dependencies = int(sys.argv[2] == "reject")
row = pack("<32s32sII", sha256(b"reservation-test").digest(), sha256(pages).digest(), 3, dependencies)
sys.stdout.buffer.write(header + row)
PYTHON
        export MBOOT_LINUX_MODULES="$WORK/modules"
    fi
    if [[ $mode == nvme-code-alt-linux-pair* ]]; then
        sign_options+=(--driver-pair)
    fi
    python3 "$ROOT/scripts/sign-development-rule.py" "$WORK" "${sign_options[@]}"
}

prepare_rule
export MBOOT_CODE_RULE_KEY="$WORK/rule.der"
if [[ -s $WORK/rule ]]; then
    export MBOOT_CODE_RULE="$WORK/rule"
fi
"$@"
