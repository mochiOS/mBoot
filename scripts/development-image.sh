#!/usr/bin/env bash
set -euo pipefail

if [[ -v MBOOT_CODE_RULE_KEY || -v MBOOT_CODE_RULE ]]; then
    echo 'development-image: external keys and rules are not accepted' >&2
    exit 1
fi

mode=$1
shift
case $mode in
    nvme-code|nvme-code-batch|nvme-code-reject|nvme-code-batch-reject) ;;
    *) exit 2 ;;
esac

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
trap 'exit 1' HUP INT TERM

prepare_rule() {
    # 実行命令には触れず、.text の整列用トラップで埋まったページだけを使う。
    kernel=${MDRIVER_KERNEL:-$ROOT/mdriver/output/artifacts/vmlinux}
    read -r length base offset < <(objdump -h "$kernel" | awk '$2 == ".text" {print $3,$5,$6}')
    perl -MDigest::SHA=sha256 -e '
        open my $f, "<:raw", shift or die $!;
        local $/;
        my $elf = <$f>;
        my ($size, $base, $offset) = map { hex($_) } @ARGV[0..2];
        my $i = 0;
        $i += 4096 while $i + 4096 <= $size && substr($elf,$offset+$i,4096) ne chr(0xcc)x4096;
        die "no complete padding page" if $i + 4096 > $size;
        my $edx = 0;
        $edx |= 1 << $_ for (0,4,5,6,8,9,15,23,24,25,26);
        my $profile = sha256("mBoot-x86-code-v1" . pack("VVa12", 2, 11, "AuthcAMDenti") .
            pack("V*", 0x6a0, 1<<16, 0x80200000, $edx, 0,1,0,0,
                 0,0,0,0x20100800, 0x3024,0,0,0));
        my $count = $ARGV[3] =~ /batch/ ? 3 : 1;
        my $digest = sha256($elf);
        print pack("a16 V", "mBoot-CodeList-1", $count) if $count > 1;
        for my $n (1..$count) {
            $i += 4096 while $i + 4096 <= $size && substr($elf,$offset+$i,4096) ne chr(0xcc)x4096;
            die "not enough complete padding pages" if $i + 4096 > $size;
            $profile ^= chr(1) if $n == $count && $ARGV[3] =~ /reject$/;
            my $rule = pack("a16 a32 a32 Q< V V v v C4", "mBoot-CodeRule-1",
                $digest, $profile, $base+$i, 5, 1, 12*$n, 2, 0xcc,0xcc,0x0f,0x0b);
            print pack("V", length $rule) if $count > 1;
            print $rule;
            $i += 4096;
        }
    ' "$kernel" "$length" "$base" "$offset" "$mode" > "$WORK/body"
    python3 "$ROOT/scripts/sign-development-rule.py" "$WORK"
}

prepare_rule
export MBOOT_CODE_RULE_KEY="$WORK/rule.der" MBOOT_CODE_RULE="$WORK/rule"
"$@"
