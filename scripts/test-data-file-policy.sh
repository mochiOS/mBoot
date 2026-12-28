#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
image="$work/data.img"
truncate -s 128M "$image"
mke2fs -q -t ext4 -b 4096 -I 256 -O 64bit,extent,^has_journal "$image"

# 同じ親を持つファイルと、複数ブロックにまたがるファイルを登録する。
printf '%08193d' 1 > "$work/payload"
debugfs -w -R "mkdir /dir" "$image"
debugfs -w -R "write $work/payload /dir/a" "$image"
debugfs -w -R "write $work/payload /dir/b" "$image"
debugfs -w -R "symlink /alias /dir" "$image"

policy() {
    python3 scripts/data-file-policy.py "$image" "$@"
}

reject() {
    if policy "$@" > "$work/output" 2> "$work/error"; then
        echo "unexpected policy: $*" >&2
        exit 1
    fi
    [[ ! -s $work/output ]]
    grep -q 'data-file-policy.py: error:' "$work/error"
}

# 媒体検査とは独立に、署名対象の集計でも重複を検出する。
python3 - <<'PYTHON'
import runpy

policy = runpy.run_path("scripts/data-file-policy.py")
check = policy["checked_ranges"]
reserve = policy["reserve_bit"]
masks = {}
for bit in (0, 7, 8, 7, 32767):
    reserve(masks, 8192, bit)
assert masks == {8192: 0x81, 8193: 1, 12287: 0x80}
for bit in (-1, 32768):
    try:
        reserve(masks, 8192, bit)
    except ValueError:
        continue
    raise AssertionError(bit)
assert check([(8192, 4096), (4096, 4096)]) == [(4096, 4096), (8192, 4096)]
for other in [(4096, 4096), (4352, 256), (4095, 2), (8192, 0), (128 << 20, 1)]:
    try:
        check([(4096, 4096), other])
    except ValueError:
        continue
    raise AssertionError(other)
PYTHON

before=$(sha256sum "$image")
policy /dir/a /dir/b > "$work/config"
policy /dir/b /dir/a /dir/a | cmp - "$work/config"
cat config/qemu-system-data.toml >> "$work/config"
perl -Iscripts -MMbootConfig=read_mboot_config,data_policy_body \
    -e 'die unless length data_policy_body(read_mboot_config(shift))' "$work/config"

for file in /dir/a /dir/b; do
    for index in 0 1 2; do
        block=$(debugfs -R "bmap $file $index" "$image" 2>/dev/null)
        digest=$(dd if="$image" bs=4096 count=1 skip="$block" status=none | sha256sum)
        grep -Fq "$((block * 4096)):4096:${digest%% *}" "$work/config"
    done
done
reject /dir
reject /alias/a
reject /dir/missing
reject /dir/../dir/a
reject /dir//b
reject 'relative'
reject '/dir/a b'
[[ $(sha256sum "$image") == "$before" ]]

# 穴のあるファイルは、前後が有効でも全体を受け付けない。
debugfs -w -R 'punch /dir/a 1 1' "$image"
e2fsck -fn "$image"
reject /dir/a

# 同じ inode に別の名前がある場合、どちらの名前でも登録できない。
debugfs -w -R 'ln /dir/b /other' "$image"
debugfs -w -R 'set_inode_field /dir/b links_count 2' "$image"
e2fsck -fn "$image"
reject /dir/b
reject /other

# ファイル単体では収まっても、親や配置の範囲を合わせて上限を超えたら拒否する。
printf '%0389120d' 1 > "$work/large"
debugfs -w -R "write $work/large /large" "$image"
e2fsck -fn "$image"
reject /large
truncate -s 64M "$image"
reject /dir/a
grep -q "128 MiB" "$work/error"
echo 'Data file policy: PASS'
