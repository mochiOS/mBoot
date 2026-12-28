#!/usr/bin/env bash
set -euo pipefail

volume=$1
offset=$2
trial=$3
work=$4
[[ $trial == allowed || $trial == denied ]]
sector=$((offset / 512))
dd if="$volume" bs=512 skip="$sector" count=1 status=none > "$work/$trial.sector"

# 受付、測定、発行の順序を実際に対象を含む書き込みに限定して照合する。
awk -v target="$sector" -v trial="$trial" '
    function number(field) { sub(/^[a-z]+=/, "", field); return field + 0 }
    /IPM verified Data metadata ranges=1[[:space:]]*$/ { verified++ }
    /System write lba=/ {
        if (pending) bad=1
        first=number($4); count=number($5)
        pending=(first <= target && target < first + count)
        measured=0
    }
    /measured Data metadata bytes=1 mask=16[[:space:]]*$/ {
        if (!pending || verified != 1 || measured) bad=1
        measured=1
    }
    /Data write lba=/ {
        if (denied) bad=1
        if (number($4) <= target && target < number($4) + number($5)) {
            if (!measured || !pending || number($4) != first || number($5) != count) bad=1
            issued++
            pending=0
        }
    }
    /IPM denied Data request before issue/ {
        if (!measured || !pending) bad=1
        denied++
        pending=0
    }
    END {
        if (bad || verified != 1 || pending) exit 1
        if (trial == "allowed" ? (!issued || denied) : (issued || !denied)) exit 1
    }
' "$5"
if [[ $trial == allowed ]]; then
    grep -Fq 'IPM approved executable slot 11 count=' "$5"
    [[ $(od -An -tx1 -j "$offset" -N 1 "$volume" | tr -d ' ') == 6d ]]
else
    cmp "$work/initial.sector" "$work/denied.sector"
fi
e2fsck -fn "$volume"
echo "Data masked write $trial: PASS"
