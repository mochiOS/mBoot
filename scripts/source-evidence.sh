#!/usr/bin/env bash

# 起動時点の状態を記録する。構成や未追跡ファイルの名前は出力しない。
record_source_revision() {
    local component=$1 path=$2 revision changes state=unknown
    local -a repo=(git --no-optional-locks -C "$path")
    if revision=$("${repo[@]}" rev-parse --verify HEAD 2>/dev/null); then
        if changes=$("${repo[@]}" status --porcelain=v1 --untracked-files=normal -- . 2>/dev/null); then
            state=clean
            if [[ -n $changes ]]; then state=dirty; fi
        fi
    else
        revision=unknown
    fi
    printf '%s_revision=%s\n%s_worktree=%s\n' "$component" "$revision" "$component" "$state"
}
