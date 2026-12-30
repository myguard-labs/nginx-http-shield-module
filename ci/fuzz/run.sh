#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/run.sh -- replay what is known, then look for something new.
#
#   ci/fuzz/run.sh [SECONDS]    0 (default) replays only; more also fuzzes every
#                               target that long, all of them at the same time
#
# Replay runs the committed corpus once, so a crash that comes back fails in
# seconds. There is one target per directory in corpus/, made by build.sh;
# regressions/ belongs to fuzz_scan. A new crash is left here as crash-TARGET-*:
# commit it with the fix. New corpus units go to corpus-min/TARGET/.
#
# Exit: 0 clean, 1 a target crashed, 2 nothing to run or bad usage.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
secs="${1:-0}"
[[ "$secs" =~ ^[0-9]{1,5}$ ]] || {
    echo "usage: run.sh [SECONDS, at most 99999]" >&2
    exit 2
}

shopt -s nullglob
targets=()
for src in fuzz_*.c; do
    t="${src%.c}" dir="corpus/${src%.c}/"
    [ -x "$t" ] || {
        echo "$t is not built, run ci/fuzz/build.sh" >&2
        exit 2
    }
    seeds=("$dir"*)
    [ "${#seeds[@]}" -gt 0 ] || {
        echo "$dir has no seeds" >&2
        exit 2
    }
    targets+=("$t")
done
for dir in corpus/*; do
    { [ -d "$dir" ] && [ -f "${dir#corpus/}.c" ]; } || {
        echo "$dir belongs to no target" >&2
        exit 2
    }
done
[ "${#targets[@]}" -gt 0 ] || {
    echo "no fuzz targets in $PWD" >&2
    exit 2
}

logs="$(mktemp -d)" || exit 2
trap 'rm -rf "${logs:?}"' EXIT

# inputs_of TARGET: sets `dirs` (committed inputs) and `dict`.
inputs_of() {
    dirs=("corpus/$1") dict=()
    if [ "$1" = fuzz_scan ]; then
        dirs+=(regressions)
        dict=(-dict=fuzz.dict)
    fi
}

replay() {
    inputs_of "$1"
    "./$1" -runs=0 "${dict[@]}" -artifact_prefix="crash-$1-" "${dirs[@]}"
}

discover() {
    inputs_of "$1"
    # New units go to the first directory, so the committed corpus stays as it is.
    mkdir -p "work/$1" "corpus-min/$1"
    "./$1" -max_total_time="$secs" "${dict[@]}" -print_final_stats=1 \
        -artifact_prefix="crash-$1-" "work/$1" "${dirs[@]}" || return 1
    # A merge skips an input that crashes and still exits 0, so look for a new file.
    : >"$logs/$1.start"
    "./$1" -merge=1 -artifact_prefix="crash-$1-merge-" \
        "corpus-min/$1" "${dirs[@]}" "work/$1" || return 1
    ! find . -maxdepth 1 -name "crash-$1-merge-*" -newer "$logs/$1.start" | grep .
}

# all <replay|discover> <text>: every target at the same time; 1 if one failed.
all() {
    local i t pids=() rc=0
    for t in "${targets[@]}"; do
        "$1" "$t" >"$logs/$t" 2>&1 &
        pids+=("$!")
    done
    for i in "${!targets[@]}"; do
        t="${targets[$i]}"
        if wait "${pids[$i]}"; then
            echo "ok   $t: $2"
            grep -E '^stat::|^Done|^INFO: seed corpus' "$logs/$t" | sed 's/^/     /'
        else
            echo "FAIL $t: $2"
            tail -n 200 "$logs/$t" | sed 's/^/     | /'
            rc=1
        fi
    done
    return "$rc"
}

# All replays first: a known crash is reported now, not after hours of fuzzing.
all replay "corpus" || exit 1
[ "$secs" -eq 0 ] || all discover "${secs}s of fuzzing" || exit 1
