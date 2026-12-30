#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/run.sh with stub targets: a crash in one corpus must be red, a target
# that was not built or has no seeds must not be passed over, and 0 seconds must
# not start a fuzzing run.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
cp "$root/ci/fuzz/run.sh" "$work/"
cd "$work"
fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# The stub logs its arguments and crashes on an argument that matches $CRASH_ON.
stub() {
    cat >"$1" <<'STUB'
#!/usr/bin/env bash
echo "$(basename "$0") $*" >>calls
case "$*" in *-merge=1*) [ -z "${MERGE_CRASH:-}" ] || touch crash-fuzz_scan-merge-1 ;; esac
[ -z "${CRASH_ON:-}" ] || ! grep -q -- "$CRASH_ON" <<<"$(basename "$0") $*"
STUB
    chmod +x "$1"
}
want() {
    local rc=0
    : >calls
    ./run.sh "${@:3}" >out 2>&1 || rc=$?
    [ "$rc" -eq "$2" ] || {
        echo "FAIL $1: exit $rc, want $2" >&2
        cat out >&2
        exit 1
    }
}

want "no targets" 2
mkdir -p corpus/fuzz_scan corpus/fuzz_b regressions
touch fuzz_scan.c fuzz_b.c corpus/fuzz_scan/01 regressions/old fuzz.dict
stub fuzz_scan
want "a missing binary" 2
stub fuzz_b
want "a target without seeds" 2
touch corpus/fuzz_b/01
mv corpus/fuzz_b gone
want "a target without a corpus" 2
mv gone corpus/fuzz_b
touch corpus/orphan
want "a file directly in corpus/" 2
rm corpus/orphan
want "clean replay" 0
[ "$(grep -c -- -runs=0 calls)" -eq 2 ] || fail "replay every target"
grep -q '^fuzz_scan .*-dict=fuzz.dict .*corpus/fuzz_scan regressions$' calls ||
    fail "the scan target gets its dictionary and the regressions"
! grep -q '^fuzz_b .*\(dict\|regressions\)' calls || fail "the others do not"
! grep -q max_total_time calls || fail "0 seconds must not fuzz"
CRASH_ON='fuzz_b -runs=0' want "crash in one corpus" 1 5
! grep -q max_total_time calls || fail "a known crash must stop the run before the fuzzing"

want "fuzzing" 0 5
[ "$(grep -c -- '-max_total_time=5 ' calls)" -eq 2 ] || fail "every target must fuzz"
[ "$(grep -c -- '-merge=1 .* corpus-min/' calls)" -eq 2 ] || fail "every corpus is merged"
CRASH_ON='fuzz_scan -max_total_time' want "crash while fuzzing" 1 5
MERGE_CRASH=1 want "a crash that the merge skipped" 1 5
want "the file of an earlier merge crash" 0 5
want "bad duration" 2 '5;id'
echo "fuzz run: ok"
