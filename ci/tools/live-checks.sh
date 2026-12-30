#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/live-checks.sh BUILD_TREE CHECK... -- the module's own tests against a
# running server that was built with TEST_HARNESS=1.
#
#   stats-zone     shield_stats_zone configuration, reload and shared counters
#   counters       metric counters, slab pressure, CVE controls, the allowlist
#   gzip           gzip inspection and unchanged forwarding of the body
#   gzip-controls  the gzip test must fail when the decoder, the expected bytes or
#                  the shutdown of the server is broken on purpose
#   php            native PHP execution boundaries (contrib/php-boundary)
#   handoff        final FastCGI handoff, and the same without enforcement
#
# The name of the tree ends in the build mode: with -asan or -coverage the unit
# tests get the same instrumentation. Evidence goes to .build/<check>.
# Env: ASAN_OPTIONS, UBSAN_OPTIONS. Exit: 0 all passed, 2 bad usage, else failed.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[ "$#" -ge 2 ] || {
    echo "usage: live-checks.sh BUILD_TREE CHECK..." >&2
    exit 2
}
build="$(cd "$1" && pwd)" || exit 2
shift
cd "$root"
out="$root/.build"
mkdir -p "$out"

# angie names its binary objs/angie.
server="$build/objs/nginx"
[ -x "$server" ] || server="$build/objs/angie"
[ -x "$server" ] || {
    echo "no server in $build/objs" >&2
    exit 2
}
so="$build/objs/ngx_http_shield_module.so"
module=()
[ ! -f "$so" ] || module=(--module "$so")

allowlist_flags="" gzip_flags=""
case "$build" in
    *-asan)
        allowlist_flags="-fsanitize=address,undefined -fno-omit-frame-pointer"
        gzip_flags="-fsanitize=address,undefined -fno-sanitize-recover=all"
        ;;
    *-coverage)
        allowlist_flags="--coverage"
        gzip_flags="--coverage"
        ;;
esac

live() { python3 "ci/tests/$1" --nginx "$server" "${module[@]}" --output "$out/$2" "${@:3}"; }

# must_fail NAME TEXT COMMAND...: exactly exit 1, for the reason in TEXT.
must_fail() {
    local rc=0
    "${@:3}" >"$out/$1.log" 2>&1 || rc=$?
    if [ "$rc" -ne 1 ] || ! grep -Fq "$2" "$out/$1.log"; then
        echo "FAIL: control $1: exit $rc, want 1 with \"$2\"" >&2
        tail -n 50 "$out/$1.log" >&2
        exit 1
    fi
    echo "ok   control $1"
}

counters() {
    live test_metrics_counters.py metrics-counters
    live test_cve_controls.py cve-controls
    # nginx leaves its cycle pool at exit, and this test stops a server.
    ASAN_OPTIONS="${ASAN_OPTIONS:-}:detect_leaks=0" live test_allowlist.py allowlist
    EXTRA_CFLAGS="$allowlist_flags" bash ci/t/run-allowlist-unit.sh "$build"
}

stats_zone() { live test_stats_zone.py stats-zone; }

gzip_body() {
    if [ -f "$so" ]; then
        # A module without its own zlib reference only loads where the server has one.
        readelf -d "$so" >"$out/gzip-module-needed.txt"
        grep -Fq 'Shared library: [libz.so' "$out/gzip-module-needed.txt"
    fi
    EXTRA_CFLAGS="$gzip_flags" bash ci/t/run-gzip-unit.sh
    live test_compressed_body.py gzip
}

gzip_controls() {
    must_fail gzip-disable-decoder "AssertionError: ('attack', 200" \
        live test_compressed_body.py gzip-disable-decoder --disable-decoder
    must_fail gzip-wrong-byte-oracle "AssertionError: benign" \
        live test_compressed_body.py gzip-wrong-byte-oracle --wrong-byte-oracle
    must_fail gzip-teardown-exit "nginx shutdown status" \
        live test_compressed_body.py gzip-teardown-exit --fault-teardown exit
    local fault
    for fault in stderr-asan error-log-ubsan; do
        must_fail "gzip-teardown-$fault" "sanitizer diagnostics" \
            live test_compressed_body.py "gzip-teardown-$fault" --fault-teardown "$fault"
    done
}

php() { python3 ci/tests/test_php_boundary.py --nginx "$server" --output "$out/php-boundary"; }

handoff() {
    live test_final_handoff.py final-handoff
    must_fail final-handoff-negative "FAILED (failures=1)" \
        python3 ci/tests/test_final_handoff.py --disable-enforcement \
        ProtocolTests.test_final_generated_privileged_value_is_blocked
    grep -F "403 Forbidden" "$out/final-handoff-negative.log"
}

for check in "$@"; do
    echo "== $check"
    case "$check" in
        counters | php | handoff) "$check" ;;
        gzip) gzip_body ;;
        stats-zone) stats_zone ;;
        gzip-controls) gzip_controls ;;
        *)
            echo "live-checks: unknown check $check" >&2
            exit 2
            ;;
    esac
done
