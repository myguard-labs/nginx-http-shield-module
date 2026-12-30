#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# select-server.sh: each key gives the right flavor and tree, and a typo or a key
# without a version stops the job instead of building the default.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
fail() {
    echo "FAIL: $1" >&2
    exit 1
}
export NGINX_VERSION=1.2.3 ANGIE_VERSION=4.5.6 GITHUB_ENV="$work/env"
unset NGINX_STABLE

"$root/ci/tools/select-server.sh" ANGIE_VERSION debug >/dev/null
[ "$(cat "$work/env")" = "FLAVOR=angie
VERSION=4.5.6
BUILD=$root/.build/angie-4.5.6-debug" ] || fail "angie: $(cat "$work/env")"
"$root/ci/tools/select-server.sh" NGINX_VERSION asan >"$work/out"
grep -qx "BUILD=$root/.build/nginx-1.2.3-asan" "$work/out" || fail "the mode is not in the tree"

NGINX_STABLE=1.1.1 "$root/ci/tools/select-server.sh" NGINX_STABLE debug >"$work/out"
grep -qx "BUILD=$root/.build/nginx-1.1.1-debug" "$work/out" || fail "stable: $(cat "$work/out")"

for bad in "NGINX_STABLE debug" "NGINX_VERSION_SHA256 debug" "PATH debug" "NGINX_VERSION fast"; do
    rc=0
    # shellcheck disable=SC2086  # two arguments
    "$root/ci/tools/select-server.sh" $bad >"$work/out" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail "'$bad' gave exit $rc: $(cat "$work/out")"
done
echo "select server: ok"
