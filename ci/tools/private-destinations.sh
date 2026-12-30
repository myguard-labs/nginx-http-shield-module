#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/private-destinations.sh BUILD_TREE EVIDENCE_DIR -- check the recipe in
# contrib/private-destinations with real unprivileged workers. Those need root and
# several users, so the test runs in a throwaway container (needs docker).
#
# Two controls come first: without the file permissions all 12 private routes
# leak, and with a wrong expectation all 11 public routes fail.
# Exit: 0 passed, else a control or the test failed.
set -euo pipefail

usage="usage: private-destinations.sh BUILD_TREE EVIDENCE_DIR"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build="$(cd "${1:?$usage}" && pwd)"
mkdir -p "${2:?$usage}"
evidence="$(cd "$2" && pwd)"
server="$build/objs/nginx"
[ -x "$server" ] || server="$build/objs/angie"

# --rm does not help when this shell is killed, for example by a cancelled run.
name="shield-private-${GITHUB_RUN_ID:-local}-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

docker run --rm -i --name "$name" \
    -v "$root:/work:ro" -v "$evidence:/evidence" -w /work \
    -e "TEST_BINARY=/work/${server#"$root"/}" \
    -e "HOST_UID=$(id -u)" -e "HOST_GID=$(id -g)" \
    eilandert/goldenimage:ci bash -s <<'CHECK'
set -euo pipefail
trap 'chown -hR "$HOST_UID:$HOST_GID" /evidence' EXIT

# must_fail NAME COUNT ARGUMENT...: exit 1 with exactly COUNT failures.
must_fail() {
    local rc=0
    python3 ci/tests/test_private_destinations.py --nginx "$TEST_BINARY" \
        --output "/evidence/$1" "${@:3}" -v >"/evidence/$1.log" 2>&1 || rc=$?
    cat "/evidence/$1.log"
    if [ "$rc" -ne 1 ] || ! grep -Fxq "FAILED (failures=$2)" "/evidence/$1.log"; then
        echo "FAIL: control $1: exit $rc, want 1 with $2 failures" >&2
        exit 1
    fi
}
must_fail permissions-red 12 --disable-permissions -k test_private
must_fail oracle-red 11 --wrong-public-oracle -k test_public
python3 ci/tests/test_private_destinations.py --nginx "$TEST_BINARY" \
    --output /evidence/restored -v
CHECK
