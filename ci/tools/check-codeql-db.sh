#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/check-codeql-db.sh DATABASE -- the traced build really compiled the
# module. DATABASE is the finalized C/C++ database; its src.zip has a copy of every
# file that CodeQL extracted.
#
# Exit: 0 every source is there, 1 one is missing, 2 no readable database.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
zip="${1:?usage: check-codeql-db.sh DATABASE}/src.zip"
files="$(unzip -Z1 "$zip")" || {
    echo "no source archive in $1" >&2
    exit 2
}

rc=0
for src in "$root"/src/*.c; do
    name="src/$(basename "$src")"
    case "$name" in *_win32.c) continue ;; esac # not in a Linux build
    if grep -q "/$name\$" <<<"$files"; then
        echo "ok   $name"
    else
        echo "FAIL $name was not traced" >&2
        rc=1
    fi
done
exit "$rc"
