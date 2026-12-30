#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/record-build.sh -- build the module and record how each source was
# compiled, in compile_commands.json, for clang-tidy and gcc -fanalyzer.
#
# Env: NGINX_VERSION. Needs bear. Old objects are removed first: bear only sees
# what is really compiled. Exit: 0 every src/*.c is recorded, 1 one is missing.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
build=".build/nginx-${NGINX_VERSION:?}-module"
[ ! -d "$build/objs/addon" ] || find "$build/objs/addon" -type f -name '*.o' -delete
rm -f "$build"/objs/*.so

bear --output compile_commands.json -- \
    bash ci/tools/ci-build.sh nginx "$NGINX_VERSION" module

python3 - <<'PY'
import json, pathlib, sys

want = {p.resolve() for p in pathlib.Path("src").glob("*.c")}
database = json.loads(pathlib.Path("compile_commands.json").read_text())
got = {(pathlib.Path(e["directory"]) / e["file"]).resolve() for e in database}
missing = sorted(p.name for p in want - got)
if not want or missing:
    sys.exit("compile database missing: " + ", ".join(missing))
print(f"compile database covers {len(want)} source files")
PY
