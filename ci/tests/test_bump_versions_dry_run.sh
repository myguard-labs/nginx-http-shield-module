#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/ci/tools" "$tmp/.github/scripts" "$tmp/ci/t/prober"
touch "$tmp/README.md" "$tmp/ci/scrapers.md" "$tmp/ci/t/prober/run.sh"
cp "$root/ci/tools/bump-versions.sh" "$tmp/ci/tools/"
printf 'same\n' >"$tmp/.github/versions.env"
printf '{"dependencies":[]}\n' >"$tmp/ci/dependency-inventory.json"
cat >"$tmp/.github/scripts/compute-versions.sh" <<'SCRIPT'
printf 'same\n' > .github/versions.env
SCRIPT
cat >"$tmp/ci/tools/sync-source-inventory.py" <<'SCRIPT'
#!/usr/bin/env python3
import os
from pathlib import Path

if os.environ.get("SYNC_INVENTORY_CHANGE"):
    Path("ci/dependency-inventory.json").write_text(
        '{"dependencies":["changed"]}\n', encoding="utf-8"
    )
SCRIPT
cat >"$tmp/ci/tools/bump-actions.sh" <<'SCRIPT'
printf 'ACTIONS_CHANGED=%s\n' "${ACTIONS_CHANGED:-0}"
exit "${ACTIONS_EXIT:-0}"
SCRIPT
cat >"$tmp/ci/tools/bump-tools.sh" <<'SCRIPT'
printf 'TOOLS_CHANGED=%s\n' "${TOOLS_CHANGED:-0}"
exit "${TOOLS_EXIT:-0}"
SCRIPT
cat >"$tmp/ci/tools/sync-stamp.sh" <<'SCRIPT'
#!/usr/bin/env bash
exit 0
SCRIPT
git -C "$tmp" init -q

run_case() {
    local expected_exit="$1" expected_output="$2"
    shift 2
    local rc=0
    (cd "$tmp" && env "$@" bash ci/tools/bump-versions.sh --dry-run) >"$tmp/output" 2>&1 || rc=$?
    if [ "$rc" -ne "$expected_exit" ] || ! grep -qxF "$expected_output" "$tmp/output"; then
        cat "$tmp/output"
        printf 'expected exit %s and %s, got exit %s\n' "$expected_exit" "$expected_output" "$rc" >&2
        exit 1
    fi
}
run_case 0 CHANGED=0
run_case 0 CHANGED=1 ACTIONS_CHANGED=1
run_case 0 CHANGED=1 TOOLS_CHANGED=1
run_case 17 ACTIONS_CHANGED=0 ACTIONS_EXIT=17
run_case 19 TOOLS_CHANGED=0 TOOLS_EXIT=19
(
    cd "$tmp"
    SYNC_INVENTORY_CHANGE=1 bash ci/tools/bump-versions.sh
) >"$tmp/normal-output" 2>&1
grep -qxF 'CHANGED=1' "$tmp/normal-output"
printf 'ok   dry-run propagates child failures and change markers\n'

# A new nginx also moves the commands in the documentation, and nothing else.
printf 'NGINX_VERSION=1.31.8\nNGINX_STABLE=1.30.6\n' >"$tmp/.github/versions.env"
# shellcheck disable=SC2016  # the fixture has the literal expansion
printf 'VERSION="${2:-1.31.8}"\n' >"$tmp/ci/t/prober/run.sh"
printf 'nginx-1.31.8-debug 1.30.6 11.31.80 1x31.8\n' | tee "$tmp/README.md" >"$tmp/ci/scrapers.md"
cat >"$tmp/.github/scripts/compute-versions.sh" <<'SCRIPT'
printf 'NGINX_VERSION=1.31.11\nNGINX_STABLE=1.30.9\n' > .github/versions.env
SCRIPT
(cd "$tmp" && bash ci/tools/bump-versions.sh --dry-run) >"$tmp/output" 2>&1
[ "$(grep -cxF '+nginx-1.31.11-debug 1.30.6 11.31.80 1x31.8' "$tmp/output")" -eq 2 ]
grep -qF '1.31.8' "$tmp/README.md"
(cd "$tmp" && bash ci/tools/bump-versions.sh) >"$tmp/normal-output" 2>&1
for file in README.md ci/scrapers.md; do
    grep -qxF 'nginx-1.31.11-debug 1.30.6 11.31.80 1x31.8' "$tmp/$file"
done
grep -qF '{2:-1.31.11}' "$tmp/ci/t/prober/run.sh"
printf 'ok   a bump moves the documented nginx version\n'
