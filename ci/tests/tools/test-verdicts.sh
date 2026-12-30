#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# The scripts that give CI Deep its verdict, with stubs for the slow tools:
# soak.sh must be red on a Valgrind report without a clean summary and on missing
# reports, check-codeql-db.sh on a source that was not traced, and
# notify-discord.sh must keep the token out of the arguments.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
fail() {
    echo "FAIL: $1" >&2
    exit 1
}

mkdir -p "$work/bin" "$work/ci/tools" "$work/src" "$work/db"
cp "$root"/ci/tools/{soak,check-codeql-db,notify-discord}.sh "$work/ci/tools/"
export PATH="$work/bin:$PATH"

# want NAME EXIT COMMAND...
want() {
    local rc=0
    "${@:3}" >"$work/out" 2>&1 || rc=$?
    [ "$rc" -eq "$2" ] || {
        cat "$work/out" >&2
        fail "$1: exit $rc, want $2"
    }
}

# The server only waits for a signal; valgrind writes one report per argument in
# $REPORTS and becomes the server; curl blocks what looks like an attack.
cat >"$work/bin/nginx" <<'STUB'
#!/usr/bin/env python3
import signal, sys, time
signal.signal(signal.SIGQUIT, lambda *_: sys.exit(0))
while True:
    time.sleep(0.05)
STUB
cat >"$work/bin/valgrind" <<'STUB'
#!/usr/bin/env bash
while [ "${1#--}" != "$1" ]; do
    case "$1" in --log-file=*) log="${1#--log-file=}" ;; esac
    shift
done
n=0
while IFS= read -r line; do
    n=$((n + 1))
    [ -z "$line" ] || echo "$line" >"${log/\%p/$n}"
done <<<"$REPORTS"
exec "$@"
STUB
cat >"$work/bin/soak-curl" <<'STUB'
#!/usr/bin/env bash
case "$*" in
    *"-X POST"* | *union* | *passwd* | *winnt* | *script* | *jndi* | *%00* | \
        *meta-data* | *wls-wsat* | *shell.php* | *.env* | *.git* | *%7B*) printf 403 ;;
    *) printf 200 ;;
esac
STUB
chmod +x "$work"/bin/*
soak() {
    env SOAK_CURL="$work/bin/soak-curl" "$@" \
        bash "$work/ci/tools/soak.sh" "$work/bin/nginx" 2 1
}
clean='==1== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 2 from 2)'
nl=$'\n'
pids=() i=0
# verdict NAME EXIT VARIABLE REPORTS: each case has its own output, so all at once.
verdict() {
    i=$((i + 1))
    (
        out="$work/soak.$i" rc=0
        soak "$3=1" REPORTS="$4" >"$out" 2>&1 || rc=$?
        [ "$rc" -eq "$2" ] || {
            cat "$out" >&2
            fail "$1: exit $rc, want $2"
        }
    ) &
    pids+=("$!")
}
verdict "no Valgrind" 0 USE_NONE ""
verdict "two clean reports" 0 USE_VALGRIND "$clean$nl$clean"
verdict "two clean Helgrind reports" 0 USE_HELGRIND "$clean$nl$clean"
verdict "an error" 1 USE_VALGRIND "$clean$nl==1== ERROR SUMMARY: 2 errors from 1 contexts"
verdict "ten errors" 1 USE_HELGRIND "$clean$nl==1== ERROR SUMMARY: 10 errors from 1 contexts"
verdict "a report without a summary" 1 USE_VALGRIND "$clean$nl==1== Memcheck, a memory error detector"
verdict "a report of the master only" 1 USE_VALGRIND "$clean"
verdict "no report at all" 1 USE_HELGRIND ""
for pid in "${pids[@]}"; do wait "$pid" || exit 1; done

touch "$work"/src/{core,glue}.c
db() { (cd "$work" && python3 -c 'import sys, zipfile
z = zipfile.ZipFile("db/src.zip", "w")
[z.writestr(n, "") for n in sys.argv[1:]]' "$@"); }
db home/r/src/core.c home/r/src/glue.c
want "both sources traced" 0 "$work/ci/tools/check-codeql-db.sh" "$work/db"
db home/r/src/core.c home/r/objs/modules.c
want "one source not traced" 1 "$work/ci/tools/check-codeql-db.sh" "$work/db"
want "no database" 2 "$work/ci/tools/check-codeql-db.sh" "$work/none"

cat >"$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$CALL.args"
cat >"$CALL.stdin"
exit "${CURL:-0}"
STUB
chmod +x "$work/bin/curl"
export CALL="$work/call" GITHUB_SERVER_URL=https://example.invalid GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=7
notify() { env "$@" "$work/ci/tools/notify-discord.sh" 'CI "Deep" failed'; }
want "no token" 0 notify DISCORD_BOT_TOKEN=
[ ! -e "$CALL.args" ] || fail "no token must not send"
want "a message" 0 notify DISCORD_BOT_TOKEN=t0ken DISCORD_CHANNEL_BUILDS=42
grep -q 't0ken' "$CALL.stdin" || fail "the token must be sent"
! grep -q 't0ken' "$CALL.args" || fail "the token must not be an argument"
grep -qF 'o/r: CI \"Deep\" failed. https://example.invalid/o/r/actions/runs/7' \
    <<<"$(tr -d '\n' <"$CALL.args")" || fail "the message or its link is wrong"
want "a refused message" 22 notify DISCORD_BOT_TOKEN=t0ken DISCORD_CHANNEL_BUILDS=42 CURL=22
echo "verdicts: ok"
