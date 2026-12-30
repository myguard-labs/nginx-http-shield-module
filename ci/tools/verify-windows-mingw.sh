#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/verify-windows-mingw.sh -- check the dynamic MinGW build in the current
# directory, an nginx source tree: a good directive is accepted, an unknown one
# refused, a benign request passes and an SQL injection is blocked.
#
# Env: TEST_BASE_PORT. Exit: 0 all passed. windows-build.yml calls it in MSYS2.
set -euo pipefail

url="http://127.0.0.1:${TEST_BASE_PORT:?}/"
test -f objs/nginx.exe
test -f objs/ngx_http_shield_module.so
mkdir -p conf logs temp html
printf 'ok\n' >html/index.html

write_conf() {
    cat >conf/nginx.conf <<CONF
load_module objs/ngx_http_shield_module.so;
events { worker_connections 64; }
http { server { listen 127.0.0.1:$TEST_BASE_PORT; location / { $1 } } }
CONF
}
status() { curl.exe -s -o NUL -w '%{http_code}' "$1" || true; }

write_conf 'shield_NOT_A_DIRECTIVE on;'
if ./objs/nginx.exe -p . -c conf/nginx.conf -t 2>&1; then
    echo 'bogus directive accepted'
    exit 1
fi
write_conf 'shield block; root html;'
./objs/nginx.exe -p . -c conf/nginx.conf -t

./objs/nginx.exe -p . -c conf/nginx.conf &
nginx_pid=$!
trap './objs/nginx.exe -p . -c conf/nginx.conf -s stop || true; wait "$nginx_pid" || true' EXIT
for _ in $(seq 1 30); do
    [ "$(status "$url")" = 200 ] && break
    sleep 0.2
done
code="$(status "$url")"
[ "$code" = 200 ] || {
    echo "benign request returned $code, want 200"
    exit 1
}
code="$(status "$url?q=%27%20or%201%3D1--")"
[ "$code" = 403 ] || {
    echo "attack request returned $code, want 403"
    exit 1
}
