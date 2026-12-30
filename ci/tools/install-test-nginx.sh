#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/install-test-nginx.sh -- install the one Test::Nginx that CI uses.
#
# cpanm runs install code as root, so the archive has a fixed version and digest.
# Both are also in ci/dependency-inventory.json; the lint job compares them.
# Exit: 0 installed or already there, else the download, digest or install failed.
set -euo pipefail

TEST_NGINX_SHA256="8b47ac9d3489ab2289cb2d8bbdbf059878b8fef222b6fe74ad6148e1a280a6dc"
TEST_NGINX_URL="https://cpan.metacpan.org/authors/id/A/AG/AGENT/Test-Nginx-0.32.tar.gz"

want="${TEST_NGINX_URL##*/Test-Nginx-}"
have="$(perl -MTest::Nginx -e 'print $Test::Nginx::VERSION' 2>/dev/null || true)"
if [ "$have" = "${want%.tar.gz}" ]; then
    echo "Test::Nginx $have is installed"
    exit 0
fi

sudo=()
[ "$(id -u)" -eq 0 ] || sudo=(sudo)
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT
curl -fsSL --retry 3 "$TEST_NGINX_URL" -o "$tmp/test-nginx.tar.gz"
echo "$TEST_NGINX_SHA256  $tmp/test-nginx.tar.gz" | sha256sum -c -
"${sudo[@]}" cpanm --notest --quiet "$tmp/test-nginx.tar.gz"
