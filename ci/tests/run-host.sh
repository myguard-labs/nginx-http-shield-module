#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tests/run-host.sh -- the tests that need no server: the drivers of the live
# tests, the deployment checker, the monitoring kit and the AbuseIPDB reporter.
#
#   ci/tests/run-host.sh
#
# Needs python3 with pytest and pytest-cov, and promtool. The groups run at the
# same time and each transcript is printed whole.
# Exit: 0 all passed, 1 one or more failed.
#
# Extend: add a function and its name to `groups`.
# shellcheck disable=SC2329  # the functions are called by name
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2

# The live tests themselves run in build-test.yml and prober.yml. These check that
# their drivers cannot pass by accident: compiler, environment, `python -O`.
drivers() {
    python3 -m unittest discover -s ci/tests -p test_config_environment.py &&
        python3 -m unittest discover -s ci/tests -p test_allowlist_environment.py &&
        python3 ci/tests/test_config_lifetime_compiler.py -v &&
        python3 ci/tests/test_allowlist_compiler.py -v &&
        python3 -m unittest -v ci/tests/test_allowlist_mode.py &&
        python3 ci/tests/test_optimization_guards.py &&
        python3 ci/tests/test_cve_cleanup.py &&
        python3 ci/tests/test_fanalyzer_args.py -v
}

# With a wrong expectation the checker's test must fail, and for that reason.
deployment() {
    python3 ci/tests/test_deployment_checker.py -v || return 1
    if python3 ci/tests/test_deployment_checker.py --faulty-expected \
        -k test_unsafe_golden >"$out/control" 2>&1; then
        echo "the faulty diagnostic control passed"
        return 1
    fi
    grep -F "missing expected diagnostic: {'deliberately_wrong_diagnostic'}" "$out/control"
}

monitoring() {
    promtool check rules contrib/prometheus-alerts.yml &&
        promtool check config contrib/prometheus-scrape.yml &&
        promtool test rules ci/tests/shield-alerts-test.yml &&
        python3 ci/tests/test_operator_kit.py &&
        python3 -m unittest discover -s ci/tests -p 'test_scraper*.py'
}

reporter() {
    python3 -m pytest -q -p no:cacheprovider ci/tests/test_reporter_import_guard.py &&
        python3 -m pytest -q -p no:cacheprovider reporter/test_abuseipdb_reporter.py \
            ci/tests/test_reporter_boundaries.py ci/tests/test_reporter_verdicts.py \
            --cov=. --cov-report=term-missing --cov-fail-under=95
}

groups=(drivers deployment monitoring reporter)
out="$(mktemp -d)" || exit 2
trap 'rm -rf "${out:?}"' EXIT

pids=()
for g in "${groups[@]}"; do
    "$g" >"$out/$g" 2>&1 &
    pids+=("$!")
done
rc=0
for i in "${!groups[@]}"; do
    g="${groups[$i]}"
    if wait "${pids[$i]}"; then
        echo "ok   $g"
    else
        echo "FAIL $g"
        rc=1
    fi
    sed 's/^/       | /' "$out/$g"
done
exit "$rc"
