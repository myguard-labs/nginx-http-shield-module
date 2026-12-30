# CI

Two workflows start on their own, plus the weekly version bump. Everything else is
a `workflow_call` file that they use, so no job exists twice.

- **`ci.yml`, on a pull request:** quick checks of what the change touches, on nginx
  mainline. A documentation change runs only the linters.
- **`ci-deep.yml`, monthly and by hand:** everything slow, on every supported server,
  and whatever does not depend on the change. Run it on a branch before a release or a
  risky merge: `gh workflow run ci-deep.yml --ref BRANCH`, with `-f part=valgrind` for
  one part.

| Workflow | Pull request | CI Deep |
|---|---|---|
| `ci.yml` | starts the checks below | |
| `ci-deep.yml` | | starts the checks below; also C line coverage, red under 92% |
| `lint.yml` | always: `ci/linter/run-all.sh` and the controls that prove each checker can fail, the tests of the CI tooling, and the tests that need no server (deployment checker, monitoring kit, AbuseIPDB reporter with 95% coverage) | |
| `build-test.yml` | nginx mainline: build, the module loads, bad config is refused, strict `-Werror` compile, unit tests, Test::Nginx, backend contract, runtime suite, six metrics collectors | also nginx stable and Angie, and the unit tests as a 32-bit binary |
| `prober.yml` | nginx mainline with the test harness: allocation failures, exact counters, CVE controls, allowlist, gzip, PHP boundary, FastCGI handoff, private destinations; for source changes also under ASan and UBSan | also Angie |
| `asan.yml` | source changes: Test::Nginx, backend contract and rejected reloads under ASan and UBSan | and 10 minutes of mixed requests, with leak detection |
| `fuzzing.yml` | source changes: replay the corpus and the regressions, seconds | and 4 hours of fuzzing per target |
| `security-scanners.yml` | flawfinder (4 and up), clang-tidy (`cert-*`, `security.*`), GCC `-fanalyzer`, semgrep over every tracked file, zizmor online; all block | the same with newer rules, and the pinned dependencies against OSV |
| `valgrind.yml` | | 10 minutes of mixed requests under Memcheck and under Helgrind |
| `codeql.yml` | | CodeQL `security-extended`, the module's own sources only |
| `windows-build.yml` | | MSVC static and MinGW-w64 dynamic: build, registration, a refused directive, a passed and a blocked request |
| `bump.yml` | | weekly instead: opens a pull request with newer pins |

`ci/tools/ci-changes.sh` decides what a change touches; a path it does not know runs
everything. Require only the check `gate` in branch protection: it is red when a
selected job did not pass or did not run, and its name stays when jobs change.

A failure is a red run, with an artifact where that helps. A failed monthly run is
also reported on Discord.

## Traps

**A job that a pull request can reach runs on a hosted runner.** The repository is
public, so such a job runs code of strangers. `ci/tools/check-workflow-runners.sh`
follows the calls from `ci.yml` and refuses every other runner.

**A red advisory check is about the pins, not about the change.** It asks OSV about
every version in `ci/dependency-inventory.json`. Move the pin; add a disposition there
only with evidence that the advisory does not apply. OSV being down is also red.

**Check a new source archive before merging a bump.** The bot records the digest of
what it downloaded. Compare that with the signature or digest that upstream publishes,
and write the evidence in the pull request.

**The prober needs its own build.** `TEST_HARNESS=1` compiles an endpoint into the
module that a package never has. It does not use the build cache, whose key does not
know that switch.

**The ASan server is a static build.** A sanitizer runtime has to be in the
executable: a `.so` in a plain nginx passes every test and checks nothing.

**CodeQL builds in `module` mode without ccache.** It analyses what the build compiles,
so a full build reports on nginx itself, and a ccache hit compiles nothing.

**A manual run passes numbers as text.** Without `fromJSON()` the called workflow never
starts, and the run shows no job and no log for it. `ci/linter/lint-ci-inputs.sh`
checks this.

**Every job that binds ports has its own 64 ports** (`TEST_BASE_PORT`): self-hosted
runners share a host. `ci/linter/lint-ci-ports.sh` checks that they do not overlap.
