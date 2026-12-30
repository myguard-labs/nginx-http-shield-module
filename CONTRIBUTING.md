# Contributing

Contributions are welcome. Keep each pull request focused, preserve nginx
style, and include the regression control with every behavior change.

## Before opening a pull request

1. Build the pinned debug target with `ci/tools/ci-build.sh`.
2. Run affected native, Python, Test::Nginx, fuzz, sanitizer, or policy tests.
3. Run `ci/linter/run-all.sh`; do not suppress or weaken a failing control.
4. Update the README when behavior, directives, or defaults change, and
   `.github/CI.md` when CI changes.

A pull request runs quick checks of what it touches (`.github/workflows/ci.yml`).
Other servers, soaks, Valgrind, timed fuzzing, CodeQL, coverage and Windows run
monthly in CI Deep, or by hand on a branch. Jobs that a pull request can reach use
hosted runners. [.github/CI.md](.github/CI.md) has the details.

Native fixes need normal, boundary, malformed/error, negative, and compatibility
controls where applicable. A security or correctness regression test must be
seen failing against the faulty behavior before it is credited. New untrusted
parsers need a fuzz target or an explicit evidence-backed reason one cannot
exercise shipped code.

Commits must be signed, use an imperative subject of at most 72 characters, and
contain no authorship trailers unrelated to the human author. Never put secret
values in source, logs, command arguments, commits, or pull-request text.

Security reports and questions that should not be public can be sent to
`github@myguard.nl`.
