# Changelog

All notable changes to this plugin are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Entries are generated
by `tools/plugin_release.py` from conventional commits when a pull request lands on `main`.

## [1.0.0] - 2026-12-25

### Added

- `vulnscan.py`: dependency inventory for npm/yarn/pnpm, PyPI/poetry/uv, Go, Cargo, Bundler,
  Composer, Maven and NuGet; batched OSV queries with an offline cache; high-precision static
  rules; a credential scanner that masks matches; a ranked model-review queue; and `merge` for
  model-authored findings.
- `remediate.py`: exact-pin and declared-floor upgrades inside the installed major version,
  refusal of major jumps, revert on failed tests, per-unit decisions in `remediation.json`, and
  the reviewer-facing pull request body.
- `record_fix.py`: keeps the PR body truthful after hand-authored fixes.
- `publish_pr.py`: commits the branch, pushes without a token in the URL, opens one draft PR with
  labels, reviewers and inline review comments, and refuses to publish from the default branch.
- `vuln-remediation` skill with a frontier-class vulnerability catalogue, triage policy, PR
  contract and ecosystem notes; `/remediate-vulnerabilities` slash command.
- CI/CD: a reusable `ci` workflow, a `release` workflow that versions, packages and publishes a
  reproducible bundle on every merge, and a `plugin-refresh` workflow that starts an OpenHands
  conversation to update the catalogue after each merge and on a weekly schedule.

[1.0.0]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.0.0
