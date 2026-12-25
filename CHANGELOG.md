# Changelog

All notable changes to this plugin are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Entries are generated
by `tools/plugin_release.py` from conventional commits when a pull request lands on `main`.

## [1.6.0] - 2026-12-25

### Added

- One file that runs the whole pipeline

### Fixed

- Drop the unused __future__ import from the bundler

### Changed

- Let the build tool state the package size

[1.6.0]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.6.0

## [1.5.1] - 2026-12-25

### Fixed

- Never scan the scanner's own rule tables

[1.5.1]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.5.1

## [1.5.0] - 2026-12-25

### Added

- Package the skill for Agensi

[1.5.0]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.5.0

## [1.4.2] - 2026-12-25

### Fixed

- Render review comments as paragraphs

[1.4.2]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.4.2

## [1.4.1] - 2026-12-25

### Fixed

- Say what changed on the line, not what was planned

[1.4.1]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.4.1

## [1.4.0] - 2026-12-25

### Added

- A pull request body a reviewer can finish

[1.4.0]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.4.0

## [1.3.2] - 2026-12-25

### Fixed

- Pin GitHub Actions to commit SHAs

[1.3.2]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.3.2

## [1.3.1] - 2026-12-25

### Fixed

- Scan scope and prose, not just text

[1.3.1]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.3.1

## [1.3.0] - 2026-12-25

### Added

- Publish straight from the merge, no pull request needed

### Fixed

- Capture the bump output before reading it back

[1.3.0]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.3.0

## [1.2.0] - 2026-12-25

### Added

- Edit go.mod, pom.xml and .csproj pins in place
- Comment on the manifest line a dependency fix changed

### Fixed

- Split a package's editable and lockfile-pinned copies

### Changed

- Let a stored token open the release PR

[1.2.0]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.2.0

## [1.1.2] - 2026-12-25

### Fixed

- Let a model's finding title survive into the pull request

### Changed

- Keep the manual route visible whatever the failure was
- Name the setting that blocks the release PR, and survive a rerun

[1.1.2]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.1.2

## [1.1.1] - 2026-12-25

### Fixed

- Raise the floor of a range without widening it

[1.1.1]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.1.1

## [1.1.0] - 2026-12-25

First public release. The plugin is usable end to end: scan a repository, triage findings into
fix units, apply the deterministic fixes, and open one review-ready draft pull request.

### Added

- Dependency inventory for npm/yarn/pnpm, PyPI/poetry/uv, Go, Cargo, Bundler, Composer, Maven and
  NuGet, with batched OSV.dev lookups and an offline cache.
- High-precision static rules and a credential scanner that reports masked values and SHA-256
  fingerprints only, never the secret.
- A ranked model-review queue for vulnerability classes that have no advisory feed, plus `merge` to
  bring model-authored findings back into the same contract as OSV findings.
- `remediate.py`: exact-pin and declared-floor upgrades inside the installed major version, refusal
  of major jumps, revert on failed tests, per-unit decisions, and the reviewer-facing PR body.
- `publish_pr.py`: commits the branch, pushes without a token in the URL, opens one draft PR with
  labels, reviewers and inline review comments.
- `vuln-remediation` skill with a frontier-class catalogue, triage policy, PR contract and ecosystem
  notes, and a `/remediate-vulnerabilities` command.
- CI/CD: reusable `ci` gate, a `release` workflow that versions, packages and publishes a
  reproducible bundle on every merge, and a `plugin-refresh` workflow that starts an OpenHands
  conversation to update the catalogue after each merge and on a weekly schedule.

### Fixed

- Multiple advisories for one package no longer downgrade it to the lowest fixed version.
- Version targets respect the installed major instead of jumping to the newest release.
- `--fail-on none` no longer behaves like `--fail-on critical`.
- A PR can no longer describe changes the branch does not contain; uncommitted work is committed
  first, and `.vulnscan/` artefacts are excluded via `.git/info/exclude`.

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
[1.1.0]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v1.1.0
