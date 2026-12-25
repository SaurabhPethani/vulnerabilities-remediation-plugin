# Repository guidance

A portable Agent Plugins package (root `plugin.json`) that scans a repository for vulnerabilities,
reasons about classes with no advisory feed, and opens a review-ready draft PR. Read
`skills/vuln-remediation/SKILL.md` before changing behaviour: it is the operating procedure and the
source of the guardrails.

## Layout

- `plugin.json` — Agent Plugins 1.0.0 manifest. Must keep `$schema` and `name`.
- `skills/vuln-remediation/SKILL.md` — workflow, commands, non-negotiable rules.
- `skills/vuln-remediation/references/` — vulnerability catalogue, triage policy, PR contract,
  ecosystem notes. Prose is part of the product; keep it specific.
- `skills/vuln-remediation/scripts/vulnscan.py` — `scan`, `render`, `merge`, `inventory`.
- `skills/vuln-remediation/scripts/remediate.py` — manifest editors, fix plan, PR body.
- `skills/vuln-remediation/scripts/record_fix.py` — records hand-authored fixes.
- `skills/vuln-remediation/scripts/publish_pr.py` — git push + GitHub REST (draft PR, labels,
  reviewers, inline review).
- `skills/vuln-remediation/scripts/vulnlib/` — models, parsers, OSV client, CVSS, versions, rules
  engine, triage, semantic queue, report rendering, gitops. Rules live in `vulnlib/rules/*.json`.
- `tests/` — pytest suite; `tests/fixtures/vulnerable-{python,node}` are intentionally vulnerable.
- `tools/plugin_release.py` — version decision from conventional commits, changelog, reproducible
  bundle, layout verification. Owns `CHANGELOG.md`; never hand-edit version or changelog sections.
- `tools/dispatch_refresh.py` + `tools/refresh_prompt.md` — start the OpenHands conversation that
  refreshes the catalogue after a model release. The prompt is the contract with that agent.
- `.github/workflows/ci.yml` — reusable gate (lint, tests 3.11–3.13, offline scan, package).
- `.github/workflows/release.yml` — on merge to `main`: bump, tag, publish the bundle.
- `.github/workflows/plugin-refresh.yml` — on merge, weekly, manual: dispatch the agent refresh.

## Commands

```bash
python3 -m pytest tests -q
python3 -m pyflakes skills/vuln-remediation/scripts tests tools
python3 skills/vuln-remediation/scripts/vulnscan.py scan --root tests/fixtures/vulnerable-python --out /tmp/scan
python3 skills/vuln-remediation/scripts/remediate.py --scan /tmp/scan/findings.json --root <copy-of-repo> --out /tmp/scan

# release pipeline, locally
python3 tools/plugin_release.py verify --root .
python3 tools/plugin_release.py version --root .
python3 tools/plugin_release.py bump --root . --apply --out dist
python3 tools/plugin_release.py build --root . --out dist
python3 tools/plugin_release.py notes --root . --version <x.y.z>

# refresh brief, without spending a conversation
python3 tools/dispatch_refresh.py --repo owner/repo --model <model> --dry-run
```

There is no build step and no runtime dependency beyond the Python 3.11+ standard library and `git`.
`tests` needs `pytest`.

## Conventions

- Keep every script runnable from any working directory: they insert their own directory on
  `sys.path` and import `vulnlib` as a package.
- Findings are dataclasses in `vulnlib/models.py`; the JSON shape is a contract used by all stages.
- A `Package` gets `declared` only when the file it came from holds the version we can edit. That
  flag decides whether a fix may be automated.
- Rules are data, not code. Add JSON and a test; keep rule ids stable.
- Tests must not depend on the machine: `tests/conftest.py` sets `GIT_AUTHOR_*`/`GIT_COMMITTER_*`
  because CI runners have no git identity and several tests commit. Local runs hide this, since a
  developer's `~/.gitconfig` supplies one. Verify with
  `env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null python3 -m pytest tests -q`.
- Tests must not hit the network. Stub `OsvClient.query_batch`/`get_vuln` as `tests/test_e2e.py` does.
- Fixture secrets are fake. Never replace them with realistic-looking live credentials.

## Safety invariants (do not regress)

- No merge, no force-push, no push to `main`/`master`, no ready-for-review default.
- Secret values never appear in outputs; only masked forms and SHA-256 fingerprints.
- All writes resolve inside the target root; `_safe_path` enforces it.
- Multiple advisories for one package collapse to the highest fixed version (no downgrades).
- Major upgrades require `--allow-major`; a failed `--run-tests` command reverts every edit.
- Only package name + version leave the machine (osv.dev); `--offline` must work from cache.

## Gotchas

- `tests/fixtures/*` are scanned by tests; adding a file there can change expected rule counts.
- `parsers.discover` drops manifest rows when a lockfile exists for that ecosystem; add new
  lockfile names to `lock_names` or versions will double-report. The declaration is carried onto the
  surviving row (`declared`, `declared_in`) only when `constraints.satisfies(declared, version)` is
  not False — never assume a lockfile row is the copy a manifest declares.
- `vulnscan` writes the fix units into `findings.json`; `remediate` and `publish_pr` consume them.
  Changing how units are grouped only takes effect on a fresh scan - reusing an old scan silently
  reproduces the old grouping.
- Dependency units are grouped by package *and* by whether the copy is editable (`bump`) or
  lockfile-pinned (`lockfile`). Grouping them together makes a package unfixable whenever one
  transitive copy is also vulnerable, which is what happened to postcss on a real repository.
- Pull request bodies are budgeted (`report.PR_BODY_LIMIT`) because GitHub rejects anything over
  65,536 characters; a real 124-finding scan rendered 90 KB and the PR could not be created at all.
  `publish_pr` truncates as a last resort, and validates `--base` against the repository's default.
- Rendered PR bodies are asserted in `tests/test_pipeline.py`; changing section titles breaks tests
  on purpose, because reviewers depend on them.
- The plugin targets GitHub for PR creation. Git operations are host-agnostic.
- Bundle builds must stay reproducible: sorted paths, `date_time=(1980, 1, 1, 0, 0, 0)`, fixed
  compress level. A test compares two builds byte for byte; do not add wall-clock data or hashes of
  the working tree to the archive.
- The PR body has two budgets in `vulnlib/report.py`: `PR_BODY_LIMIT` (GitHub rejects past 65,536) and
  `REVIEW_BUDGET` (~18k, past which nobody reads it). Allocation is: terse section for every unit first,
  then upgrade the rest by `applied` before `needs-human`, then severity. Never let a new field push the
  body past the review budget - add it to a section, not to every section.
- Lockfile units sharing a manifest are grouped for display only (`_group_lockfile_units`); the
  remediation data keeps one unit per package so a human can still act on each.
- Scan scope lives in `vulnlib/ignore.py`: `iter_files` is the single walk every scanner uses, so a
  new scanner gets `.vulnignore` for free. `ALWAYS_DIR_NAMES` cannot be re-included; `DEFAULT_DIR_NAMES`
  can, with `!`. Prose suppression is `vulnlib/spans.py`; it is a lexer, not a parser, so it must never
  raise on broken source - an unterminated string ends at EOF.
- A rule that must match inside a string literal sets `scan_context: "any"` in `patterns.json`.
  Without it the match is suppressed as prose, which is what the model detector `AI-002` needs.
- Any workflow step that writes a git object (`git tag -a`, `git commit`) must configure
  `user.name`/`user.email` first. Runners have no identity, and the failure (`fatal: empty ident
  name`) only appears when that step actually runs, so it survives every passing CI run.
- Both release paths publish through `tools/release_publish.sh` so a fix to tagging or asset upload
  cannot land on one path only; `tests/test_workflows.py` asserts both call it.
- In `RELEASE_MODE=pr`, `release.yml` opens the release pull request with the workflow token, which GitHub blocks unless
  *Settings -> Actions -> General -> Workflow permissions -> Allow GitHub Actions to create and
  approve pull requests* is enabled. The step detects that refusal and prints the fix, because the
  error GitHub itself returns names no setting.
- Only `release.yml` writes to `main`, and only the generated bump (`plugin.json`, `CHANGELOG.md`)
  on the default path: `open-pr` mode commits the bump, pushes `HEAD:main` and publishes in the same
  run, because the workflow token cannot open a pull request without an admin-enabled setting.
  `RELEASE_MODE=pr` switches back to the reviewable `release/vX.Y.Z` PR. `ci.yml` and
  `plugin-refresh.yml` must never grow a `git push origin HEAD:main`, and `tests/test_workflows.py`
  fails if a second one appears anywhere.
- Both `release.yml` and `plugin-refresh.yml` skip bot commits, and refresh skips when a refresh PR
  was opened in the last day; keep those guards or merges will loop.
- Conventional commit prefixes drive the version: `feat` → minor, `fix`/`perf`/`security` → patch,
  `!`/`BREAKING CHANGE` → major, everything else → no release. Merge commits are ignored.
- `dist/` is generated; it is git-ignored and must never be committed.
- The refresh agent is told not to touch `plugin.json` version or `CHANGELOG.md`. If you change that
  contract, update `tools/refresh_prompt.md` and `tests/test_dispatch.py` together.
