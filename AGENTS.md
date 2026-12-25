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

## Commands

```bash
python3 -m pytest tests -q
python3 skills/vuln-remediation/scripts/vulnscan.py scan --root tests/fixtures/vulnerable-python --out /tmp/scan
python3 skills/vuln-remediation/scripts/remediate.py --scan /tmp/scan/findings.json --root <copy-of-repo> --out /tmp/scan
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
  lockfile names to `lock_names` or versions will double-report.
- Rendered PR bodies are asserted in `tests/test_pipeline.py`; changing section titles breaks tests
  on purpose, because reviewers depend on them.
- The plugin targets GitHub for PR creation. Git operations are host-agnostic.
