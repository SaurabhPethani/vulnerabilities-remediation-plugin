# Vulnerabilities remediation plugin

Every frontier-model release resets the security baseline: new vulnerability classes become
practical, old dependencies become exploitable, and thousands of repositories inherit the same
problem at once. The work lands on many teams in many organisations, and it is the same work every
time: find it, prove it, fix it small, and get an engineer to actually look at it.

This plugin turns that loop into one on-demand agent workflow: scan a repository, reason about the
new classes that no advisory feed covers yet, apply the smallest safe fix, and open a **draft** pull
request whose body tells a reviewer what changed, why, what could break, and how to verify it.

It never merges. It never rotates a secret. It never hides a finding.

## What it does

```
scan ─────────────► reason ──────────► fix ──────────► verify ─────────► publish
OSV advisories      model review of    exact version    repo's own       draft PR + inline
lockfile parsers    the code against   bumps, minimal   tests/build,     comments, labels,
static rules        the frontier       patches, tests   revert on fail   reviewer questions
secrets scan        catalogue
```

| Stage | Script | Output |
| --- | --- | --- |
| Inventory + advisories + static rules + secrets | `vulnscan.py scan` | `findings.json`, `report.md`, `semantic-tasks.md` |
| Model review of code classes | agent + `vulnscan.py merge` | findings with `source: semantic` |
| Deterministic fixes | `remediate.py` | edited manifests, `remediation.json` |
| Hand-authored fixes recorded | `record_fix.py` | updated `pr-body.md` |
| Push + open PR | `publish_pr.py` | draft PR with per-finding evidence |

Two kinds of evidence, deliberately separate:

- **Deterministic**: OSV advisories for the exact installed versions, regex rules for dangerous
  sinks, high-precision credential shapes. Reproducible, and the report says which rule fired.
- **Model reasoning**: prompt injection, excessive tool authority, model output used as code/SQL/HTML,
  MCP and CI supply chain, hallucinated dependencies, vector-store tenancy. No CVE feed exists for
  these yet, so the plugin ships a catalogue (`references/vuln-catalog.md`) and a ranked review
  queue, and requires every claimed finding to name an input, a sink, and a line that exists.

## Quick start

The plugin has no Python dependencies; it uses the standard library and `git`.

Run it directly against any repository:

```bash
python3 skills/vuln-remediation/scripts/vulnscan.py scan --root /path/to/repo --out /tmp/scan
cat /tmp/scan/report.md
```

Then fix the mechanical part and preview the PR without touching GitHub:

```bash
python3 skills/vuln-remediation/scripts/remediate.py \
  --scan /tmp/scan/findings.json --root /path/to/repo --out /tmp/scan \
  --repo owner/name --min-severity high --branch vulnfix/2026-01-01

python3 skills/vuln-remediation/scripts/publish_pr.py \
  --root /path/to/repo --scan /tmp/scan/findings.json \
  --remediation /tmp/scan/remediation.json \
  --repo owner/name --base main --head vulnfix/2026-01-01 --dry-run
```

Publishing for real (draft by default):

```bash
GITHUB_TOKEN="$GITHUB_TOKEN" python3 skills/vuln-remediation/scripts/publish_pr.py \
  --root /path/to/repo --scan /tmp/scan/findings.json \
  --remediation /tmp/scan/remediation.json \
  --repo owner/name --base main --head vulnfix/2026-01-01 \
  --push --draft --reviewers octocat
```

As an OpenHands plugin, install the repository (Agent Canvas → Customize → Plugins, or
`~/.openhands/plugins`), then either ask for a security review in plain language or run the
slash command:

```
/remediate-vulnerabilities owner/name
```

The `vuln-remediation` skill carries the full procedure and the guardrails; the command is a
shortcut into it.

## What the pull request looks like

Every PR is a draft, labelled `needs-security-review`, and structured for a decision rather than a
diff:

- **Summary**: findings by severity, how many are fixed here, how many are left for a human.
- **Per finding**: identifiers (CVE/CWE), the installed version and the target, the evidence
  (`file:line`, the query, the sink), why it matters, what changed, the risk of the change, how to
  verify it, and **the one question the reviewer must answer**.
- **Left for a human**: transitive lockfile updates, major upgrades, secrets needing rotation,
  auth/crypto logic — each with the reason and the next step.
- **How to verify**: runnable commands, not "run the tests".
- **Review checklist** and **provenance/limits**: scan date, data source, model, and what the scan
  cannot see.
- **Inline comments** anchored to the changed lines, one per applied fix unit.

Example bodies are produced by tests, so the required sections cannot silently disappear.

## Safety model

| Risk | Control |
| --- | --- |
| Agent pushes to `main` | `publish_pr.py` refuses head == base; `gitops.push_branch` rejects `main`/`master` |
| Agent force-pushes or rewrites history | no force flags exist in the codebase |
| Agent auto-merges | no merge call exists; the PR is created as a draft |
| Secret leaks into logs, PR body or model context | matches are masked at detection, only a SHA-256 fingerprint and length are stored |
| Secret "fixed" by deleting the line | the finding stays `rotate-secret` and the report says rotation comes first |
| Wrong version applied | all advisories for one package collapse to the highest published fix; a downgrade is impossible |
| Breaking upgrade merged quietly | major jumps require `--allow-major`, otherwise `needs-human` |
| Change breaks the build | `--run-tests` reverts every edit when the command fails |
| Agent edits outside the repository | every write resolves the path and refuses `..`/absolute paths |
| Finding suppressed instead of fixed | the skill forbids suppressions; the PR lists unfixed findings with reasons |
| Source code sent to a third party | only package name + version reach osv.dev; `--offline` uses cache only |
| Token in argv, URL or reflog | git auth is passed through `GIT_CONFIG_*` environment variables, never a URL |
| PR describes changes the branch does not contain | uncommitted work is committed first (`--no-commit` refuses instead), with a message built from the applied units |
| Scan artefacts committed by accident | `.vulnscan/` is added to `.git/info/exclude` before staging |

## What is automated, and what is not

Automated: exact-pin bumps within a major version, including range-floor raises that preserve the
operator (`^`, `~`, `>=`), and the PR assembly.

Not automated, by design: lockfile regeneration for transitive dependencies, major version jumps,
code patches for injection sinks, credential rotation, auth/crypto/session changes, migrations.
Those are reported with a concrete recommendation and, when the agent has read the code, a proposed
patch that still needs review.

## The data contract

`findings.json` is the hand-off between stages:

```json
{
  "schema_version": "1.0",
  "scan": {"root": "...", "generated_at": "...", "offline": false, "osv_queries": 12, "model": "..."},
  "inventory": {"total_packages": 120, "ecosystems": {"npm": {"packages": 120, "manifests": ["package-lock.json"]}}},
  "findings": [
    {
      "id": "VR-0001",
      "source": "osv | pattern | secret | semantic",
      "kind": "dependency | code | secret | config",
      "title": "...",
      "severity": "critical | high | medium | low | info | unknown",
      "confidence": "high | medium | low",
      "location": {"file": "package-lock.json", "line": 42, "snippet": "..."},
      "cve": ["CVE-..."], "cwe": ["CWE-..."],
      "package": "lodash", "installed_version": "4.17.20", "fixed_versions": ["4.17.21"],
      "reachability": "confirmed | likely | unknown | unlikely",
      "evidence": "...", "impact": "...", "reviewer_focus": "...",
      "fix": {"strategy": "bump | lockfile | patch | config | rotate-secret | manual",
              "target_version": "4.17.21", "automated": true, "breaking_change_risk": "low"}
    }
  ],
  "fix_units": [{"id": "FU-001", "title": "...", "finding_ids": ["VR-0001"], "automated": true}],
  "semantic_review": {"tasks": [{"id": "SEM-01", "path": "api/chat.py", "reasons": ["..."], "focus": ["..."]}]},
  "summary": {"total_findings": 1, "by_severity": {}, "by_source": {}},
  "warnings": []
}
```

`remediation.json` adds the decisions: per unit `status` (`applied`, `needs-human`, `failed`,
`skipped`), the change bullets, verification steps, and the test result.

## Extending it

- **New detection rule**: add an entry to `skills/vuln-remediation/scripts/vulnlib/rules/patterns.json`
  or `secrets.json`. Tests assert the fixture rules fire and that safe look-alikes do not.
- **New ecosystem**: add a parser in `vulnlib/parsers.py` and a fixture test. Set `declared` only
  when the file you can edit holds the exact version.
- **New vulnerability class**: add a section to `references/vuln-catalog.md` with look-fors,
  evidence, fix, and false-positive traps. This is the file to update after each model release.
- **Different code host**: `publish_pr.py` talks to the GitHub REST API. The git layer in
  `vulnlib/gitops.py` is already host-agnostic.

## Tests

```bash
python3 -m pytest tests -q
```

The suite covers parsers, version comparison (semver, PEP 440), CVSS v3 scoring, secret masking,
rule precision, the review queue, fix-unit grouping, remediation safety (major-jump refusal, path
traversal, revert on failed tests, multi-advisory collapse), PR rendering, publish dry-run, and the
full scan → merge → remediate → record → publish flow with a stubbed advisory feed.

## Known limits

- Dependency coverage is limited to the manifests in `references/ecosystems.md`; unsupported
  formats are invisible and the report says so.
- Static rules find shapes, not data flow. They are leads for the model pass, not verdicts.
- Review-queue ranking is heuristic. A file outside the queue can still be vulnerable.
- Advisories lag disclosure. "No findings" is not "no vulnerabilities".
- GitHub only for PR creation.

## Layout

```
plugin.json                              # Agent Plugins 1.0.0 manifest
skills/vuln-remediation/
├── SKILL.md                             # the workflow and its guardrails
├── references/{vuln-catalog,triage-policy,pr-template,ecosystems}.md
└── scripts/
    ├── vulnscan.py                      # scan | render | merge | inventory
    ├── remediate.py                     # deterministic fixes + PR body
    ├── record_fix.py                    # record hand-authored fixes
    ├── publish_pr.py                    # push + draft PR + inline review
    └── vulnlib/                         # parsers, OSV client, rules, triage, report, git
dev.openhands/commands/remediate-vulnerabilities.md
tests/                                   # pytest suite + vulnerable fixtures
```

## License

Apache-2.0.
