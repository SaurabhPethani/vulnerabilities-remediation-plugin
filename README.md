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
OSV advisories      model review of    pin and floor    repo's own       draft PR + inline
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

### What a scan leaves alone

A report is only useful if everything in it can be acted on, so scope is explicit and recorded in
`findings.json` under `scan.scope`:

- `node_modules`, `vendor`, `dist`, `build`, `.venv`, `target`, `site-packages` and similar trees are
  always skipped. Nobody can fix a dependency inside them.
- `fixtures/`, `testdata/`, `__fixtures__/`, `test-fixtures/` are skipped by default: material that
  is vulnerable on purpose would otherwise dominate the report. `!` re-includes one.
- Anything else goes in `.vulnignore` at the repository root - one glob per line, `#` comments,
  `!` to re-include, `dir/` for a prefix. This repository ignores `tests/` because its tests ship
  fake credentials and deliberately vulnerable manifests.

Sink rules also only fire outside comments and string literals, so `eval()` quoted in a docstring is
not a finding. Rules whose subject really is data - `AI-002` looks for an `npx` line inside a JSON
config - opt out with `scan_context: any`.

Pointed at its own repository, this plugin reports six mutable GitHub Actions refs and nothing else.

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

## Marketplace package

`python3 tools/build_single_file.py` generates `vuln-remediation.generated.py`: every module and both
rule tables in one file, for harnesses that run a script from a temporary copy and cannot see the
folder beside it. Modules appear verbatim under markers; the loader compiles its own sections.

`python3 tools/build_agensi_package.py` builds the skill-only package for
[Agensi](https://www.agensi.io) and checks it against their upload limits (100 files, 5 MB, text only,
one `SKILL.md`). The listing copy, the permissions statement the review reads, and the pricing
rationale live in [`docs/marketplace/agensi.md`](docs/marketplace/agensi.md).

## What the pull request looks like

Every PR is a draft, labelled `needs-security-review`, and structured for a decision rather than a
diff:

- **Summary**: findings by severity, how many are fixed here, how many are left for a human.
- **Per finding**: identifiers (CVE/CWE), the installed version and the target, the evidence
  (`file:line`, the query, the sink), why it matters, what changed, the risk of the change, how to
  verify it, and **the one question the reviewer must answer**.
- **Left for a human**: transitive lockfile updates, major upgrades, secrets needing rotation,
  auth/crypto logic — each with the reason and the next step. Lockfile units that share a manifest
  are shown as the one decision they are ("Refresh `pnpm-lock.yaml`: 12 packages, 108 advisories")
  rather than twelve separate tasks.
- **A body you can finish**: it degrades detail to stay under ~18k characters, because a body past
  that is a body that gets rubber-stamped. Space goes to what this PR changed first, then by
  severity; the full evidence stays in the scan report.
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
- **New ecosystem**: add a parser in `vulnlib/parsers.py` and a fixture test. Set `declared` to the
  constraint as written in the file, so `vulnlib/constraints.py` can raise its floor without
  touching the other bounds.
- **New vulnerability class**: add a section to `references/vuln-catalog.md` with look-fors,
  evidence, fix, and false-positive traps. This is the file to update after each model release.
- **Different code host**: `publish_pr.py` talks to the GitHub REST API. The git layer in
  `vulnlib/gitops.py` is already host-agnostic.

## Tests

```bash
python3 -m pytest tests -q
python3 -m pyflakes skills/vuln-remediation/scripts tests tools
python3 tools/plugin_release.py verify --root .
```

The suite covers parsers, version comparison (semver, PEP 440), CVSS v3 scoring, secret masking,
rule precision, the review queue, fix-unit grouping, remediation safety (major-jump refusal, path
traversal, revert on failed tests, multi-advisory collapse), PR rendering, publish dry-run, the
full scan → merge → remediate → record → publish flow with a stubbed advisory feed, and the release
tooling (version decisions, changelog ordering, bundle reproducibility, layout verification).

## CI/CD

Three workflows. Two are deterministic, one is not, and that split is the point.

```
merge to main ──> ci.yml (gate) ──> release.yml ──> decide
                                                    ├─ version already bumped?   -> tag + publish + Release
                                                    ├─ commits deserve a bump?   -> bump main, tag, publish
                                                    │                               (RELEASE_MODE=pr: release PR instead)
                                                    └─ nothing version-worthy?   -> exit quietly

merge to main ──┐
weekly cron   ──┼─> plugin-refresh.yml ──> OpenHands conversation
manual        ──┘                          └─ one PR: catalogue + rules + fixtures
                                              └─ merged? back to release.yml
```

`ci.yml` runs on every pull request and again as the reusable gate before a release: lint, tests on
Python 3.11–3.13, an offline scan of the fixture, a layout check, then a bundle build that is
unzipped and re-verified so a broken package cannot ship.

`release.yml` takes one of three paths, decided by `tools/plugin_release.py decide`:

| Situation | Mode | What happens |
| --- | --- | --- |
| `plugin.json` is newer than the last tag | `publish` | verify, build, tag `vX.Y.Z`, create the Release with the bundle, `sha256` and manifest |
| main has commits that deserve a bump | `open-pr` | bump `plugin.json` and `CHANGELOG.md` on main, tag it, publish the Release |
| neither | `none` | say so in the job summary and stop |

The bump is generated, never hand-written: `tools/plugin_release.py bump` rewrites two files, the
workflow commits exactly those two with `[skip release]` in the message, pushes, and runs
`tools/release_publish.sh` - the same script the `publish` path uses. That needs nothing beyond the
`contents: write` the workflow already holds, so a merge to main ships a release with no one in the
loop.

If you want a human to read the version and the changelog before it ships, set the `RELEASE_MODE`
repository variable to `pr`. The workflow then opens `release/vX.Y.Z` with the bump, the changelog
entry and a `release` label, and the merge publishes it. Opening that pull request is the one step
that needs permission a workflow token does not have by default: store a fine-grained token with
pull request write access as the `RELEASE_PR_TOKEN` secret, or let an admin allow *Settings →
Actions → General → Workflow permissions → Allow GitHub Actions to create and approve pull
requests*. Without either, the run fails with the reason, leaves `release/vX.Y.Z` pushed, and links
the compare page.

Version levels come from the conventional commits merged since the last tag (`feat:` → minor, `fix:`/`perf:`/`security:` → patch, `!` or `BREAKING CHANGE` → major,
`docs:`/`ci:`/`chore:` → no release, merge commits ignored).

Bundle builds are byte-for-byte reproducible: sorted paths, fixed timestamps, fixed compression
level. That is what makes the published sha256 worth checking, and why `verify --bundle` unzips the
archive and runs every script's `--help` before `gh release create` is allowed to run.

`plugin-refresh.yml` is the part that has to react to a new model. It does not generate content
itself — it starts one OpenHands conversation with `tools/refresh_prompt.md`, and the agent adds
new vulnerability classes to `references/vuln-catalog.md`, optionally a high-precision rule backed
by a new fixture, runs the four validation commands, and opens **one** draft PR labelled
`plugin-refresh`. The guardrails live in the prompt: no invented CVEs, no rule without a fixture,
no version bump, no second PR, and "nothing material this week" is an acceptable outcome. The
workflow refuses to dispatch when a refresh PR is already open or was opened in the last day, and
never runs on its own bot commits, so merges cannot loop.

Merging that PR is the human gate. The `feat(knowledge):` title then produces a minor release
through the same release path as any other change.

### One-time setup

| What | Where | Why |
| --- | --- | --- |
| `OPENHANDS_CLOUD_API_KEY` | repository secret | lets `plugin-refresh` start the agent conversation |
| `OPENHANDS_BASE_URL` | repository variable (optional) | self-hosted or Enterprise API host |
| `PLUGIN_REFRESH_MODEL` | repository variable (optional) | the model named in the brief and the PR title |
| `RELEASE_MODE` | repository variable (optional) | set to `pr` to review the bump in a release pull request; unset, the workflow bumps and tags on its own |
| Branch protection: allow the Actions bot to push tags and `release/*` branches | repository settings | the workflow tags releases, and in `pr` mode opens the release branch |

Without the secret, `plugin-refresh` does nothing and says so in the job summary; `ci` and
`release` keep working. To run a refresh by hand:

```bash
python3 tools/dispatch_refresh.py --repo owner/repo --model frontier-model-2026-01 \
    --focus "agent tooling and MCP" --dry-run   # inspect the brief first
```

Local release dry run:

```bash
python3 tools/plugin_release.py version --root .          # what a merge would produce
python3 tools/plugin_release.py bump --root . --apply     # version + changelog
python3 tools/plugin_release.py build --root . --out dist # zip, sha256, manifest
```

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
tools/
├── plugin_release.py                    # version, changelog, bundle, verify
├── dispatch_refresh.py                  # start the agent refresh conversation
└── refresh_prompt.md                    # the brief that agent receives
.github/workflows/{ci,release,plugin-refresh}.yml
CHANGELOG.md
```

## License

Apache-2.0.
