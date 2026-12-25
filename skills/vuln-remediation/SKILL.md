---
name: vuln-remediation
description: This skill should be used when the user asks to "scan a repository for vulnerabilities", "remediate CVEs", "patch security findings", "find security issues and open a PR", "run a security review with a frontier model", or mentions vulnerability remediation, security scanning, dependency CVEs, or hardening a codebase against newly discovered vulnerability classes.
triggers:
  - vulnerability
  - vulnerabilities
  - CVE
  - security scan
  - remediate
---

# Vulnerability remediation

Turn a repository into a reviewable security pull request: deterministic evidence first, a
model reasoning pass over the code for classes that have no advisory feed yet, then the
smallest change that removes the vulnerability, then a draft PR written for the engineer who
has to approve it.

The scanner never edits the repository. The fix stage edits only manifests it can prove it
understands, or code the agent has read. Publishing always produces a draft PR that a human
must merge.

## Resolve paths first

`<skill-dir>` below means this skill's own directory (the one containing this `SKILL.md`).
Resolve it before running anything, for example:

```bash
SKILL_DIR="$(dirname "$(find / -path '*/skills/vuln-remediation/SKILL.md' 2>/dev/null | head -1)")"
```

## What this needs

- **The whole folder, on disk.** The scripts import a `vulnlib` package next to them and read
  `vulnlib/rules/patterns.json`. Materialise this skill folder before running anything; a script
  copied out on its own will not run.
- **Network, two hosts, only the ones you ask for.** `api.osv.dev` receives package names and
  versions — no code, no paths (`--offline` removes that call entirely). `api.github.com` is
  contacted only by `publish_pr.py`, to open the draft PR.
- **A token, only for publishing.** `publish_pr.py` reads `GITHUB_TOKEN` (or `GH_TOKEN`) from the
  environment for that one repository's branch and pull request. No scan or fix stage reads it.
- **Writes, inside the target repository only.** The fix edits, a `vulnfix/*` branch, and scan
  artefacts under `.vulnscan/`, which is kept out of git.
- **One file, when the folder cannot be written whole.** `vuln-remediation.generated.py` carries
  every module and both rule tables in one file for harnesses that run a script from a temporary
  copy. It compiles its own sections and reads nothing else; its commands match `scripts/`.

## Non-negotiable rules

1. **Never merge, never push to the default branch, never force-push.** The deliverable is a draft PR.
2. **Never rotate a credential, and never print one.** If the scan finds a live secret, tell the
   user in the first message and list the rotation step. The PR can only remove the literal and
   add a loader.
3. **Only edit files inside the target repository.** Refuse absolute paths and `..`.
4. **Do not silence a finding.** No `# nosec`, no `ignore`, no loosened scanner config, no skipped
   tests, no `|| true` to make CI pass. A suppression without a written justification and an owner
   is a failure, not a fix.
5. **Do not invent line numbers or evidence.** Every semantic finding cites a file and line that
   exist, and names the input and the sink.
6. **Do not claim verification you did not run.** If the repository has no test command, say
   "unverified" in the PR and in the final message.
7. **Do not upgrade across a major version, rewrite auth/crypto logic, or touch migrations
   automatically.** Those become `needs-human` items with a concrete recommendation.
8. **Keep the blast radius small.** One PR per repository per run, at most 12 fix units, and never
   reformat unrelated code.
9. **No source code leaves the machine.** The only network call is package name + version to
   osv.dev; `--offline` removes even that.
10. **Ask before acting** when the repository is not the one the user named, the working tree is
    dirty in a way you did not create, or the remote is not GitHub.

## Stages

### 0. Establish scope

- Target: a local path, or `owner/name` to clone. If `owner/name`, clone shallowly into a working
  directory; never put a token in a URL (see `references/ecosystems.md` for the exact clone form).
- Record the base branch, whether the working tree is clean, whether the repository has tests, and
  whether branch protection exists. If the tree is dirty from someone else's work, stop and ask.
- Pick a branch name: `vulnfix/<YYYYMMDD>-<short-slug>`.

### 1. Scan (deterministic)

```bash
python3 "$SKILL_DIR/scripts/vulnscan.py" scan \
  --root <repo> --out <repo>/.vulnscan \
  --model "<the model name you are running as>" \
  --fail-on high
```

Exit code `1` means findings at or above the threshold exist; that is expected, not an error.
Read `<repo>/.vulnscan/report.md`. Do not re-derive what the report already states.

Two things narrow what the scan reports, and `findings.json` records both under `scan.scope`:

- **`.vulnignore`** at the repository root, one glob per line, `#` comments, `!` to re-include.
  Generated and third-party trees (`node_modules`, `vendor`, `dist`, `.venv`, `target`, ...) are
  always skipped and cannot be re-included. Deliberately vulnerable material (`fixtures`,
  `testdata`, `__fixtures__`, ...) is skipped by default and can be re-included with `!`.
- **Prose suppression**: a sink rule only fires on a match outside a comment or string literal, so
  `eval(x)` quoted in a docstring is not reported. Rules whose subject is data rather than code
  (`AI-002`, an `npx` line inside a JSON config) set `scan_context: any` and keep matching.

If the repository has out-of-scope directories the scan reports as findings, propose a `.vulnignore`
entry in the pull request rather than silently dropping the findings.

If the network is unavailable, re-run with `--offline`; cached advisories still apply and the
report records the mode. If there is no cache, dependency coverage is empty: say so explicitly.

### 2. Model review (the part only a model can do)

`<repo>/.vulnscan/semantic-tasks.md` is a ranked queue of files with focus questions. Work
through it with `references/vuln-catalog.md`.

- Read each file. Follow the data: where does attacker-controlled input enter, and what does it
  reach? If you cannot name both ends, it is not a finding.
- Cover the frontier classes in the catalogue, especially prompt injection, tool/agent authority,
  model output handling, MCP and CI supply chain, and hallucinated-package (`slopsquatting`)
  dependencies.
- Write results to `.vulnscan/semantic.json` as a list of findings (schema below), then merge:

```bash
python3 "$SKILL_DIR/scripts/vulnscan.py" merge \
  --scan <repo>/.vulnscan/findings.json --semantic <repo>/.vulnscan/semantic.json \
  --model "<model name>"
```

Merge rejects an entry without a real file, a valid severity, or evidence. Fix the entry instead of
loosening the check. Also record what you reviewed and found clean — the PR body's negative space
matters to a reviewer.

Semantic finding shape:

```json
{
  "title": "Model output concatenated into a system prompt",
  "severity": "high",
  "confidence": "medium",
  "kind": "code",
  "location": {"file": "api/chat.py", "line": 42, "snippet": "prompt = SYSTEM + user_msg"},
  "evidence": "user_msg comes from POST /chat body; line 48 sends it as the system role",
  "impact": "Indirect prompt injection can override tool-use policy.",
  "reachability": "likely",
  "cwe": ["CWE-1426"],
  "reviewer_focus": "Is the tool allowlist enforced server-side after the model responds?",
  "fix": {"strategy": "patch", "summary": "Keep instructions static; pass untrusted text as a user message."}
}
```

### 3. Decide what to fix

Apply `references/triage-policy.md`. In short: fix `critical` and `high` when the fix is
deterministic (an exact pin, or a raised floor that keeps the range's ceiling) or you have read the
code and the change is small; report the rest
with a recommendation. Never let a big PR hide a small, safe fix.

### 4. Remediate

```bash
python3 "$SKILL_DIR/scripts/remediate.py" \
  --scan <repo>/.vulnscan/findings.json --root <repo> --out <repo>/.vulnscan \
  --repo <owner/name> --model "<model name>" \
  --min-severity high --branch vulnfix/<date>-<slug> \
  --run-tests "<the repository's test command, if it has one>"
```

This raises exact pins and declared floors, refuses major jumps, refuses to widen a range (a target
the ceiling excludes becomes `needs-human` rather than a silent `>=ceiling`), and reverts
everything if the test command fails. Then handle each `needs-human` unit yourself:

- Read the flagged code and its callers before editing.
- Make the smallest change that removes the sink; keep the diff readable.
- Add or extend a test that exercises the untrusted input.
- Record it so the PR body stays truthful:

```bash
python3 "$SKILL_DIR/scripts/record_fix.py" \
  --scan <repo>/.vulnscan/findings.json --remediation <repo>/.vulnscan/remediation.json \
  --unit FU-00X --status applied \
  --change "api/chat.py:42 moved user text into a user-role message" \
  --verification "pytest tests/test_chat.py (passed)" \
  --notes "Tool allowlist is enforced in tool_router.py:88."
```

Re-run the scanner after code changes; the finding must be gone and nothing new must appear.

### 5. Verify

Run the repository's own gates: tests, type check, lint, build. In a monorepo, run the gates for
the touched packages only, and say which ones you ran. If a gate does not exist, write
"unverified: no test command found" into the PR body rather than implying success.

### 6. Publish

```bash
GITHUB_TOKEN="$GITHUB_TOKEN" python3 "$SKILL_DIR/scripts/publish_pr.py" \
  --root <repo> --scan <repo>/.vulnscan/findings.json \
  --remediation <repo>/.vulnscan/remediation.json \
  --repo <owner/name> --base <base> --head vulnfix/<date>-<slug> \
  --push --draft --reviewers "<logins from CODEOWNERS, if any>"
```

Always draft, always labelled `needs-security-review`, never merged. The body carries per-finding
evidence, the risk of the change, how to verify, and the one question the reviewer must answer.
Inline comments anchor to the changed lines. If a label or reviewer does not exist, the script
reports it and continues.

Uncommitted work is committed on the head branch first, with a message built from the applied
units, because a PR body that describes changes the branch does not contain is a lie. Pass
`--no-commit` if you already committed. Scan artefacts under `.vulnscan/` are excluded through
`.git/info/exclude`, so they never ride along on the branch.

### 7. Report back

One short message, in this shape:

```
Scanned <owner/name> (<N> packages, <E> ecosystems).
<N> findings: <critical> critical, <high> high, <medium> medium, <low> low.

Draft PR: <url>
- Fixed: <list of units, one line each>
- Needs a human: <list with the reason, one line each>
- Unverified: <what you could not run>

Rotate now: <only when a live secret was found, with the exact console link>
```

## Failure handling

| Symptom | Do this |
| --- | --- |
| `vulnscan.py` exits 2 | Read stderr; it refuses `/`, the home directory, or a missing path. Fix the root. |
| OSV unreachable | Re-run with `--offline`; report the reduced coverage in the PR. |
| `remediate.py` says `failed` | The manifest was not in a shape the editor understood. Hand-edit, then `record_fix.py`. |
| Tests fail after a bump | The script already reverted. Investigate the major/API change and downgrade the finding to `needs-human`. |
| Push rejected | Do not force. Report the branch and the error; the user decides. |
| PR already exists for the branch | `publish_pr.py` updates it in place instead of opening a second one. |

## What "done" means

- `findings.json`, `report.md`, `remediation.json`, and `pr-body.md` exist and agree with each other.
- Every finding is either fixed in the PR or listed as `needs-human` with a reason and a next step.
- The PR is a draft, labelled, and its body answers: what, why, evidence, risk, verify, review focus.
- The final message states coverage limits and anything that needs action outside the repository.
