You are maintaining the `vulnerabilities-remediation` OpenHands plugin in `{{repo}}` (branch `{{branch}}`).

Trigger: {{model}}. Extra focus for this run: {{focus}}.

Your job: make the plugin detect and remediate what this model release makes newly practical, and open **one** pull request with the update. Quality beats volume: one well-evidenced class is worth more than five speculative ones.

## Read first

1. `skills/vuln-remediation/SKILL.md` — the workflow and the non-negotiable rules.
2. `skills/vuln-remediation/references/vuln-catalog.md` — the reasoning surface you are extending.
3. `skills/vuln-remediation/references/triage-policy.md` and `ecosystems.md` — what may be automated.
4. `git log --oneline -30` and `CHANGELOG.md` — what changed recently, so you do not re-add something.

## Decide what actually changed

Ask: what does `{{model}}` make easier to get wrong in a normal repository? Consider, in this order:

- New attack surfaces (agent tooling, MCP servers, model output sinks, retrieval pipelines).
- Old code that becomes exploitable because the model can now find or exploit it at scale.
- Detection gaps: patterns the static rules would miss, where a model pass is the only coverage.

Write down 1–3 candidates and keep the ones where you can state: the input, the sink, and the file a reviewer would read. Discard the rest, and record what you discarded at the end of the PR body.

## Change the knowledge, not the code

Primary edit: `references/vuln-catalog.md`. For each new class add a section in the existing style:

- `### <ID>. <Name>`
- **Look for**: concrete API names, literal patterns, config keys.
- **Evidence**: the exact input and sink that make it real.
- **Fix**: the smallest change that removes the sink.
- **False positives**: what looks identical but is safe.

Rules in `scripts/vulnlib/rules/patterns.json` are optional and dangerous: add one only if all of these hold.

- The pattern is high precision (a `negative_regex` exists or the literal is unambiguous).
- You added a matching vulnerable sample to `tests/fixtures/vulnerable-*` and a safe look-alike, and a test that asserts both.
- The rule id follows the existing scheme and is unique.

Do not edit the pipeline scripts unless a new class needs a capability that does not exist. If it does, keep the change minimal, add tests, and explain it in the PR.

## Rules of evidence

- Never invent a CVE, CWE, CVSS score, or upstream link. If you are unsure of an identifier, omit it rather than guess.
- No speculation phrased as fact. "Reachable when the tool allowlist is enforced only in the prompt" is fine; "all agents are vulnerable" is not.
- Every claim must survive a skeptical reviewer opening the file you cite.

## Validate before opening the PR

```bash
python3 -m pytest tests -q
python3 -m pyflakes skills/vuln-remediation/scripts tests tools
python3 tools/plugin_release.py verify --root .
python3 tools/plugin_release.py build --root . --out dist
```

All four must pass. Fix your own failures; never relax a test, never add a suppression, never edit `pytest.ini` to skip anything.

## Open exactly one pull request

- Branch: `plugin-refresh/<YYYY-MM-DD>-<short-slug>` off `{{branch}}`.
- Title: conventional commit style, `feat(knowledge): ...` (a merge bumps the minor version automatically).
- Label: `plugin-refresh`.
- Draft: yes.
- Body must contain: the trigger (model/date), each class added with its evidence bar, rules added with the fixture that proves them, what you rejected and why, the test commands you ran, and the remaining coverage gaps.
- Do **not** edit `plugin.json` version or `CHANGELOG.md`; the release workflow owns both.
- Do **not** merge, do **not** push to `{{branch}}`, do **not** open a second PR.

If you find nothing material, do not open a PR. Report what you checked and why it was already covered — that is a valid outcome.

## Report back

Finish with: the PR link (or "no PR: nothing material"), the classes or rules added, the commands you ran and their results, and anything a human must decide.
