# The pull request is the product

`remediation.json` and `pr-body.md` are rendered by `scripts/remediate.py`; `record_fix.py`
keeps them truthful after hand edits; `publish_pr.py` posts them. Read this before changing
the template, and before writing a PR by hand.

## What a reviewer needs, in order

1. **A verdict they can trust at a glance** — how many findings, how many are fixed, how many are
   left and why. No marketing, no "comprehensive security overhaul".
2. **The change per finding** — package and version, or file and line. One unit per decision.
3. **Evidence** — the input and the sink, in the repository, at a line that exists.
4. **Blast radius** — what could break, and whether the upgrade crosses a major version.
5. **How to verify** — the exact commands. "Run the tests" is not a command.
6. **The one question** — the specific thing the reviewer must confirm, e.g. "is this route reachable
   without auth?".
7. **The negative space** — what was deliberately not changed, and what the scan could not see.

## Tone

- State facts, not assurances. "Not reachable from any request handler I found" beats "safe".
- No hedging that hides a decision: if it needs a human, say "needs a human decision" and why.
- No praise of the codebase, no apology, no changelog of your own process.
- Never claim a test passed unless it ran. "Unverified: no test command found" is acceptable.
- Never reproduce a secret value, even truncated, in the body. The masked form is enough.

## Required sections

`render_pr_body` produces these and tests assert them:

- AI-generated warning block at the top (draft, human review required).
- Summary with the severity table and the fix-unit table.
- Per-unit sections: status, risk of change, what changed, collapsible evidence per finding,
  how to verify, reviewer focus.
- "Left for a human (deliberately)" with a reason per unit.
- "Reported but not in this PR" when a finding was not turned into a unit.
- "How to verify this PR" with runnable commands.
- "Review checklist" as checkboxes.
- "Scan provenance and limits" with date, data source, model, and coverage gaps.

## Inline comments

One comment per applied unit, anchored to the first changed line of the finding's file:

```
**VR-0004 · HIGH — eval() on a runtime value**

Rule JS-002 matched at src/app.js:13.
**Change:** replaced eval() with JSON.parse in the handler.
**Reviewer question:** is the input guaranteed to be JSON from the queue?
```

If the file is a lockfile or has no added lines, skip the comment rather than anchoring it somewhere
unrelated. The body still carries the finding.

## Anti-patterns

- A single "fix security issues" commit with 40 packages bumped.
- Suppressing a rule to make the scanner quiet.
- Mixing formatting changes with a version bump.
- Opening a ready-for-review PR. Draft is the default because the agent cannot approve.
- Auto-merging. Ever.
