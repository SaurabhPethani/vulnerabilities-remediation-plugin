---
name: /remediate-vulnerabilities
description: Scan a repository, fix what is safe to fix, and open a review-ready draft PR
---

# Remediate vulnerabilities

Use the `vuln-remediation` skill end to end.

Target: `$ARGUMENTS`

If the target is empty, use the repository in the current working directory, and say so before
starting. If it is `owner/name`, clone it first; never put a token in a URL.

Follow the skill's stages in order: scan, model review, triage, remediate, verify, publish,
report. Do not skip the model review pass, do not skip `record_fix.py` for hand-authored changes,
and do not open more than one pull request.

Defaults unless the user says otherwise:

- report findings at every severity, but only auto-fix `critical` and `high`
- draft pull request, labelled `needs-security-review`
- never merge, never force-push, never rotate a secret automatically

Finish with the skill's short report template: coverage, counts, PR link, what was fixed, what
needs a human, and what could not be verified.
