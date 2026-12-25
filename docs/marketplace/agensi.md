# Agensi listing: Vulnerability Remediation

Publishing copy for https://www.agensi.io, kept in the repository so the listing and the package move together.
Package built from `skills/vuln-remediation` by `tools/build_agensi_package.py`, which prints the current
file count and size; upload limits are 100 files, 5 MB, text only, one `SKILL.md`.

## Listing

**Name**: Vulnerability Remediation

**Summary** (287/300 characters):

Scans a repository for dependency CVEs and code-level vulnerability classes, triages them into fix units, applies the smallest safe change, and opens one draft pull request written for the engineer who has to review it. Evidence first: every finding cites a file, a line and an advisory.

**What it does**

1. Scans a repository for known vulnerabilities: OSV.dev advisories matched against every manifest and lockfile it can parse (npm, pnpm, yarn, pip, poetry, uv, Go, Cargo, Maven, Gradle, NuGet, RubyGems, Composer, plus base images).
2. Reasons over the code for vulnerability classes that have no advisory feed yet, such as authorization gaps, unauthenticated handlers, injection sinks and secrets in the wrong place, and records what it checked so a reviewer can audit the miss list.
3. Triages every finding into a fix unit and applies the smallest safe change: a version bump, a lockfile refresh, or a code edit it has read and can justify.
4. Opens one draft pull request per repository, with the evidence, the risk of the change, how to verify it, inline comments anchored to the changed lines, and the one question the reviewer must answer.
5. Refuses what it cannot verify: major upgrades, auth or crypto rewrites, secret rotation and anything needing a package manager it does not have become "needs a human" items with a concrete next step instead of a guess.

**Who it is for**: maintainers and platform teams who want a reviewable security PR rather than another findings report, and who would rather see ten honest "left for a human" items than one silent bad merge.

**Tags**: security, vulnerabilities, cve, dependencies, supply-chain, pull-request, code-review, devops

**Keywords**: vulnerability scanner, cve remediation, osv.dev, dependency upgrade, security patch, draft pr, sbom, triage

**Use cases**: remediate CVEs, security review of a repository, dependency upgrade planning, pre-release hardening, supply-chain audit, code-level authorization review

## Requirements and permissions

Agensi's security scan inspects packages for network access and environment reads. This package does both, on purpose, and the review should see that stated rather than inferred:

- Reads the target repository's files. That is the job.
- Sends package names and versions to `api.osv.dev`. Never source code, never paths. `--offline` removes it.
- `publish_pr.py` reads `GITHUB_TOKEN` (or `GH_TOKEN`) from the environment and uses it against `api.github.com` for one repository's branch and pull request. No scan or fix stage reads it, and the skill works up to a local branch without it.
- Scripts import a `vulnlib` package beside them and read `vulnlib/rules/patterns.json`, so the whole skill folder has to be on disk; a single script copied out of it will not run.
- `references/vuln-catalog.md` quotes attacker techniques as patterns to look for, so a text scan will match strings like `shell=True` there. They are documentation, not behaviour.

## Price

Free. It reads code and opens PRs on the buyer's own repositories; a price gate would only reduce the number of repositories that get scanned, which is the opposite of the point. Paid is possible later, from $1, if support load justifies it.

## Publishing steps (needs the account holder)

1. Sign in at https://www.agensi.io (email, or Google), turn on Creator Mode in Dashboard -> Settings, fill the profile.
2. Build the package from the released zip and check the limits: `python3 tools/build_agensi_package.py`.
3. Upload at https://www.agensi.io/dashboard/submit with the copy above, or connect the Agensi connector and submit from the agent.
4. Security scan, AI review, and a person; then the listing goes live.
