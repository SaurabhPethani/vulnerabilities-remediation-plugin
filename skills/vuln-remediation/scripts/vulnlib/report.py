"""Markdown rendering: the operator report and the pull request body.

The PR body is the product. An engineer has to be able to decide in two
minutes whether the change is safe, so every finding carries evidence, the
reason the change is minimal, what could break, how to verify it, and the one
question the reviewer must answer. Findings the agent could not fix are
listed with the reason, not hidden.
"""

from __future__ import annotations

from datetime import datetime, timezone

SEV_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
SEV_LABEL = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
    "low": "LOW", "info": "INFO", "unknown": "UNRATED",
}
STATUS_LABEL = {
    "applied": "fixed in this PR",
    "needs-human": "needs a human decision",
    "skipped": "not changed",
    "failed": "attempted, not applied",
}


def _cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").strip()


def _counts(findings: list[dict]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEV_ORDER}
    for finding in findings:
        counts[finding.get("severity", "unknown")] = counts.get(finding.get("severity", "unknown"), 0) + 1
    return counts


def _finding_index(findings: list[dict]) -> dict[str, dict]:
    return {f["id"]: f for f in findings}


def suggest_title(scan: dict, remediation: dict | None = None) -> str:
    """Name what the pull request does, not what the scan found.

    "remediate 5 of 124 findings (8 critical, 68 high)" reads as if eight criticals
    were fixed; the counts are the backlog, not the change.
    """
    findings = scan.get("findings", [])
    units = (remediation or {}).get("units", [])
    applied = [u for u in units if u.get("status") == "applied"]

    if len(applied) == 1:
        return f"fix(security): {_clip(applied[0].get('title') or 'remediate one finding', 90)}"
    if applied:
        first = _clip(applied[0].get("title") or "fixes", 60)
        return f"fix(security): {first} and {len(applied) - 1} more"
    counts = _counts(findings)
    scope = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium") if counts[s]) or "hardening"
    return f"chore(security): {len(findings)} findings need review ({scope})"


def _verification_commands(scan: dict, remediation: dict | None) -> list[str]:
    ecosystems = set(scan.get("inventory", {}).get("ecosystems", {}))
    commands = []
    if "npm" in ecosystems:
        commands.append("npm ci && npm test")
    if "PyPI" in ecosystems:
        commands.append("pip install -r requirements.txt && pytest")
    if "Go" in ecosystems:
        commands.append("go build ./... && go test ./...")
    if "crates.io" in ecosystems:
        commands.append("cargo test")
    if "RubyGems" in ecosystems:
        commands.append("bundle install && bundle exec rake test")
    if "Packagist" in ecosystems:
        commands.append("composer install && composer test")
    commands.append(
        "python3 <plugin-root>/skills/vuln-remediation/scripts/vulnscan.py scan --root . --offline --fail-on high"
    )
    return commands


PR_BODY_LIMIT = 58_000  # GitHub rejects a pull request body over 65,536 characters; leave room for notes


def _clip(text, limit: int) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _detail_block(index: int, unit: dict, by_id: dict, *, compact: bool) -> list[str]:
    """One unit section. ``compact`` keeps the heading and the reason, drops the depth."""
    severity = SEV_LABEL.get(unit.get("severity"), "UNRATED")
    lines = [f"### {index}. {unit.get('title', 'Finding')} — {severity}", ""]
    status = STATUS_LABEL.get(unit.get("status"), unit.get("status", ""))
    lines.append(f"**Status:** {status}" + (f" · **Risk of change:** {unit['breaking_change_risk']}"
                                             if unit.get("breaking_change_risk") else ""))
    lines.append("")
    if unit.get("summary"):
        lines.append(_clip(unit["summary"], 400 if compact else 2000))
        lines.append("")
    if unit.get("change") and not compact:
        lines.append("**What changed**")
        lines.append("")
        for bullet in unit["change"]:
            lines.append(f"- {bullet}")
        lines.append("")

    per_unit = 2 if compact else 8
    evidence_limit = 300 if compact else 4000
    shown = 0
    for finding_id in unit.get("finding_ids", []):
        finding = by_id.get(finding_id)
        if not finding:
            continue
        shown += 1
        if shown > per_unit:
            break
        lines.append(f"<details><summary>{finding_id} · {_cell(finding['title'])}</summary>")
        lines.append("")
        if finding.get("cve") or finding.get("cwe"):
            ids = ", ".join(finding.get("cve") or []) + (" · " if finding.get("cve") and finding.get("cwe") else "") \
                + ", ".join(finding.get("cwe") or [])
            lines.append(f"**Identifiers:** {ids}")
            lines.append("")
        location = finding.get("location") or {}
        if location.get("file"):
            lines.append(f"**Location:** `{location['file']}`" + (f":{location['line']}" if location.get("line") else ""))
            lines.append("")
        if finding.get("installed_version"):
            lines.append(
                f"**Package:** `{finding.get('package')}` {finding.get('installed_version')} "
                f"→ `{finding.get('fix', {}).get('target_version') or 'no fixed release'}`"
            )
            lines.append("")
        if finding.get("evidence"):
            lines.append(f"**Evidence:** {_clip(finding['evidence'], evidence_limit)}")
            lines.append("")
        if location.get("snippet") and not compact:
            lines.append("```")
            lines.append(location["snippet"])
            lines.append("```")
            lines.append("")
        if finding.get("impact"):
            lines.append(f"**Why it matters:** {_clip(finding['impact'], 300 if compact else 2000)}")
            lines.append("")
        if finding.get("references"):
            lines.append("**References:** " + " · ".join(finding["references"][: 2 if compact else 4]))
            lines.append("")
        lines.append("</details>")
        lines.append("")
    remaining = len(unit.get("finding_ids", [])) - shown
    if remaining > 0:
        lines.append(f"_{remaining} more advisor{'ies' if remaining != 1 else 'y'} for this package are listed in the scan report._")
        lines.append("")

    if unit.get("verification") and not compact:
        lines.append("**How to verify**")
        lines.append("")
        for item in unit["verification"]:
            lines.append(f"- {item}")
        lines.append("")
    focus = [by_id[fid].get("reviewer_focus") for fid in unit.get("finding_ids", []) if by_id.get(fid, {}).get("reviewer_focus")]
    if focus:
        lines.append(f"**Reviewer focus:** {_clip(focus[0], 400 if compact else 2000)}")
        lines.append("")
    if unit.get("notes"):
        lines.append(f"> {_clip(unit['notes'], 400 if compact else 2000)}")
        lines.append("")
    return lines


def render_pr_body(scan: dict, remediation: dict | None = None, *, repo: str = "",
                   model: str = "", extra_notes: list[str] | None = None) -> str:
    findings = scan.get("findings", [])
    by_id = _finding_index(findings)
    units = (remediation or {}).get("units", [])
    applied_ids = {fid for unit in units if unit.get("status") == "applied" for fid in unit.get("finding_ids", [])}
    counts = _counts(findings)
    scan_meta = scan.get("scan", {})
    lines: list[str] = []

    pending = len(findings) - len(applied_ids)
    lines += [
        "> [!IMPORTANT]",
        "> This pull request was generated by an AI agent. It is a proposal, not a verdict:",
        "> verify the evidence below before merging. Nothing here has been auto-merged, and the",
        "> branch is opened as a draft on purpose.",
        "",
        "## Summary\n",
        f"This change addresses **{len(applied_ids)} of {len(findings)}** findings "
        f"({len(units)} fix units) from a security scan of "
        f"`{repo or scan_meta.get('root', 'the repository')}`. "
        f"**{pending} finding(s) are left for a human**, with the reason listed below.",
        "",
        "| Severity | Findings | Fixed here | Left for review |",
        "| --- | ---: | ---: | ---: |",
    ]
    for sev in SEV_ORDER:
        if counts.get(sev):
            fixed = sum(1 for f in findings if f["severity"] == sev and f["id"] in applied_ids)
            lines.append(f"| {SEV_LABEL[sev]} | {counts[sev]} | {fixed} | {counts[sev] - fixed} |")

    lines += ["", "| # | Unit | Severity | Strategy | Status |", "| ---: | --- | --- | --- | --- |"]
    for index, unit in enumerate(units, start=1):
        lines.append(
            f"| {index} | {_cell(unit.get('title', ''))} | {SEV_LABEL.get(unit.get('severity'), '')} | "
            f"{_cell(unit.get('strategy', ''))} | {STATUS_LABEL.get(unit.get('status'), unit.get('status', ''))} |"
        )

    not_fixed = [u for u in units if u.get("status") != "applied"]
    tail: list[str] = []
    if not_fixed:
        tail += ["## Left for a human (deliberately)", ""]
        for unit in not_fixed:
            tail.append(f"- **{_clip(unit.get('title'), 160)}** — {STATUS_LABEL.get(unit.get('status'), '')}. "
                        f"{_clip(unit.get('notes') or unit.get('summary', ''), 300)}")
        tail.append("")

    unreported = [f for f in findings if f["id"] not in {i for u in units for i in u.get("finding_ids", [])}]
    if unreported:
        tail += ["## Reported but not in this PR", ""]
        for finding in unreported[:20]:
            tail.append(f"- `{finding['id']}` {SEV_LABEL.get(finding['severity'], '')} — {_cell(finding['title'])}")
        if len(unreported) > 20:
            tail.append(f"- … and {len(unreported) - 20} more in the scan report")
        tail.append("")

    lines += ["", "## Findings and changes", ""]
    notes_length = len(" ".join(extra_notes or []))
    budget = PR_BODY_LIMIT - len("\n".join(lines)) - len("\n".join(tail)) - notes_length - 200

    # Applied units earn the detail; the rest get a heading and a reason until the budget runs out.
    order = sorted(range(len(units)), key=lambda i: (
        units[i].get("status") != "applied",
        SEV_ORDER.index(units[i]["severity"]) if units[i].get("severity") in SEV_ORDER else len(SEV_ORDER),
    ))
    omitted: list[int] = []
    for index in order:
        full = _detail_block(index + 1, units[index], by_id, compact=False)
        for candidate in (full, _detail_block(index + 1, units[index], by_id, compact=True)):
            text = "\n".join(candidate)
            if len(text) <= budget:
                lines += candidate
                budget -= len(text)
                break
        else:
            omitted.append(index + 1)
    if omitted:
        shown = ", #".join(str(i) for i in omitted[:12]) + (", …" if len(omitted) > 12 else "")
        lines += [f"_{len(omitted)} unit section(s) did not fit in a pull request body (#{shown}); "
                  "the full detail is in the scan report._", ""]

    lines += tail

    lines += [
        "## How to verify this PR",
        "",
        "```bash",
        *(_verification_commands(scan, remediation)),
        "```",
        "",
        "## Review checklist",
        "",
        "- [ ] The evidence in each finding matches this repository (not a name collision or an unreachable path).",
        "- [ ] The version or code change is the smallest one that removes the vulnerability.",
        "- [ ] CI is green, including any test that exercises the changed code path.",
        "- [ ] Breaking-change risk was considered where the upgrade crosses a major version.",
        "- [ ] Any secret flagged in the scan was rotated outside this PR, and history was purged separately.",
        "- [ ] Residual findings listed above are accepted with an owner and a date, or fixed in a follow-up.",
        "",
        "## Scan provenance and limits",
        "",
        f"- Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "- Dependency advisories: OSV.dev snapshot at scan time (query date is shown in the scan report).",
        f"- Static rules: {scan_meta.get('rules_version', 'bundled rule set')} plus "
        f"{len(scan.get('semantic_review', {}).get('tasks', []))} model-review tasks.",
        f"- Model: {model or 'the agent that ran this workflow'}",
        "- Coverage limits: unparsed manifest formats, vendors, generated code, and runtime configuration "
        "outside the repository are not covered. Absence of a finding is not proof of absence.",
        "",
        "<!-- vuln-remediation-plugin: generated; human review required -->",
    ]
    if extra_notes:
        lines += ["", "## Notes from the agent", ""] + [f"- {note}" for note in extra_notes]
    return "\n".join(lines).rstrip() + "\n"


def render_report(scan: dict) -> str:
    findings = scan.get("findings", [])
    counts = _counts(findings)
    inventory = scan.get("inventory", {})
    meta = scan.get("scan", {})
    lines = [
        "# Vulnerability scan report",
        "",
        f"- Repository: `{meta.get('root', '')}`",
        f"- Generated: {meta.get('generated_at', '')}",
        f"- Mode: {'offline (cache only)' if meta.get('offline') else 'online (OSV.dev)'}"
        + (f" · model: {meta['model']}" if meta.get("model") else ""),
        f"- Packages inventoried: {inventory.get('total_packages', 0)}",
        f"- Findings: {len(findings)} · "
        + ", ".join(f"{counts[s]} {s}" for s in SEV_ORDER if counts.get(s)),
        "",
        "## Inventory",
        "",
        "| Ecosystem | Packages | Manifests |",
        "| --- | ---: | --- |",
    ]
    for ecosystem, data in sorted(inventory.get("ecosystems", {}).items()):
        lines.append(f"| {ecosystem} | {data['packages']} | {_cell(', '.join(data['manifests'][:4]))} |")

    if not findings:
        lines += ["", "No findings. The limits in the PR template still apply: this is a scanner result, not a guarantee.", ""]
    else:
        lines += ["", "## Findings", "", "| ID | Severity | Source | Title | Where |", "| --- | --- | --- | --- | --- |"]
        for finding in findings:
            location = finding.get("location") or {}
            where = location.get("file") or finding.get("package") or ""
            if location.get("line"):
                where = f"{where}:{location['line']}"
            lines.append(
                f"| {finding['id']} | {SEV_LABEL.get(finding['severity'], '')} | {finding['source']} | "
                f"{_cell(finding['title'])} | `{_cell(where)}` |"
            )

    units = scan.get("fix_units", [])
    if units:
        lines += ["", "## Fix units", "", "| ID | Severity | Strategy | Automated | Title |", "| --- | --- | --- | --- | --- |"]
        for unit in units:
            lines.append(
                f"| {unit['id']} | {SEV_LABEL.get(unit['severity'], '')} | {unit['strategy']} | "
                f"{'yes' if unit['automated'] else 'no'} | {_cell(unit['title'])} |"
            )

    tasks = scan.get("semantic_review", {}).get("tasks", [])
    if tasks:
        lines += [
            "", "## Model review queue", "",
            "These files need a reasoning pass against `references/vuln-catalog.md`. "
            "They are ranked, not proven vulnerable.",
            "",
            "| Task | File | Why |",
            "| --- | --- | --- |",
        ]
        for task in tasks:
            lines.append(f"| {task['id']} | `{task['path']}` | {_cell('; '.join(task['reasons']))} |")

    warnings = scan.get("warnings", [])
    if warnings:
        lines += ["", "## Scan warnings", ""] + [f"- {_cell(w)}" for w in warnings[:30]]

    lines += [
        "",
        "## What this scan cannot see",
        "",
        "- Formats without a supported parser (vendored code, generated manifests, private registries with custom resolution).",
        "- Runtime configuration, cloud IAM, and infrastructure that lives outside this repository.",
        "- Vulnerabilities with no advisory yet. The model review queue is the only coverage for those, "
        "and it is a review prompt, not a proof.",
        "",
    ]
    return "\n".join(lines)
