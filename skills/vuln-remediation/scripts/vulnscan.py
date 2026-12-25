#!/usr/bin/env python3
"""On-demand vulnerability scan for any repository.

Stage 1 of the workflow: deterministic evidence plus the file queue a model
should review. It never edits the repository.

Usage:
    python3 vulnscan.py scan --root /path/to/repo --out vulnscan-out
    python3 vulnscan.py scan --root . --offline --fail-on high
    python3 vulnscan.py render --scan vulnscan-out/findings.json
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnlib import ignore, osv, parsers, patterns, report, semantic, triage  # noqa: E402
from vulnlib.models import SEVERITY_RANK, ScanResult, finding_from_dict, package_from_dict  # noqa: E402

MAX_PACKAGES = 3000
TOOL_VERSION = "1.0.0"


def default_cache_dir(out: Path) -> Path:
    home = Path.home()
    if home.is_dir() and home != Path("/"):
        return home / ".cache" / "vuln-remediation" / "osv"
    return out / ".osv-cache"


def _guard_root(root: Path) -> None:
    resolved = root.resolve()
    if resolved == Path("/") or resolved == Path.home().resolve():
        raise SystemExit("refusing to scan the filesystem root or the home directory; pass a repository path")


def _semantic_prompts(tasks: list[dict], root: str) -> str:
    lines = [
        "# Model review queue",
        "",
        "Read `references/vuln-catalog.md`, then work through these files. For each one, answer the",
        "focus questions with file:line evidence. A finding is only worth reporting if you can name",
        "the attacker-controlled input and the dangerous sink it reaches. Record what you checked",
        "and found nothing, too: the PR reviewer needs to know the negative space.",
        "",
    ]
    for task in tasks:
        lines += [
            f"## {task['id']} · `{task['path']}`",
            "",
            f"Risk signals: {', '.join(task['reasons']) or 'none'} (score {task['score']}, {task['lines']} lines).",
            "",
            "Answer:",
        ]
        for question in task["focus"]:
            lines.append(f"- {question}")
        lines += [
            "- Which catalog classes apply, and which do not? Cite evidence for both.",
            "- Is the input reachable from an unauthenticated or lower-privileged caller?",
            "",
        ]
    lines += [
        "## Recording findings",
        "",
        "Add each confirmed issue to the scan JSON as a `source: \"semantic\"` finding with: id,",
        "kind, title, severity, confidence, location {file, line, snippet}, evidence, impact,",
        "reviewer_focus, and `fix.strategy` (`patch`, `config`, `manual`). Then re-run",
        "`scripts/triage` via `vulnscan.py render` so ids and fix units stay consistent, or hand-edit",
        "carefully. Do not invent a line number: open the file.",
        "",
        f"Repository root: `{root}`",
    ]
    return "\n".join(lines) + "\n"


def cmd_merge(args: argparse.Namespace) -> int:
    """Merge model-authored semantic findings into the scan and re-triage."""
    scan_path = Path(args.scan).resolve()
    payload = json.loads(scan_path.read_text())
    incoming = json.loads(Path(args.semantic).read_text())
    entries = incoming.get("findings", []) if isinstance(incoming, dict) else incoming
    if not isinstance(entries, list):
        print("error: semantic findings must be a JSON list or {findings: [...]}", file=sys.stderr)
        return 2

    root = Path(payload["scan"]["root"]).resolve()
    accepted, rejected = [], []
    for entry in entries:
        reasons = []
        if not entry.get("title"):
            reasons.append("title is required")
        if entry.get("severity") not in ("critical", "high", "medium", "low"):
            reasons.append("severity must be critical/high/medium/low")
        location = entry.get("location") or {}
        rel = str(location.get("file", ""))
        if not rel or rel.startswith("/") or ".." in Path(rel).parts:
            reasons.append("location.file must be a repository-relative path")
        elif not (root / rel).is_file():
            reasons.append(f"location.file {rel} does not exist")
        if not entry.get("evidence"):
            reasons.append("evidence is required: name the input and the sink")
        if reasons:
            rejected.append({"title": entry.get("title"), "reasons": reasons})
            continue
        finding = finding_from_dict({
            "source": "semantic",
            "kind": entry.get("kind", "code"),
            "title": entry["title"],
            "severity": entry["severity"],
            "confidence": entry.get("confidence", "medium"),
            "description": entry.get("description", ""),
            "location": {"file": rel, "line": location.get("line"), "snippet": location.get("snippet")},
            "cwe": entry.get("cwe", []),
            "cve": entry.get("cve", []),
            "evidence": entry["evidence"],
            "impact": entry.get("impact", ""),
            "reviewer_focus": entry.get("reviewer_focus", ""),
            "reachability": entry.get("reachability", "unknown"),
            "fix": entry.get("fix") or {"strategy": "patch", "summary": "Needs an authored fix."},
            "tags": (entry.get("tags") or []) + ["semantic"],
            "metadata": {"model": args.model or payload["scan"].get("model", "")},
        })
        if finding.location and finding.location.line in ("", 0):
            finding.location.line = None
        accepted.append(finding)

    existing = [finding_from_dict(f) for f in payload.get("findings", [])]
    findings = triage.finalize(triage.dedupe(existing + accepted))
    result = ScanResult(
        root=payload["scan"]["root"],
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        packages=[package_from_dict(p) for p in args.packages] if args.packages else [],
        findings=findings,
        fix_units=triage.build_fix_units(findings),
        semantic_tasks=payload.get("semantic_review", {}).get("tasks", []),
        warnings=payload.get("warnings", []) + [
            f"semantic finding rejected: {r['title']} ({'; '.join(r['reasons'])})" for r in rejected
        ],
        meta={**payload["scan"], "semantic_findings_accepted": len(accepted)},
    )
    updated = result.to_dict()
    updated["inventory"] = payload["inventory"]
    scan_path.write_text(json.dumps(updated, indent=2))
    out = scan_path.parent
    (out / "report.md").write_text(report.render_report(updated))
    print(json.dumps({
        "accepted": len(accepted),
        "rejected": rejected,
        "total_findings": updated["summary"]["total_findings"],
        "fix_units": len(updated["fix_units"]),
    }, indent=2))
    return 0 if not rejected else 1


def cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    _guard_root(root)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []

    packages, manifests, parse_warnings = parsers.discover(root)
    warnings.extend(parse_warnings)
    if len(packages) > MAX_PACKAGES:
        warnings.append(f"{len(packages)} packages found; querying the first {MAX_PACKAGES}")
        packages = packages[:MAX_PACKAGES]

    findings = []

    if args.osv and packages:
        client = osv.OsvClient(
            cache_dir=Path(args.cache_dir).expanduser() if args.cache_dir else default_cache_dir(out),
            offline=args.offline,
            verbose=args.verbose,
        )
        by_package, osv_warnings = osv.scan_packages(packages, client)
        warnings.extend(osv_warnings)
        findings.extend(triage.from_osv(packages, by_package))
        scan_meta = {
            "offline": args.offline,
            "osv_queries": client.queries,
            "osv_cache_hits": client.cache_hits,
            "packages_queried": len(packages),
        }
    elif args.offline:
        scan_meta = {"offline": True}
    else:
        scan_meta = {"offline": False}

    if args.rules:
        code_rules, secret_rules = patterns.load_rules()
        findings.extend(patterns.scan_patterns(root, code_rules))
        findings.extend(patterns.scan_secrets(root, secret_rules))
        scan_meta["rules_version"] = "bundled/1"

    scan_meta["scope"] = ignore.load(root).summary()
    findings = triage.finalize(triage.dedupe(findings))
    fix_units = triage.build_fix_units(findings)
    tasks = semantic.select_tasks(root, limit=args.semantic_limit) if args.semantic else []

    result = ScanResult(
        root=str(root),
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        packages=packages,
        findings=findings,
        fix_units=fix_units,
        semantic_tasks=tasks,
        warnings=warnings,
        meta={
            "tool": f"vuln-remediation/{TOOL_VERSION}",
            "model": args.model,
            "ecosystems": sorted(manifests),
            "min_severity_note": "all findings are reported; --fail-on only changes the exit code",
            **scan_meta,
        },
    )
    payload = result.to_dict()
    (out / "findings.json").write_text(json.dumps(payload, indent=2))
    (out / "report.md").write_text(report.render_report(payload))
    (out / "semantic-tasks.md").write_text(_semantic_prompts(tasks, str(root)))

    summary = payload["summary"]
    print(json.dumps({
        "root": str(root),
        "packages": len(packages),
        "ecosystems": payload["inventory"]["ecosystems"],
        "findings": summary["total_findings"],
        "by_severity": summary["by_severity"],
        "by_source": summary["by_source"],
        "fix_units": len(fix_units),
        "automated_fix_units": sum(1 for u in fix_units if u.automated),
        "semantic_tasks": len(tasks),
        "warnings": warnings[:5],
        "outputs": {
            "findings": str(out / "findings.json"),
            "report": str(out / "report.md"),
            "semantic_tasks": str(out / "semantic-tasks.md"),
        },
    }, indent=2))

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_RANK.get(args.fail_on, SEVERITY_RANK["critical"])
    blocking = [f for f in findings if SEVERITY_RANK.get(f.severity, 99) <= threshold]
    return 1 if blocking else 0


def cmd_render(args: argparse.Namespace) -> int:
    scan = json.loads(Path(args.scan).read_text())
    print(report.render_report(scan))
    return 0


def cmd_inventory(args: argparse.Namespace) -> int:
    packages, manifests, warnings = parsers.discover(Path(args.root).resolve())
    print(json.dumps({
        "packages": [p.__dict__ for p in packages],
        "ecosystems": manifests,
        "warnings": warnings,
    }, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan a repository")
    scan.add_argument("--root", default=".")
    scan.add_argument("--out", default="vulnscan-out")
    scan.add_argument("--offline", action="store_true", help="use only cached OSV data")
    scan.add_argument("--cache-dir")
    scan.add_argument("--fail-on", default="none",
                      choices=["critical", "high", "medium", "low", "none"],
                      help="exit 1 when a finding at or above this severity exists")
    scan.add_argument("--semantic-limit", type=int, default=semantic.MAX_FILES)
    scan.add_argument("--no-semantic", dest="semantic", action="store_false", default=True)
    scan.add_argument("--no-osv", dest="osv", action="store_false", default=True)
    scan.add_argument("--no-rules", dest="rules", action="store_false", default=True)
    scan.add_argument("--model", default="", help="model identifier, recorded for provenance")
    scan.add_argument("--verbose", action="store_true")
    scan.set_defaults(func=cmd_scan)

    render = sub.add_parser("render", help="render a saved findings.json as markdown")
    render.add_argument("--scan", required=True)
    render.set_defaults(func=cmd_render)

    merge = sub.add_parser("merge", help="merge model-authored semantic findings and re-triage")
    merge.add_argument("--scan", required=True, help="findings.json to update in place")
    merge.add_argument("--semantic", required=True, help="JSON list of semantic findings")
    merge.add_argument("--model", default="", help="model identifier")
    merge.set_defaults(func=cmd_merge, packages=[])

    inventory = sub.add_parser("inventory", help="print the dependency inventory as JSON")
    inventory.add_argument("--root", default=".")
    inventory.set_defaults(func=cmd_inventory)

    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
