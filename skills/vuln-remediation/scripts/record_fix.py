#!/usr/bin/env python3
"""Record a hand-authored fix in remediation.json and re-render the PR body.

Use this after editing code for a unit that ``remediate.py`` left as
``needs-human``. Without it, the PR body would still describe the unit as
untouched, and the reviewer would not know what changed or why.

Usage:
    python3 record_fix.py --scan out/findings.json --remediation out/remediation.json \\
        --unit FU-002 --status applied \\
        --change "src/app.js:13 replaced eval() with JSON.parse" \\
        --verification "npm test (passed)"
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnlib import report  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scan", required=True)
    parser.add_argument("--remediation", required=True)
    parser.add_argument("--unit", required=True, help="fix unit id, e.g. FU-002")
    parser.add_argument("--status", choices=["applied", "needs-human", "failed", "skipped"])
    parser.add_argument("--change", action="append", default=[], help="what changed (repeatable)")
    parser.add_argument("--verification", action="append", default=[], help="how it was verified (repeatable)")
    parser.add_argument("--notes", help="one paragraph the reviewer should read first")
    parser.add_argument("--add", action="store_true", help="create the unit if it does not exist")
    parser.add_argument("--title")
    parser.add_argument("--severity", default="medium", choices=["critical", "high", "medium", "low"])
    parser.add_argument("--strategy", default="patch")
    parser.add_argument("--finding-id", action="append", default=[])
    parser.add_argument("--risk", default="medium", choices=["low", "medium", "high"])
    args = parser.parse_args(argv)

    scan = json.loads(Path(args.scan).read_text())
    remediation_path = Path(args.remediation)
    remediation = json.loads(remediation_path.read_text())

    unit = next((u for u in remediation.get("units", []) if u.get("unit_id") == args.unit), None)
    if unit is None:
        if not args.add:
            print(f"error: unit {args.unit} is not in {remediation_path}; pass --add --title ...", file=sys.stderr)
            return 2
        if not args.title:
            print("error: --add needs --title", file=sys.stderr)
            return 2
        unit = {
            "unit_id": args.unit,
            "title": args.title,
            "severity": args.severity,
            "strategy": args.strategy,
            "finding_ids": args.finding_id,
            "breaking_change_risk": args.risk,
            "status": "needs-human",
            "summary": args.notes or args.title,
            "change": [],
            "verification": [],
            "notes": "",
        }
        remediation.setdefault("units", []).append(unit)

    if args.status:
        unit["status"] = args.status
    if args.change:
        unit["change"] = args.change
    if args.verification:
        unit["verification"] = args.verification
    if args.notes is not None:
        unit["notes"] = args.notes
    remediation["updated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    remediation_path.write_text(json.dumps(remediation, indent=2))
    body = report.render_pr_body(scan, remediation, repo=remediation.get("repo", ""),
                                 model=remediation.get("model", ""))
    (remediation_path.parent / "pr-body.md").write_text(body)
    print(json.dumps({
        "unit": unit["unit_id"],
        "status": unit["status"],
        "body": str(remediation_path.parent / "pr-body.md"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
