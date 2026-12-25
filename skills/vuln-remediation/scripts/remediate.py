#!/usr/bin/env python3
"""Apply the deterministic part of the remediation.

Version constraints in manifests this tool understands are edited: an exact pin, or the
floor of a range, raised only when the new version still satisfies the rest of the range.
Everything a model has to reason about - code paths, lockfile resolution,
credential rotation - is reported as ``needs-human`` with a concrete next
step, because a wrong "fix" is worse than an unfixed finding.

Usage:
    python3 remediate.py --scan out/findings.json --root . --out out
    python3 remediate.py --scan out/findings.json --root . --units FU-001,FU-004
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnlib import constraints, report  # noqa: E402
from vulnlib.models import SEVERITY_RANK  # noqa: E402
from vulnlib.versions import bump_kind  # noqa: E402

MAX_UNITS = 12
EMAIL = "openhands@all-hands.dev"


class ApplyError(RuntimeError):
    pass


class Refusal(ApplyError):
    """The change is deliberately declined, and a human has to decide.

    Distinct from a failure so the report says "needs a human" rather than
    "broken", which is the difference between a work item and a bug.
    """


def _safe_path(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if root.resolve() not in path.parents and path != root.resolve():
        raise ApplyError(f"refusing to edit outside the repository: {relative}")
    return path


def _replace_declared_version(declared: str, old: str, new: str, ecosystem: str = "") -> str:
    """Raise the constraint's floor, preserving the bounds it also declares."""
    updated, reason = constraints.raise_floor(declared, old, new, ecosystem)
    if updated is None:
        raise Refusal(reason)
    return updated


# --------------------------------------------------------------------------
# per-manifest editors: each returns (changed, human description)
# --------------------------------------------------------------------------

def edit_requirements(path: Path, name: str, old: str, new: str, declared: str | None) -> tuple[bool, str]:
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        rf"^(?P<pre>\s*{re.escape(name)}\s*(?:\[[^\]]*\])?\s*)(?P<spec>[^#\s;]+)",
        re.MULTILINE,
    )
    match = pattern.search(text)
    if not match:
        return False, f"{path.name}: {name} is not declared here"
    spec = match.group("spec")
    updated_spec, reason = constraints.raise_floor(spec, old, new, "PyPI")
    if updated_spec is None:
        raise Refusal(f"{path.name}: {name}{spec}: {reason}")
    updated = text[: match.start("spec")] + updated_spec + text[match.end("spec"):]
    path.write_text(updated, encoding="utf-8")
    return True, f"{path.name}: {name}{spec} → {name}{updated_spec}"


def edit_pyproject(path: Path, name: str, old: str, new: str, declared: str | None) -> tuple[bool, str]:
    text = path.read_text(encoding="utf-8")
    spec = declared or old
    target_spec = _replace_declared_version(spec, old, new, "PyPI")
    replacement = f'"{name}{target_spec}"'
    if f'"{name}{spec}"' in text:
        updated = text.replace(f'"{name}{spec}"', replacement, 1)
    else:
        pattern = re.compile(rf'("{re.escape(name)}(?:\[[^\]]*\])?){re.escape(spec)}(")')
        updated = pattern.sub(lambda m: f"{m.group(1)}{target_spec}{m.group(2)}", text, count=1)
    if updated == text:
        return False, f"{path.name}: no editable constraint for {name}{spec}"
    tomllib.loads(updated)  # syntax gate before writing
    path.write_text(updated, encoding="utf-8")
    return True, f"{path.name}: {name}{spec} → {name}{target_spec}"


def edit_package_json(path: Path, name: str, old: str, new: str, declared: str | None) -> tuple[bool, str]:
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    holder = None
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        if name in (data.get(field) or {}):
            holder = field
            break
    if holder is None:
        return False, f"{path.name}: {name} is not a direct dependency"
    current = str(data[holder][name])
    ecosystem = "Packagist" if path.name == "composer.json" else "npm"
    target_spec = _replace_declared_version(current, old, new, ecosystem)
    pattern = re.compile(
        rf'("{re.escape(name)}"\s*:\s*)"{re.escape(current)}"'
    )
    updated, count = pattern.subn(lambda m: f'{m.group(1)}"{target_spec}"', text)
    if not count:
        return False, f"{path.name}: could not locate the literal {name} spec"
    json.loads(updated)  # syntax gate before writing
    path.write_text(updated, encoding="utf-8")
    return True, f"{path.name}: {name} {current} → {target_spec}"


def edit_composer_json(path: Path, name: str, old: str, new: str, declared: str | None) -> tuple[bool, str]:
    return edit_package_json(path, name, old, new, declared)


def edit_go_mod(path: Path, name: str, old: str, new: str, declared: str | None) -> tuple[bool, str]:
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(rf"^(\s*(?:require\s+)?{re.escape(name)}\s+)v{re.escape(old)}(\s|$)", re.MULTILINE)
    updated, count = pattern.subn(lambda m: f"{m.group(1)}v{new}{m.group(2)}", text)
    if not count:
        return False, f"go.mod: no require line for {name} v{old}"
    path.write_text(updated, encoding="utf-8")
    return True, f"go.mod: {name} v{old} → v{new}"


def edit_pom(path: Path, name: str, old: str, new: str, declared: str | None) -> tuple[bool, str]:
    artifact = name.split(":")[-1]
    text = path.read_text(encoding="utf-8")
    block = re.compile(
        rf"(<dependency>.*?<artifactId>{re.escape(artifact)}</artifactId>.*?<version>){re.escape(old)}(</version>.*?</dependency>)",
        re.DOTALL,
    )
    updated, count = block.subn(lambda m: f"{m.group(1)}{new}{m.group(2)}", text)
    if not count:
        return False, f"pom.xml: no dependency block for {artifact} {old}"
    path.write_text(updated, encoding="utf-8")
    return True, f"pom.xml: {artifact} {old} → {new}"


def edit_cargo_toml(path: Path, name: str, old: str, new: str, declared: str | None) -> tuple[bool, str]:
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(rf'^(\s*{re.escape(name)}\s*=\s*")([^"]+)(")', re.MULTILINE)
    updated, count = pattern.subn(
        lambda m: f"{m.group(1)}{_replace_declared_version(m.group(2), old, new, 'crates.io')}{m.group(3)}",
        text,
    )
    if not count:
        return False, f"Cargo.toml: no editable dependency entry for {name}"
    tomllib.loads(updated)
    path.write_text(updated, encoding="utf-8")
    return True, f"Cargo.toml: {name} constraint updated to {new}"


def edit_csproj(path: Path, name: str, old: str, new: str, declared: str | None) -> tuple[bool, str]:
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        rf'(<PackageReference\s+Include="{re.escape(name)}"[^>]*?Version="){re.escape(old)}(")', re.IGNORECASE
    )
    updated, count = pattern.subn(lambda m: f"{m.group(1)}{new}{m.group(2)}", text)
    if not count:
        return False, f"{path.name}: no PackageReference for {name} {old}"
    path.write_text(updated, encoding="utf-8")
    return True, f"{path.name}: {name} {old} → {new}"


EDITORS = {
    "requirements.txt": edit_requirements,
    "pyproject.toml": edit_pyproject,
    "package.json": edit_package_json,
    "composer.json": edit_composer_json,
    "go.mod": edit_go_mod,
    "pom.xml": edit_pom,
    "Cargo.toml": edit_cargo_toml,
}


def _editor_for(manifest: str):
    name = Path(manifest).name
    if name in EDITORS:
        return EDITORS[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return edit_requirements
    if name.endswith(".csproj"):
        return edit_csproj
    return None


# --------------------------------------------------------------------------
# planning
# --------------------------------------------------------------------------

def build_plan(scan: dict, unit_ids: list[str] | None, min_severity: str, allow_major: bool) -> list[dict]:
    findings = {f["id"]: f for f in scan.get("findings", [])}
    threshold = SEVERITY_RANK.get(min_severity, SEVERITY_RANK["high"])
    plan: list[dict] = []
    for unit in scan.get("fix_units", []):
        entry = {
            "unit_id": unit["id"],
            "title": unit["title"],
            "severity": unit["severity"],
            "strategy": unit["strategy"],
            "finding_ids": unit["finding_ids"],
            "breaking_change_risk": unit.get("breaking_change_risk", "low"),
            "status": "skipped",
            "summary": unit.get("summary", ""),
            "change": [],
            "verification": [],
            "notes": "",
        }
        selected = unit["id"] in unit_ids if unit_ids else SEVERITY_RANK.get(unit["severity"], 99) <= threshold
        if not selected:
            entry["notes"] = (
                "Below the configured severity threshold; tracked in the scan report, not in this PR."
                if not unit_ids else "Not selected for this run."
            )
            plan.append(entry)
            continue
        members = [findings[fid] for fid in unit["finding_ids"] if fid in findings]

        if unit["strategy"] != "bump":
            entry["status"] = "needs-human"
            entry["notes"] = unit.get("summary") or "This needs a human-authored change."
            entry["change"] = [f"{m['id']}: {m.get('fix', {}).get('summary', '')}".strip() for m in members if m.get("fix", {}).get("summary")]
            entry["verification"] = [
                "Apply the smallest change that removes the sink, not the smallest diff that silences the rule.",
                "Add a regression test that exercises the untrusted input path.",
                "Re-run the scanner and confirm the finding is gone.",
            ]
            plan.append(entry)
            continue
        first = members[0]
        target = unit.get("target_version")
        installed = first.get("installed_version")
        manifest = ((first.get("fix") or {}).get("manifests") or [None])[0]
        ecosystem = first.get("ecosystem", "")
        if not (target and manifest and installed):
            entry["status"] = "needs-human"
            entry["notes"] = (
                "No editable manifest declares this version. Update the lockfile with the package "
                "manager and review the resolved diff."
            )
            plan.append(entry)
            continue
        if bump_kind(installed, target, ecosystem) == "major" and not allow_major:
            entry["status"] = "needs-human"
            entry["notes"] = (
                f"{first['package']} needs a major upgrade ({installed} → {target}). "
                "Major upgrades change APIs; re-run with --allow-major after reading the changelog."
            )
            plan.append(entry)
            continue
        entry["_target"] = target
        entry["_edits"] = [{
            "manifest": manifest,
            "package": first["package"],
            "ecosystem": ecosystem,
            "installed": installed,
            "target": target,
            "declared": (first.get("metadata") or {}).get("declared"),
        }]
        plan.append(entry)
    return plan


def apply_plan(plan: list[dict], root: Path) -> None:
    for entry in plan:
        if entry["status"] != "skipped" or "_edits" not in entry:
            continue
        if entry.get("_blocked"):
            entry["status"] = "needs-human"
            entry["notes"] = entry["_blocked"]
            continue
        changes: list[str] = []
        failures: list[str] = []
        refusals: list[str] = []
        seen: set[tuple] = set()
        for edit in entry["_edits"]:
            key = (edit["manifest"], edit["package"], edit["target"])
            if key in seen:
                continue
            seen.add(key)
            editor = _editor_for(edit["manifest"])
            if editor is None:
                failures.append(f"no editor for {edit['manifest']}")
                continue
            try:
                path = _safe_path(root, edit["manifest"])
                changed, description = editor(
                    path, edit["package"], edit["installed"], edit["target"], edit["declared"]
                )
            except Refusal as exc:
                refusals.append(f"{edit['manifest']}: {exc}")
                continue
            except (ApplyError, OSError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
                failures.append(f"{edit['manifest']}: {exc}")
                continue
            if changed:
                changes.append(description)
            else:
                failures.append(description)
        if changes:
            entry["status"] = "applied"
            entry["change"] = changes
            entry["verification"] = [
                "Install from the edited manifest (`npm ci` / `pip install -r requirements.txt` / `go mod download`).",
                "Run the test suite that covers the code using this package.",
                "Re-run the scanner and confirm the finding is gone.",
            ]
            if failures:
                entry["notes"] = "Partially applied: " + "; ".join(failures)
            if refusals:
                entry["notes"] = "; ".join([entry["notes"], "Needs a human: " + "; ".join(refusals)]).strip("; ")
        elif refusals:
            entry["status"] = "needs-human"
            entry["notes"] = "; ".join(refusals)
            entry["verification"] = [
                f"Rewrite the constraint so it requires {entry.get('_target') or 'the fixed version'} or newer, "
                "keeping the bounds the manifest already sets.",
                "Run the test suite that covers the code using this package.",
                "Re-run the scanner and confirm the finding is gone.",
            ]
        else:
            entry["status"] = "failed"
            entry["notes"] = "; ".join(failures) or "No edit was possible."


# --------------------------------------------------------------------------
# git + verification
# --------------------------------------------------------------------------

def run(command: list[str], cwd: Path, timeout: int = 900) -> tuple[int, str]:
    try:
        completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return completed.returncode, (completed.stdout + completed.stderr)[-4000:]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


def git(root: Path, *args: str) -> tuple[int, str]:
    return run(["git", "-C", str(root), *args], root)


def current_branch(root: Path) -> str:
    code, out = git(root, "rev-parse", "--abbrev-ref", "HEAD")
    return out.strip() if code == 0 else ""


def make_branch(root: Path, branch: str) -> None:
    code, _ = git(root, "rev-parse", "--verify", branch)
    if code == 0:
        if current_branch(root) == branch:
            return  # the caller already checked it out; do not fail or reset it
        raise ApplyError(f"branch {branch} already exists; switch to it or pick another name")
    code, out = git(root, "checkout", "-b", branch)
    if code != 0:
        raise ApplyError(f"could not create branch {branch}: {out}")


def snapshot(root: Path, plan: list[dict]) -> dict[Path, str]:
    files: dict[Path, str] = {}
    for entry in plan:
        for edit in entry.get("_edits") or []:
            try:
                path = _safe_path(root, edit["manifest"])
            except ApplyError:
                continue
            if path.is_file() and path not in files:
                files[path] = path.read_text(encoding="utf-8")
    return files


def revert(root: Path, files: dict[Path, str]) -> None:
    for path, content in files.items():
        path.write_text(content, encoding="utf-8")
    if (root / ".git").exists():
        git(root, "checkout", "--", ".")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scan", required=True, help="findings.json produced by vulnscan.py")
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--out", default="vulnscan-out", help="output directory")
    parser.add_argument("--units", help="comma-separated fix unit ids (default: all above the threshold)")
    parser.add_argument("--min-severity", default="high", choices=["critical", "high", "medium", "low", "info"])
    parser.add_argument("--allow-major", action="store_true", help="permit major version jumps")
    parser.add_argument("--branch", help="create this branch before editing")
    parser.add_argument("--no-branch", action="store_true", help="edit the current branch")
    parser.add_argument("--commit", action="store_true", help="commit the applied changes")
    parser.add_argument("--run-tests", help="command to run after editing; a failure reverts everything")
    parser.add_argument("--model", default="", help="model identifier for provenance")
    parser.add_argument("--repo", default="", help="owner/name for the PR body")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    scan_path = Path(args.scan).resolve()
    scan = json.loads(scan_path.read_text())

    unit_ids = [u.strip() for u in args.units.split(",")] if args.units else None
    plan = build_plan(scan, unit_ids, args.min_severity, args.allow_major)

    base_branch = current_branch(root)
    branch = args.branch
    if branch and not args.no_branch:
        make_branch(root, branch)

    appliable = [p for p in plan if p["status"] == "skipped" and "_edits" in p]
    if len(appliable) > MAX_UNITS:
        for extra in appliable[MAX_UNITS:]:
            extra["status"] = "needs-human"
            extra["notes"] = f"Beyond the {MAX_UNITS}-unit cap for one PR; split into a follow-up."
        plan = plan[: MAX_UNITS] + plan[MAX_UNITS:]
    backup = snapshot(root, plan)
    apply_plan(plan, root)

    test_result = None
    if args.run_tests:
        applied = any(p["status"] == "applied" for p in plan)
        if applied:
            code, output = run(args.run_tests.split(), root, timeout=1800)
            test_result = {"command": args.run_tests, "exit_code": code, "output_tail": output[-2000:]}
            if code != 0:
                revert(root, backup)
                for entry in plan:
                    if entry["status"] == "applied":
                        entry["status"] = "failed"
                        entry["change"] = []
                        entry["notes"] = "Reverted: the verification command failed after the change."

    _, diffstat = git(root, "diff", "--stat") if (root / ".git").exists() else (0, "")
    remediation = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "base_branch": base_branch,
        "branch": branch or base_branch,
        "model": args.model,
        "repo": args.repo,
        "scan_file": str(scan_path),
        "tests": test_result,
        "diffstat": diffstat.strip(),
        "units": [{k: v for k, v in entry.items() if not k.startswith("_")} for entry in plan],
    }
    (out / "remediation.json").write_text(json.dumps(remediation, indent=2))
    (out / "pr-body.md").write_text(report.render_pr_body(scan, remediation, repo=args.repo, model=args.model))
    (out / "report.md").write_text(report.render_report(scan))

    if args.commit:
        git(root, "add", "-A")
        message = f"fix(security): remediate {sum(1 for p in plan if p['status'] == 'applied')} fix units\n\nCo-authored-by: openhands <{EMAIL}>"
        code, output = git(root, "commit", "-m", message)
        if code != 0:
            print(f"commit failed: {output}", file=sys.stderr)

    applied = sum(1 for p in plan if p["status"] == "applied")
    print(json.dumps({
        "applied": applied,
        "needs_human": sum(1 for p in plan if p["status"] == "needs-human"),
        "failed": sum(1 for p in plan if p["status"] == "failed"),
        "branch": branch,
        "outputs": [str(out / "remediation.json"), str(out / "pr-body.md"), str(out / "report.md")],
    }, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ApplyError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(2)
