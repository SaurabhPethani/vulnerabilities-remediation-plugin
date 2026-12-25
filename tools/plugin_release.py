#!/usr/bin/env python3
"""Version, package and validate this plugin.

The release pipeline runs this on every merge to main: it decides the next
semantic version from conventional commits, writes the changelog, builds a
deterministic distribution bundle, and proves the bundle is installable.

Usage:
    python3 tools/plugin_release.py version --root .
    python3 tools/plugin_release.py bump --root . --apply --out dist
    python3 tools/plugin_release.py build --root . --out dist
    python3 tools/plugin_release.py verify --root .
    python3 tools/plugin_release.py notes --root . --version 1.1.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from datetime import date
from pathlib import Path

BUNDLE_ROOTS = ("skills", "dev.openhands")
BUNDLE_FILES = ("plugin.json", "LICENSE", "README.md", "CHANGELOG.md")
EXCLUDED_DIRS = {
    ".git", ".github", "tests", "tools", "dist", "__pycache__", ".pytest_cache",
    ".venv", "node_modules", ".ruff_cache", ".mypy_cache",
}
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".zip", ".sha256")
BREAKING = re.compile(r"^[a-z]+(\([^)]+\))?!:")
TYPE = re.compile(r"^(?P<type>[a-z]+)(\([^)]+\))?!?:\s*(?P<subject>.+)$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

ADDED = {"feat", "add"}
FIXED = {"fix", "perf", "security", "revert"}
CHANGED = {"refactor", "docs", "build", "ci", "chore", "style", "test"}
RANK = {"none": 0, "patch": 1, "minor": 2, "major": 3}

CHANGELOG_HEADER = """# Changelog

All notable changes to this plugin are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Entries are generated
by `tools/plugin_release.py` from conventional commits when a pull request lands on `main`.

"""


class ReleaseError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# versioning
# --------------------------------------------------------------------------

def parse_version(version: str) -> tuple[int, int, int]:
    match = SEMVER.match(str(version).strip())
    if not match:
        raise ReleaseError(f"{version!r} is not a MAJOR.MINOR.PATCH version")
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def next_version(current: str, level: str) -> str:
    major, minor, patch = parse_version(current)
    if level == "major":
        return f"{major + 1}.0.0"
    if level == "minor":
        return f"{major}.{minor + 1}.0"
    if level == "patch":
        return f"{major}.{minor}.{patch + 1}"
    if level == "none":
        return f"{major}.{minor}.{patch}"
    raise ReleaseError(f"unknown level {level!r}")


def decide_level(messages: list[str]) -> str:
    """Map conventional commits to a semantic version level."""
    level = "none"
    for message in messages:
        for line in message.splitlines():
            stripped = line.strip()
            if stripped.startswith("BREAKING CHANGE") or BREAKING.match(stripped):
                candidate = "major"
            else:
                match = TYPE.match(stripped)
                if not match:
                    continue
                kind = match.group("type")
                if kind in ADDED:
                    candidate = "minor"
                elif kind in FIXED:
                    candidate = "patch"
                elif kind in CHANGED:
                    candidate = "none"
                else:
                    candidate = "patch"
            if RANK[candidate] > RANK[level]:
                level = candidate
    return level


def _git(root: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise ReleaseError(f"git {' '.join(args)} failed: {(result.stdout + result.stderr).strip()}")
    return result.stdout


def last_tag(root: Path) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(root), "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*"],
        capture_output=True, text=True,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def commits_since(root: Path, tag: str | None) -> list[str]:
    revision = f"{tag}..HEAD" if tag else "HEAD"
    try:
        out = _git(root, "log", f"--format=%B{chr(30)}", revision)
    except ReleaseError:
        return []
    return [chunk.strip() for chunk in out.split(chr(30)) if chunk.strip()]


def version_ahead(current: str, tag: str | None) -> bool:
    """True when the manifest is newer than the last tag, i.e. ready to publish as is."""
    if tag is None:
        return True
    try:
        return parse_version(current) > parse_version(tag.lstrip("v").split("-")[0])
    except ReleaseError:
        return False


def plan_release(root: Path, level: str = "auto") -> dict:
    plugin = json.loads((root / "plugin.json").read_text())
    current = plugin["version"]
    tag = last_tag(root)
    messages = commits_since(root, tag)
    if level == "auto":
        level = decide_level(messages) if tag else "initial"
    target = current if level == "initial" else next_version(current, level)
    return {
        "current": current,
        "next": target,
        "level": level,
        "tag": tag,
        "released": level == "initial" or target != current,
        "ahead": version_ahead(current, tag),
        "commits": messages,
    }


def decide_mode(plan: dict) -> str:
    """publish: tag what main already carries. open-pr: propose a bump for review. none: nothing to do."""
    if plan["ahead"]:
        return "publish"
    if plan["released"]:
        return "open-pr"
    return "none"


# --------------------------------------------------------------------------
# changelog
# --------------------------------------------------------------------------

def _section(title: str, items: list[str]) -> list[str]:
    if not items:
        return []
    return [f"### {title}", ""] + [f"- {item}" for item in items] + [""]


def display_subject(subject: str) -> str:
    """Readable changelog line: drop the conventional prefix, keep the meaning."""
    match = TYPE.match(subject)
    if not match:
        return subject
    text = match.group("subject").strip()
    return text[:1].upper() + text[1:] if text else subject


def render_changelog_entry(version: str, released: str, messages: list[str]) -> str:
    added, fixed, changed, breaking = [], [], [], []
    for message in messages:
        subject = message.splitlines()[0].strip()
        if not subject or subject.startswith(("chore(release)", "Merge ")):
            continue
        entry = display_subject(subject)
        if "BREAKING CHANGE" in message or BREAKING.match(subject):
            breaking.append(entry)
            continue
        match = TYPE.match(subject)
        kind = match.group("type") if match else ""
        if kind in ADDED:
            added.append(entry)
        elif kind in FIXED:
            fixed.append(entry)
        else:
            changed.append(entry)

    lines = [f"## [{version}] - {released}", ""]
    if breaking:
        lines += ["### Breaking changes", ""] + [f"- {item}" for item in breaking] + [""]
    lines += _section("Added", added)
    lines += _section("Fixed", fixed)
    lines += _section("Changed", changed)
    if not (breaking or added or fixed or changed):
        lines += ["- Release packaging and metadata only.", ""]
    lines.append(f"[{version}]: https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin/releases/tag/v{version}")
    return "\n".join(lines) + "\n"


def write_changelog(root: Path, version: str, entry: str) -> None:
    path = root / "CHANGELOG.md"
    if not path.is_file():
        path.write_text(CHANGELOG_HEADER + entry)
        return
    text = path.read_text()
    if f"## [{version}]" in text:
        return
    if not text.startswith("# Changelog"):
        path.write_text(CHANGELOG_HEADER + entry + "\n" + text)
        return
    marker = text.find("\n## [")
    if marker == -1:
        path.write_text(text.rstrip("\n") + "\n\n" + entry)
    else:
        path.write_text(text[:marker].rstrip() + "\n\n" + entry + text[marker:])


def changelog_entry(root: Path, version: str) -> str:
    path = root / "CHANGELOG.md"
    if not path.is_file():
        return ""
    text = path.read_text()
    match = re.search(rf"^## \[{re.escape(version)}\].*?$(.*?)(?=^## \[|\Z)", text, re.M | re.S)
    return match.group(0).strip() if match else ""


# --------------------------------------------------------------------------
# bundle
# --------------------------------------------------------------------------

def collect_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for name in BUNDLE_FILES:
        path = root / name
        if path.is_file():
            files.append(path)
    for name in BUNDLE_ROOTS:
        base = root / name
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            relative = path.relative_to(root)
            if any(part in EXCLUDED_DIRS for part in relative.parts):
                continue
            if path.is_file() and not path.name.endswith(EXCLUDED_SUFFIXES):
                files.append(path)
    return sorted(files, key=lambda p: p.relative_to(root).as_posix())


def bundle_name(plugin: dict) -> str:
    return f"{plugin['name']}-{plugin['version']}"


def build_bundle(root: Path, out_dir: Path) -> dict:
    """Build a byte-for-byte reproducible zip plus a checksum manifest."""
    root = root.resolve()
    plugin = json.loads((root / "plugin.json").read_text())
    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"{bundle_name(plugin)}.zip"
    files = collect_files(root)
    if not files:
        raise ReleaseError("nothing to package: is plugin.json present?")
    if any(path.relative_to(root).as_posix().startswith("tests/") for path in files):
        raise ReleaseError("tests must not be packaged")

    top = bundle_name(plugin)
    hashes: dict[str, str] = {}
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in files:
            relative = path.relative_to(root).as_posix()
            data = path.read_bytes()
            hashes[relative] = hashlib.sha256(data).hexdigest()
            info = zipfile.ZipInfo(f"{top}/{relative}", date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3
            zf.writestr(info, data)

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (out_dir / f"{archive.name}.sha256").write_text(f"{digest}  {archive.name}\n")
    manifest = {
        "name": plugin["name"],
        "version": plugin["version"],
        "archive": archive.name,
        "sha256": digest,
        "files": hashes,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return {
        "archive": str(archive),
        "sha256": digest,
        "files": len(files),
        "bytes": archive.stat().st_size,
        "manifest": str(out_dir / "manifest.json"),
    }


def verify_bundle(archive: Path, workdir: Path) -> dict:
    """Unzip and prove the packaged plugin still runs."""
    with zipfile.ZipFile(archive) as zf:
        zf.extractall(workdir)
    roots = [path for path in workdir.iterdir() if path.is_dir()]
    if len(roots) != 1:
        raise ReleaseError(f"bundle should contain one top-level directory, found {len(roots)}")
    top = roots[0]
    problems: list[str] = []
    if not (top / "plugin.json").is_file():
        problems.append("plugin.json missing from bundle")
    if not (top / "skills" / "vuln-remediation" / "SKILL.md").is_file():
        problems.append("SKILL.md missing from bundle")
    for script in ("vulnscan.py", "remediate.py", "publish_pr.py", "record_fix.py"):
        path = top / "skills" / "vuln-remediation" / "scripts" / script
        if not path.is_file():
            problems.append(f"{script} missing from bundle")
            continue
        result = subprocess.run([sys.executable, str(path), "--help"], capture_output=True, text=True)
        if result.returncode != 0:
            problems.append(f"{script} --help failed: {(result.stdout + result.stderr)[:300]}")
    if (top / "tests").exists():
        problems.append("tests must not ship in the bundle")
    if problems:
        raise ReleaseError("; ".join(problems))
    return {"top": str(top), "scripts": 4}


# --------------------------------------------------------------------------
# repository verification
# --------------------------------------------------------------------------

def _frontmatter(path: Path) -> dict[str, str]:
    text = path.read_text()
    if not text.startswith("---"):
        return {}
    block = text.split("---", 2)[1]
    data: dict[str, str] = {}
    for line in block.splitlines():
        if ":" in line and not line.startswith((" ", "\t")):
            key, value = line.split(":", 1)
            data[key.strip()] = value.strip().strip('"')
    return data


def verify_repository(root: Path) -> dict:
    root = root.resolve()
    problems: list[str] = []
    checks: dict[str, object] = {}

    plugin_path = root / "plugin.json"
    if not plugin_path.is_file():
        raise ReleaseError("plugin.json is missing")
    plugin = json.loads(plugin_path.read_text())
    for field in ("name", "version", "description", "license"):
        if not plugin.get(field):
            problems.append(f"plugin.json: {field} is required")
    if plugin.get("name") and not re.fullmatch(r"[a-z0-9][a-z0-9-]*", plugin["name"]):
        problems.append("plugin.json: name must be lowercase kebab-case")
    try:
        parse_version(plugin.get("version", ""))
    except ReleaseError as exc:
        problems.append(f"plugin.json: {exc}")
    checks["plugin"] = {"name": plugin.get("name"), "version": plugin.get("version")}

    skill = root / "skills" / "vuln-remediation" / "SKILL.md"
    meta = _frontmatter(skill) if skill.is_file() else {}
    description = meta.get("description", "")
    if not meta.get("name"):
        problems.append("SKILL.md: frontmatter needs a name")
    if len(description) < 60:
        problems.append("SKILL.md: description must explain when to use the skill")
    if not description.lower().startswith("this skill should be used"):
        problems.append("SKILL.md: description should read 'This skill should be used when ...'")
    checks["skill"] = {"name": meta.get("name"), "description_length": len(description)}

    references = sorted((skill.parent / "references").glob("*.md"))
    if len(references) < 3:
        problems.append("references/ should hold at least the catalogue, the policy and the PR contract")
    for path in references:
        if path.stat().st_size < 800:
            problems.append(f"{path.relative_to(root)} looks truncated (<800 bytes)")
    checks["references"] = [path.name for path in references]

    rules_doc = json.loads((skill.parent / "scripts" / "vulnlib" / "rules" / "patterns.json").read_text())
    rules = rules_doc["rules"] if isinstance(rules_doc, dict) else rules_doc
    ids = [rule.get("id") for rule in rules]
    if len(ids) != len(set(ids)):
        problems.append("patterns.json: rule ids must be unique")
    for rule in rules:
        missing = {"id", "title", "severity", "regex"} - set(rule)
        if missing:
            problems.append(f"patterns.json: rule {rule.get('id')} is missing {sorted(missing)}")
            continue
        try:
            re.compile(rule["regex"])
        except re.error as exc:
            problems.append(f"patterns.json: rule {rule['id']} has an invalid regex ({exc})")
    checks["rules"] = len(rules)

    scripts = skill.parent / "scripts"
    for script in ("vulnscan.py", "remediate.py", "publish_pr.py", "record_fix.py"):
        if not (scripts / script).is_file():
            problems.append(f"scripts/{script} is missing")

    fixtures = root / "tests" / "fixtures" / "vulnerable-node"
    if fixtures.is_dir() and (scripts / "vulnscan.py").is_file():
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, str(scripts / "vulnscan.py"), "scan",
                 "--root", str(fixtures), "--out", tmp, "--offline", "--fail-on", "none"],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                problems.append(f"offline smoke scan failed: {(result.stdout + result.stderr)[-400:]}")
            else:
                payload = json.loads((Path(tmp) / "findings.json").read_text())
                checks["offline_scan"] = {
                    "findings": payload["summary"]["total_findings"],
                    "packages": payload["inventory"]["total_packages"],
                }

    if problems:
        raise ReleaseError("; ".join(problems))
    return checks


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def cmd_version(args: argparse.Namespace) -> int:
    plan = plan_release(Path(args.root), args.level)
    print(json.dumps({k: plan[k] for k in ("current", "next", "level", "released", "tag")}, indent=2))
    return 0


def cmd_bump(args: argparse.Namespace) -> int:
    root = Path(args.root)
    released_on = args.date or date.today().isoformat()
    plan = plan_release(root, args.level)
    out: dict[str, object] = {
        "released": plan["released"],
        "version": plan["next"],
        "previous": plan["current"],
        "level": plan["level"],
    }
    if plan["released"]:
        entry = render_changelog_entry(plan["next"], released_on, plan["commits"])
        out["notes"] = entry
        if args.apply:
            plugin = json.loads((root / "plugin.json").read_text())
            plugin["version"] = plan["next"]
            (root / "plugin.json").write_text(json.dumps(plugin, indent=2) + "\n")
            write_changelog(root, plan["next"], entry)
            out["applied"] = True
            # a curated entry that already exists beats one generated from history
            out["notes"] = changelog_entry(root, plan["next"]) or entry
            if args.out:
                Path(args.out).mkdir(parents=True, exist_ok=True)
                (Path(args.out) / "notes.md").write_text(out["notes"])
    print(json.dumps(out, indent=2))
    return 0


def cmd_decide(args: argparse.Namespace) -> int:
    plan = plan_release(Path(args.root), args.level)
    mode = decide_mode(plan)
    version = plan["current"] if mode == "publish" else plan["next"]
    print(json.dumps({
        "mode": mode,
        "version": version,
        "level": plan["level"],
        "tag": plan["tag"],
        "ahead": plan["ahead"],
        "released": plan["released"],
    }, indent=2))
    return 0


def cmd_build(args: argparse.Namespace) -> int:
    print(json.dumps(build_bundle(Path(args.root), Path(args.out)), indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        checks = verify_repository(Path(args.root))
        if args.bundle:
            with tempfile.TemporaryDirectory() as tmp:
                checks["bundle"] = verify_bundle(Path(args.bundle), Path(tmp))
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "checks": checks}, indent=2))
    return 0


def cmd_notes(args: argparse.Namespace) -> int:
    entry = changelog_entry(Path(args.root), args.version)
    if not entry:
        print(f"error: no changelog entry for {args.version}", file=sys.stderr)
        return 1
    print(entry)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=".")
    sub = parser.add_subparsers(dest="command", required=True)

    version = sub.add_parser("version", parents=[common], help="print the version a merge would produce")
    version.add_argument("--level", default="auto", choices=["auto", "major", "minor", "patch", "none"])
    version.set_defaults(func=cmd_version)

    bump = sub.add_parser("bump", parents=[common], help="bump plugin.json and prepend a changelog entry")
    bump.add_argument("--level", default="auto", choices=["auto", "major", "minor", "patch", "none"])
    bump.add_argument("--apply", action="store_true")
    bump.add_argument("--out", help="directory for notes.md")
    bump.add_argument("--date", help="release date (default: today)")
    bump.set_defaults(func=cmd_bump)

    decide = sub.add_parser("decide", parents=[common], help="publish, open a release PR, or do nothing")
    decide.add_argument("--level", default="auto", choices=["auto", "major", "minor", "patch", "none"])
    decide.set_defaults(func=cmd_decide)

    build = sub.add_parser("build", parents=[common], help="build the distribution bundle")
    build.add_argument("--out", default="dist")
    build.set_defaults(func=cmd_build)

    verify = sub.add_parser("verify", parents=[common], help="validate the layout and smoke-test the scanner")
    verify.add_argument("--bundle", help="also verify a built archive")
    verify.set_defaults(func=cmd_verify)

    notes = sub.add_parser("notes", parents=[common], help="print the changelog entry for a version")
    notes.add_argument("--version", required=True)
    notes.set_defaults(func=cmd_notes)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
