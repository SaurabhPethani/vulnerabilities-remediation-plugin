#!/usr/bin/env python3
"""Build and check the Agensi marketplace package.

Agensi takes one ZIP, finds every SKILL.md in it, and refuses what its scan cannot
read: more than 100 files, more than 5 MB, non-text files, executables, or bundled
dependencies. A package that breaks one of those is rejected before a person ever
sees it, so the checks run here where they are cheap.

The package is built from the skill directory rather than from the plugin zip, so a
`plugin.json` does not travel to a marketplace that ignores it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILL = REPO / "skills" / "vuln-remediation"

MAX_FILES = 100
MAX_BYTES = 5 * 1024 * 1024
EXECUTABLE_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".app", ".dmg",
                       ".msi", ".deb", ".rpm", ".wasm", ".class", ".jar", ".war"}
SKIP_PARTS = {"__pycache__", ".git", "node_modules", "site-packages", ".venv", "venv", ".mypy_cache",
              ".pytest_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def collected(skill: Path) -> list[Path]:
    files = []
    for path in sorted(skill.rglob("*")):
        if not path.is_file():
            continue
        if SKIP_PARTS & set(path.parts) or path.suffix in SKIP_SUFFIXES:
            continue
        if path.name == ".DS_Store":
            continue
        files.append(path)
    return files


def check(files: list[Path], skill: Path) -> list[str]:
    """Return the reasons Agensi would reject this package. Empty means uploadable."""
    problems: list[str] = []
    if len(files) > MAX_FILES:
        total = len(files)
        problems.append(f"{total} files, limit {MAX_FILES}")

    size = sum(path.stat().st_size for path in files)
    if size > MAX_BYTES:
        problems.append(f"{size} bytes, limit {MAX_BYTES}")

    skills = [path for path in files if path.name == "SKILL.md"]
    if not skills:
        problems.append("no SKILL.md")
    if (skill / "SKILL.md") not in skills:
        problems.append("no SKILL.md at the root of the skill folder")

    for path in files:
        if path.suffix.lower() in EXECUTABLE_SUFFIXES:
            problems.append(f"executable: {path.relative_to(skill)}")
        try:
            path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            problems.append(f"not text: {path.relative_to(skill)}")

    text = (skill / "SKILL.md").read_text(encoding="utf-8")
    if not text.startswith("---"):
        problems.append("SKILL.md does not start with frontmatter")
    for field in ("name:", "description:"):
        head = text.split("---")[1] if text.count("---") >= 2 else ""
        if field not in head:
            problems.append(f"SKILL.md frontmatter has no {field.rstrip(':')}")
    if "## What this needs" not in text:
        problems.append("SKILL.md lost its permissions section; Agensi review reads it")
    return problems


def build(out_dir: Path, version: str) -> dict:
    files = collected(SKILL)
    problems = check(files, SKILL)
    if problems:
        raise SystemExit("package fails Agensi limits:\n  " + "\n  ".join(problems))

    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"vuln-remediation-{version}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            zf.write(path, path.relative_to(SKILL).as_posix())

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = {
        "name": "vuln-remediation",
        "version": version,
        "archive": archive.name,
        "files": len(files),
        "bytes": archive.stat().st_size,
        "sha256": digest,
        "skill_md": ["SKILL.md"],
    }
    (out_dir / "agensi-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=REPO / "dist" / "agensi")
    parser.add_argument("--version", default=None,
                        help="defaults to the version in plugin.json")
    args = parser.parse_args()

    version = args.version
    if version is None:
        version = json.loads((REPO / "plugin.json").read_text())["version"]

    manifest = build(args.out, version)
    print(json.dumps(manifest, indent=2))
    print(f"\n{manifest['files']} files, {manifest['bytes']} bytes, one SKILL.md: uploadable at "
          f"https://www.agensi.io/dashboard/submit", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
