#!/usr/bin/env python3
"""Build and check the Agensi marketplace package.

Agensi takes one ZIP, finds every SKILL.md in it, and refuses what its scan cannot
read: more than 100 files, more than 5 MB, non-text files, executables, or bundled
dependencies. A package that breaks one of those is rejected before a person ever
sees it, so the checks run here where they are cheap.

Two things differ from the plugin zip. The package is built from the skill directory,
so a `plugin.json` does not travel to a marketplace that ignores it, and it carries
`vuln-remediation.generated.py`, the single-file build, because Agensi runs a script from a
temporary copy where the `vulnlib` package beside it would not be there.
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_single_file import build as build_bundle  # noqa: E402

SINGLE_FILE = "vuln-remediation.generated.py"
MAX_FILES = 100
MAX_BYTES = 5 * 1024 * 1024
EXECUTABLE_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".app", ".dmg",
                       ".msi", ".deb", ".rpm", ".wasm", ".class", ".jar", ".war"}
SKIP_PARTS = {"__pycache__", ".git", "node_modules", "site-packages", ".venv", "venv", ".mypy_cache",
              ".pytest_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def collected(skill: Path = SKILL) -> list[Path]:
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


def entries(out_dir: Path, version: str, skill: Path = SKILL) -> list[tuple[str, bytes]]:
    """Every file that goes into the ZIP, named as it appears inside it."""
    rows = [(path.relative_to(skill).as_posix(), path.read_bytes()) for path in collected(skill)]
    rows.append((SINGLE_FILE, build_bundle(out_dir, version).read_bytes()))
    return rows


def check(rows: list[tuple[str, bytes]]) -> list[str]:
    """Return the reasons Agensi would reject this package. Empty means uploadable."""
    problems: list[str] = []

    if len(rows) > MAX_FILES:
        problems.append(f"{len(rows)} files, limit {MAX_FILES}")
    size = sum(len(body) for _, body in rows)
    if size > MAX_BYTES:
        problems.append(f"{size} bytes, limit {MAX_BYTES}")

    names = [name for name, _ in rows]
    if "SKILL.md" not in names:
        problems.append("no SKILL.md at the root of the skill folder")
    if SINGLE_FILE not in names:
        problems.append(f"no {SINGLE_FILE}; a harness that copies one script out cannot run the tree")

    for name, body in rows:
        if Path(name).suffix.lower() in EXECUTABLE_SUFFIXES:
            problems.append(f"executable: {name}")
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"not text: {name}")
            continue
        if name == "SKILL.md":
            if not text.startswith("---"):
                problems.append("SKILL.md does not start with frontmatter")
            head = text.split("---")[1] if text.count("---") >= 2 else ""
            for field in ("name:", "description:"):
                if field not in head:
                    problems.append(f"SKILL.md frontmatter has no {field.rstrip(':')}")
            if "## What this needs" not in text:
                problems.append("SKILL.md lost its permissions section; Agensi review reads it")
    return problems


def build(out_dir: Path, version: str, skill: Path = SKILL) -> dict:
    rows = entries(out_dir, version, skill)
    problems = check(rows)
    if problems:
        raise SystemExit("package fails Agensi limits:\n  " + "\n  ".join(problems))

    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"vuln-remediation-{version}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in rows:
            zf.writestr(name, body)

    manifest = {
        "name": "vuln-remediation",
        "version": version,
        "archive": archive.name,
        "files": len(rows),
        "bytes": archive.stat().st_size,
        "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "skill_md": ["SKILL.md"],
        "single_file": SINGLE_FILE,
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
    print(f"\n{manifest['files']} files, {manifest['bytes']} bytes, one SKILL.md, and the "
          f"single-file build: uploadable at https://www.agensi.io/dashboard/submit",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
