"""Scan scope: which paths a scan opens, and which it deliberately leaves alone.

Two things make a report useless: findings nobody can fix (generated and
third-party trees) and findings that are wrong on purpose (a repository's own
deliberately vulnerable fixtures). The first set is always skipped; the second
is skipped by default and can be re-included from `.vulnignore`; everything a
repository wants out of scope goes in `.vulnignore` as well.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

IGNORE_FILE = ".vulnignore"

ALWAYS_DIR_NAMES = {
    ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", "target",
    "site-packages", ".tox", ".next", ".nuxt", "coverage", ".idea", ".vscode",
}

# Material that exists to be vulnerable. Reporting it buries the findings that
# matter and trains reviewers to skim, so it is out of scope unless a
# `.vulnignore` negation puts it back.
DEFAULT_DIR_NAMES = {
    "fixtures", "__fixtures__", "testdata", "test-data", "test_data",
    "test-fixtures", "testfixtures", "goldenfiles",
}

NEVER = "<always>"

# The scanner's own rule tables describe what to look for. Scanning them reports the
# rule text as if it were code, which is why a vendored copy of this skill flags itself.
RULE_TABLE = "scanner rule tables"

# Generated files are build output, not source. They restate code that is scanned where
# it is written, and restating it in one place (a loader, a bundled table) trips rules
# that are about hand-written code.
GENERATED = "generated artefacts"
GENERATED_SUFFIX = ".generated.py"


def rule_tables() -> Path:
    """The `rules` directory shipped beside this module."""
    return Path(__file__).resolve().parent / "rules"


def _pattern_matches(pattern: str, rel: str) -> bool:
    """Glob match with gitignore habits: `*` also crosses `/`, `dir/` is a prefix."""
    body = pattern.rstrip("/")
    if not body:
        return False
    if "/" not in body:
        return any(fnmatch.fnmatch(part, body) for part in rel.split("/"))
    if fnmatch.fnmatch(rel, body) or rel.startswith(body + "/"):
        return True
    return body.startswith("*/") and fnmatch.fnmatch(rel, "*" + body)


@dataclass
class Ignores:
    root: Path
    patterns: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)

    def reason(self, rel: str) -> str | None:
        """Why `rel` is out of scope, or None when it is in scope."""
        parts = rel.split("/")
        if rel.endswith(GENERATED_SUFFIX):
            return GENERATED
        if rule_tables() == (self.root / rel).resolve().parent or \
                rule_tables() in (self.root / rel).resolve().parents:
            return RULE_TABLE
        if any(part in ALWAYS_DIR_NAMES for part in parts):
            return NEVER
        matched: str | None = None
        for part in parts[:-1]:
            if part in DEFAULT_DIR_NAMES:
                matched = f"{part}/ (default)"
        for pattern in self.patterns:
            include = pattern.startswith("!")
            body = pattern[1:] if include else pattern
            if _pattern_matches(body, rel):
                matched = None if include else pattern
        return matched

    def skip(self, rel: str) -> bool:
        why = self.reason(rel)
        if why is None:
            return False
        self.skipped[rel] = why
        return True

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for why in self.skipped.values():
            counts[why] = counts.get(why, 0) + 1
        return {
            "file": IGNORE_FILE if self.patterns else None,
            "patterns": self.patterns,
            "skipped_files": len(self.skipped),
            "by_reason": counts,
        }


_CACHE: dict[tuple[str, float], Ignores] = {}


def load(root: Path) -> Ignores:
    """Read `.vulnignore` at the root, reusing it while the file is unchanged."""
    root = Path(root).resolve()
    path = root / IGNORE_FILE
    try:
        stamp = path.stat().st_mtime if path.is_file() else 0.0
    except OSError:
        stamp = 0.0
    key = (str(root), stamp)
    if key not in _CACHE:
        patterns = []
        if stamp:
            for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)
        _CACHE.clear()
        _CACHE[key] = Ignores(root=root, patterns=patterns)
    return _CACHE[key]
