"""Static rule engine: risky code patterns and committed credentials.

Rules live in ``rules/*.json`` so a team can extend them without touching
Python. Every match produces a *lead*: the agent still has to confirm an
attack path, and the report says which rule produced it.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path

from . import spans as prose
from .models import Finding, Location
from .parsers import iter_files

RULES_DIR = Path(__file__).parent / "rules"

LANG_BY_EXT = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".go": "go", ".rb": "ruby", ".php": "php", ".java": "java", ".kt": "kotlin",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".yml": "yaml", ".yaml": "yaml",
    ".json": "json", ".tf": "terraform", ".tfvars": "terraform",
}
SKIP_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "uv.lock", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json",
}
MAX_BYTES = 1_500_000
MAX_LINE_LEN = 400
MAX_FINDINGS_PER_RULE_PER_FILE = 3
LOW_TRUST_PATH = re.compile(r"(?i)(^|/)(tests?|specs?|fixtures?|examples?|samples?|docs?|vendor|third[_-]?party|mocks?)/")


def language_for(path: Path) -> str | None:
    if path.name.lower().startswith("dockerfile") or path.suffix == ".dockerfile":
        return "dockerfile"
    return LANG_BY_EXT.get(path.suffix.lower())


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def mask_secret(value: str) -> str:
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def load_rules() -> tuple[list[dict], dict]:
    patterns = json.loads((RULES_DIR / "patterns.json").read_text())["rules"]
    secrets = json.loads((RULES_DIR / "secrets.json").read_text())
    for rule in patterns:
        rule["_regex"] = re.compile(rule["regex"], re.MULTILINE)
        if rule.get("negative_regex"):
            rule["_negative"] = re.compile(rule["negative_regex"])
        if rule.get("path_regex"):
            rule["_path"] = re.compile(rule["path_regex"])
    for rule in secrets["rules"]:
        rule["_regex"] = re.compile(rule["regex"])
    return patterns, secrets


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet(text: str, offset: int, redact: tuple[int, int] | None = None) -> str:
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    end = len(text) if end == -1 else end
    line = text[start:end]
    if redact:
        rel_start, rel_end = redact[0] - start, redact[1] - start
        line = line[:rel_start] + "[REDACTED]" + line[rel_end:]
    line = line.strip()
    return line[:MAX_LINE_LEN] + ("…" if len(line) > MAX_LINE_LEN else "")


def _iter_scannable(root: Path):
    for path in iter_files(root):
        if path.name in SKIP_NAMES or path.name.endswith((".min.js", ".map", ".lock")):
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        yield path, raw.decode("utf-8", errors="replace")


def scan_patterns(root: Path, rules: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    for path, text in _iter_scannable(root):
        language = language_for(path)
        rel = path.relative_to(root).as_posix()
        low_trust = bool(LOW_TRUST_PATH.search(rel))
        spans: list[tuple[int, int]] | None = None
        for rule in rules:
            if language not in (rule.get("languages") or []):
                continue
            if "_path" in rule and not rule["_path"].search(rel):
                continue
            # A sink rule that matches inside a comment or a string literal found
            # prose, not code. Rules whose subject really is data (a command inside
            # a config string) opt out with scan_context: any.
            if rule.get("scan_context") == "any":
                prose_spans: list[tuple[int, int]] = []
            else:
                if spans is None:
                    spans = prose.prose_spans(text, language or "")
                prose_spans = spans
            hits = 0
            for match in rule["_regex"].finditer(text):
                if hits >= MAX_FINDINGS_PER_RULE_PER_FILE:
                    break
                if prose_spans and prose.in_prose(match.start(), prose_spans):
                    continue
                line_start = text.rfind("\n", 0, match.start()) + 1
                line_end = text.find("\n", match.start())
                line = text[line_start: len(text) if line_end == -1 else line_end]
                if "_negative" in rule and rule["_negative"].search(line):
                    continue
                hits += 1
                line_no = _line_of(text, match.start())
                findings.append(
                    Finding(
                        id="",
                        source="pattern",
                        kind="code",
                        title=rule["title"],
                        severity=rule["severity"],
                        confidence="low" if low_trust else "medium",
                        description=rule["message"],
                        location=Location(file=rel, line=line_no, snippet=_snippet(text, match.start())),
                        cwe=list(rule.get("cwe") or []),
                        rule_id=rule["id"],
                        evidence=f"Rule {rule['id']} matched at {rel}:{line_no}.",
                        impact=rule["message"],
                        reviewer_focus=(
                            "Does the flagged value actually come from an untrusted source? "
                            "Trace it to a request, queue, file or model output and confirm the sink is reachable."
                        ),
                        fix=_fix_from_rule(rule),
                        tags=list(rule.get("tags") or []),
                        metadata={"rule_id": rule["id"], "match": match.group(0)[:200]},
                    )
                )
    return findings


def _fix_from_rule(rule: dict):
    from .models import Fix

    return Fix(strategy="patch", summary=rule["fix"], automated=False, breaking_change_risk="low")


def scan_secrets(root: Path, config: dict) -> list[Finding]:
    placeholder = re.compile(config.get("placeholder_regex", "$^"))
    findings: list[Finding] = []
    for path, text in _iter_scannable(root):
        rel = path.relative_to(root).as_posix()
        low_trust = bool(LOW_TRUST_PATH.search(rel))
        for rule in config["rules"]:
            hits = 0
            for match in rule["_regex"].finditer(text):
                if hits >= MAX_FINDINGS_PER_RULE_PER_FILE:
                    break
                value = match.group(1) if rule.get("entropy_group") and match.groups() else match.group(0)
                if placeholder.search(value):
                    continue
                if rule.get("entropy_min") and shannon_entropy(value) < rule["entropy_min"]:
                    continue
                hits += 1
                redact = (match.start(1), match.end(1)) if match.groups() else (match.start(), match.end())
                line_no = _line_of(text, match.start())
                findings.append(
                    Finding(
                        id="",
                        source="secret",
                        kind="secret",
                        title=rule["title"],
                        severity=rule["severity"],
                        confidence=("low" if low_trust else rule.get("confidence", "high")),
                        description=rule["message"],
                        location=Location(file=rel, line=line_no, snippet=_snippet(text, match.start(), redact)),
                        cwe=["CWE-798"],
                        rule_id=rule["id"],
                        evidence=f"{rule['title']} matched at {rel}:{line_no} (value masked).",
                        impact=rule["message"],
                        reviewer_focus=(
                            "Confirm the credential is live and what it can reach. Deleting it from the diff is not "
                            "remediation: rotation and history purge come first."
                        ),
                        fix=_secret_fix(rule),
                        tags=["secret"],
                        metadata={
                            "rule_id": rule["id"],
                            "masked": mask_secret(value),
                            "fingerprint": fingerprint(value),
                            "needs_rotation": True,
                            "value_length": len(value),
                        },
                    )
                )
    return findings


def _secret_fix(rule: dict):
    from .models import Fix

    return Fix(strategy="rotate-secret", summary=rule["fix"], automated=False, breaking_change_risk="medium")
