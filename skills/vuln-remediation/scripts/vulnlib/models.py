"""Shared data model for the vulnerability remediation workflow.

Everything that crosses a tool boundary (scanner -> agent -> remediator -> PR)
is serialised here, so the JSON schema is the contract between stages.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA_VERSION = "1.0"

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
CONFIDENCES = ("high", "medium", "low")


def severity_max(*values: str) -> str:
    """Return the most severe value (``unknown`` ranks below ``low``)."""
    ranked = [v if v in SEVERITY_RANK else "unknown" for v in values]
    return min(ranked, key=SEVERITY_RANK.get) if ranked else "unknown"


@dataclass
class Package:
    name: str
    version: str
    ecosystem: str
    manifest: str
    scope: str = "runtime"  # runtime | dev
    direct: bool = True
    declared: str | None = None  # version spec as written in the manifest
    declared_in: str | None = None  # manifest holding that spec when a lockfile pins the version


@dataclass
class Location:
    file: str
    line: int | None = None
    snippet: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class Fix:
    strategy: str = "manual"  # bump | lockfile | patch | config | rotate-secret | manual
    target_version: str | None = None
    manifests: list[str] = field(default_factory=list)
    summary: str = ""
    breaking_change_risk: str = "low"  # low | medium | high
    automated: bool = False


@dataclass
class Finding:
    id: str
    source: str  # osv | secret | pattern | semantic
    kind: str  # dependency | code | secret | config
    title: str
    severity: str = "unknown"
    confidence: str = "medium"
    description: str = ""
    location: Location | None = None
    cve: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    package: str | None = None
    ecosystem: str | None = None
    installed_version: str | None = None
    fixed_versions: list[str] = field(default_factory=list)
    reachability: str = "unknown"  # confirmed | likely | unknown | unlikely
    evidence: str = ""
    impact: str = ""
    reviewer_focus: str = ""
    rule_id: str | None = None
    fix: Fix = field(default_factory=Fix)
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        if self.location is None:
            out.pop("location", None)
        return out


@dataclass
class FixUnit:
    id: str
    title: str
    severity: str
    strategy: str
    finding_ids: list[str]
    summary: str
    automated: bool
    breaking_change_risk: str = "low"
    target_version: str | None = None


@dataclass
class ScanResult:
    root: str
    generated_at: str
    packages: list[Package] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    fix_units: list[FixUnit] = field(default_factory=list)
    semantic_tasks: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        by_severity = {s: 0 for s in SEVERITIES}
        by_source: dict[str, int] = {}
        for finding in self.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
            by_source[finding.source] = by_source.get(finding.source, 0) + 1
        ecosystems: dict[str, dict[str, Any]] = {}
        for pkg in self.packages:
            bucket = ecosystems.setdefault(pkg.ecosystem, {"packages": 0, "manifests": []})
            bucket["packages"] += 1
            if pkg.manifest not in bucket["manifests"]:
                bucket["manifests"].append(pkg.manifest)
        return {
            "schema_version": SCHEMA_VERSION,
            "scan": {
                "root": self.root,
                "generated_at": self.generated_at,
                **self.meta,
            },
            "inventory": {
                "total_packages": len(self.packages),
                "ecosystems": ecosystems,
            },
            "findings": [f.to_dict() for f in self.findings],
            "fix_units": [asdict(u) for u in self.fix_units],
            "semantic_review": {
                "instructions": (
                    "Review each task with references/vuln-catalog.md. Record only findings you can "
                    "evidence with a file, line and concrete attack path; set confidence honestly."
                ),
                "tasks": self.semantic_tasks,
            },
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": by_severity,
                "by_source": by_source,
                "actionable": sum(1 for f in self.findings if f.severity in ("critical", "high", "medium")),
            },
            "warnings": self.warnings,
        }


def finding_from_dict(data: dict) -> Finding:
    """Rebuild a Finding from JSON (used by merge/record stages)."""
    location_data = data.get("location")
    location = Location(**location_data) if location_data else None
    fix_data = data.get("fix") or {}
    fix = Fix(**{k: v for k, v in fix_data.items() if k in Fix.__dataclass_fields__})
    fields = {k: v for k, v in data.items() if k in Finding.__dataclass_fields__ and k not in {"location", "fix"}}
    fields.setdefault("id", "")
    return Finding(location=location, fix=fix, **fields)


def package_from_dict(data: dict) -> Package:
    return Package(**{k: v for k, v in data.items() if k in Package.__dataclass_fields__})
