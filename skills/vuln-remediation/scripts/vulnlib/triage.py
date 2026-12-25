"""Turn raw leads into a prioritised, reviewable work queue.

The scan is deliberately noisy in one direction only: it reports every
advisory that applies to an installed version, then this module decides what
an engineer should look at first and which findings can be fixed together.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from . import osv
from .models import Finding, Fix, FixUnit, Location, Package, SEVERITY_RANK, severity_max
from .versions import bump_kind, compare, largest

SEVERITY_WEIGHT = {"critical": 100, "high": 60, "medium": 25, "low": 8, "info": 3, "unknown": 15}
REACHABILITY_WEIGHT = {"confirmed": 1.5, "likely": 1.0, "unknown": 0.8, "unlikely": 0.5}
DIRECT_WEIGHT = {True: 1.0, False: 0.75}
PRIORITY_BY_SEVERITY = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3", "info": "P3", "unknown": "P2"}

LOCKFILE_BY_ECOSYSTEM = {
    "npm": "package-lock.json",
    "PyPI": "poetry.lock / uv.lock / requirements.txt",
    "Go": "go.sum",
    "crates.io": "Cargo.lock",
    "RubyGems": "Gemfile.lock",
    "Packagist": "composer.lock",
    "Maven": "pom.xml",
    "NuGet": "packages.lock.json",
}
# How to rewrite a declaration, per package manager.
ADD_HINTS = {
    "pnpm-lock.yaml": "pnpm add {name}@{version}",
    "yarn.lock": "yarn add {name}@{version}",
}
# How to refresh the resolved tree, per lockfile, when the declaration is not ours to edit.
UPDATE_HINTS = {
    "pnpm-lock.yaml": "pnpm update {name}",
    "yarn.lock": "yarn up {name}",
}
UPDATE_HINT = {
    "npm": "npm install {name}@{version}",
    "PyPI": "pip install '{name}=={version}' / poetry add {name}@{version}",
    "Go": "go get {name}@{version} && go mod tidy",
    "crates.io": "cargo update -p {name} --precise {version}",
    "RubyGems": "bundle update {name} --conservative",
    "Packagist": "composer update {name} --with-dependencies",
    "Maven": "update the dependency version in pom.xml",
    "NuGet": "dotnet add package {name} --version {version}",
}


def from_osv(packages: list[Package], by_package: dict[int, list[osv.Advisory]]) -> list[Finding]:
    findings: list[Finding] = []
    for index, advisories in by_package.items():
        package = packages[index]
        for advisory in advisories:
            target = osv.best_fix(advisory, package)
            reachability = "unlikely" if package.scope == "dev" else ("likely" if package.direct else "unknown")
            findings.append(
                Finding(
                    id="",
                    source="osv",
                    kind="dependency",
                    title=advisory.title,
                    severity=advisory.severity,
                    confidence="high",
                    description=_first_paragraph(advisory.details) or advisory.title,
                    location=Location(file=package.manifest),
                    cve=advisory.cve,
                    cwe=advisory.cwe,
                    aliases=[a for a in advisory.aliases if a != advisory.osv_id],
                    references=advisory.references,
                    package=package.name,
                    ecosystem=package.ecosystem,
                    installed_version=package.version,
                    fixed_versions=advisory.fixed_versions,
                    reachability=reachability,
                    evidence=(
                        f"{package.ecosystem} package {package.name}@{package.version} is in the affected range "
                        f"({package.manifest}, {'direct' if package.direct else 'transitive'}, {package.scope})."
                    ),
                    impact=_impact_text(advisory),
                    reviewer_focus=(
                        "Check how this package is used in the codebase and whether the vulnerable code path is "
                        "reachable in production. If it is not reachable, say so in the PR instead of merging silently."
                    ),
                    fix=_dependency_fix(package, target, advisory),
                    tags=["dependency"] + (["dev-dependency"] if package.scope == "dev" else []),
                    metadata={
                        "osv_id": advisory.osv_id,
                        "cvss_score": advisory.score,
                        "published": advisory.published,
                        "scope": package.scope,
                        "direct": package.direct,
                        "declared": package.declared,
                    },
                )
            )
    return findings


def _first_paragraph(text: str) -> str:
    for block in text.split("\n\n"):
        cleaned = " ".join(block.split())
        if cleaned and not cleaned.lower().startswith(("###", "##")):
            return cleaned[:700]
    return ""


def _impact_text(advisory: osv.Advisory) -> str:
    bits = [advisory.title]
    if advisory.score is not None:
        bits.append(f"CVSS base score {advisory.score:g}.")
    if advisory.cwe:
        bits.append("Weakness: " + ", ".join(advisory.cwe) + ".")
    if advisory.cve:
        bits.append("Tracked as " + ", ".join(advisory.cve) + ".")
    return " ".join(bits)


def _dependency_fix(package: Package, target: str | None, advisory: osv.Advisory) -> Fix:
    if not target:
        return Fix(
            strategy="manual",
            summary=(
                "The advisory does not publish a fixed release for this version line. Pin a maintained fork, "
                "apply the upstream patch, or remove the dependency."
            ),
            manifests=[package.manifest],
            breaking_change_risk="high",
            automated=False,
        )
    kind = bump_kind(package.version, target, package.ecosystem)
    lockfile = Path(package.manifest).name or LOCKFILE_BY_ECOSYSTEM.get(package.ecosystem, "the lockfile")
    fallback = UPDATE_HINT.get(package.ecosystem, "update {name} to {version}")
    add_hint = (ADD_HINTS.get(lockfile) or fallback).format(name=package.name, version=target)
    update_hint = (UPDATE_HINTS.get(lockfile) or fallback).format(name=package.name, version=target)
    editable = package.direct and package.declared is not None
    if editable:
        return Fix(
            strategy="bump",
            target_version=target,
            manifests=[package.declared_in or package.manifest],
            summary=f"Raise {package.name} from {package.version} to {target} ({kind} upgrade). `{add_hint}`",
            breaking_change_risk={"major": "high", "minor": "medium"}.get(kind, "low"),
            automated=kind != "major",
        )
    if not package.direct:
        reason = "transitive"
    elif package.declared is None:
        reason = "direct, but the lockfile pins a version this manifest does not declare; refresh the lockfile"
    else:
        reason = "declared range, not an exact pin we can edit safely"
    return Fix(
        strategy="lockfile",
        target_version=target,
        manifests=[lockfile],
        summary=(
            f"{package.name} is pinned by {lockfile} ({reason})"
            + f". Run `{update_hint}` and commit the regenerated lockfile; the parent constraint may block it."
        ),
        breaking_change_risk={"major": "high", "minor": "medium"}.get(kind, "low"),
        automated=False,
    )


def _major(version: str) -> str:
    match = __import__("re").match(r"[vV]?(\d+)", version or "")
    return match.group(1) if match else ""


def best_target(installed: str, candidates: list[str], ecosystem: str) -> str | None:
    """Highest fixed release in the installed major, else the highest overall.

    Staying inside the major keeps the change reviewable. Crossing it is still
    offered, but the remediator gates it behind --allow-major.
    """
    usable = [c for c in candidates if c]
    newer = [c for c in usable if (compare(c, installed, ecosystem) or 0) > 0]
    if not newer:
        return None
    major = _major(installed)
    same_major = [c for c in newer if _major(c) == major]
    return largest(same_major, ecosystem) if same_major else largest(newer, ecosystem)


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set()
    unique = []
    for finding in findings:
        location = finding.location
        key = (
            finding.source,
            finding.package or "",
            finding.installed_version or "",
            finding.rule_id or "",
            finding.title,
            location.file if location else "",
            location.line if location else 0,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def priority_score(finding: Finding) -> float:
    score = SEVERITY_WEIGHT.get(finding.severity, 15)
    score *= REACHABILITY_WEIGHT.get(finding.reachability, 0.8)
    score *= DIRECT_WEIGHT[bool(finding.metadata.get("direct", True))]
    if finding.kind == "secret":
        score *= 1.4  # a live credential needs rotation, not a code review
    if finding.confidence == "low":
        score *= 0.5
    if finding.metadata.get("cvss_score"):
        score *= 0.7 + float(finding.metadata["cvss_score"]) / 20
    return round(score, 1)


def finalize(findings: list[Finding]) -> list[Finding]:
    for finding in findings:
        finding.metadata["priority_score"] = priority_score(finding)
        finding.metadata["priority"] = PRIORITY_BY_SEVERITY.get(finding.severity, "P2")
    findings.sort(
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 99),
            -float(f.metadata.get("priority_score", 0)),
            f.package or "",
            f.location.file if f.location else "",
            f.title,
        )
    )
    for index, finding in enumerate(findings, start=1):
        finding.id = f"VR-{index:04d}"
    return findings


def build_fix_units(findings: list[Finding]) -> list[FixUnit]:
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.severity in ("info",) and finding.source != "osv":
            continue
        if finding.kind == "dependency":
            # Editable declarations and lockfile-pinned copies need different actions, so they
            # cannot share a unit: one mixed unit makes the whole package unfixable.
            flavour = "direct" if finding.fix.strategy == "bump" else "locked"
            groups[("dependency", finding.ecosystem, (finding.package or "").lower(), flavour)].append(finding)
        elif finding.kind == "secret":
            groups[("secret", finding.location.file if finding.location else "", finding.rule_id)].append(finding)
        else:
            groups[("code", finding.location.file if finding.location else "", finding.rule_id)].append(finding)

    units: list[FixUnit] = []
    for key, members in groups.items():
        severity = severity_max(*[m.severity for m in members])
        if key[0] == "dependency":
            targets = [m.fix.target_version for m in members if m.fix.target_version]
            target = best_target(members[0].installed_version or "", targets, members[0].ecosystem) if targets else None
            strategies = {m.fix.strategy for m in members}
            strategy = "bump" if strategies == {"bump"} else ("lockfile" if "lockfile" in strategies else "manual")
            risk = max((m.fix.breaking_change_risk for m in members), key=lambda r: {"low": 0, "medium": 1, "high": 2}.get(r, 1))
            if key[3] == "locked":
                title = f"Update lockfile-pinned {members[0].package} to {target or 'a fixed release'}"
                summary = (
                    f"One lockfile refresh resolves {len(members)} advisor{'y' if len(members) == 1 else 'ies'} "
                    f"for {members[0].package} copies the lockfile pins ({members[0].installed_version} → "
                    f"{target or 'unknown'}); the copy a manifest declares is handled separately."
                )
            else:
                title = f"Upgrade {members[0].package} to {target or 'a fixed release'}"
                summary = (
                    f"One version bump resolves {len(members)} advisor{'y' if len(members) == 1 else 'ies'} for "
                    f"{members[0].package} ({members[0].installed_version} → {target or 'unknown'})."
                )
            automated = strategy == "bump"
        elif key[0] == "secret":
            strategy, risk, automated = "rotate-secret", "medium", False
            title = f"Rotate {members[0].title.lower()} exposed in {key[1]}"
            summary = "Rotation happens outside the repository; the PR can only remove the literal and add a loader."
        else:
            strategy = "patch"
            risk = {"critical": "medium", "high": "medium"}.get(severity, "low")
            automated = False
            where = f" in {key[1]}" if key[1] else ""
            if len(members) == 1:
                title = f"{members[0].title}{where}"
            else:
                title = f"{len(members)} findings{where}: {members[0].title}"
            summary = "Requires a code change the agent proposes and a reviewer confirms."

        unit = FixUnit(
            id="",
            title=title,
            severity=severity,
            strategy=strategy,
            finding_ids=[m.id for m in members],
            summary=summary,
            automated=automated,
            breaking_change_risk=risk,
            target_version=target if key[0] == "dependency" else None,
        )
        units.append(unit)

    units.sort(key=lambda u: (SEVERITY_RANK.get(u.severity, 99), 0 if u.automated else 1, u.title))
    for index, unit in enumerate(units, start=1):
        unit.id = f"FU-{index:03d}"
    return units


def actionable(findings: list[Finding], minimum: str = "medium") -> list[Finding]:
    threshold = SEVERITY_RANK.get(minimum, SEVERITY_RANK["medium"])
    return [f for f in findings if SEVERITY_RANK.get(f.severity, 99) <= threshold]
