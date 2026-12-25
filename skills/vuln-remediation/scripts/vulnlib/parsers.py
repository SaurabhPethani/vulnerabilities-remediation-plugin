"""Dependency inventory parsers.

Each parser returns ``Package`` rows with the version that will actually be
installed. Lockfiles win over manifests; manifests are still read when no
lockfile exists (the declared floor is the best available answer, and the
report says so).

Parsers are best-effort by design: a file we cannot parse produces a warning
and never aborts the scan.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import replace
from pathlib import Path

from . import constraints
from .models import Package

MAX_FILE_BYTES = 8 * 1024 * 1024
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", "target",
    "site-packages", ".tox", ".next", ".nuxt", "coverage", ".idea", ".vscode",
}


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def iter_files(root: Path):
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_file():
            yield path


def _rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


# --------------------------------------------------------------------------
# Python
# --------------------------------------------------------------------------

_REQ_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[<>=!~][^;]*)?"
)
_HASH_RE = re.compile(r"\s+--hash=\S+")
_DIRECTIVE_RE = re.compile(r"^\s*-")


def parse_requirements(path: Path, root: Path, seen: set[Path] | None = None) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    seen = seen or set()
    if path in seen:
        return []
    seen.add(path)
    packages: list[Package] = []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement")):
            target = line.split(maxsplit=1)[1].strip()
            nested = (path.parent / target).resolve()
            if nested.is_file() and root in nested.parents:
                packages.extend(parse_requirements(nested, root, seen))
            continue
        if _DIRECTIVE_RE.match(line):
            continue
        line = _HASH_RE.sub("", line)
        match = _REQ_RE.match(line)
        if not match:
            continue
        spec = (match.group("spec") or "").strip()
        version = _version_from_spec(spec)
        if not version:
            continue  # unpinned: nothing to correlate with an advisory
        packages.append(
            Package(
                name=match.group("name"),
                version=version,
                ecosystem="PyPI",
                manifest=_rel(path, root),
                scope="runtime",
                direct=True,
                declared=spec or None,
            )
        )
    return packages


FLOOR_RE = re.compile(r"^(?:\^|~|>=|>|=|~>)\s*v?(\d[^\s,;]*)")


def _version_from_spec(spec: str) -> str | None:
    """Exact pin, or the declared floor of a range when no lockfile exists."""
    spec = spec.strip()
    exact = re.search(r"===?\s*([A-Za-z0-9!+._-]+)", spec)
    if exact:
        return exact.group(1)
    floor = FLOOR_RE.match(spec)
    if floor:
        return floor.group(1)
    if re.fullmatch(r"[A-Za-z0-9!+._-]+", spec) and re.search(r"\d", spec):
        return spec
    return None


def parse_poetry_lock(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    data = tomllib.loads(text)
    packages = []
    for entry in data.get("package", []):
        name, version = entry.get("name"), entry.get("version")
        if not name or not version:
            continue
        category = entry.get("category", "main")
        packages.append(
            Package(name=name, version=version, ecosystem="PyPI", manifest=_rel(path, root),
                    scope="dev" if category == "dev" else "runtime", direct=False)
        )
    return packages


def parse_pipfile_lock(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    data = json.loads(text)
    packages = []
    for section, scope in (("default", "runtime"), ("develop", "dev")):
        for name, spec in (data.get(section) or {}).items():
            version = str(spec.get("version", "")).lstrip("=")
            if version:
                packages.append(
                    Package(name=name, version=version, ecosystem="PyPI",
                            manifest=_rel(path, root), scope=scope, direct=False)
                )
    return packages


def parse_pyproject(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    data = tomllib.loads(text)
    packages: list[Package] = []

    def add(spec: str, scope: str) -> None:
        match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
        if not match:
            return
        declared = spec[len(match.group(0)):].split(";")[0].strip()
        version = _version_from_spec(declared)
        if version:
            packages.append(
                Package(name=match.group(1), version=version, ecosystem="PyPI",
                        manifest=_rel(path, root), scope=scope, direct=True, declared=declared)
            )

    project = data.get("project", {})
    for spec in project.get("dependencies", []) or []:
        add(spec, "runtime")
    for group in (project.get("optional-dependencies") or {}).values():
        for spec in group or []:
            add(spec, "dev")

    poetry = (data.get("tool") or {}).get("poetry") or {}
    for name, spec in (poetry.get("dependencies") or {}).items():
        if name.lower() == "python":
            continue
        version = _poetry_version(spec)
        if version:
            packages.append(Package(name=name, version=version, ecosystem="PyPI",
                                    manifest=_rel(path, root), direct=True, scope="runtime"))
    for name, spec in ((poetry.get("group") or {}).get("dev", {}).get("dependencies") or {}).items():
        version = _poetry_version(spec)
        if version:
            packages.append(Package(name=name, version=version, ecosystem="PyPI",
                                    manifest=_rel(path, root), direct=True, scope="dev"))
    return packages


def _poetry_version(spec) -> str | None:
    """Poetry ranges (^, ~, >=) without a lockfile: use the declared floor."""
    raw = spec if isinstance(spec, str) else str((spec or {}).get("version", "")) if isinstance(spec, dict) else ""
    match = re.search(r"(\d[^\s,;]*)", raw.replace("^", "").replace("~", ""))
    return match.group(1) if match else None


def parse_uv_lock(path: Path, root: Path) -> list[Package]:
    data = tomllib.loads(_read_text(path) or "")
    packages = []
    for entry in data.get("package", []):
        name, version = entry.get("name"), entry.get("version")
        if name and version:
            packages.append(Package(name=name, version=version, ecosystem="PyPI",
                                    manifest=_rel(path, root), direct=False))
    return packages


# --------------------------------------------------------------------------
# JavaScript / TypeScript
# --------------------------------------------------------------------------

def parse_package_lock(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    data = json.loads(text)
    packages: list[Package] = []
    if isinstance(data.get("packages"), dict):  # lockfileVersion 2/3
        for key, entry in data["packages"].items():
            if not key or entry.get("link"):
                continue
            name = entry.get("name") or key.split("node_modules/")[-1]
            version = entry.get("version")
            if not name or not version:
                continue
            packages.append(Package(name=name, version=version, ecosystem="npm",
                                    manifest=_rel(path, root), scope="dev" if entry.get("dev") else "runtime",
                                    direct=key.count("node_modules/") == 1))
        return packages
    def walk(deps: dict, depth: int) -> list[Package]:
        out = []
        for name, entry in (deps or {}).items():
            if isinstance(entry, dict):
                if entry.get("version"):
                    out.append(Package(name=name, version=entry["version"], ecosystem="npm",
                                       manifest=_rel(path, root), direct=depth == 1))
                out.extend(walk(entry.get("dependencies", {}), depth + 1))
        return out
    return walk(data.get("dependencies", {}), 1)


def parse_package_json(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    data = json.loads(text)
    packages = []
    for field, scope in (("dependencies", "runtime"), ("devDependencies", "dev"),
                         ("optionalDependencies", "runtime"), ("peerDependencies", "runtime")):
        for name, spec in (data.get(field) or {}).items():
            version = _version_from_spec(str(spec))
            if version:
                packages.append(Package(name=name, version=version, ecosystem="npm",
                                        manifest=_rel(path, root), scope=scope, direct=True,
                                        declared=str(spec)))
    return packages


_YARN_ENTRY_RE = re.compile(r'^"?(?P<name>(?:@[^/"]+/)?[^@"]+?)@[^"\n]*?"?:\s*$')
_YARN_VERSION_RE = re.compile(r'^\s+version:?\s+"?(?P<version>[^"\s]+)"?')


def parse_yarn_lock(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    packages: list[Package] = []
    current: str | None = None
    for line in text.splitlines():
        entry = _YARN_ENTRY_RE.match(line)
        if entry:
            current = entry.group("name")
            continue
        version = _YARN_VERSION_RE.match(line)
        if version and current:
            packages.append(Package(name=current, version=version.group("version"), ecosystem="npm",
                                    manifest=_rel(path, root), direct=False))
            current = None
    return packages


_PNPM_PKG_RE = re.compile(r"^\s{2}(?P<name>(?:@[^/]+/)?[^:\s]+):\s*$")
_PNPM_VER_RE = re.compile(r"^\s{4}version:\s*(?P<version>[^\s(]+)")


def parse_pnpm_lock(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    packages: list[Package] = []
    for line in text.splitlines():
        entry = _PNPM_PKG_RE.match(line)
        if not entry:
            continue
        key = entry.group("name").strip("/")
        if "@" not in key:
            continue
        name, _, version = key.rpartition("@")
        if not name or not version:
            continue
        packages.append(Package(name=name, version=version.lstrip("v"), ecosystem="npm",
                                manifest=_rel(path, root), direct=False))
    return packages


# --------------------------------------------------------------------------
# Go, Rust, Ruby, PHP, Java, .NET
# --------------------------------------------------------------------------

_GO_REQUIRE_RE = re.compile(r"^\s*(?:require\s+)?(?P<name>[\w.\-/]+)\s+v(?P<version>[\w.\-+]+)(?P<indirect>\s*//\s*indirect)?\s*$")


def parse_go_mod(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    packages: list[Package] = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if not (in_block or stripped.startswith("require ")):
            continue
        match = _GO_REQUIRE_RE.match(line)
        if match:
            direct = not bool(match.group("indirect"))
            packages.append(
                Package(name=match.group("name"), version=match.group("version"), ecosystem="Go",
                        manifest=_rel(path, root), direct=direct,
                        # A direct require line carries its own version, so it can be edited
                        # the way a package.json pin is; indirect rows are go mod tidy's work.
                        declared=match.group("version") if direct else None)
            )
    return packages


def parse_cargo_lock(path: Path, root: Path) -> list[Package]:
    data = tomllib.loads(_read_text(path) or "")
    return [
        Package(name=p["name"], version=p["version"], ecosystem="crates.io",
                manifest=_rel(path, root), direct=False)
        for p in data.get("package", [])
        if p.get("name") and p.get("version")
    ]


_GEM_RE = re.compile(r"^    (?P<name>[\w.\-]+) \((?P<version>[^)]+)\)")


def parse_gemfile_lock(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    packages: list[Package] = []
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" "):
            in_specs = False
        if in_specs:
            match = _GEM_RE.match(line)
            if match:
                packages.append(Package(name=match.group("name"), version=match.group("version"),
                                        ecosystem="RubyGems", manifest=_rel(path, root)))
    return packages


def parse_composer_lock(path: Path, root: Path) -> list[Package]:
    data = json.loads(_read_text(path) or "")
    packages = []
    for section, scope in (("packages", "runtime"), ("packages-dev", "dev")):
        for entry in data.get(section, []) or []:
            name, version = entry.get("name"), str(entry.get("version", "")).lstrip("v")
            if name and version:
                packages.append(Package(name=name, version=version, ecosystem="Packagist",
                                        manifest=_rel(path, root), scope=scope))
    return packages


_MAVEN_NS = "{http://maven.apache.org/POM/4.0.0}"


def parse_pom(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    tree = ET.fromstring(text)
    packages = []
    for dep in tree.iter(f"{_MAVEN_NS}dependency"):
        group = dep.findtext(f"{_MAVEN_NS}groupId") or ""
        artifact = dep.findtext(f"{_MAVEN_NS}artifactId")
        version = dep.findtext(f"{_MAVEN_NS}version")
        if artifact and version and "${" not in version:
            packages.append(Package(name=f"{group}:{artifact}" if group else artifact, version=version,
                                    ecosystem="Maven", manifest=_rel(path, root), declared=version))
    return packages


_CSPROJ_RE = re.compile(
    r'<PackageReference\s+Include="(?P<name>[^"]+)"\s+Version="(?P<version>[^"]+)"', re.IGNORECASE
)


def parse_csproj(path: Path, root: Path) -> list[Package]:
    text = _read_text(path)
    if text is None:
        return []
    return [
        Package(name=m.group("name"), version=m.group("version"), ecosystem="NuGet",
                manifest=_rel(path, root), declared=m.group("version"))
        for m in _CSPROJ_RE.finditer(text)
        if "${" not in m.group("version")
    ]


def parse_packages_lock(path: Path, root: Path) -> list[Package]:
    data = json.loads(_read_text(path) or "")
    packages = []
    for target in (data.get("dependencies") or {}).values():
        for name, entry in (target or {}).items():
            version = entry.get("resolved") if isinstance(entry, dict) else None
            if version:
                packages.append(Package(name=name, version=version, ecosystem="NuGet",
                                        manifest=_rel(path, root), direct=False))
    return packages


PARSERS = {
    "requirements.txt": parse_requirements,
    "requirements-dev.txt": parse_requirements,
    "poetry.lock": parse_poetry_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "pyproject.toml": parse_pyproject,
    "uv.lock": parse_uv_lock,
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "package.json": parse_package_json,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "go.mod": parse_go_mod,
    "Cargo.lock": parse_cargo_lock,
    "Gemfile.lock": parse_gemfile_lock,
    "composer.lock": parse_composer_lock,
    "pom.xml": parse_pom,
    "packages.lock.json": parse_packages_lock,
}


def discover(root: Path) -> tuple[list[Package], dict[str, list[str]], list[str]]:
    """Walk ``root`` and return (packages, manifest->ecosystems, warnings)."""
    packages: list[Package] = []
    manifests: dict[str, list[str]] = {}
    warnings: list[str] = []
    for path in iter_files(root):
        name = path.name
        parser = PARSERS.get(name)
        if parser is None:
            if name.startswith("requirements") and name.endswith(".txt"):
                parser = parse_requirements
            elif name.endswith(".csproj"):
                parser = parse_csproj
            else:
                continue
        try:
            found = parser(path, root)
        except Exception as exc:  # a malformed lockfile must not stop the scan
            warnings.append(f"could not parse {_rel(path, root)}: {exc.__class__.__name__}")
            continue
        packages.extend(found)

    # A lockfile is authoritative; drop manifest rows it already covers.
    lock_names = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
                  "Pipfile.lock", "uv.lock", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json"}
    has_lock = {p.ecosystem for p in packages if Path(p.manifest).name in lock_names}
    # The lockfile pins the version; the manifest still says how the project declares
    # it, which is what decides whether the declaration can be edited safely.
    declared = {(p.ecosystem, p.name.lower()): p for p in packages
                if Path(p.manifest).name not in lock_names and p.direct and p.declared}
    kept: list[Package] = []
    attached: set[tuple[str, str]] = set()
    for pkg in packages:
        if pkg.ecosystem in has_lock and Path(pkg.manifest).name not in lock_names:
            continue
        key = (pkg.ecosystem, pkg.name.lower())
        source = declared.get(key)
        if source is not None and constraints.satisfies(source.declared, pkg.version, pkg.ecosystem) is not False:
            pkg = replace(pkg, direct=True, declared=source.declared, declared_in=source.manifest)
            attached.add(key)
        kept.append(pkg)
    packages = kept

    # A declaration no lockfile entry satisfies means the lockfile is stale: the scan
    # describes what is committed, not what the next install would produce.
    stale = [source for key, source in sorted(declared.items()) if key not in attached]
    if stale:
        listed = ", ".join(f"{p.name} {p.declared}" for p in stale[:5])
        more = f" and {len(stale) - 5} more" if len(stale) > 5 else ""
        warnings.append(
            f"{len(stale)} declaration(s) match no lockfile entry ({listed}{more}); run the package "
            "manager and rescan, or the scan describes a version that will not be installed"
        )

    floor_only = sum(1 for p in packages if p.declared and FLOOR_RE.match(p.declared.strip()))
    if floor_only and not has_lock:
        warnings.append(
            f"{floor_only} package(s) were read from declared ranges because no lockfile was found; "
            "the installed version can be newer than the floor that was scanned"
        )

    for pkg in packages:
        manifests.setdefault(pkg.ecosystem, [])
        if pkg.manifest not in manifests[pkg.ecosystem]:
            manifests[pkg.ecosystem].append(pkg.manifest)

    deduped: dict[tuple, Package] = {}
    for pkg in packages:
        key = (pkg.ecosystem, pkg.name.lower(), pkg.version)
        if key not in deduped or (pkg.direct and not deduped[key].direct):
            deduped[key] = pkg
    return sorted(deduped.values(), key=lambda p: (p.ecosystem, p.name, p.version)), manifests, warnings
