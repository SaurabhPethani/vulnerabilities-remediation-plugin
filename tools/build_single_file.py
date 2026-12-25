#!/usr/bin/env python3
"""Build one file that runs the whole pipeline, for harnesses that copy a script out.

Some registries (Agensi among them) hand a buyer's agent one script at a time: it is
written to a temporary file, run, and deleted. A script that imports a package sitting
next to it cannot survive that. This bundles the package, its rule tables and the four
command lines into a single readable file.

How it stays readable: every module and both JSON rule tables are copied in verbatim
under marker comments, and a ~60-line loader at the top reads this file's own source,
registers each module in ``sys.modules`` and executes it in dependency order. Nothing
is encoded, escaped or minified: a reviewer sees the same code as in the repository.
"""

from __future__ import annotations

import __future__
import argparse
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILL = REPO / "skills" / "vuln-remediation"
SCRIPTS = SKILL / "scripts"
PACKAGE = SCRIPTS / "vulnlib"

MARKER = "# @@section: "
BUNDLE_NAME = "vuln-remediation.generated.py"
CLI_MODULES = ["vulnscan.py", "remediate.py", "publish_pr.py", "record_fix.py"]
RULE_TABLES = ["patterns.json", "secrets.json"]
COMMANDS = {
    "scan": ("vulnscan", True),
    "render": ("vulnscan", True),
    "merge": ("vulnscan", True),
    "inventory": ("vulnscan", True),
    "remediate": ("remediate", False),
    "publish": ("publish_pr", False),
    "record": ("record_fix", False),
}

_FUTURE_RE = re.compile(r"^from __future__ import .*\n", re.MULTILINE)
_IMPORT_RE = re.compile(r"^\s*from \.(?P<module>\w+) import", re.MULTILINE)
_IMPORT_LIST_RE = re.compile(r"^\s*from \. import (?P<names>[\w\s,]+)$", re.MULTILINE)


def flattened(source: str) -> str:
    """Drop the per-module future import; the loader compiles each section with its flag."""
    return _FUTURE_RE.sub("", source, count=1)


def package_modules() -> list[str]:
    """Module names in dependency order. A cycle would be a bug in the package, not here."""
    names = sorted(path.stem for path in PACKAGE.glob("*.py") if path.stem != "__init__")
    edges = {name: set() for name in names}
    for name in names:
        source = (PACKAGE / f"{name}.py").read_text()
        for match in _IMPORT_RE.finditer(source):
            if match.group("module") in edges:
                edges[name].add(match.group("module"))
        for match in _IMPORT_LIST_RE.finditer(source):
            for other in re.split(r"[,\s]+", match.group("names").strip()):
                if other in edges:
                    edges[name].add(other)

    order: list[str] = []
    seen: set[str] = set()

    def visit(name: str, trail: tuple[str, ...]) -> None:
        if name in seen:
            return
        if name in trail:
            raise SystemExit(f"import cycle: {' -> '.join(trail + (name,))}")
        for dependency in sorted(edges[name]):
            visit(dependency, trail + (name,))
        seen.add(name)
        order.append(name)

    for name in names:
        visit(name, ())
    return order


def patch_patterns(source: str) -> str:
    """Point the rule loader at the injected tables. Fails loudly if the shape changes."""
    old = '''    patterns = json.loads((RULES_DIR / "patterns.json").read_text())["rules"]
    secrets = json.loads((RULES_DIR / "secrets.json").read_text())'''
    new = '''    patterns = json.loads(_RULES_JSON)["rules"]
    secrets = json.loads(_SECRETS_JSON)'''
    if old not in source:
        raise SystemExit("vulnlib/patterns.py changed shape; update tools/build_single_file.py")
    return source.replace(old, new)


LOADER = '''
# ---------------------------------------------------------------------------
# Loader: split this file on its markers, register each module, run a command.
# ---------------------------------------------------------------------------

_MARKER = "# @@section: "
BUNDLE_NAME = "vuln-remediation.generated.py"
_FUTURE_FLAG = __future__.annotations.compiler_flag


def _sections() -> dict[str, str]:
    """Read this file's own source and cut it at the markers."""
    text = Path(__file__).read_text(encoding="utf-8")
    found: dict[str, str] = {}
    current: str | None = None
    buffer: list[str] = []
    for line in text.splitlines(keepends=True):
        if line.startswith(_MARKER):
            if current is not None:
                found[current] = "".join(buffer)
            current = line[len(_MARKER):].strip()
            buffer = []
        elif current is not None:
            buffer.append(line)
    if current is not None:
        found[current] = "".join(buffer)
    expected = ([f"vulnlib/{name}.py" for name in PACKAGE_ORDER]
                + [f"{name}.py" for name in CLI_ORDER] + RULE_ORDER)
    missing = [name for name in expected if name not in found]
    if missing:
        raise SystemExit(f"this file was truncated; missing sections: {', '.join(missing)}")
    return found


def _install(sources: dict[str, str]) -> dict[str, types.ModuleType]:
    package = types.ModuleType("vulnlib")
    package.__path__ = []  # a namespace, not a directory
    sys.modules["vulnlib"] = package
    loaded: dict[str, types.ModuleType] = {}

    def run(section: str, module_name: str) -> types.ModuleType:
        module = types.ModuleType(module_name)
        module.__file__ = __file__
        module.__package__ = module_name.rpartition(".")[0]
        for global_name, section_name in INJECTED.get(section, {}).items():
            module.__dict__[global_name] = sources[section_name]
        sys.modules[module_name] = module
        code = compile(sources[section], f"<bundle:{section}>", "exec",
                       flags=_FUTURE_FLAG, dont_inherit=True)
        exec(code, module.__dict__)
        return module

    for name in PACKAGE_ORDER:
        module = run(f"vulnlib/{name}.py", f"vulnlib.{name}")
        loaded[name] = module
        setattr(package, name, module)
    for script in CLI_ORDER:
        loaded[script] = run(f"{script}.py", f"bundle_cli.{script}")
    return loaded


def usage() -> str:
    return (
        "usage: vuln-remediation.generated.py <command> [options]\\n\\n"
        "  scan        inventory, advisories and rules -> findings.json\\n"
        "  render      findings.json -> report.md\\n"
        "  merge       fold the model review into findings.json\\n"
        "  inventory   packages only, no advisories\\n"
        "  remediate   findings.json -> branch, edited tree, PR body\\n"
        "  publish     commit, push and open the draft pull request\\n"
        "  record      record a hand-made fix against its fix unit\\n\\n"
        "Arguments are the same as the scripts of the same name in scripts/.\\n"
    )


def main() -> int:
    argv = sys.argv[1:]
    if not argv or argv[0] in {"-h", "--help"}:
        print(usage(), end="")
        return 0 if argv else 2
    command, keeps_subcommand = COMMANDS.get(argv[0], (None, False))
    if command is None:
        print(f"unknown command: {argv[0]}\\n\\n{usage()}", end="", file=sys.stderr)
        return 2
    core = _install(_sections())
    sys.argv = [f"{command}.py"] + (argv if keeps_subcommand else argv[1:])
    result = core[command].main()
    return 0 if result is None else result


if __name__ == "__main__":
    raise SystemExit(main())

# Everything below this line is source, not statements to run: the loader above reads
# it back from disk. It is never executed as part of this file's own top level.
'''


def build(out_dir: Path, version: str) -> Path:
    order = package_modules()
    sections: list[tuple[str, str]] = []
    for name in order:
        source = flattened((PACKAGE / f"{name}.py").read_text())
        if name == "patterns":
            source = patch_patterns(source)
        sections.append((f"vulnlib/{name}.py", source))
    for table in RULE_TABLES:
        sections.append((f"rules/{table}", (PACKAGE / "rules" / table).read_text().rstrip() + "\n"))
    for script in CLI_MODULES:
        sections.append((script, flattened((SCRIPTS / script).read_text())))

    header = f'''#!/usr/bin/env python3
"""Vulnerability remediation in one file, version {version}.

Scan a repository for advisories and code-level vulnerability classes, triage the
findings into fix units, apply the smallest safe change, and open one draft pull
request written for the engineer who reviews it.

Generated by tools/build_single_file.py from skills/vuln-remediation: every module and
both rule tables appear verbatim under a marker, and the loader registers them. Nothing
is encoded or minified. Run it; do not import it.

    python3 {BUNDLE_NAME} scan --root /path/to/repo --out /tmp/scan
    python3 {BUNDLE_NAME} remediate --scan /tmp/scan/findings.json --root /path/to/repo
    python3 {BUNDLE_NAME} publish --root /path/to/repo --repo owner/name --push --draft
"""

from __future__ import annotations

import __future__
import json
import sys
import types
from pathlib import Path

VERSION = "{version}"

PACKAGE_ORDER = {order!r}
CLI_ORDER = {[script[:-3] for script in CLI_MODULES]!r}
RULE_ORDER = {[f"rules/{table}" for table in RULE_TABLES]!r}
INJECTED = {{"vulnlib/patterns.py": {{"_RULES_JSON": "rules/patterns.json",
                                  "_SECRETS_JSON": "rules/secrets.json"}}}}
COMMANDS = {COMMANDS!r}

'''

    body = []
    for name, source in sections:
        body.append(f"{MARKER}{name}")
        body.append(source.rstrip() + "\n")

    out_dir.mkdir(parents=True, exist_ok=True)
    bundle = out_dir / BUNDLE_NAME
    bundle.write_text(header + LOADER + "\n" + "\n".join(body), encoding="utf-8")
    return bundle


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=REPO / "dist" / "single-file")
    parser.add_argument("--version", default=None)
    args = parser.parse_args()
    version = args.version or json.loads((REPO / "plugin.json").read_text())["version"]

    bundle = build(args.out, version)
    print(f"{bundle} ({bundle.stat().st_size} bytes, "
          f"{len(bundle.read_text().splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
