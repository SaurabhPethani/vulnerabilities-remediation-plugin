"""The single-file build exists for harnesses that run one script from a temp copy.

The tests therefore copy it somewhere empty and delete the build directory first: if it
reaches for a sibling module or a JSON table, it fails here rather than in a buyer's session.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import build_single_file
from conftest import REPO_ROOT

SHELL_RULE = "PY-003"


def _repo(root: Path) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "app" / "run.py").write_text(
        "import subprocess\n\n\n"
        "def run(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n"
    )
    return root


def _bundle_alone(tmp_path: Path) -> Path:
    build = tmp_path / "build"
    bundle = build_single_file.build(build, "9.9.9")
    alone = tmp_path / "alone"
    alone.mkdir()
    target = alone / "vuln-remediation.py"
    shutil.copy(bundle, target)
    shutil.rmtree(build)
    return target


def _run(bundle: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(bundle), *args],
                          capture_output=True, text=True, timeout=300)


def test_the_bundle_scans_with_no_siblings(tmp_path):
    bundle = _bundle_alone(tmp_path)
    repo = _repo(tmp_path / "repo")
    out = tmp_path / "out"

    result = _run(bundle, "scan", "--root", str(repo), "--out", str(out), "--offline")

    assert result.returncode == 0, result.stderr
    findings = json.loads((out / "findings.json").read_text())["findings"]
    assert [f["rule_id"] for f in findings] == [SHELL_RULE]


def test_the_bundle_matches_the_folder_scripts(tmp_path):
    bundle = _bundle_alone(tmp_path)
    repo = _repo(tmp_path / "repo")
    out = tmp_path / "out"
    _run(bundle, "scan", "--root", str(repo), "--out", str(out), "--offline")
    bundled = json.loads((out / "findings.json").read_text())

    folder_out = tmp_path / "folder-out"
    direct = subprocess.run(
        [sys.executable, str(REPO_ROOT / "skills/vuln-remediation/scripts/vulnscan.py"),
         "scan", "--root", str(repo), "--out", str(folder_out), "--offline"],
        capture_output=True, text=True, timeout=300)
    assert direct.returncode == 0, direct.stderr
    expected = json.loads((folder_out / "findings.json").read_text())

    def keys(result):
        return sorted((f["id"], f["rule_id"], f["location"]["file"], f["location"]["line"])
                      for f in result["findings"])

    assert keys(bundled) == keys(expected)
    assert bundled.get("scope") == expected.get("scope")


def test_every_command_is_reachable(tmp_path):
    result = _run(_bundle_alone(tmp_path), "--help")

    assert result.returncode == 0
    for command in ("scan", "remediate", "publish", "render", "record", "merge", "inventory"):
        assert command in result.stdout


def test_the_sources_are_copied_verbatim(tmp_path):
    bundle = build_single_file.build(tmp_path, "9.9.9")
    text = bundle.read_text()

    for module in ("models", "parsers", "report", "triage"):
        source = (REPO_ROOT / "skills/vuln-remediation/scripts/vulnlib" / f"{module}.py").read_text()
        body = build_single_file.flattened(source).rstrip()
        assert body in text, f"vulnlib/{module}.py is not verbatim in the bundle"


def test_rule_tables_ship_as_readable_json(tmp_path):
    text = build_single_file.build(tmp_path, "9.9.9").read_text()

    assert "# @@section: rules/patterns.json" in text
    assert '"rules": [' in text, "the rule table is inlined as JSON, not encoded"
