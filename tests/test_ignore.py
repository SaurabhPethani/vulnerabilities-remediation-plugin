"""A scan should report what a team can act on, so scope is part of correctness."""
import json

from vulnlib import ignore, parsers, patterns


def _scan(root):
    code_rules, _ = patterns.load_rules()
    return patterns.scan_patterns(root, code_rules)


VULNERABLE_PY = "import pickle\n\ndef load(raw):\n    return pickle.loads(raw)\n"


def test_fixtures_are_out_of_scope_by_default(tmp_path):
    fixture = tmp_path / "tests" / "fixtures" / "demo" / "app.py"
    fixture.parent.mkdir(parents=True)
    fixture.write_text(VULNERABLE_PY)
    (tmp_path / "app.py").write_text(VULNERABLE_PY)

    findings = _scan(tmp_path)

    assert {f.location.file for f in findings} == {"app.py"}


def test_vulnignore_excludes_a_path(tmp_path):
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "old.py").write_text(VULNERABLE_PY)
    (tmp_path / "app.py").write_text(VULNERABLE_PY)
    (tmp_path / ".vulnignore").write_text("# generated\nlegacy/\n")

    findings = _scan(tmp_path)

    assert {f.location.file for f in findings} == {"app.py"}


def test_a_negation_puts_a_path_back_in_scope(tmp_path):
    keep = tmp_path / "legacy" / "keep.py"
    keep.parent.mkdir()
    keep.write_text(VULNERABLE_PY)
    (tmp_path / "legacy" / "drop.py").write_text(VULNERABLE_PY)
    (tmp_path / ".vulnignore").write_text("legacy/\n!legacy/keep.py\n")

    findings = _scan(tmp_path)

    assert {f.location.file for f in findings} == {"legacy/keep.py"}


def test_generated_trees_stay_out_even_when_a_negation_names_them(tmp_path):
    vendored = tmp_path / "node_modules" / "pkg" / "index.js"
    vendored.parent.mkdir(parents=True)
    vendored.write_text("eval(location.hash)\n")
    (tmp_path / ".vulnignore").write_text("!node_modules/\n")

    assert _scan(tmp_path) == []


def test_the_dependency_inventory_respects_scope(tmp_path):
    fixture = tmp_path / "testdata" / "requirements.txt"
    fixture.parent.mkdir()
    fixture.write_text("django==1.2\n")
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")

    packages, _, _ = parsers.discover(tmp_path)

    assert {p.name for p in packages} == {"requests"}


def test_the_scan_records_what_it_left_out(tmp_path):
    (tmp_path / "tests" / "fixtures").mkdir(parents=True)
    (tmp_path / "tests" / "fixtures" / "requirements.txt").write_text("django==1.2\n")
    (tmp_path / ".vulnignore").write_text("docs/\n")

    ignores = ignore.load(tmp_path)
    list(parsers.iter_files(tmp_path))
    summary = ignores.summary()

    assert summary["file"] == ".vulnignore"
    assert summary["patterns"] == ["docs/"]
    assert summary["skipped_files"] == 1
    assert summary["by_reason"] == {"fixtures/ (default)": 1}


def test_scope_is_written_into_findings_json(tmp_path):
    (tmp_path / "testdata").mkdir()
    (tmp_path / "testdata" / "requirements.txt").write_text("django==1.2\n")

    import vulnscan

    out = tmp_path / "out"
    assert vulnscan.main(["scan", "--root", str(tmp_path), "--out", str(out), "--offline"]) == 0
    payload = json.loads((out / "findings.json").read_text())

    assert payload["scan"]["scope"]["skipped_files"] == 1


def test_the_scanners_own_rule_tables_are_never_scanned():
    """A vendored copy of this skill flagged its own patterns.json as vulnerable code."""
    from vulnlib import ignore, parsers

    rules = ignore.rule_tables()
    assert rules.name == "rules"
    assert ignore.Ignores(root=rules.parent, patterns=[]).reason("rules/patterns.json") == ignore.RULE_TABLE

    scanned = {path.name for path in parsers.iter_files(rules.parent)}
    assert "patterns.json" not in scanned


def test_generated_artefacts_are_out_of_scope():
    """A build output restates code that is scanned where it is written."""
    from vulnlib import ignore

    ignores = ignore.Ignores(root=ignore.rule_tables().parent.parent, patterns=[])
    assert ignores.reason("vuln-remediation.generated.py") == ignore.GENERATED
    assert ignores.reason("vulnlib/parsers.py") is None
