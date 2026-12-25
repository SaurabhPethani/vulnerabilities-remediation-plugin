import json

import pytest

import remediate
import vulnscan
from vulnlib import osv

ADVISORY = {
    "id": "GHSA-test-django",
    "summary": "Potential SQL injection in Django",
    "details": "A crafted input could reach the query compiler.\n\nUpgrade to 3.2.24.",
    "aliases": ["CVE-2024-0001"],
    "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-89"]},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [{
        "package": {"name": "Django", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.2.24"}]}],
    }],
    "references": [{"type": "ADVISORY", "url": "https://example.test/ghsa"}],
}


@pytest.fixture
def fake_osv(monkeypatch):
    def query_batch(self, packages):
        return {
            f"{pkg.ecosystem}:{pkg.name.lower()}@{pkg.version}": ["GHSA-test-django"]
            for pkg in packages if pkg.name.lower() == "django"
        }

    monkeypatch.setattr(osv.OsvClient, "query_batch", query_batch)
    monkeypatch.setattr(osv.OsvClient, "get_vuln", lambda self, osv_id: ADVISORY)


def test_scan_produces_findings_units_and_review_queue(fixture_repo, tmp_path, fake_osv, capsys):
    root = fixture_repo("vulnerable-python")
    out = tmp_path / "out"
    code = vulnscan.main(["scan", "--root", str(root), "--out", str(out), "--fail-on", "high"])
    assert code == 1  # findings at or above the threshold exist

    payload = json.loads((out / "findings.json").read_text())
    assert payload["schema_version"] == "1.0"
    assert payload["inventory"]["total_packages"] == 3
    assert payload["summary"]["by_severity"]["high"] >= 1

    osv_finding = next(f for f in payload["findings"] if f["source"] == "osv")
    assert osv_finding["package"] == "Django"
    assert osv_finding["fix"]["target_version"] == "3.2.24"
    assert osv_finding["cwe"] == ["CWE-89"]
    assert osv_finding["metadata"]["cvss_score"] == 9.8
    assert payload["fix_units"][0]["automated"] is True

    rule_ids = {f["rule_id"] for f in payload["findings"] if f["source"] == "pattern"}
    assert {"PY-001", "PY-002", "PY-003"} <= rule_ids
    assert any(f["source"] == "secret" for f in payload["findings"])

    assert payload["semantic_review"]["tasks"]
    report_text = (out / "report.md").read_text()
    assert "## Fix units" in report_text
    assert "## Model review queue" in report_text
    assert (out / "semantic-tasks.md").read_text().startswith("# Model review queue")

    printed = json.loads(capsys.readouterr().out)
    assert printed["findings"] == payload["summary"]["total_findings"]


def test_scan_then_remediate_updates_the_pin(fixture_repo, tmp_path, fake_osv):
    root = fixture_repo("vulnerable-python")
    out = tmp_path / "out"
    vulnscan.main(["scan", "--root", str(root), "--out", str(out)])
    code = remediate.main(["--scan", str(out / "findings.json"), "--root", str(root), "--out", str(out)])
    assert code == 0
    requirements = (root / "requirements.txt").read_text()
    assert "Django==3.2.24" in requirements
    assert "Django==3.2.0" not in requirements

    remediation = json.loads((out / "remediation.json").read_text())
    django = next(u for u in remediation["units"] if "Django" in u["title"])
    assert django["status"] == "applied"

    body = (out / "pr-body.md").read_text()
    assert "CVE-2024-0001" in body
    assert "Django" in body and "3.2.24" in body
    assert "AI agent" in body
    # the project has no test command configured, so nothing claims tests passed
    assert remediation["tests"] is None


def test_offline_scan_without_cache_warns_but_completes(fixture_repo, tmp_path, capsys):
    root = fixture_repo("vulnerable-node")
    out = tmp_path / "out"
    code = vulnscan.main(["scan", "--root", str(root), "--out", str(out), "--offline",
                          "--cache-dir", str(tmp_path / "empty-cache")])
    assert code == 0
    payload = json.loads((out / "findings.json").read_text())
    assert all(f["source"] != "osv" for f in payload["findings"])
    assert payload["scan"]["offline"] is True
    assert payload["findings"], "static rules still run offline"


def test_scan_refuses_the_filesystem_root():
    with pytest.raises(SystemExit):
        vulnscan.main(["scan", "--root", "/", "--out", "/tmp/should-not-matter", "--no-osv"])


def test_fail_on_is_case_sensitive_choice():
    with pytest.raises(SystemExit):
        vulnscan.main(["scan", "--root", ".", "--fail-on", "severe"])


def test_merge_validates_and_adds_semantic_findings(fixture_repo, tmp_path, fake_osv, capsys):
    root = fixture_repo("vulnerable-python")
    out = tmp_path / "out"
    vulnscan.main(["scan", "--root", str(root), "--out", str(out)])
    capsys.readouterr()
    semantic = [
        {
            "title": "Model output executed as code",
            "severity": "high",
            "confidence": "medium",
            "kind": "code",
            "location": {"file": "agent.py", "line": 10},
            "evidence": "answer() returns model output that a caller passes to exec in app.py:17",
            "impact": "A prompt injection turns into arbitrary code execution.",
            "reachability": "likely",
            "cwe": ["CWE-95"],
            "reviewer_focus": "Confirm the caller exists and is reachable.",
            "fix": {"strategy": "patch", "summary": "Treat model output as data; parse with json.loads."},
        },
        {"title": "no evidence", "severity": "high", "location": {"file": "agent.py"}},
        {"title": "bad path", "severity": "high", "location": {"file": "../../etc/passwd"}, "evidence": "x"},
    ]
    semantic_path = tmp_path / "semantic.json"
    semantic_path.write_text(json.dumps(semantic))
    code = vulnscan.main(["merge", "--scan", str(out / "findings.json"), "--semantic", str(semantic_path),
                          "--model", "frontier-model-x"])
    assert code == 1  # two entries were rejected

    payload = json.loads((out / "findings.json").read_text())
    added = [f for f in payload["findings"] if f["source"] == "semantic"]
    assert len(added) == 1
    assert added[0]["title"] == "Model output executed as code"
    assert added[0]["metadata"]["model"] == "frontier-model-x"
    assert added[0]["id"].startswith("VR-")
    assert any("semantic finding rejected" in w for w in payload["warnings"])
    assert payload["fix_units"]


def test_record_fix_updates_the_pr_body(fixture_repo, tmp_path, fake_osv, capsys):
    import record_fix

    root = fixture_repo("vulnerable-python")
    out = tmp_path / "out"
    vulnscan.main(["scan", "--root", str(root), "--out", str(out)])
    remediate.main(["--scan", str(out / "findings.json"), "--root", str(root), "--out", str(out),
                    "--min-severity", "high", "--repo", "acme/widgets"])
    capsys.readouterr()
    remediation = json.loads((out / "remediation.json").read_text())
    manual = next(u for u in remediation["units"] if u["status"] == "needs-human")

    code = record_fix.main([
        "--scan", str(out / "findings.json"), "--remediation", str(out / "remediation.json"),
        "--unit", manual["unit_id"], "--status", "applied",
        "--change", "app.py:9 replaced pickle.loads with json.loads",
        "--verification", "python -m pytest tests/test_app.py (passed)",
        "--notes", "Reviewed the only two callers; both pass JSON from the queue.",
    ])
    assert code == 0
    body = (out / "pr-body.md").read_text()
    assert "replaced pickle.loads with json.loads" in body
    assert "both pass JSON from the queue" in body
    assert "fixed in this PR" in body


def test_fail_on_none_never_fails(fixture_repo, tmp_path, fake_osv):
    root = fixture_repo("vulnerable-python")
    assert vulnscan.main(["scan", "--root", str(root), "--out", str(tmp_path / "o")]) == 0
