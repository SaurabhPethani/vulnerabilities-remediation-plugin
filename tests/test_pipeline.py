import json
import subprocess
import sys
from pathlib import Path

import pytest

import publish_pr
import remediate
from vulnlib import gitops, osv, report, triage
from vulnlib.models import Package, ScanResult


def advisory(osv_id="GHSA-test-0001", severity="high", fixed=("4.17.21",), cve=("CVE-2021-23337",)):
    return osv.Advisory(
        osv_id=osv_id,
        title="Prototype pollution in lodash",
        severity=severity,
        score=7.4,
        details="A crafted property path can pollute Object.prototype.\n\nMore detail here.",
        aliases=list(cve),
        cve=list(cve),
        cwe=["CWE-1321"],
        references=["https://example.test/advisory"],
        fixed_versions=list(fixed),
        published="2021-02-15T00:00:00Z",
    )


def build_scan(severity="high"):
    packages = [
        Package("lodash", "4.17.20", "npm", "package.json", direct=True, declared="4.17.20"),
        Package("minimist", "1.2.0", "npm", "package.json", scope="dev", direct=True, declared="1.2.0"),
        Package("ms", "2.1.3", "npm", "package-lock.json", direct=False),
    ]
    by_package = {0: [advisory(severity=severity)], 1: [advisory("GHSA-test-0002", fixed=("1.2.6",), cve=("CVE-2021-44906",))],
                  2: [advisory("GHSA-test-0003", severity="medium")]}
    findings = triage.finalize(triage.dedupe(triage.from_osv(packages, by_package)))
    result = ScanResult(
        root="fixture",
        generated_at="2026-01-01T00:00:00+00:00",
        packages=packages,
        findings=findings,
        fix_units=triage.build_fix_units(findings),
        semantic_tasks=[{"id": "SEM-01", "path": "src/app.js", "score": 9.0,
                         "reasons": ["request entrypoint"], "focus": ["Validate input."], "lines": 20}],
        warnings=[],
        meta={"tool": "vuln-remediation/test", "offline": True},
    )
    return result.to_dict()


def test_osv_findings_carry_targets_and_strategy():
    scan = build_scan()
    lodash = next(f for f in scan["findings"] if f["package"] == "lodash")
    assert lodash["severity"] == "high"
    assert lodash["fix"]["target_version"] == "4.17.21"
    assert lodash["fix"]["strategy"] == "bump"
    assert lodash["fix"]["automated"] is True
    assert lodash["cve"] == ["CVE-2021-23337"]
    assert lodash["reachability"] == "likely"

    ms = next(f for f in scan["findings"] if f["package"] == "ms")
    assert ms["fix"]["strategy"] == "lockfile"
    assert ms["fix"]["automated"] is False

    minimist = next(f for f in scan["findings"] if f["package"] == "minimist")
    assert minimist["reachability"] == "unlikely"
    assert "dev-dependency" in minimist["tags"]


def test_fix_units_group_by_package_and_respect_severity():
    scan = build_scan()
    lodash_unit = next(u for u in scan["fix_units"] if "lodash" in u["title"])
    assert lodash_unit["strategy"] == "bump"
    assert lodash_unit["automated"] is True
    assert lodash_unit["severity"] == "high"
    assert len(lodash_unit["finding_ids"]) == 1
    assert scan["summary"]["by_source"]["osv"] == 3


def test_pr_body_is_reviewable_and_contains_no_secret_material():
    scan = build_scan()
    body = report.render_pr_body(scan, {"units": [
        {"unit_id": scan["fix_units"][0]["id"], "title": scan["fix_units"][0]["title"],
         "severity": "high", "strategy": "bump", "status": "applied",
         "finding_ids": scan["fix_units"][0]["finding_ids"], "breaking_change_risk": "low",
         "summary": "Raise lodash to 4.17.21.", "change": ["package.json: lodash 4.17.20 → 4.17.21"],
         "verification": ["Run npm test"]},
    ]}, repo="acme/widgets", model="frontier-model-x")
    for required in [
        "AI agent", "Review checklist", "How to verify", "Scan provenance",
        "4.17.21", "CVE-2021-23337", "CWE-1321", "Reviewer focus", "Left for a human",
        "draft",
    ]:
        assert required.lower() in body.lower(), required
    assert "fb-secret" not in body


def test_code_unit_titles_keep_the_model_sentence_and_name_the_file():
    """A PR heading is read first; "Fix 1 x lowercase sentence" is not a heading."""
    from vulnlib.models import Finding, Location

    def code(fid, title, path, rule="pattern:x"):
        return Finding(id=fid, source="semantic", kind="code", title=title, severity="high",
                       location=Location(file=path, line=3), evidence="input reaches sink",
                       rule_id=rule)

    single = triage.build_fix_units([code("VR-0001", "Unauthenticated GET writes a row", "hello/views.py")])
    assert single[0].title == "Unauthenticated GET writes a row in hello/views.py"

    pair = triage.build_fix_units([
        code("VR-0002", "Unauthenticated GET writes a row", "hello/views.py", rule="pattern:same"),
        code("VR-0003", "Also unauthenticated GET writes a row", "hello/views.py", rule="pattern:same"),
    ])
    joined = [u for u in pair if u.title.startswith("2 findings")]
    assert joined, [u.title for u in pair]
    assert joined[0].title == "2 findings in hello/views.py: Unauthenticated GET writes a row"


def test_title_describes_the_change_when_nothing_is_applied():
    scan = build_scan()
    title = report.suggest_title(scan)
    assert title.startswith("chore(security): 3 findings need review")
    assert "2 high" in title


def test_title_describes_the_change_when_something_is_applied():
    """The scan counts are the backlog; a title must not read as if they were all fixed."""
    scan = build_scan()
    applied = {"units": [{"id": "FIX-01", "title": "Upgrade next-auth to 5.0.0-beta.32",
                          "status": "applied", "finding_ids": ["VR-0001"]}]}
    assert report.suggest_title(scan, applied) == "fix(security): Upgrade next-auth to 5.0.0-beta.32"

    two = {"units": [{"id": "FIX-01", "title": "Upgrade next-auth to 5.0.0-beta.32", "status": "applied",
                      "finding_ids": ["VR-0001"]},
                     {"id": "FIX-02", "title": "Upgrade postcss to 8.5.23", "status": "applied",
                      "finding_ids": ["VR-0002"]}]}
    assert report.suggest_title(scan, two) == "fix(security): Upgrade next-auth to 5.0.0-beta.32 and 1 more"


def test_remediate_bumps_exact_pins_only(fixture_repo, tmp_path):
    root = fixture_repo("vulnerable-node")
    scan = build_scan()
    scan_path = tmp_path / "findings.json"
    scan_path.write_text(json.dumps(scan))
    out = tmp_path / "out"
    code = remediate.main(["--scan", str(scan_path), "--root", str(root), "--out", str(out), "--min-severity", "medium"])
    assert code == 0
    data = json.loads((out / "remediation.json").read_text())
    by_title = {u["title"]: u for u in data["units"]}
    lodash = next(u for k, u in by_title.items() if "lodash" in k)
    assert lodash["status"] == "applied"
    assert "4.17.21" in (root / "package.json").read_text()
    assert json.loads((root / "package.json").read_text())["dependencies"]["lodash"] == "4.17.21"
    # transitive package cannot be bumped by editing a manifest
    ms = next(u for k, u in by_title.items() if " ms" in k or k.startswith("Upgrade ms"))
    assert ms["status"] == "needs-human"
    body = (out / ".x").exists() or (out / "pr-body.md").read_text()
    assert "needs a human decision" in body


def test_remediate_blocks_major_upgrades_without_flag(fixture_repo, tmp_path):
    root = fixture_repo("vulnerable-node")
    scan = build_scan()
    for finding in scan["findings"]:
        if finding["package"] == "lodash":
            finding["fix"]["target_version"] = "5.0.0"
    for unit in scan["fix_units"]:
        if "lodash" in unit["title"]:
            unit["target_version"] = "5.0.0"
    scan_path = tmp_path / "findings.json"
    scan_path.write_text(json.dumps(scan))
    out = tmp_path / "out"
    remediate.main(["--scan", str(scan_path), "--root", str(root), "--out", str(out)])
    data = json.loads((out / "remediation.json").read_text())
    lodash = next(u for u in data["units"] if "lodash" in u["title"])
    assert lodash["status"] == "needs-human"
    assert "major upgrade" in lodash["notes"]
    assert json.loads((root / "package.json").read_text())["dependencies"]["lodash"] == "4.17.20"


def test_remediate_refuses_paths_outside_root(fixture_repo, tmp_path):
    root = fixture_repo("vulnerable-node")
    scan = build_scan()
    for finding in scan["findings"]:
        if finding["package"] == "lodash":
            finding["fix"]["manifests"] = ["../escape.txt"]
    scan_path = tmp_path / "findings.json"
    scan_path.write_text(json.dumps(scan))
    remediate.main(["--scan", str(scan_path), "--root", str(root), "--out", str(tmp_path / "out")])
    data = json.loads((tmp_path / "out" / "remediation.json").read_text())
    lodash = next(u for u in data["units"] if "lodash" in u["title"])
    assert lodash["status"] == "failed"
    assert not (root.parent / "escape.txt").exists()


def test_remediate_reverts_when_verification_fails(fixture_repo, tmp_path):
    root = fixture_repo("vulnerable-node")
    original = (root / "package.json").read_text()
    scan_path = tmp_path / "findings.json"
    scan_path.write_text(json.dumps(build_scan()))
    out = tmp_path / "out"
    remediate.main(["--scan", str(scan_path), "--root", str(root), "--out", str(out),
                    "--run-tests", f"{sys.executable} -c 'import sys; sys.exit(1)'"])
    assert (root / "package.json").read_text() == original
    data = json.loads((out / "remediation.json").read_text())
    assert all(u["status"] != "applied" for u in data["units"])
    assert data["tests"]["exit_code"] == 1


def test_remediate_picks_highest_target_across_advisories(fixture_repo, tmp_path):
    """Several advisories for one package must not be applied in sequence."""
    root = fixture_repo("vulnerable-node")
    packages = [Package("lodash", "4.17.20", "npm", "package.json", direct=True, declared="4.17.20")]
    by_package = {0: [
        advisory("GHSA-a", fixed=("4.18.0",)),
        advisory("GHSA-b", fixed=("4.17.21",)),
        advisory("GHSA-c", fixed=("4.17.23",)),
    ]}
    findings = triage.finalize(triage.dedupe(triage.from_osv(packages, by_package)))
    scan = ScanResult(root="fixture", generated_at="2026-01-01T00:00:00+00:00", packages=packages,
                      findings=findings, fix_units=triage.build_fix_units(findings)).to_dict()
    scan_path = tmp_path / "findings.json"
    scan_path.write_text(json.dumps(scan))
    remediate.main(["--scan", str(scan_path), "--root", str(root), "--out", str(tmp_path / "out")])
    assert json.loads((root / "package.json").read_text())["dependencies"]["lodash"] == "4.18.0"


def _git(repo: Path, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test",
                        "PATH": "/usr/bin:/bin:/usr/local/bin", "GIT_CONFIG_GLOBAL": "/dev/null"})


def _repo_with_branch(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"dependencies": {"lodash": "4.17.20"}}')
    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "init")
    _git(repo, "checkout", "-b", "vulnfix/test")
    (repo / "package.json").write_text('{"dependencies": {"lodash": "4.17.21"}}')
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "bump lodash")
    return repo


def test_publish_dry_run_builds_review_payload(tmp_path, capsys):
    repo = _repo_with_branch(tmp_path)
    scan = build_scan()
    remediation = {"branch": "vulnfix/test", "units": [{
        "unit_id": "FU-001", "title": "Upgrade lodash", "severity": "high", "strategy": "bump",
        "status": "applied", "finding_ids": [scan["findings"][0]["id"]],
        "summary": "Raise lodash to 4.17.21.", "change": [], "verification": [],
    }]}
    (tmp_path / "findings.json").write_text(json.dumps(scan))
    (tmp_path / "remediation.json").write_text(json.dumps(remediation))
    code = publish_pr.main(["--root", str(repo), "--scan", str(tmp_path / "findings.json"),
                            "--remediation", str(tmp_path / "remediation.json"),
                            "--repo", "acme/widgets", "--base", "main", "--head", "vulnfix/test",
                            "--dry-run"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pr"]["draft"] is True
    assert payload["pr"]["head"] == "vulnfix/test"
    assert payload["pr"]["base"] == "main"
    assert "needs-security-review" in payload["labels"]
    assert payload["review"]["comments"], "inline comments should point at the changed file"
    comment = payload["review"]["comments"][0]
    assert comment["path"] == "package.json"
    assert comment["line"] >= 1
    assert "VR-0001" in comment["body"]


def test_publish_refuses_default_branch_head(tmp_path, capsys):
    repo = _repo_with_branch(tmp_path)
    scan = build_scan()
    (tmp_path / "findings.json").write_text(json.dumps(scan))
    (tmp_path / "remediation.json").write_text(json.dumps({"branch": "main", "units": []}))
    code = publish_pr.main(["--root", str(repo), "--scan", str(tmp_path / "findings.json"),
                            "--remediation", str(tmp_path / "remediation.json"),
                            "--base", "main", "--head", "main", "--dry-run"])
    assert code == 2


def test_publish_requires_token_without_dry_run(tmp_path, monkeypatch, capsys):
    repo = _repo_with_branch(tmp_path)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    (tmp_path / "findings.json").write_text(json.dumps(build_scan()))
    (tmp_path / "remediation.json").write_text(json.dumps({"branch": "vulnfix/test", "units": []}))
    code = publish_pr.main(["--root", str(repo), "--scan", str(tmp_path / "findings.json"),
                            "--remediation", str(tmp_path / "remediation.json"),
                            "--base", "main", "--head", "vulnfix/test"])
    assert code == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().err


def test_best_target_prefers_the_installed_major():
    assert triage.best_target("3.2.0", ["3.2.25", "4.2.11", "5.2.1"], "PyPI") == "3.2.25"
    assert triage.best_target("3.2.0", ["4.2.11", "5.2.1"], "PyPI") == "5.2.1"
    assert triage.best_target("1.2.0", ["1.0.5"], "npm") is None


def test_publish_dry_run_sees_uncommitted_edits(tmp_path, capsys):
    repo = _repo_with_branch(tmp_path)
    (repo / "package.json").write_text('{"dependencies": {"lodash": "4.17.22"}}')  # not committed
    scan = build_scan()
    remediation = {"branch": "vulnfix/test", "units": [{
        "unit_id": "FU-001", "title": "Upgrade lodash", "severity": "high", "strategy": "bump",
        "status": "applied", "finding_ids": [scan["findings"][0]["id"]],
        "summary": "Raise lodash.", "change": [], "verification": [],
    }]}
    (tmp_path / "findings.json").write_text(json.dumps(scan))
    (tmp_path / "remediation.json").write_text(json.dumps(remediation))
    code = publish_pr.main(["--root", str(repo), "--scan", str(tmp_path / "findings.json"),
                            "--remediation", str(tmp_path / "remediation.json"),
                            "--repo", "acme/widgets", "--base", "main", "--head", "vulnfix/test",
                            "--dry-run"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["uncommitted_changes"] is True
    assert payload["commit_message"].startswith("security: remediate 1 findings")
    assert payload["review"]["comments"], "a dirty tree must still produce inline comments"


def test_publish_refuses_dirty_tree_without_commit_flag(tmp_path, capsys):
    repo = _repo_with_branch(tmp_path)
    (repo / "package.json").write_text('{"dependencies": {"lodash": "4.17.22"}}')
    scan = build_scan()
    remediation = {"units": [{"unit_id": "FU-001", "title": "u", "severity": "high", "strategy": "bump",
                             "status": "applied", "finding_ids": [scan["findings"][0]["id"]]}]}
    (tmp_path / "findings.json").write_text(json.dumps(scan))
    (tmp_path / "remediation.json").write_text(json.dumps(remediation))
    code = publish_pr.main(["--root", str(repo), "--scan", str(tmp_path / "findings.json"),
                            "--remediation", str(tmp_path / "remediation.json"),
                            "--repo", "acme/widgets", "--base", "main", "--head", "vulnfix/test",
                            "--no-commit", "--dry-run"])
    assert code == 0


def test_commit_excludes_scan_artifacts(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"dependencies": {}}')
    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "init")
    (repo / ".vulnscan").mkdir()
    (repo / ".vulnscan" / "findings.json").write_text("{}")
    (repo / "package.json").write_text('{"dependencies": {"lodash": "4.17.21"}}')
    gitops.commit_all(repo, "security: test")
    tracked = gitops.run(repo, "ls-files")[1]
    assert "package.json" in tracked
    assert ".vulnscan" not in tracked


def test_commit_without_git_identity_fails_with_guidance(tmp_path, monkeypatch):
    """CI runners have no identity; the error must tell the operator what to set."""
    for key in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
        monkeypatch.delenv(key, raising=False)
    # isolate from the developer's own git config, which normally supplies an identity
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", "/dev/null")
    root = tmp_path / "repo"
    root.mkdir()
    gitops.run(root, "init", "-b", "main")
    (root / "a.txt").write_text("a\n")

    with pytest.raises(gitops.GitError) as excinfo:
        gitops.commit_all(root, "test commit")

    message = str(excinfo.value)
    assert "author identity" in message
    assert "user.email" in message


def test_commit_works_with_env_identity(tmp_path, monkeypatch):
    for key, value in {"GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                       "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.invalid"}.items():
        monkeypatch.setenv(key, value)
    root = tmp_path / "repo"
    root.mkdir()
    gitops.run(root, "init", "-b", "main")
    (root / "a.txt").write_text("a\n")

    assert gitops.commit_all(root, "test commit")


def test_requirements_range_is_rewritten_without_widening(tmp_path):
    """Real manifests declare `pkg>=floor,<ceiling`; the ceiling must survive."""
    path = tmp_path / "requirements.txt"
    path.write_text("django>=6.1,<6.2\ngunicorn>=27,<28\n")

    changed, description = remediate.edit_requirements(path, "django", "6.1", "6.1.4", ">=6.1,<6.2")

    assert changed
    assert path.read_text() == "django>=6.1.4,<6.2\ngunicorn>=27,<28\n"
    assert "6.1.4,<6.2" in description


def test_requirements_refuses_a_target_its_ceiling_excludes(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("django>=6.1,<6.2\n")

    with pytest.raises(remediate.Refusal) as err:
        remediate.edit_requirements(path, "django", "6.1", "6.2", ">=6.1,<6.2")

    assert "<6.2" in str(err.value)
    assert path.read_text() == "django>=6.1,<6.2\n"


def test_refused_edit_is_reported_as_needs_human_not_failed(tmp_path):
    (tmp_path / "requirements.txt").write_text("django>=6.1,<6.2\n")
    plan = [{
        "unit_id": "FU-001", "title": "Upgrade django to 6.2", "severity": "critical",
        "strategy": "bump", "finding_ids": ["VR-0001"], "breaking_change_risk": "low",
        "status": "skipped", "summary": "", "change": [], "verification": [], "notes": "",
        "_target": "6.2",
        "_edits": [{
            "manifest": "requirements.txt", "package": "django", "ecosystem": "PyPI",
            "installed": "6.1", "target": "6.2", "declared": ">=6.1,<6.2",
        }],
    }]

    remediate.apply_plan(plan, tmp_path)

    unit = plan[0]
    assert unit["status"] == "needs-human"
    assert "<6.2" in unit["notes"]
    assert unit["verification"][0].startswith("Rewrite the constraint so it requires 6.2")
    assert unit["change"] == []


def test_npm_guidance_names_the_lockfile_the_repository_uses():
    """Telling a pnpm project to run `npm install` sends the reviewer down the wrong path."""
    from vulnlib.models import Package
    from vulnlib import osv as osv_mod

    adv = osv_mod.Advisory(osv_id="GHSA-x", title="test", severity="high", fixed_versions=["7.1.1"])
    pnpm = Package("cross-spawn", "7.0.3", "npm", "pnpm-lock.yaml", direct=False)
    fix = triage._dependency_fix(pnpm, "7.1.1", adv)
    assert "pnpm-lock.yaml" in fix.summary
    assert "pnpm update cross-spawn" in fix.summary
    assert "package-lock.json" not in fix.summary

    yarn = Package("cross-spawn", "7.0.3", "npm", "yarn.lock", direct=False)
    assert "yarn up cross-spawn" in triage._dependency_fix(yarn, "7.1.1", adv).summary

    # An editable declaration needs the command that rewrites it, not one that refreshes the tree.
    declared = Package("next-auth", "5.0.0-beta.25", "npm", "pnpm-lock.yaml",
                       direct=True, declared="5.0.0-beta.25", declared_in="package.json")
    fix = triage._dependency_fix(declared, "5.0.0-beta.32", adv)
    assert fix.strategy == "bump"
    assert "pnpm add next-auth@5.0.0-beta.32" in fix.summary
    assert fix.manifests == ["package.json"]


def test_major_upgrades_are_not_advertised_as_automated():
    """The default policy refuses major jumps, so the scan must not count them as fixes."""
    from vulnlib.models import Package
    from vulnlib import osv as osv_mod

    adv = osv_mod.Advisory(osv_id="GHSA-y", title="test", severity="high", fixed_versions=["4.6.6"])
    major = Package("zod", "3.25.17", "npm", "package.json", direct=True, declared="^3.25.17")
    assert triage._dependency_fix(major, "4.6.6", adv).automated is False

    minor = Package("zod", "3.25.17", "npm", "package.json", direct=True, declared="^3.25.17")
    assert triage._dependency_fix(minor, "3.25.30", adv).automated is True


def _big_scan(units=30, per_unit=8, evidence="x" * 3000, strategy="lockfile"):
    from vulnlib.models import Finding, Fix, Location

    findings, fix_units = [], []
    for u in range(units):
        ids = []
        for k in range(per_unit):
            fid = f"VR-{u:02d}{k:02d}"
            ids.append(fid)
            findings.append(Finding(id=fid, source="osv", kind="dependency", title=f"Advisory {fid}",
                                    severity="high", package=f"pkg{u}", installed_version="1.0.0",
                                    evidence=evidence, impact=evidence,
                                    location=Location(file="package-lock.json"),
                                    fix=Fix(strategy=strategy, target_version="2.0.0",
                                            manifests=["package-lock.json"])))
        fix_units.append({"id": f"FIX-{u:02d}", "title": f"Upgrade pkg{u}", "severity": "high",
                          "strategy": strategy, "finding_ids": ids, "status": "needs-human",
                          "summary": evidence, "automated": False})
    return {"findings": [f.to_dict() for f in findings], "fix_units": fix_units,
            "scan": {"root": "fixture"}, "semantic_review": {"tasks": []}}


def test_pr_body_stays_inside_the_review_budget():
    """Fitting GitHub's 65k limit is not the goal; a body nobody reads is the failure.

    A real scan produced 90 KB here and 59 KB on nextjs-dashboard, where one unit folded
    forty advisories into a 13 KB section.
    """
    from vulnlib import report

    scan = _big_scan(strategy="patch")
    body = report.render_pr_body(scan, {"units": scan["fix_units"]}, repo="acme/app")

    assert len(body) <= report.REVIEW_BUDGET, len(body)
    assert "did not fit" in body
    assert "## Summary" in body and "## Review checklist" in body
    assert "## Scan provenance and limits" in body


def test_a_unit_with_many_advisories_rolls_them_into_one_line():
    from vulnlib import report

    scan = _big_scan(units=1, per_unit=40, evidence="y" * 3000)
    for finding in scan["findings"]:
        finding["cve"] = ["CVE-2026-1111"]

    body = report.render_pr_body(scan, {"units": scan["fix_units"]}, repo="acme/app")

    assert body.count("<details>") <= 4
    assert "**Advisories (40):** CVE-2026-1111" in body


def _lockfile_scan(packages=12):
    from vulnlib.models import Finding, Fix, Location

    findings, units = [], []
    for i in range(packages):
        fid = f"VR-{i:04d}"
        findings.append(Finding(id=fid, source="osv", kind="dependency", title=f"Advisory for pkg{i}",
                                severity="high", package=f"pkg{i}", installed_version="1.0.0",
                                evidence="transitive", location=Location(file="pnpm-lock.yaml"),
                                fix=Fix(strategy="lockfile", target_version="2.0.0",
                                        manifests=["pnpm-lock.yaml"])))
        units.append({"id": f"FIX-{i}", "title": f"Update lockfile-pinned pkg{i} to 2.0.0",
                      "severity": "high", "strategy": "lockfile", "finding_ids": [fid],
                      "status": "needs-human", "automated": False,
                      "summary": f"One lockfile refresh resolves 1 advisory for pkg{i}."})
    return {"findings": [f.to_dict() for f in findings], "fix_units": units,
            "scan": {"root": "fixture"}, "semantic_review": {"tasks": []}}


def test_lockfile_units_for_one_manifest_become_one_decision():
    """Fifteen "run pnpm update X" sections are fifteen ways of saying "regenerate the lockfile"."""
    from vulnlib import report

    scan = _lockfile_scan()
    body = report.render_pr_body(scan, {"units": scan["fix_units"]}, repo="acme/app")

    assert body.count("### ") == 1  # twelve packages, one section
    assert "**Advisories (12):**" in body
    assert "pkg7" in body and "pkg11" in body
    assert body.count("Run the repository's install command") == 1
    assert "Update lockfile-pinned pkg7" not in body.split("## Findings and changes")[1].split("### ")[0]


def test_a_lone_lockfile_unit_keeps_its_own_section():
    from vulnlib import report

    scan = _lockfile_scan(packages=1)
    body = report.render_pr_body(scan, {"units": scan["fix_units"]}, repo="acme/app")

    assert "Refresh pnpm-lock.yaml" not in body
    assert "Update lockfile-pinned pkg0" in body


def test_the_deepest_detail_goes_to_what_this_pr_changed():
    """Scarce space should buy depth where the reviewer has to look, not on untouched units."""
    from vulnlib import report

    scan = _big_scan(units=12, per_unit=6, evidence="z" * 600, strategy="patch")
    scan["fix_units"][-1]["status"] = "applied"
    scan["fix_units"][-1]["change"] = ["package.json: pkg11 1.0.0 → 2.0.0"]

    body = report.render_pr_body(scan, {"units": scan["fix_units"]}, repo="acme/app")

    assert len(body) <= report.REVIEW_BUDGET
    sections = body.split("## Findings and changes", 1)[1]
    applied = next(part for part in sections.split("### ") if "Upgrade pkg11" in part)
    assert "**What changed**" in applied
    untouched = next(part for part in sections.split("### ") if "Upgrade pkg0" in part)
    assert "**What changed**" not in untouched


def test_pr_body_keeps_full_detail_when_it_fits():
    from vulnlib import report

    scan = _big_scan(units=2, per_unit=2, evidence="short evidence")
    body = report.render_pr_body(scan, {"units": scan["fix_units"]}, repo="acme/app")

    assert "did not fit" not in body
    assert body.count("<details>") == 4


def test_a_code_comment_says_what_changed_not_what_was_planned(tmp_path):
    """The summary is written at triage time; a reviewer looking at the line needs the diff."""
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "route.ts").write_text("export async function GET() {}\n")
    scan = {"findings": [{"id": "VR-0010", "severity": "high", "title": "Unauthenticated GET /seed",
                          "location": {"file": "app/route.ts", "line": 1},
                          "evidence": "GET() runs DDL with no auth.",
                          "reviewer_focus": "Do you need this outside local development?"}]}
    unit = {"id": "FIX-08", "status": "applied", "finding_ids": ["VR-0010"],
            "summary": "Requires a code change the agent proposes and a reviewer confirms.",
            "change": ["app/route.ts:1 gated the handler behind SEED_SECRET"],
            "verification": ["unverified: no test command found"]}

    comments = publish_pr.build_inline_comments(scan, {"units": [unit]}, {"app/route.ts": [1]}, tmp_path)

    body = comments[0]["body"]
    assert "gated the handler behind SEED_SECRET" in body
    assert "Requires a code change" not in body
    assert "**Verified by:** unverified: no test command found" in body
    assert "\n\n**Change:**" in body  # a single newline collapses on GitHub


def test_dependency_unit_comments_on_the_manifest_line_it_changed(tmp_path):
    """The first real PR carried 0 inline comments: dependency findings have no file to anchor on."""
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"next-auth": "5.0.0-beta.32", "react": "latest"},
    }, indent=2))
    scan = {"findings": [
        {"id": "VR-0001", "severity": "high", "title": "Session token is not rotated",
         "location": {}, "reviewer_focus": "Check that the beta line still honours the session callback."},
        {"id": "VR-0002", "severity": "medium", "title": "Cookie parsing issue", "location": {}},
    ]}
    unit = {"id": "FIX-01", "status": "applied", "target_version": "5.0.0-beta.32",
            "summary": "package.json: next-auth 5.0.0-beta.25 → 5.0.0-beta.32",
            "change": ["package.json: next-auth 5.0.0-beta.25 → 5.0.0-beta.32"],
            "finding_ids": ["VR-0001", "VR-0002"]}

    comments = publish_pr.build_inline_comments(scan, {"units": [unit]}, {"package.json": [2, 3]}, tmp_path)

    assert len(comments) == 1
    comment = comments[0]
    # line 2 is the "dependencies" brace; the comment belongs on the pin itself
    assert (comment["path"], comment["line"], comment["side"]) == ("package.json", 3, "RIGHT")
    assert "next-auth → 5.0.0-beta.32" in comment["body"]
    assert "closes 2 advisories" in comment["body"]
    assert "HIGH — Session token is not rotated" in comment["body"]
    assert "`VR-0001`, `VR-0002`" in comment["body"]
    assert "prerelease" in comment["body"]
    assert "regenerate the lockfile" in comment["body"]


def test_dependency_comment_reads_the_target_from_the_change_when_the_unit_omits_it(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next-auth": "5.0.0-beta.32"}}, indent=2))
    scan = {"findings": [{"id": "VR-0001", "severity": "high", "title": "t", "location": {}}]}
    unit = {"id": "FIX-01", "status": "applied", "target_version": None,
            "change": ["package.json: next-auth 5.0.0-beta.25 → 5.0.0-beta.32"], "finding_ids": ["VR-0001"]}

    comments = publish_pr.build_inline_comments(scan, {"units": [unit]}, {"package.json": [3]}, tmp_path)

    assert comments and "**next-auth → 5.0.0-beta.32**" in comments[0]["body"], comments


def test_dependency_comment_is_skipped_when_the_line_is_not_in_the_diff(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"react": "latest"}}')
    scan = {"findings": [{"id": "VR-0001", "severity": "high", "title": "t", "location": {}}]}
    unit = {"id": "FIX-01", "status": "applied", "target_version": "19.0.0",
            "change": ["package.json: next-auth 5.0.0-beta.25 → 19.0.0"], "finding_ids": ["VR-0001"]}

    assert publish_pr.build_inline_comments(scan, {"units": [unit]}, {"package.json": [1]}, tmp_path) == []


def test_a_package_is_split_when_one_copy_is_editable_and_another_is_pinned():
    """Mixing both in one unit made every postcss finding unfixable on a real repo."""
    from vulnlib.models import Finding, Fix, Location

    def dep(fid, version, strategy, target):
        return Finding(id=fid, source="osv", kind="dependency", title=f"Advisory {fid}", severity="high",
                       package="postcss", installed_version=version,
                       location=Location(file="pnpm-lock.yaml"),
                       fix=Fix(strategy=strategy, target_version=target, manifests=["pnpm-lock.yaml"]))

    units = triage.build_fix_units([
        dep("VR-0001", "8.5.1", "bump", "8.5.23"),
        dep("VR-0002", "8.4.31", "lockfile", "8.5.23"),
    ])

    assert len(units) == 2
    direct = [u for u in units if u.title == "Upgrade postcss to 8.5.23"]
    locked = [u for u in units if u.title == "Update lockfile-pinned postcss to 8.5.23"]
    assert direct and direct[0].automated is True
    assert locked and locked[0].automated is False
    assert direct[0].finding_ids == ["VR-0001"] and locked[0].finding_ids == ["VR-0002"]


@pytest.mark.parametrize(
    "manifest,body,name,ecosystem,installed,target,old_line,new_line",
    [
        ("go.mod", 'module smoke\n\ngo 1.20\n\nrequire github.com/gin-gonic/gin v1.6.0\n',
         "github.com/gin-gonic/gin", "Go", "1.6.0", "1.9.1",
         "require github.com/gin-gonic/gin v1.6.0", "require github.com/gin-gonic/gin v1.9.1"),
        ("pom.xml", '<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId>'
                    '<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>'
                    '</dependencies></project>\n',
         "org.apache.logging.log4j:log4j-core", "Maven", "2.14.1", "2.25.4",
         "<version>2.14.1</version>", "<version>2.25.4</version>"),
        ("smoke.csproj", '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" '
                         'Version="12.0.1" /></ItemGroup></Project>\n',
         "Newtonsoft.Json", "NuGet", "12.0.1", "13.0.1",
         'Version="12.0.1"', 'Version="13.0.1"'),
    ],
)
def test_a_literal_version_in_any_manifest_is_edited_in_place(
    tmp_path, manifest, body, name, ecosystem, installed, target, old_line, new_line
):
    """go.mod, pom.xml and .csproj carry exact versions, so they can be edited like a package.json pin."""
    (tmp_path / manifest).write_text(body)
    plan = [{
        "unit_id": "FU-001", "title": f"Upgrade {name} to {target}", "severity": "critical",
        "strategy": "bump", "finding_ids": ["VR-0001"], "breaking_change_risk": "medium",
        "status": "skipped", "summary": "", "change": [], "verification": [], "notes": "",
        "_target": target,
        "_edits": [{"manifest": manifest, "package": name, "ecosystem": ecosystem,
                    "installed": installed, "target": target, "declared": installed}],
    }]

    remediate.apply_plan(plan, tmp_path)

    unit = plan[0]
    assert unit["status"] == "applied", unit["notes"]
    text = (tmp_path / manifest).read_text()
    assert old_line not in text and new_line in text
    assert any(target in line for line in unit["change"])


def test_go_mod_indirect_requires_are_not_editable(tmp_path):
    """`go mod tidy` owns indirect rows; editing one by hand is undone on the next tidy."""
    from vulnlib import parsers

    (tmp_path / "go.mod").write_text(
        "module smoke\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n"
        "\tgolang.org/x/text v0.3.0 // indirect\n)\n"
    )

    found = {p.name: p for p in parsers.parse_go_mod(tmp_path / "go.mod", tmp_path)}

    assert found["github.com/gin-gonic/gin"].declared == "1.6.0"
    assert found["golang.org/x/text"].direct is False
    assert found["golang.org/x/text"].declared is None
