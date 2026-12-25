import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

import plugin_release
from conftest import REPO_ROOT


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True,
        env={
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test",
            "PATH": "/usr/bin:/bin:/usr/local/bin", "GIT_CONFIG_GLOBAL": "/dev/null",
        },
    )


def _skeleton(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "plugin.json").write_text(json.dumps({"name": "demo", "version": "1.2.3", "description": "x",
                                                  "license": "Apache-2.0"}) + "\n")
    (repo / "skills" / "vuln-remediation" / "scripts").mkdir(parents=True)
    (repo / "skills" / "vuln-remediation" / "scripts" / "vulnscan.py").write_text("print('ok')\n")
    return repo


def test_next_version_levels():
    assert plugin_release.next_version("1.2.3", "patch") == "1.2.4"
    assert plugin_release.next_version("1.2.3", "minor") == "1.3.0"
    assert plugin_release.next_version("1.2.3", "major") == "2.0.0"
    assert plugin_release.next_version("1.2.3", "none") == "1.2.3"
    with pytest.raises(plugin_release.ReleaseError):
        plugin_release.next_version("1.2", "patch")


def test_decide_level_reads_conventional_commits():
    assert plugin_release.decide_level(["docs: typo"]) == "none"
    assert plugin_release.decide_level(["fix: handle empty batch"]) == "patch"
    assert plugin_release.decide_level(["feat(knowledge): add MCP tool-poisoning class"]) == "minor"
    assert plugin_release.decide_level(["feat: x", "fix: y"]) == "minor"
    assert plugin_release.decide_level(["chore: tidy", "feat!: drop python 3.10"]) == "major"
    assert plugin_release.decide_level(["refactor: y\n\nBREAKING CHANGE: config moved"]) == "major"
    assert plugin_release.decide_level(["unconventional subject"]) == "none"


def test_version_ahead_compares_manifest_to_tag():
    assert plugin_release.version_ahead("1.1.0", None) is True
    assert plugin_release.version_ahead("1.1.0", "v1.0.0") is True
    assert plugin_release.version_ahead("1.0.0", "v1.0.0") is False
    assert plugin_release.version_ahead("1.0.0", "v1.1.0") is False
    assert plugin_release.version_ahead("2.0.0", "not-a-version") is False


def test_decide_mode_covers_the_three_outcomes():
    assert plugin_release.decide_mode({"ahead": True, "released": True}) == "publish"
    assert plugin_release.decide_mode({"ahead": False, "released": True}) == "open-pr"
    assert plugin_release.decide_mode({"ahead": False, "released": False}) == "none"


def test_decide_cli_reports_publish_when_the_branch_already_bumped(tmp_path, capsys):
    repo = _skeleton(tmp_path)
    (repo / "plugin.json").write_text(json.dumps({"name": "demo", "version": "1.1.0",
                                                  "description": "x", "license": "Apache-2.0"}) + "\n")
    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "chore(release): v1.1.0")
    _git(repo, "tag", "v1.0.0")
    assert plugin_release.main(["decide", "--root", str(repo)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "publish"
    assert payload["version"] == "1.1.0"


def test_decide_cli_opens_a_pr_when_main_needs_a_bump(tmp_path, capsys):
    repo = _skeleton(tmp_path)
    (repo / "plugin.json").write_text(json.dumps({"name": "demo", "version": "1.0.0",
                                                  "description": "x", "license": "Apache-2.0"}) + "\n")
    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "feat: first")
    _git(repo, "tag", "v1.0.0")
    (repo / "README.md").write_text("x\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "feat: new class")

    assert plugin_release.main(["decide", "--root", str(repo)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "open-pr"
    assert payload["version"] == "1.1.0"


def test_changelog_entry_groups_commits():
    entry = plugin_release.render_changelog_entry(
        "1.1.0", "2026-01-02",
        ["feat: add class", "fix: correct regex", "docs: explain", "feat!: break it", "chore(release): v1.0.0"],
    )
    assert entry.startswith("## [1.1.0] - 2026-01-02")
    assert "### Breaking changes" in entry and "- Break it" in entry
    assert "### Added" in entry and "- Add class" in entry
    assert "### Fixed" in entry and "- Correct regex" in entry
    assert "### Changed" in entry and "- Explain" in entry
    assert "feat:" not in entry
    assert "chore(release)" not in entry


def test_write_changelog_is_idempotent_and_ordered(tmp_path):
    repo = _skeleton(tmp_path)
    entry_v1 = plugin_release.render_changelog_entry("1.2.4", "2026-01-01", ["fix: a"])
    entry_v2 = plugin_release.render_changelog_entry("1.3.0", "2026-01-02", ["feat: b"])
    plugin_release.write_changelog(repo, "1.2.4", entry_v1)
    plugin_release.write_changelog(repo, "1.3.0", entry_v2)
    plugin_release.write_changelog(repo, "1.3.0", entry_v2)  # re-run must not duplicate
    text = (repo / "CHANGELOG.md").read_text()
    assert text.index("## [1.3.0]") < text.index("## [1.2.4]")
    assert text.count("## [1.3.0]") == 1
    assert "\n\n\n" not in text
    assert plugin_release.changelog_entry(repo, "1.2.4").startswith("## [1.2.4]")


def test_plan_release_uses_tags_and_commits(tmp_path):
    repo = _skeleton(tmp_path)
    (repo / "plugin.json").write_text(json.dumps({"name": "demo", "version": "1.0.0"}) + "\n")
    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "feat: first")
    _git(repo, "tag", "v1.0.0")
    (repo / "skills" / "vuln-remediation" / "scripts" / "vulnscan.py").write_text("print('changed')\n")
    _git(repo, "commit", "-am", "feat: add detection")

    plan = plugin_release.plan_release(repo)
    assert plan["tag"] == "v1.0.0"
    assert plan["current"] == "1.0.0"
    assert plan["level"] == "minor"
    assert plan["next"] == "1.1.0"
    assert plan["released"] is True


def test_bump_applies_version_and_changelog(tmp_path):
    repo = _skeleton(tmp_path)
    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "feat: first")
    _git(repo, "tag", "v1.2.3")
    (repo / "README.md").write_text("changed\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "fix(security): harden loader")

    out = tmp_path / "dist"
    code = plugin_release.main(["bump", "--root", str(repo), "--apply", "--out", str(out), "--date", "2026-02-03"])
    assert code == 0
    assert json.loads((repo / "plugin.json").read_text())["version"] == "1.2.4"
    changelog = (repo / "CHANGELOG.md").read_text()
    assert "## [1.2.4] - 2026-02-03" in changelog
    assert "- Harden loader" in changelog
    assert (out / "notes.md").read_text().startswith("## [1.2.4]")


def test_first_release_publishes_the_current_version(tmp_path):
    repo = _skeleton(tmp_path)
    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "feat: first")

    plan = plugin_release.plan_release(repo)
    assert plan["tag"] is None
    assert plan["level"] == "initial"
    assert plan["next"] == plan["current"] == "1.2.3"
    assert plan["released"] is True


def test_bundle_is_reproducible_and_excludes_development_files(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(
        ".git", ".pytest_cache", "__pycache__", "dist", ".venv"))
    one = tmp_path / "one"
    two = tmp_path / "two"
    first = plugin_release.build_bundle(repo, one)
    plugin_release.build_bundle(repo, two)

    assert (one / Path(first["archive"]).name).read_bytes() == (two / Path(first["archive"]).name).read_bytes()
    manifest = json.loads((one / "manifest.json").read_text())
    assert manifest["sha256"] == first["sha256"]
    assert "skills/vuln-remediation/SKILL.md" in manifest["files"]
    assert not any(path.startswith(("tests/", "tools/", ".github/")) for path in manifest["files"])

    with zipfile.ZipFile(first["archive"]) as zf:
        names = zf.namelist()
    assert all(name.startswith("vulnerabilities-remediation-") for name in names)


def test_verify_bundle_rejects_a_bundle_carrying_tests(tmp_path):
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("plugin/plugin.json", "{}")
        zf.writestr("plugin/tests/test_x.py", "def test(): pass")
    with pytest.raises(plugin_release.ReleaseError) as exc:
        plugin_release.verify_bundle(archive, tmp_path / "unzipped")
    assert "SKILL.md" in str(exc.value) or "tests" in str(exc.value)


def test_verify_repository_passes_on_this_repo(capsys):
    assert plugin_release.main(["verify", "--root", str(REPO_ROOT)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["checks"]["rules"] >= 10
    assert payload["checks"]["offline_scan"]["packages"] >= 1


def test_verify_repository_rejects_a_bad_manifest(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(
        ".git", ".pytest_cache", "__pycache__", "dist", ".venv"))
    plugin = json.loads((repo / "plugin.json").read_text())
    plugin["version"] = "1.0"
    plugin["name"] = "Not Kebab"
    (repo / "plugin.json").write_text(json.dumps(plugin))
    with pytest.raises(plugin_release.ReleaseError) as exc:
        plugin_release.verify_repository(repo)
    assert "MAJOR.MINOR.PATCH" in str(exc.value)
    assert "kebab-case" in str(exc.value)


def test_documented_version_matches_the_manifest():
    plugin = json.loads((REPO_ROOT / "plugin.json").read_text())
    changelog = (REPO_ROOT / "CHANGELOG.md").read_text()
    assert f"## [{plugin['version']}]" in changelog
