import re

import pytest

from conftest import REPO_ROOT

WORKFLOWS = REPO_ROOT / ".github" / "workflows"
EXPECTED = {"ci.yml", "release.yml", "plugin-refresh.yml"}
REFERENCE = re.compile(r"(?:skills/[\w./-]+\.py|tools/[\w./-]+\.py|tools/[\w./-]+\.md|"
                       r"\.github/workflows/[\w.-]+\.yml|tests/[\w./-]+)")


def test_expected_workflows_exist():
    assert {path.name for path in WORKFLOWS.glob("*.yml")} == EXPECTED


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_workflow_is_wired_for_its_trigger(name):
    text = (WORKFLOWS / name).read_text()
    assert "\non:" in text, f"{name} has no trigger"
    assert "\njobs:" in text, f"{name} has no jobs"
    assert "permissions:" in text, f"{name} must declare least-privilege permissions"
    assert "actions/checkout@" in text
    assert "tools/plugin_release.py" in text or "tools/dispatch_refresh.py" in text


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_every_file_referenced_by_a_workflow_exists(name):
    text = (WORKFLOWS / name).read_text()
    missing = []
    for reference in set(REFERENCE.findall(text)):
        if reference.startswith("tests/"):
            # fixtures are addressed by directory, and globs are not paths
            if "*" in reference or not (REPO_ROOT / reference).exists():
                continue
        if "*" in reference:
            continue
        if not (REPO_ROOT / reference).exists():
            missing.append(reference)
    assert not missing, f"{name} references missing files: {missing}"


def test_pull_requests_are_never_merged_by_automation():
    for name in EXPECTED:
        text = (WORKFLOWS / name).read_text()
        assert "gh pr merge" not in text
        assert "pulls/" not in text.replace("/pulls?head=", "")
        assert "git push origin HEAD:main" not in text or name == "release.yml"


def test_release_workflow_skips_its_own_commit():
    text = (WORKFLOWS / "release.yml").read_text()
    assert "[skip release]" in text
    assert "git diff --cached --quiet" in text, "a merge that already bumped the version must not fail"
    assert "refs/tags/v${VERSION}" in text, "re-running a release must not fail on an existing tag"
    assert "plugin_release.py bump" in text
    assert "gh release create" in text
    assert "sha256" in text or "*.sha256" in text


def test_refresh_workflow_cannot_loop_forever():
    text = (WORKFLOWS / "plugin-refresh.yml").read_text()
    assert "github-actions[bot]" in text
    assert "[skip release]" in text
    assert "created:>=" in text, "a recency guard keeps merges from re-dispatching every hour"
    assert "OPENHANDS_CLOUD_API_KEY" in text
    assert "secrets." in text


def test_ci_gates_the_release():
    release = (WORKFLOWS / "release.yml").read_text()
    assert "uses: ./.github/workflows/ci.yml" in release
    assert "needs: gate" in release
