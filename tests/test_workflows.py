import re

import pytest

from conftest import REPO_ROOT

TOOLS = REPO_ROOT / "tools"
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


def test_only_the_release_workflow_writes_to_main():
    """The release bump is the one commit automation may put on main; the other workflows may not."""
    for name in ("ci.yml", "plugin-refresh.yml"):
        text = (WORKFLOWS / name).read_text()
        assert "HEAD:main" not in text, f"{name} must not push to main"
        assert "git push origin main" not in text, f"{name} must not push to main"

    release = (WORKFLOWS / "release.yml").read_text()
    push_sites = [i for i, line in enumerate(release.splitlines()) if "HEAD:main" in line]
    assert len(push_sites) == 1, "only the direct-bump step may push to main"


def test_release_workflow_has_three_modes():
    text = (WORKFLOWS / "release.yml").read_text()
    assert "plugin_release.py decide" in text
    assert "steps.decide.outputs.mode == 'publish'" in text
    assert "steps.decide.outputs.mode == 'open-pr'" in text
    assert "steps.decide.outputs.mode == 'none'" in text


def test_release_configures_a_git_identity_before_tagging():
    """`git tag -a` fails on a runner without user.name/user.email; it did once."""
    text = (WORKFLOWS / "release.yml").read_text()
    assert 'git config user.name "github-actions[bot]"' in text
    assert 'git config user.email "41898282+github-actions[bot]@users.noreply.github.com"' in text
    assert text.index("git config user.name") < text.index('git commit -m "chore(release)'), (
        "the direct-bump commit needs the identity too"
    )


def test_release_pr_explains_the_workflow_permission_trap():
    """GitHub blocks Actions from opening PRs by default; the failure must say how to fix it."""
    text = (WORKFLOWS / "release.yml").read_text()
    assert "not permitted to create or approve pull requests" in text
    assert "Allow GitHub Actions to create and approve pull requests" in text
    assert "compare/main...${BRANCH}?expand=1" in text
    assert "::error title=Release PR blocked::" in text
    assert "::error title=Release PR failed::" in text
    assert "created by automation on behalf of the maintainer" in text


def test_every_failed_pr_creation_reports_the_manual_route():
    """Matching on GitHub's wording is brittle: the escape hatch must not depend on it."""
    text = (WORKFLOWS / "release.yml").read_text()
    failure_block = text.split("if ! OUTPUT=$(gh pr create", 1)[1]
    assert "### The release PR was not created" in failure_block
    assert "compare/main...${BRANCH}?expand=1" in failure_block
    assert "<details><summary>gh output</summary>" in failure_block
    assert "::error title=Release PR failed::" in failure_block


def test_release_pr_reuses_the_branch_a_failed_run_pushed():
    """The branch outlives a failed PR creation; re-bumping would collide with it."""
    text = (WORKFLOWS / "release.yml").read_text()
    assert 'if git ls-remote --exit-code --heads origin "$BRANCH"' in text
    assert "reusing $BRANCH" in text
    assert "Stale release branch" in text
    assert r"/^## \[/" in text, "the awk regex literal needs one backslash, its strings two"


def test_release_publishes_tags_and_assets():
    script = (TOOLS / "release_publish.sh").read_text()
    assert "refs/tags/v${VERSION}" in script, "re-running a release must not fail on an existing tag"
    assert "gh release create" in script
    assert "*.sha256" in script
    assert "plugin_release.py verify --root . --bundle" in script, "never publish an unverified bundle"


def test_both_release_paths_use_the_same_publish_script():
    """A publish path that drifts from the other one ships different assets."""
    text = (WORKFLOWS / "release.yml").read_text()
    assert text.count("bash tools/release_publish.sh") == 2


def test_the_direct_bump_reads_the_json_the_tool_prints():
    """`bump` prints its result instead of writing it; `cat dist/bump.json` failed without a redirect."""
    text = (WORKFLOWS / "release.yml").read_text()
    assert "bump --root . --apply --out dist > dist/bump.json" in text


def test_release_bumps_main_and_publishes_without_a_pull_request():
    """A workflow token cannot open pull requests by default, so the default path writes the bump itself."""
    text = (WORKFLOWS / "release.yml").read_text()
    assert "vars.RELEASE_MODE != 'pr'" in text
    assert "git push origin HEAD:main" in text
    assert "chore(release): v${VERSION} [skip release]" in text, "a re-triggered run must not bump twice"
    assert "git add plugin.json CHANGELOG.md" in text, "the automation commits the generated files only"


def test_release_pr_carries_the_bump():
    text = (WORKFLOWS / "release.yml").read_text()
    assert "plugin_release.py bump" in text
    assert 'BRANCH="release/v${VERSION}"' in text
    assert "gh pr create" in text
    assert "--label release" in text
    assert "already open" in text, "re-running must not open a duplicate release PR"
    assert "vars.RELEASE_MODE == 'pr'" in text, "the reviewable path is opt-in"
    assert "contents: write" in text and "pull-requests: write" in text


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
