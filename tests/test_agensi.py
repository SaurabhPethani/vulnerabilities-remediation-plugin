"""The marketplace package has to pass Agensi's upload checks before a person ever sees it."""

import json
import zipfile

from build_agensi_package import MAX_FILES, SKILL, SINGLE_FILE, build, check, collected, entries
from conftest import REPO_ROOT


def test_the_package_is_uploadable(tmp_path):
    manifest = build(tmp_path, "9.9.9")

    assert manifest["files"] <= MAX_FILES
    archive = tmp_path / manifest["archive"]
    names = zipfile.ZipFile(archive).namelist()
    assert [n for n in names if n.endswith("SKILL.md")] == ["SKILL.md"], "one skill, not a pack"
    assert SINGLE_FILE in names, "harnesses that copy one script out need the single file"
    assert not any("__pycache__" in n or n.endswith(".pyc") for n in names)
    assert (tmp_path / "agensi-manifest.json").exists()


def test_the_package_carries_the_permissions_section():
    """Agensi review reads it; losing it turns a documented tool into a flagged one."""
    assert "## What this needs" in (SKILL / "SKILL.md").read_text(encoding="utf-8")


def test_a_binary_file_would_be_refused(tmp_path):
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: x\ndescription: y\n---\n## What this needs\n")
    (skill / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")

    rows = entries(tmp_path / "out", "9.9.9", skill)
    problems = check(rows)

    assert any("not text" in problem for problem in problems)


def test_a_second_skill_md_turns_the_listing_into_a_pack(tmp_path):
    skill = tmp_path / "skill"
    (skill / "extra").mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: x\ndescription: y\n---\n## What this needs\n")
    (skill / "extra" / "SKILL.md").write_text("---\nname: z\ndescription: w\n---\n")

    names = [p.name for p in collected(skill)]

    assert names.count("SKILL.md") == 2  # a pack, priced and reviewed differently


def test_the_build_writes_a_manifest_that_matches_the_archive(tmp_path):
    import hashlib

    manifest = build(tmp_path, "9.9.9")
    archive = tmp_path / manifest["archive"]
    stored = json.loads((tmp_path / "agensi-manifest.json").read_text())

    assert stored["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert stored["version"] == "9.9.9"
    assert (REPO_ROOT / "docs" / "marketplace" / "agensi.md").exists(), "listing copy ships with the repo"
