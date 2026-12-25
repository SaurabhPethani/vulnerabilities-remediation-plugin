import pytest

from vulnlib import cvss
from vulnlib.versions import bump_kind, compare, is_newer, largest, smallest_newer


@pytest.mark.parametrize(
    "left,right,ecosystem,expected",
    [
        ("1.2.3", "1.10.0", "npm", -1),
        ("2.0.0", "2.0.0", "npm", 0),
        ("v1.4.0", "1.3.9", "Go", 1),
        ("1.0.0-rc.1", "1.0.0", "npm", -1),
        ("24.1", "24.1.0", "PyPI", 0),
        ("1.0rc1", "1.0", "PyPI", -1),
        ("1.0.post1", "1.0", "PyPI", 1),
        ("1.0.dev1", "1.0a1", "PyPI", -1),
        ("1!1.0", "2.0", "PyPI", 1),
        ("2.0", "10.0", "Maven", -1),
    ],
)
def test_compare(left, right, ecosystem, expected):
    assert compare(left, right, ecosystem) == expected


def test_incomparable_returns_none():
    assert compare("not-a-version", "1.0", "npm") is None


def test_smallest_newer_skips_older_fixed_versions():
    assert smallest_newer(["1.2.0", "1.4.2", "2.0.0"], "1.2.0", "npm") == "1.4.2"


def test_smallest_newer_returns_none_when_already_fixed():
    assert smallest_newer(["1.2.3"], "1.2.3", "npm") is None


def test_largest_uses_ecosystem_ordering():
    assert largest(["1.9.0", "1.10.0"], "npm") == "1.10.0"


@pytest.mark.parametrize(
    "installed,target,expected",
    [("1.2.3", "1.2.4", "patch"), ("1.2.3", "1.3.0", "minor"), ("1.2.3", "2.0.0", "major")],
)
def test_bump_kind(installed, target, expected):
    assert bump_kind(installed, target, "npm") == expected


@pytest.mark.parametrize(
    "vector,score",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7),
        ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ],
)
def test_cvss_base_score(vector, score):
    assert cvss.base_score(vector) == score


def test_cvss_v4_is_not_scored():
    assert cvss.base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None


@pytest.mark.parametrize(
    "label,expected",
    [("HIGH", "high"), ("Moderate", "medium"), ("important", "high"), ("NONE", "info"), ("weird", "unknown")],
)
def test_normalize_severity(label, expected):
    assert cvss.normalize_severity(label) == expected


def test_is_newer_across_ecosystems():
    assert is_newer("4.17.21", "4.17.20", "npm")
    assert not is_newer("3.2.0", "3.2.0", "PyPI")
