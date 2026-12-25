import pytest

from vulnlib import constraints


@pytest.mark.parametrize(
    "declared,old,new,expected",
    [
        ("==3.2.0", "3.2.0", "3.2.25", "==3.2.25"),
        (">=6.1", "6.1", "6.1.4", ">=6.1.4"),
        (">=6.1,<6.2", "6.1", "6.1.4", ">=6.1.4,<6.2"),
        (">= 6.1, < 6.2", "6.1", "6.1.4", ">= 6.1.4, < 6.2"),
        ("~=1.4.2", "1.4.2", "1.4.9", "~=1.4.9"),
        ("^1.2.3", "1.2.3", "1.2.9", "^1.2.9"),
        ("~1.2.3", "1.2.3", "1.2.9", "~1.2.9"),
        ("4.17.20", "4.17.20", "4.17.21", "4.17.21"),
        (">=6.1,<6.2,>=6.0", "6.1", "6.1.4", ">=6.1.4,<6.2,>=6.0"),
        ("v6.1", "6.1", "6.1.4", "v6.1.4"),
    ],
)
def test_floor_is_raised_with_bounds_intact(declared, old, new, expected):
    updated, reason = constraints.raise_floor(declared, old, new, "PyPI")
    assert updated == expected, reason
    assert reason == ""


@pytest.mark.parametrize(
    "declared,old,new,fragment",
    [
        (">=6.1,<6.2", "6.1", "6.2", "<6.2"),
        (">=6.1,<6.2", "6.1", "7.0", "<6.2"),
        ("==3.2.0", "3.2.0", "3.2.25,", "not a version"),
        (">=6.1,!=6.1.4", "6.1", "6.1.4", "!=6.1.4"),
        ("*", "1.0.0", "1.0.1", "not a constraint"),
        ("1.x", "1.0.0", "1.0.1", "not a constraint"),
        (">=1.0 <2.0", "1.0", "1.5", "not a constraint"),
        (">=1.0||>=2.0", "1.0", "1.5", "not a constraint"),
        ("<2.0", "1.0", "1.5", "no lower bound"),
        (">=7.0", "6.1", "6.1.4", "not the scanned 6.1"),
    ],
)
def test_impossible_edits_are_refused_with_a_reason(declared, old, new, fragment):
    updated, reason = constraints.raise_floor(declared, old, new, "PyPI")
    assert updated is None
    assert fragment in reason


def test_refusal_beats_dropping_the_ceiling():
    """The old rewrite returned ``>=6.2`` for ``>=6.1,<6.2``: a silent widening."""
    updated, reason = constraints.raise_floor(">=6.1,<6.2", "6.1", "6.2", "PyPI")
    assert updated is None
    assert reason == "6.2 violates `<6.2`"


def test_caret_follows_the_target_and_leaves_major_gating_to_the_caller():
    """`^` is the floor itself, so raising it is legal; build_plan owns --allow-major."""
    updated, _ = constraints.raise_floor("^4.17.15", "4.17.15", "4.17.21", "npm")
    assert updated == "^4.17.21"
    widened, _ = constraints.raise_floor("^4.17.15", "4.17.15", "5.0.0", "npm")
    assert widened == "^5.0.0"


def test_unparseable_bound_is_rejected_before_comparing():
    updated, reason = constraints.raise_floor(">=1.0,<banana", "1.0", "1.5", "PyPI")
    assert updated is None
    assert "not a constraint" in reason


def test_undecidable_comparison_is_refused(monkeypatch):
    monkeypatch.setattr(constraints, "compare", lambda *args, **kwargs: None)
    updated, reason = constraints.raise_floor(">=1.0,<2.0", "1.0", "1.5", "PyPI")
    assert updated is None
    assert "cannot decide" in reason


def test_garbage_target_is_never_written(monkeypatch):
    for bad in ("", "6.1,<6.2", "latest", "6.x"):
        updated, reason = constraints.raise_floor(">=6.1,<6.2", "6.1", bad, "PyPI")
        assert updated is None, bad
        assert "not a version" in reason


@pytest.mark.parametrize(
    "declared,version,expected",
    [
        ("8.5.1", "8.5.1", True),
        ("8.5.1", "8.4.31", False),
        ("^3.25.17", "3.25.17", True),
        ("^3.25.17", "3.24.0", False),
        (">=6.1,<6.2", "6.1.4", True),
        (">=6.1,<6.2", "6.2.0", False),
        ("latest", "15.5.0", None),
    ],
)
def test_satisfies_identifies_the_copy_a_declaration_describes(declared, version, expected):
    """A lockfile can hold several copies; only the declared one may be edited."""
    assert constraints.satisfies(declared, version, "npm") is expected
