"""Raise a version floor without widening what a constraint allows.

Manifests state constraints as a set of specifiers: ``==3.2.0``, ``>=6.1,<6.2``,
``^1.2.3``, ``~=1.4.2``, or a bare ``4.17.20``. The only edit this tool makes is
raising the lower bound, and only when the new version still satisfies every
other specifier in the set.

Widening is the tempting shortcut and the wrong one: dropping ``<6.2`` silences
the scanner while removing the guarantee the author wrote. When the raised
floor would collide with a bound, or when the constraint uses syntax this
module does not model, the answer is ``None`` plus a reason a human can act on.
"""

from __future__ import annotations

import re

from .versions import compare

# Operators that pin the version we are allowed to raise.
FLOOR_OPERATORS = ("", "===", "==", "~=", ">=", ">", "^", "~", "~>", "=")

_SPECIFIER = re.compile(
    r"^(?P<prefix>\s*(?P<op>===|==|~=|>=|<=|!=|>|<|=|\^|~|~>)?\s*v?)(?P<version>\d[^\s,;]*)$"
)
_BARE_VERSION = re.compile(r"^v?\d[^\s,;]*$")


def _is_version(text: str) -> bool:
    return bool(text) and bool(_BARE_VERSION.match(text)) and "*" not in text and not _has_x_component(text)


def _has_x_component(version: str) -> bool:
    return any(part.lower() == "x" for part in version.split("."))


def parse(declared: str) -> list[tuple[str, str, str, str]] | None:
    """Split a constraint into (part, operator, prefix, version) tuples.

    Returns ``None`` for syntax this module does not model, so callers refuse
    instead of guessing.
    """
    spec = (declared or "").strip()
    if not spec:
        return None
    if "||" in spec or " - " in spec:
        return None
    parsed = []
    for raw in spec.split(","):
        match = _SPECIFIER.match(raw)
        if not match:
            return None
        version = match.group("version")
        if not _is_version(version):
            return None
        parsed.append((raw.strip(), match.group("op") or "", match.group("prefix"), version))
    return parsed


def _satisfies(version: str, operator: str, bound: str, ecosystem: str) -> bool | None:
    """Does ``version`` satisfy ``operator bound``? ``None`` when undecidable."""
    verdict = compare(version, bound, ecosystem)
    if verdict is None:
        return None
    if operator in ("", "=", "==", "==="):
        return verdict == 0
    if operator in (">=", "^", "~", "~=", "~>"):
        return verdict >= 0
    if operator == ">":
        return verdict > 0
    if operator == "<=":
        return verdict <= 0
    if operator == "<":
        return verdict < 0
    if operator == "!=":
        return verdict != 0
    return None


def satisfies(declared: str, version: str, ecosystem: str = "") -> bool | None:
    """Whether ``version`` is the copy a declaration resolves to.

    A lockfile can hold several versions of one name; only the copy the manifest
    declaration matches may be edited through that declaration. ``None`` when the
    spec is not modelled here, so callers can decide how much to trust it.
    """
    spec = parse(declared)
    if spec is None:
        return None
    verdicts = [_satisfies(version, operator, bound, ecosystem) for _, operator, _, bound in spec]
    if any(v is False for v in verdicts):
        return False
    return None if any(v is None for v in verdicts) else True


def raise_floor(declared: str, old: str, new: str, ecosystem: str = "") -> tuple[str | None, str]:
    """Return (constraint, "") when the floor can be raised, else (None, reason)."""
    if not _is_version(new):
        return None, f"`{new}` is not a version this tool can write into a manifest"
    parsed = parse(declared)
    if parsed is None:
        return None, (
            f"`{declared}` is not a constraint this tool can rewrite "
            "(it uses a wildcard, a hyphen range, or an `||` union)"
        )
    floors = [entry for entry in parsed if entry[1] in FLOOR_OPERATORS]
    if not floors:
        return None, f"`{declared}` sets no lower bound, so there is no floor to raise"
    if not any(version == old for _, _, _, version in floors):
        found = ", ".join(version for _, _, _, version in floors)
        return None, f"the declared floor is {found}, not the scanned {old}"

    problems = []
    for part, operator, _, version in parsed:
        if operator in FLOOR_OPERATORS and version == old:
            continue
        verdict = _satisfies(new, operator, version, ecosystem)
        if verdict is False:
            problems.append(f"{new} violates `{part}`")
        elif verdict is None:
            problems.append(f"cannot decide whether {new} satisfies `{part}`")
    if problems:
        return None, "; ".join(problems)

    rebuilt = [
        f"{prefix}{new}" if operator in FLOOR_OPERATORS and version == old else part
        for part, operator, prefix, version in parsed
    ]
    separator = ", " if ", " in declared else ","
    return separator.join(rebuilt), ""
