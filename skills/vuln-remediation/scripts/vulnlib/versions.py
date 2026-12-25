"""Version comparison that is good enough to answer one question.

Given the version installed today and the ``fixed`` versions an advisory
publishes, which is the smallest fixed version that is actually newer?

Ecosystems do not share a version grammar, so we use three tiers:
semver (npm, Go, crates.io, Packagist), a PEP 440 subset (PyPI), and a
lenient numeric/alpha token comparison for everything else (Maven, NuGet,
RubyGems, unknown). When a comparison cannot be decided we return ``None``
instead of guessing; callers treat that as "needs a human".
"""

from __future__ import annotations

import re
from functools import cmp_to_key

_SEMVER_RE = re.compile(
    r"^[vV]?(?P<major>\d+)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?"
    r"(?:[-+](?P<rest>.*))?$"
)
_PEP440_RE = re.compile(
    r"^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?P<pre>[-_.]?(?:a|alpha|b|beta|c|rc|pre|preview)[-_.]?\d*)?"
    r"(?P<post>[-_.]?(?:post|rev|r)[-_.]?\d*)?"
    r"(?P<dev>[-_.]?dev[-_.]?\d*)?"
    r"(?:\+[a-zA-Z0-9.]+)?\s*$",
    re.IGNORECASE,
)
_PRE_ORDER = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
SEMVER_ECOSYSTEMS = {"npm", "Go", "crates.io", "Packagist", "Pub", "Hex"}


def _cmp(a, b) -> int:
    return (a > b) - (a < b)


def _semver_key(version: str):
    match = _SEMVER_RE.match(version.strip())
    if not match:
        return None
    rest = match.group("rest") or ""
    # Build metadata is ignored by semver precedence rules.
    prerelease = rest.split("+", 1)[0]
    pre_tokens: list[tuple[int, object]] = []
    if prerelease:
        for token in prerelease.split("."):
            if token.isdigit():
                pre_tokens.append((0, int(token)))
            else:
                pre_tokens.append((1, token))
    return (
        int(match.group("major")),
        int(match.group("minor") or 0),
        int(match.group("patch") or 0),
        # A release sorts above any of its prereleases.
        1 if not pre_tokens else 0,
        pre_tokens,
    )


def _pep440_key(version: str):
    match = _PEP440_RE.match(version)
    if not match:
        return None
    release = [int(part) for part in match.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre = match.group("pre")
    dev = match.group("dev")
    pre_key = (1, 0, 0)
    if pre:
        word = re.match(r"[-_.]?([a-zA-Z]+)", pre).group(1).lower()
        digits = re.search(r"(\d+)$", pre)
        pre_key = (0, _PRE_ORDER.get(word, 2), int(digits.group(1)) if digits else 0)
    elif dev:
        # A dev release without a pre-release sorts before every pre-release.
        pre_key = (-1, 0, 0)
    post = match.group("post")
    post_key = (1, int(re.search(r"(\d+)$", post).group(1))) if post and re.search(r"(\d+)$", post) else (0, 0)
    dev_key = (0, int(re.search(r"(\d+)$", dev).group(1)) if dev and re.search(r"(\d+)$", dev) else 0) if dev else (1, 0)
    return (int(match.group("epoch") or 0), tuple(release), pre_key, post_key, dev_key)


def _generic_key(version: str):
    if not re.search(r"\d", version):
        return None
    tokens = re.findall(r"\d+|[a-zA-Z]+", version.strip().lstrip("vV"))
    if not tokens:
        return None
    key: list[tuple[int, object]] = []
    for token in tokens:
        key.append((0, int(token)) if token.isdigit() else (1, token.lower()))
    return tuple(key)


def compare(left: str, right: str, ecosystem: str = "") -> int | None:
    """Return -1/0/1, or None when the two versions are not comparable."""
    if not left or not right:
        return None
    if left.strip() == right.strip():
        return 0
    tiers = [_pep440_key] if ecosystem == "PyPI" else []
    tiers += [_semver_key, _pep440_key, _generic_key]
    for parser in tiers:
        a, b = parser(left), parser(right)
        if a is None or b is None:
            continue
        try:
            return _cmp(a, b)
        except TypeError:
            continue
    return None


def is_newer(candidate: str, installed: str, ecosystem: str = "") -> bool:
    return compare(candidate, installed, ecosystem) == 1


def smallest_newer(candidates, installed: str, ecosystem: str = "") -> str | None:
    """Smallest candidate strictly newer than ``installed``."""
    usable = [c for c in candidates if c and is_newer(c, installed, ecosystem)]
    if not usable:
        return None
    def cmpf(a: str, b: str) -> int:
        return compare(a, b, ecosystem) or 0
    return sorted(usable, key=cmp_to_key(cmpf))[0]


def largest(candidates, ecosystem: str = "") -> str | None:
    usable = [c for c in candidates if c]
    if not usable:
        return None
    def cmpf(a: str, b: str) -> int:
        return compare(a, b, ecosystem) or 0
    return sorted(usable, key=cmp_to_key(cmpf))[-1]


def bump_kind(installed: str, target: str, ecosystem: str = "") -> str:
    """Classify the upgrade as ``patch``/``minor``/``major``/``unknown``."""
    a = _semver_key(installed) or _pep440_key(installed)
    b = _semver_key(target) or _pep440_key(target)
    if not a or not b:
        return "unknown"
    if isinstance(a[0], int) and len(a) >= 3 and len(b) >= 3:
        try:
            if b[0] != a[0]:
                return "major"
            if b[1] != a[1]:
                return "minor"
            return "patch"
        except (TypeError, IndexError):
            return "unknown"
    return "unknown"
