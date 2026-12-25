"""CVSS v3.0/v3.1 base score from a vector string.

Advisories publish vectors, not numbers, so the scanner needs this to rank
findings. CVSS v4 vectors are recognised but not scored: ranking falls back
to the advisory's own severity label.
"""

from __future__ import annotations

import math

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(value: float) -> float:
    int_input = round(value * 100000)
    return int_input / 100000.0 if int_input % 10000 == 0 else (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    parts = vector.split("/")
    if not parts or not parts[0].upper().startswith("CVSS:3"):
        return {}
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" in part:
            key, value = part.split(":", 1)
            metrics[key.upper()] = value.upper()
    return metrics


def base_score(vector: str) -> float | None:
    """CVSS v3 base score, or ``None`` for v4/other vectors."""
    m = parse_vector(vector)
    if not m or not {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}.issubset(m):
        return None
    scope_changed = m["S"] == "C"
    try:
        iss = 1 - (
            (1 - _WEIGHTS["C"][m["C"]])
            * (1 - _WEIGHTS["I"][m["I"]])
            * (1 - _WEIGHTS["A"][m["A"]])
        )
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        pr = _WEIGHTS["PR"]["C" if scope_changed else "U"][m["PR"]]
        exploitability = (
            8.22 * _WEIGHTS["AV"][m["AV"]] * _WEIGHTS["AC"][m["AC"]] * pr * _WEIGHTS["UI"][m["UI"]]
        )
        if impact <= 0:
            return 0.0
        raw = min((1.08 if scope_changed else 1.0) * (impact + exploitability), 10)
        return _roundup(raw)
    except KeyError:
        return None


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def normalize_severity(label: str | None) -> str:
    if not label:
        return "unknown"
    value = label.strip().lower()
    if value in {"critical", "crit"}:
        return "critical"
    if value in {"high", "important"}:
        return "high"
    if value in {"medium", "moderate"}:
        return "medium"
    if value in {"low", "minor"}:
        return "low"
    if value in {"none", "info", "informational"}:
        return "info"
    return "unknown"
