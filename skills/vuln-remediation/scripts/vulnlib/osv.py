"""OSV.dev client: map installed packages to advisories.

OSV is used instead of a bundled advisory database so findings reflect the
advisory feeds at scan time (GitHub, PyPA, RustSec, Go, OSS-Fuzz, ...).
Only package name + version is sent; no source code leaves the machine.

Two endpoints are used: ``/v1/querybatch`` for the fan-out and ``/v1/vulns``
for details, both cached on disk so re-scans and ``--offline`` runs work.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import cvss
from .models import Package
from .versions import largest, smallest_newer

API = "https://api.osv.dev"
USER_AGENT = "vuln-remediation-plugin/1.0 (+https://github.com/SaurabhPethani/vulnerabilities-remediation-plugin)"
BATCH_SIZE = 250
CACHE_TTL_DAYS = 7


@dataclass
class Advisory:
    osv_id: str
    title: str
    severity: str = "unknown"
    score: float | None = None
    details: str = ""
    aliases: list[str] = field(default_factory=list)
    cve: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    published: str = ""


class OsvError(RuntimeError):
    pass


class OsvClient:
    def __init__(self, cache_dir: Path, offline: bool = False, timeout: int = 20,
                 ttl_days: int = CACHE_TTL_DAYS, verbose: bool = False):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.offline = offline
        self.timeout = timeout
        self.ttl = timedelta(days=ttl_days)
        self.verbose = verbose
        self.queries = 0
        self.cache_hits = 0
        self.failures: list[str] = []

    # -- transport ---------------------------------------------------------
    def _post(self, path: str, payload: dict) -> dict:
        if self.offline:
            raise OsvError("offline")
        data = json.dumps(payload).encode()
        last_error: Exception | None = None
        for attempt in range(4):
            request = urllib.request.Request(
                f"{API}{path}", data=data,
                headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return json.load(response)
            except urllib.error.HTTPError as exc:
                last_error = exc
                if exc.code in (429, 500, 502, 503, 504):
                    time.sleep(2 ** attempt)
                    continue
                raise OsvError(f"OSV returned HTTP {exc.code}") from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                last_error = exc
                time.sleep(2 ** attempt)
        raise OsvError(f"OSV unreachable: {last_error}")

    def _get_cached(self, path: str, key: str) -> dict | None:
        cache_file = self.cache_dir / f"{key}.json"
        if not cache_file.is_file():
            return None
        if self.ttl and datetime.now(timezone.utc) - datetime.fromtimestamp(
            cache_file.stat().st_mtime, timezone.utc
        ) > self.ttl and not self.offline:
            return None
        try:
            self.cache_hits += 1
            return json.loads(cache_file.read_text())
        except (OSError, json.JSONDecodeError):
            return None

    def _store(self, key: str, payload: dict) -> None:
        try:
            (self.cache_dir / f"{key}.json").write_text(json.dumps(payload))
        except OSError:
            pass

    # -- API ---------------------------------------------------------------
    def query_batch(self, packages: list[Package]) -> dict[str, list[str]]:
        """Map ``ecosystem:name@version`` -> [osv id]."""
        results: dict[str, list[str]] = {}
        queries = [
            {"package": {"name": pkg.name, "ecosystem": pkg.ecosystem}, "version": pkg.version}
            for pkg in packages
        ]
        keys = [f"{pkg.ecosystem}:{pkg.name.lower()}@{pkg.version}" for pkg in packages]
        for start in range(0, len(queries), BATCH_SIZE):
            chunk = queries[start:start + BATCH_SIZE]
            chunk_keys = keys[start:start + BATCH_SIZE]
            self.queries += len(chunk)
            try:
                payload = self._post("/v1/querybatch", {"queries": chunk})
            except OsvError as exc:
                self.failures.append(f"querybatch: {exc}")
                for key in chunk_keys:
                    results.setdefault(key, [])
                continue
            for key, entry in zip(chunk_keys, payload.get("results", [])):
                results[key] = sorted({v["id"] for v in (entry or {}).get("vulns", []) if v.get("id")})
        return results

    def get_vuln(self, osv_id: str) -> dict | None:
        cached = self._get_cached("/v1/vulns", f"vuln-{osv_id}")
        if cached is not None:
            return cached
        if self.offline:
            return None
        try:
            request = urllib.request.Request(
                f"{API}/v1/vulns/{osv_id}", headers={"User-Agent": USER_AGENT}
            )
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.load(response)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as exc:
            self.failures.append(f"{osv_id}: {exc.__class__.__name__}")
            return None
        self._store(f"vuln-{osv_id}", payload)
        return payload


def _collect_fixed(advisory: dict, package: Package) -> list[str]:
    fixed: list[str] = []
    for affected in advisory.get("affected", []) or []:
        pkg = affected.get("package", {}) or {}
        if pkg.get("name", "").lower() != package.name.lower():
            continue
        if pkg.get("ecosystem") and pkg.get("ecosystem") != package.ecosystem:
            continue
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                if event.get("fixed"):
                    fixed.append(str(event["fixed"]))
        # ``versions`` lists every affected release; the next release is a hint,
        # never proof of a fix, so it is deliberately not used here.
    return sorted(set(fixed))


def to_advisory(payload: dict, package: Package) -> Advisory:
    if payload.get("withdrawn"):
        return None  # type: ignore[return-value]
    summary = payload.get("summary") or payload.get("id") or "Advisory"
    database = payload.get("database_specific") or {}
    severities = payload.get("severity") or []
    score = None
    for entry in severities:
        score = cvss.base_score(str(entry.get("score", "")))
        if score is not None:
            break
    severity = cvss.normalize_severity(database.get("severity"))
    if severity == "unknown":
        severity = cvss.severity_from_score(score)
    if severity == "unknown":
        for affected in payload.get("affected", []) or []:
            eco = (affected.get("ecosystem_specific") or {}).get("severity")
            severity = cvss.normalize_severity(eco)
            if severity != "unknown":
                break
    if severity == "unknown" and severities:
        severity = cvss.normalize_severity(str(severities[0].get("type", "")).split("_")[-1])

    cwe: list[str] = list(database.get("cwe_ids") or [])
    for affected in payload.get("affected", []) or []:
        cwe.extend(((affected.get("database_specific") or {}).get("cwe_ids")) or [])

    aliases = list(payload.get("aliases") or [])
    cve = sorted({a for a in aliases if a.startswith("CVE-")} | ({payload["id"]} if str(payload.get("id", "")).startswith("CVE-") else set()))
    details = (payload.get("details") or "").strip()
    references = []
    for ref in payload.get("references", []) or []:
        url = ref.get("url")
        if url and url not in references:
            references.append(url)

    return Advisory(
        osv_id=payload.get("id", "UNKNOWN"),
        title=summary.replace("\n", " ").strip()[:300],
        severity=severity,
        score=score,
        details=details[:4000],
        aliases=aliases,
        cve=cve,
        cwe=sorted(set(cwe)),
        references=references[:6],
        fixed_versions=_collect_fixed(payload, package),
        published=payload.get("published", ""),
    )


def best_fix(advisory: Advisory, package: Package) -> str | None:
    """Smallest fixed release above the installed one, else newest fixed."""
    candidate = smallest_newer(advisory.fixed_versions, package.version, package.ecosystem)
    if candidate:
        return candidate
    return largest(advisory.fixed_versions, package.ecosystem)


def scan_packages(packages: list[Package], client: OsvClient) -> tuple[dict[int, list[Advisory]], list[str]]:
    """Return advisory lists keyed by index into ``packages`` plus warnings."""
    index = {f"{pkg.ecosystem}:{pkg.name.lower()}@{pkg.version}": i for i, pkg in enumerate(packages)}
    matches = client.query_batch(packages)
    by_package: dict[int, list[Advisory]] = {}
    warnings: list[str] = []
    seen: dict[str, Advisory] = {}
    for key, ids in matches.items():
        idx = index.get(key)
        if idx is None or not ids:
            continue
        package = packages[idx]
        for osv_id in ids:
            if osv_id not in seen:
                payload = client.get_vuln(osv_id)
                if payload is None:
                    warnings.append(f"advisory {osv_id} could not be fetched")
                    continue
                advisory = to_advisory(payload, package)
                if advisory is None:
                    continue
                seen[osv_id] = advisory
            by_package.setdefault(idx, []).append(seen[osv_id])
    warnings.extend(client.failures)
    return by_package, warnings
