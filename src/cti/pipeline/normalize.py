"""Normalize raw source records into the canonical model (FR-2).

Merge policy (architecture doc, section 8): max CVSS, latest EPSS, OR-combine flags.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import SourceRecord, Vulnerability, utcnow

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

_RULES_CACHE: dict | None = None


def _load_keywords() -> list[str]:
    global _RULES_CACHE
    if _RULES_CACHE is None:
        from ..config import get_settings

        path = Path(get_settings().rules_path) / "keywords.yaml"
        if path.exists():
            _RULES_CACHE = yaml.safe_load(path.read_text()) or {}
        else:
            _RULES_CACHE = {}
    return _RULES_CACHE.get("preauth_keywords", [])


def is_http_exploitable(text: str) -> bool:
    lowered = (text or "").lower()
    return any(keyword.lower() in lowered for keyword in _load_keywords())


def cve_ids_in(text: str) -> list[str]:
    return sorted({m.upper() for m in CVE_RE.findall(text or "")})


def _dt(value: str | None) -> datetime | None:
    """Parse an ISO timestamp into a naive-UTC datetime (SQLite DateTime has no
    timezone; everything stored or compared is normalized to naive UTC)."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(tz=UTC).replace(tzinfo=None)
    return parsed


def get_or_create_vulnerability(session: Session, cve_id: str) -> Vulnerability:
    vuln = session.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve_id))
    if vuln is None:
        vuln = Vulnerability(cve_id=cve_id)
        session.add(vuln)
    return vuln


def _record_source(session: Session, record, vulnerability_id: int | None) -> None:
    existing = session.scalar(
        select(SourceRecord).where(
            SourceRecord.source == record.source,
            SourceRecord.external_id == record.external_id,
        )
    )
    if existing:
        existing.vulnerability_id = vulnerability_id
        existing.fetched_at = utcnow()
        return
    session.add(
        SourceRecord(
            source=record.source,
            external_id=record.external_id,
            vulnerability_id=vulnerability_id,
        )
    )


def _merge_cvss(vuln: Vulnerability, score: float, vector: str) -> None:
    current = vuln.cvss_score or 0.0
    if score and score > current:
        vuln.cvss_score = score
        vuln.cvss_vector = vector or vuln.cvss_vector


def _nvd(session: Session, record) -> Vulnerability | None:
    cve = record.payload
    vuln = get_or_create_vulnerability(session, record.external_id)
    description = next(
        (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
    )
    if description:
        vuln.description = description
        vuln.title = vuln.title or description[:200]
    score, vector = _nvd_cvss(cve)
    _merge_cvss(vuln, score, vector)
    published = _dt(cve.get("published"))
    if published and (vuln.published_at is None or published < vuln.published_at):
        vuln.published_at = published
    modified = _dt(cve.get("lastModified"))
    if modified and (vuln.updated_at is None or modified > vuln.updated_at):
        vuln.updated_at = modified
    if is_http_exploitable(f"{vuln.title} {vuln.description}"):
        vuln.http_exploitable = True
    affected = _nvd_affected(cve)
    if affected:
        tags = dict(vuln.tags or {})
        tags["affected"] = affected
        vuln.tags = tags
    return vuln


def _nvd_affected(cve: dict) -> list[dict]:
    """Extract affected product/version constraints from the NVD configurations
    (CPE criteria, FR-4), stored in vuln.tags for the matching engine.
    Entries without version constraints affect all versions."""
    affected: dict[tuple[str, str], dict] = {}
    for configuration in cve.get("configurations", []) or []:
        for node in configuration.get("nodes", []) or []:
            for cpe_match in node.get("cpeMatch", []) or []:
                criteria = cpe_match.get("criteria", "")
                parts = criteria.split(":")
                if len(parts) < 5 or not criteria.startswith("cpe:"):
                    continue
                vendor, product = parts[3], parts[4]
                entry = affected.setdefault(
                    (vendor, product), {"vendor": vendor, "product": product, "ranges": []}
                )
                bounds = {
                    k: cpe_match[k]
                    for k in (
                        "versionStartIncluding",
                        "versionStartExcluding",
                        "versionEndIncluding",
                        "versionEndExcluding",
                    )
                    if cpe_match.get(k)
                }
                if bounds:
                    entry["ranges"].append(bounds)
                else:
                    entry["all_versions"] = True
    return list(affected.values())


def _nvd_cvss(cve: dict) -> tuple[float, str]:
    metrics = cve.get("metrics", {}) or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key, []) or []:
            data = metric.get("cvssData", {}) or {}
            if data.get("baseScore") is not None:
                return float(data["baseScore"]), data.get("vectorString", "")
    return 0.0, ""


def _kev(session: Session, record) -> Vulnerability | None:
    payload = record.payload
    vuln = get_or_create_vulnerability(session, payload["cveID"])
    if not vuln.title:
        vuln.title = payload.get("vulnerabilityName", "")
    if payload.get("shortDescription") and not vuln.description:
        vuln.description = payload["shortDescription"]
    if is_http_exploitable(f"{vuln.title} {vuln.description}"):
        vuln.http_exploitable = True
    if not vuln.kev:
        vuln.kev = True
        vuln.kev_added_at = _dt(payload.get("dateAdded")) or utcnow()
    return vuln


def _epss(session: Session, record) -> Vulnerability | None:
    payload = record.payload
    vuln = get_or_create_vulnerability(session, payload["cve"])
    vuln.epss_score = float(payload.get("epss", 0.0) or 0.0)
    vuln.epss_updated_at = utcnow()
    return vuln


def _osv(session: Session, record) -> list[Vulnerability]:
    payload = record.payload
    cve_ids = cve_ids_in(" ".join(payload.get("aliases", []) or []))
    if not cve_ids:
        return []  # Non-CVE advisories are skipped in the skeleton (TODO M1: GHSA-native entries)
    out = []
    for cve_id in cve_ids:
        vuln = get_or_create_vulnerability(session, cve_id)
        text = f"{payload.get('summary', '')} {payload.get('details', '')}"
        if payload.get("summary") and not vuln.title:
            vuln.title = payload["summary"][:200]
        if payload.get("details") and not vuln.description:
            vuln.description = payload["details"]
        if is_http_exploitable(text):
            vuln.http_exploitable = True
        out.append(vuln)
    return out


def _certfr(session: Session, record) -> list[Vulnerability]:
    payload = record.payload
    cve_ids = cve_ids_in(f"{payload.get('title', '')} {payload.get('summary', '')}")
    out = []
    for cve_id in cve_ids:
        vuln = get_or_create_vulnerability(session, cve_id)
        if payload.get("title") and not vuln.title:
            vuln.title = payload["title"][:200]
        if payload.get("summary") and not vuln.description:
            vuln.description = payload["summary"]
        if is_http_exploitable(f"{payload.get('title', '')} {payload.get('summary', '')}"):
            vuln.http_exploitable = True
        if payload.get("kind") == "alerte":
            vuln.certfr_alert = True
        out.append(vuln)
    return out


def _ghsa_cvss(payload: dict) -> tuple[float, str]:
    """Best-effort CVSS from a GHSA payload: explicit cvss_severities first,
    then the deprecated numeric cvss field, then a severity-name fallback."""
    severities = payload.get("cvss_severities")
    if isinstance(severities, dict):
        scored = [
            (float(entry["score"]), str(entry.get("vector_string", "")))
            for entry in severities.values()
            if isinstance(entry, dict) and entry.get("score") is not None
        ]
        if scored:
            return max(scored)
    legacy = payload.get("cvss")
    if isinstance(legacy, (int, float)):
        return float(legacy), ""
    severity = (payload.get("severity") or "").lower()
    cvss_map = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}
    return cvss_map.get(severity, 0.0), ""


def _ghsa(session: Session, record) -> list[Vulnerability]:
    """Normalize a GHSA advisory record. Extracts CVE identifiers and GHSA-native data."""
    payload = record.payload
    cve_ids = {
        str(ident.get("value", "")).upper()
        for ident in payload.get("identifiers", []) or []
        if ident.get("type") == "CVE"
    }
    if payload.get("cve_id"):
        cve_ids.add(str(payload["cve_id"]).upper())
    cve_ids.update(
        a.upper() for a in payload.get("aliases", []) or [] if a.upper().startswith("CVE-")
    )
    cve_ids = sorted(c for c in cve_ids if c.startswith("CVE-"))
    ghsa_id = payload.get("ghsa_id", record.external_id)
    score, vector = _ghsa_cvss(payload)
    description = payload.get("description") or payload.get("details") or ""
    out = []
    for cve_id in cve_ids:
        vuln = get_or_create_vulnerability(session, cve_id)
        text = f"{payload.get('summary', '')} {description}"
        if payload.get("summary") and not vuln.title:
            vuln.title = payload["summary"][:200]
        if description and not vuln.description:
            vuln.description = description
        if score:
            _merge_cvss(vuln, score, vector)
        if is_http_exploitable(text):
            vuln.http_exploitable = True
        tags = dict(vuln.tags or {})
        tags["ghsa_id"] = ghsa_id
        vuln.tags = tags
        out.append(vuln)
    return out


def _cna_metrics_cvss(metrics) -> tuple[float, str]:
    """Best CVSS from a CVE Record v5 CNA metrics list ([{"cvssV3_1": {...}}]),
    also accepting the NVD-style dict ({"cvssMetricV31": [...]})."""
    best = (0.0, "")
    entries = metrics.values() if isinstance(metrics, dict) else (metrics or [])
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for metric in entry.get(key, []) or []:
                data = metric.get("cvssData", {}) or metric
                if data.get("baseScore") is not None and float(data["baseScore"]) > best[0]:
                    best = (float(data["baseScore"]), data.get("vectorString", ""))
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            data = entry.get(key)
            if isinstance(data, dict) and data.get("baseScore") is not None:
                if float(data["baseScore"]) > best[0]:
                    best = (float(data["baseScore"]), data.get("vectorString", ""))
    return best


def _cna_affected(affected) -> list[dict]:
    """CVE Record v5 containers.cna.affected -> the same shape as _nvd_affected()
    so the matching engine can correlate CPE vendor/product and version bounds."""
    out = []
    for entry in affected or []:
        if not isinstance(entry, dict):
            continue
        ranges = []
        for v in entry.get("versions", []) or []:
            if not isinstance(v, dict) or v.get("status") != "affected":
                continue
            bounds = {}
            if v.get("version"):
                bounds["versionStartIncluding"] = v["version"]
            if v.get("lessThan"):
                bounds["versionEndExcluding"] = v["lessThan"]
            if v.get("lessThanOrEqual"):
                bounds["versionEndIncluding"] = v["lessThanOrEqual"]
            if bounds:
                ranges.append(bounds)
        item = {
            "vendor": entry.get("vendor", ""),
            "product": entry.get("product", ""),
            "ranges": ranges,
        }
        if not ranges and entry.get("defaultStatus") == "affected":
            item["all_versions"] = True
        if ranges or item.get("all_versions"):
            out.append(item)
    return out


def _cveorg(session: Session, record) -> list[Vulnerability]:
    """Normalize a CVE.org (cvelistV5 / cveawg) record. CNA source of truth.

    cveawg serves CVE Record v5: cveMetadata + containers.cna (the legacy
    {"cve": {...}} wrapper is also accepted).
    """
    payload = record.payload
    cve_id = record.external_id.upper()
    vuln = get_or_create_vulnerability(session, cve_id)
    legacy = payload.get("cve") if isinstance(payload.get("cve"), dict) else {}
    meta = payload.get("cveMetadata") or legacy.get("cveMetadata") or {}
    cna = (payload.get("containers") or {}).get("cna") or legacy
    # Description / title
    descriptions = cna.get("descriptions") or []
    desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
    if desc:
        vuln.description = desc
    if not vuln.title:
        vuln.title = str(cna.get("title") or desc[:200])
    # CVSS from metrics
    score, vector = _cna_metrics_cvss(cna.get("metrics") or legacy.get("metrics"))
    if score:
        _merge_cvss(vuln, score, vector)
    # Dates
    published = _dt(meta.get("datePublished") or legacy.get("published"))
    if published and (vuln.published_at is None or published < vuln.published_at):
        vuln.published_at = published
    modified = _dt(meta.get("dateUpdated") or legacy.get("lastModified"))
    if modified and (vuln.updated_at is None or modified > vuln.updated_at):
        vuln.updated_at = modified
    # CNA references, affected products, assigner
    tags = dict(vuln.tags or {})
    refs = [r.get("url", "") for r in cna.get("references", []) or []]
    if refs:
        tags["cna_references"] = refs[:10]
    affected = _cna_affected(cna.get("affected"))
    if affected:
        tags["affected"] = affected
    if meta.get("assignerShortName"):
        tags["assigner"] = meta["assignerShortName"]
    if tags:
        vuln.tags = tags
    if is_http_exploitable(f"{vuln.title} {vuln.description}"):
        vuln.http_exploitable = True
    return [vuln]


# Ubuntu source packages mapping to the linux_kernel CPE (kernel CVEs match
# inventory assets declaring cpe:2.3:o:linux:linux_kernel).
UBUNTU_KERNEL_PACKAGES = {"linux", "linux-signed", "linux-meta"}

# Ubuntu tracker statuses meaning "affected, no fix published yet" (or fix
# deferred): treated as all_versions so the conservative matcher keeps the alert.
UBUNTU_AFFECTED_STATUSES = {"needed", "active", "needs-triage", "deferred"}
# Statuses meaning "not concerned": no affected entry is emitted.
UBUNTU_IGNORED_STATUSES = {"not-affected", "ignored"}


def _ubuntu_affected(payload: dict, release: str) -> list[dict]:
    """Convert the Ubuntu tracker packages/statuses of one release into the
    NVD-like tags["affected"] shape used by the matcher. A "released" status
    carries the fixed package version in its description -> versionEndExcluding."""
    out: list[dict] = []
    for pkg in payload.get("packages", []) or []:
        name = pkg.get("name", "")
        if not name:
            continue
        for status in pkg.get("statuses", []) or []:
            if status.get("release_codename") != release:
                continue
            state = status.get("status", "")
            if state in UBUNTU_IGNORED_STATUSES:
                continue
            entry: dict = {"vendor": "canonical", "product": name}
            if state == "released":
                fixed = (status.get("description") or "").strip()
                if fixed:
                    entry["ranges"] = [{"versionEndExcluding": fixed}]
                else:
                    entry["all_versions"] = True  # fixed, version unknown: keep alert
            elif state in UBUNTU_AFFECTED_STATUSES:
                entry["all_versions"] = True
            else:
                continue
            out.append(entry)
            if name in UBUNTU_KERNEL_PACKAGES:
                kernel_entry = {"vendor": "linux", "product": "linux_kernel"}
                kernel_entry.update(
                    {k: v for k, v in entry.items() if k not in ("vendor", "product")}
                )
                out.append(kernel_entry)
    return out


def _ubuntu(session: Session, record) -> list[Vulnerability]:
    """Normalize an Ubuntu record: tracker shape from cves.json, or the same
    shape synthesized from the OVAL feed (payload["_release"] carries the
    release the record was emitted for; falls back to CTI_UBUNTU_RELEASE)."""
    from ..config import get_settings

    payload = record.payload
    release = payload.get("_release") or get_settings().ubuntu_release
    release = str(release).lower()
    vuln = get_or_create_vulnerability(session, record.external_id.upper())
    description = payload.get("description") or ""
    if description:
        vuln.description = description
        vuln.title = vuln.title or description[:200]
    score = payload.get("cvss3") or 0.0
    vector = (
        ((payload.get("impact") or {}).get("baseMetricV3") or {}).get("cvssV3", {}) or {}
    ).get("vectorString", "")
    if score:
        _merge_cvss(vuln, float(score), vector)
    published = _dt(payload.get("published"))
    if published and (vuln.published_at is None or published < vuln.published_at):
        vuln.published_at = published
    modified = _dt(payload.get("updated_at"))
    if modified and (vuln.updated_at is None or modified > vuln.updated_at):
        vuln.updated_at = modified
    if is_http_exploitable(f"{vuln.title} {vuln.description}"):
        vuln.http_exploitable = True
    affected = _ubuntu_affected(payload, release)
    if affected or payload.get("priority"):
        tags = dict(vuln.tags or {})
        existing = tags.get("affected") or []
        seen = {(e.get("vendor"), e.get("product")) for e in existing}
        tags["affected"] = existing + [
            e for e in affected if (e.get("vendor"), e.get("product")) not in seen
        ]
        tags["ubuntu"] = {
            "release": release,
            "priority": payload.get("priority"),
            "status": payload.get("status"),
            "packages": [
                {
                    "name": p.get("name"),
                    "statuses": [
                        s for s in (p.get("statuses") or []) if s.get("release_codename") == release
                    ],
                }
                for p in payload.get("packages", []) or []
                if any(s.get("release_codename") == release for s in (p.get("statuses") or []))
            ],
        }
        vuln.tags = tags
    return [vuln]


def upsert_vulnerability(session: Session, record) -> list[Vulnerability]:
    """Normalize one raw record into the canonical model. Returns affected vulnerabilities."""
    handler = {
        "nvd": lambda: [_nvd(session, record)],
        "kev": lambda: [_kev(session, record)],
        "epss": lambda: [_epss(session, record)],
        "osv": lambda: _osv(session, record),
        "certfr": lambda: _certfr(session, record),
        "ghsa": lambda: _ghsa(session, record),
        "cveorg": lambda: _cveorg(session, record),
        "ubuntu": lambda: _ubuntu(session, record),
        # SBOM (issue #27) is an inventory source, not a vulnerability feed:
        # it yields assets, not vulnerabilities, so the handler is a no-op.
        "sbom": lambda: [],
    }.get(record.source)
    vulns = handler() if handler else []
    session.flush()
    for vuln in vulns:
        _record_source(session, record, vuln.id)
    return vulns
