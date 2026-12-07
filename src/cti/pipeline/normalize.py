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


def upsert_vulnerability(session: Session, record) -> list[Vulnerability]:
    """Normalize one raw record into the canonical model. Returns affected vulnerabilities."""
    handler = {
        "nvd": lambda: [_nvd(session, record)],
        "kev": lambda: [_kev(session, record)],
        "epss": lambda: [_epss(session, record)],
        "osv": lambda: _osv(session, record),
        "certfr": lambda: _certfr(session, record),
    }.get(record.source)
    vulns = handler() if handler else []
    session.flush()
    for vuln in vulns:
        _record_source(session, record, vuln.id)
    return vulns
