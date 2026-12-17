"""Matching engine (FR-4): correlate vulnerabilities with the inventory.

Identifier (CPE) and version-range matching against the NVD configurations
(issue #5, FR-4): a match is confirmed only when the inventory identifier and the
version range agree; keyword-only hits stay low-confidence candidates.

Version precision is patch-level (SemVer-compatible PEP 440): an asset's
``version_ranges`` window is intersected with the CVE's affected CPE bounds —
a CVE whose affected range provably does not overlap the deployed window
(e.g. already fixed by the running patch release) is filtered out instead of
alerting. Filtering is conservative: unparseable or missing version info never
suppresses an alert.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import Alert, Asset, Match, Vulnerability, utcnow


@dataclass
class AssetSpec:
    name: str
    kind: str = "runtime"
    keywords: list[str] = field(default_factory=list)
    version_ranges: dict[str, str] = field(default_factory=dict)
    exposure: str = "internal"
    criticality: str = "medium"
    owner: str = ""
    identifiers: dict = field(default_factory=dict)
    # Operating system of the asset, e.g. {"family": "ubuntu", "release": "noble"}.
    # Drives the Ubuntu OVAL releases to fetch (see connectors/ubuntu.py).
    os: dict = field(default_factory=dict)


@dataclass
class MatchResult:
    spec: AssetSpec
    confidence: str = "medium"
    matched_identifiers: dict = field(default_factory=dict)


def load_inventory(path: str | Path = "inventory.yaml") -> list[AssetSpec]:
    data = yaml.safe_load(Path(path).read_text()) or {}
    specs = []
    for entry in data.get("assets", []):
        identifiers = entry.get("identifiers", {}) or {}
        specs.append(
            AssetSpec(
                name=entry["name"],
                kind=entry.get("kind", "runtime"),
                keywords=identifiers.get("keywords", []) or [],
                version_ranges=entry.get("version_ranges", {}) or {},
                exposure=entry.get("exposure", "internal"),
                criticality=entry.get("criticality", "medium"),
                owner=entry.get("owner", ""),
                identifiers=identifiers,
                os=entry.get("os", {}) or {},
            )
        )
    return specs


def inventory_ubuntu_releases(specs: list[AssetSpec]) -> set[str]:
    """Ubuntu release codenames declared by the inventory assets
    (os: {family: ubuntu, release: <codename>}). Empty when no asset
    declares an Ubuntu OS: the caller falls back to CTI_UBUNTU_RELEASE."""
    return {
        str(spec.os["release"]).lower()
        for spec in specs
        if isinstance(spec.os, dict)
        and spec.os.get("family") == "ubuntu"
        and spec.os.get("release")
    }


def version_in_range(version: str, range_str: str) -> bool:
    try:
        return SpecifierSet(range_str).contains(Version(version), prereleases=True)
    except InvalidVersion, ValueError:
        return False


def _bump_prefix(release: tuple[int, ...]) -> Version:
    """Next version after a release prefix: (8, 3) -> 8.4, (8,) -> 9."""
    bumped = list(release)
    bumped[-1] += 1
    return Version(".".join(str(part) for part in bumped))


def _specifier_interval(range_str: str):
    """Best-effort conversion of a PEP 440 specifier set to one interval.

    Returns (lower, lower_inclusive, upper, upper_inclusive) with Version or
    None bounds, or None when the range cannot be represented as an interval.
    A specifier set is a conjunction, so it always reduces to a single
    interval; point exclusions (!=) are ignored (conservative over-approx).
    """
    lower = upper = None
    lower_inc = upper_inc = True
    for clause in SpecifierSet(range_str):
        op, raw = clause.operator, clause.version
        try:
            if op == "!=":
                continue
            if op in ("==", "===") and raw.endswith(".*"):
                base = Version(raw[:-2])
                lo, lo_inc, hi, hi_inc = base, True, _bump_prefix(base.release), False
            elif op in ("==", "==="):
                version = Version(raw)
                lo, lo_inc, hi, hi_inc = version, True, version, True
            elif op == "~=":
                version = Version(raw)
                lo, lo_inc = version, True
                hi, hi_inc = _bump_prefix(version.release[:-1]), False
            elif op == ">=":
                lo, lo_inc, hi, hi_inc = Version(raw), True, None, True
            elif op == ">":
                lo, lo_inc, hi, hi_inc = Version(raw), False, None, True
            elif op == "<=":
                lo, lo_inc, hi, hi_inc = None, True, Version(raw), True
            elif op == "<":
                lo, lo_inc, hi, hi_inc = None, True, Version(raw), False
            else:
                return None
        except InvalidVersion:
            return None
        if lo is not None:
            if lower is None or lo > lower:
                lower, lower_inc = lo, lo_inc
            elif lo == lower:
                lower_inc = lower_inc and lo_inc
        if hi is not None:
            if upper is None or hi < upper:
                upper, upper_inc = hi, hi_inc
            elif hi == upper:
                upper_inc = upper_inc and hi_inc
    return lower, lower_inc, upper, upper_inc


def _interval_empty(interval) -> bool:
    lower, lower_inc, upper, upper_inc = interval
    if lower is None or upper is None:
        return False
    return lower > upper or (lower == upper and not (lower_inc and upper_inc))


def _bounds_interval(bounds: dict):
    """NVD CPE version bounds -> (start, start_inclusive, end, end_inclusive)."""
    start = end = None
    start_inc = end_inc = True
    if value := bounds.get("versionStartIncluding"):
        start, start_inc = Version(value), True
    elif value := bounds.get("versionStartExcluding"):
        start, start_inc = Version(value), False
    if value := bounds.get("versionEndIncluding"):
        end, end_inc = Version(value), True
    elif value := bounds.get("versionEndExcluding"):
        end, end_inc = Version(value), False
    return start, start_inc, end, end_inc


def _intervals_overlap(a, b) -> bool:
    a_lo, a_lo_inc, a_hi, a_hi_inc = a
    b_lo, b_lo_inc, b_hi, b_hi_inc = b
    if a_hi is not None and b_lo is not None:
        if a_hi < b_lo or (a_hi == b_lo and not (a_hi_inc and b_lo_inc)):
            return False
    if b_hi is not None and a_lo is not None:
        if b_hi < a_lo or (b_hi == a_lo and not (b_hi_inc and a_lo_inc)):
            return False
    return True


def ranges_overlap(range_str: str, bounds: dict) -> bool:
    """True when the inventory version range intersects the CVE's CPE bounds.

    Conservative by design: if either side cannot be parsed, returns True
    (keep the alert) rather than silently dropping it.
    """
    try:
        spec_interval = _specifier_interval(range_str)
        cpe_interval = _bounds_interval(bounds)
    except InvalidVersion, ValueError:
        return True
    if spec_interval is None:
        return True
    if _interval_empty(spec_interval):
        return False
    return _intervals_overlap(spec_interval, cpe_interval)


def _version_excludes(spec: AssetSpec, vuln: Vulnerability) -> bool:
    """True when every CVE affected range for a product declared in the asset's
    version_ranges provably lies outside the asset's deployed window — the alert
    is then suppressed. Missing or unparseable version info never suppresses."""
    if not spec.version_ranges:
        return False
    affected = (vuln.tags or {}).get("affected", []) or []
    checked = 0
    for entry in affected:
        asset_range = _spec_bounds(spec, entry.get("product", ""))
        if not asset_range:
            continue
        ranges = entry.get("ranges", []) or []
        if entry.get("all_versions") or not ranges:
            return False  # product affected without version limit: cannot exclude
        checked += 1
        if any(ranges_overlap(asset_range, bounds) for bounds in ranges):
            return False
    return checked > 0


def _spec_bounds(spec: AssetSpec, product: str) -> str:
    """SpecifierSet range from the inventory for an affected product."""
    for key, value in spec.version_ranges.items():
        if key.lower() == product.lower():
            return value
    return spec.version_ranges.get(product, "")


def _cpe_version_in_bounds(version: str, bounds: dict) -> bool:
    """Check an NVD CPE version constraint against one CPE version bound."""
    op_start_inc = bounds.get("versionStartIncluding")
    op_start_exc = bounds.get("versionStartExcluding")
    op_end_inc = bounds.get("versionEndIncluding")
    op_end_exc = bounds.get("versionEndExcluding")
    v = Version(version)
    if op_start_inc and not v >= Version(op_start_inc):
        return False
    if op_start_exc and not v > Version(op_start_exc):
        return False
    if op_end_inc and not v <= Version(op_end_inc):
        return False
    if op_end_exc and not v < Version(op_end_exc):
        return False
    return True


def _inventory_versions_in_bounds(spec: AssetSpec, bounds: dict) -> bool:
    """True when any inventory version of the product falls inside the CPE bounds."""
    versions = spec.identifiers.get("versions", {}) or {}
    for _product, version_list in versions.items():
        if not isinstance(version_list, list):
            version_list = [version_list]
        for version in version_list:
            try:
                if _cpe_version_in_bounds(str(version), bounds):
                    return True
            except InvalidVersion:
                continue
    return False


def _identifier_match(vuln: Vulnerability, spec: AssetSpec) -> dict | None:
    """FR-4 identifier matching: CPE match against the affected products
    extracted from the NVD configurations (vuln.tags). Returns matched
    identifiers or None."""
    cpes = spec.identifiers.get("cpe", []) or []
    if not cpes:
        return None
    affected = (vuln.tags or {}).get("affected", []) or []
    for cpe in cpes:
        parts = cpe.split(":")
        if len(parts) < 5:
            continue
        vendor, product = parts[3].lower(), parts[4].lower()
        for entry in affected:
            if entry.get("vendor", "").lower() != vendor:
                continue
            if entry.get("product", "").lower() != product:
                continue
            ranges = entry.get("ranges", [])
            if entry.get("all_versions") or not ranges:
                return {"cpe": [cpe], "product": product, "version_ok": True}
            if any(_inventory_versions_in_bounds(spec, bounds) for bounds in ranges):
                return {"cpe": [cpe], "product": product, "version_ok": True}
            # No exact deployed versions declared: fall back to the asset's
            # version_ranges window (patch-precision overlap with the CVE bounds).
            if not (spec.identifiers.get("versions") or {}):
                asset_range = _spec_bounds(spec, product)
                if asset_range and any(ranges_overlap(asset_range, b) for b in ranges):
                    return {
                        "cpe": [cpe],
                        "product": product,
                        "version_ok": True,
                        "version_range": asset_range,
                    }
    return None


def match_vulnerability(vuln: Vulnerability, specs: list[AssetSpec]) -> list[MatchResult]:
    haystack = f"{vuln.title} {vuln.description}".lower()
    results = []
    for spec in specs:
        identifier_hit = _identifier_match(vuln, spec)
        if identifier_hit:
            results.append(
                MatchResult(
                    spec=spec,
                    confidence="confirmed",
                    matched_identifiers=identifier_hit,
                )
            )
            continue
        hits = [kw for kw in spec.keywords if kw.lower() in haystack]
        if hits:
            if _version_excludes(spec, vuln):
                continue  # CVE affected range outside the deployed window: no alert
            results.append(
                MatchResult(
                    spec=spec,
                    confidence="low",
                    matched_identifiers={"keywords": hits},
                )
            )
    return results


def persist_assets(session: Session, specs: list[AssetSpec]) -> int:
    """Upsert every inventory asset into the DB, even without any match (issue #29:
    get_asset_exposure must see all declared assets, not only matched ones)."""
    for spec in specs:
        asset = session.scalar(select(Asset).where(Asset.name == spec.name))
        if asset is None:
            asset = Asset(name=spec.name)
            session.add(asset)
        asset.kind = spec.kind
        asset.identifiers = spec.identifiers
        asset.version_ranges = spec.version_ranges
        asset.exposure = spec.exposure
        asset.criticality = spec.criticality
        asset.owner = spec.owner
        asset.active = True
    session.flush()
    return len(specs)


def persist_match(session: Session, vuln: Vulnerability, result: MatchResult) -> Match:
    asset = session.scalar(select(Asset).where(Asset.name == result.spec.name))
    if asset is None:
        asset = Asset(
            name=result.spec.name,
            kind=result.spec.kind,
            identifiers={"keywords": result.spec.keywords},
            version_ranges=result.spec.version_ranges,
            exposure=result.spec.exposure,
            criticality=result.spec.criticality,
            owner=result.spec.owner,
        )
        session.add(asset)
        session.flush()
    existing = session.scalar(
        select(Match).where(Match.vulnerability_id == vuln.id, Match.asset_id == asset.id)
    )
    if existing:
        # confidence can move both ways on re-match (e.g. a keyword-only match
        # becomes confirmed when the product is added to the inventory, #36)
        existing.confidence = result.confidence
        existing.matched_identifiers = result.matched_identifiers
        existing.updated_at = utcnow()
        return existing
    match = Match(
        vulnerability_id=vuln.id,
        asset_id=asset.id,
        confidence=result.confidence,
        matched_identifiers=result.matched_identifiers,
    )
    session.add(match)
    session.flush()
    return match


def rematch_inventory(session: Session, specs: list[AssetSpec], vulns=None) -> dict:
    """Re-correlate known vulnerabilities against a freshly loaded inventory.

    Hot-reload path (FR-4): current matches are upserted; a match that no
    longer applies has its active alert superseded (self-reference: the alert
    and its notification history are kept but leave the active set, FK-safe)
    and the match row is deleted when no alert references it. Returns counts.
    `vulns` scopes the re-correlation (None = every known vulnerability).
    """
    counts = {"vulnerabilities": 0, "matches": 0, "superseded_alerts": 0, "removed_matches": 0}
    if vulns is None:
        vulns = session.scalars(select(Vulnerability)).all()
    for vuln in vulns:
        counts["vulnerabilities"] += 1
        keep: set[int] = set()
        for result in match_vulnerability(vuln, specs):
            match = persist_match(session, vuln, result)
            keep.add(match.asset_id)
            counts["matches"] += 1
        stale = session.scalars(select(Match).where(Match.vulnerability_id == vuln.id)).all()
        for match in stale:
            if match.asset_id in keep:
                continue
            alert = session.scalar(
                select(Alert).where(Alert.match_id == match.id, Alert.superseded_by.is_(None))
            )
            if alert is not None:
                alert.superseded_by = alert.id  # self-supersede: out of the active set
                counts["superseded_alerts"] += 1
            has_any_alert = session.scalar(
                select(Alert.id).where(Alert.match_id == match.id).limit(1)
            )
            if has_any_alert is None:
                session.delete(match)
                counts["removed_matches"] += 1
            session.flush()
    return counts
