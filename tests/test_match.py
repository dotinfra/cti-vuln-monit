"""Unit tests for the matching engine (FR-4)."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from cti.config import Settings
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Match, Vulnerability
from cti.pipeline.match import (
    AssetSpec,
    match_vulnerability,
    persist_match,
    ranges_overlap,
    rematch_inventory,
    version_in_range,
)
from cti.scheduler import reload_inventory


def test_version_in_range_php_patch_window():
    assert version_in_range("8.3.12", ">=8.3,<8.3.36") is True
    assert version_in_range("8.3.36", ">=8.3,<8.3.36") is False
    assert version_in_range("8.4.0", ">=8.3,<8.3.36") is False


def test_version_in_range_invalid_inputs():
    assert version_in_range("garbage", ">=8.3") is False
    assert version_in_range("8.3.12", "not-a-range") is False


def test_keyword_match_web_only():
    vuln = Vulnerability(
        cve_id="CVE-2026-109618",
        title="PHP2Shell pre-auth RCE in PHP core",
        description="Remote code execution through a crafted HTTP request.",
    )
    specs = [
        AssetSpec(name="web-01", keywords=["php"]),
        AssetSpec(name="api-01", keywords=["go", "golang"]),
    ]
    results = match_vulnerability(vuln, specs)
    assert [r.spec.name for r in results] == ["web-01"]
    assert results[0].matched_identifiers == {"keywords": ["php"]}
    # Keyword-only hits are low-confidence candidates (FR-4, issue #5):
    # confirmation requires identifier + version agreement.
    assert results[0].confidence == "low"


def test_no_keyword_no_match():
    vuln = Vulnerability(cve_id="CVE-2026-000001", title="Go flaw", description="glibc issue")
    specs = [AssetSpec(name="web-01", keywords=["php"])]
    assert match_vulnerability(vuln, specs) == []


def vuln_php_affected(ranges, cve_id="CVE-2026-200001", all_versions=False):
    """Vulnerability whose NVD affected entry constrains PHP versions."""
    entry = {"vendor": "php", "product": "php", "ranges": ranges}
    if all_versions:
        entry["all_versions"] = True
    return Vulnerability(
        cve_id=cve_id,
        title="PHP flaw",
        description="A PHP issue.",
        tags={"affected": [entry]},
    )


def test_ranges_overlap_patch_boundaries():
    cve_below_8336 = {"versionStartIncluding": "8.3.0", "versionEndExcluding": "8.3.36"}
    cve_from_8336 = {"versionStartIncluding": "8.3.36"}
    # deployed window [8.3, 8.3.36) overlaps the CVE window [8.3.0, 8.3.36)
    assert ranges_overlap(">=8.3,<8.3.36", cve_below_8336) is True
    # ...but not a CVE that only affects >= 8.3.36 (the patch already deployed)
    assert ranges_overlap(">=8.3,<8.3.36", cve_from_8336) is False
    # exact pin: patched version included in the CVE window
    assert ranges_overlap("==8.5.13", {"versionEndIncluding": "8.5.13"}) is True
    assert ranges_overlap("==8.5.13", {"versionStartExcluding": "8.5.13"}) is False
    # unparseable input is conservative: keep the alert
    assert ranges_overlap("garbage", cve_below_8336) is True
    assert ranges_overlap(">=8.3", {"versionStartExcluding": "not-a-version"}) is True


def test_keyword_match_suppressed_when_patch_already_deployed():
    # Asset runs exactly PHP 8.5.13; CVE only affects PHP < 8.5.13.
    vuln = vuln_php_affected([{"versionEndExcluding": "8.5.13"}])
    specs = [AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": "==8.5.13"})]
    assert match_vulnerability(vuln, specs) == []


def test_keyword_match_kept_when_version_window_overlaps():
    # Asset runs PHP 8.5.x (< 8.6); CVE affects [8.5.0, 8.5.14): 8.5.13 is vulnerable.
    vuln = vuln_php_affected([{"versionStartIncluding": "8.5.0", "versionEndExcluding": "8.5.14"}])
    specs = [AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": ">=8.5,<8.6"})]
    results = match_vulnerability(vuln, specs)
    assert [r.spec.name for r in results] == ["web-01"]
    assert results[0].confidence == "low"


def test_keyword_match_kept_when_cve_affects_all_versions():
    vuln = vuln_php_affected([], all_versions=True)
    specs = [AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": "==8.5.13"})]
    assert len(match_vulnerability(vuln, specs)) == 1


def test_keyword_match_kept_when_no_version_info():
    # No affected tags at all: version filtering cannot apply, keep the alert.
    vuln = Vulnerability(cve_id="CVE-2026-000002", title="PHP flaw", description="A PHP issue.")
    specs = [AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": "==8.5.13"})]
    assert len(match_vulnerability(vuln, specs)) == 1


def test_version_filter_only_applies_to_declared_products():
    # CVE affects Go only; the PHP asset's version_ranges must not suppress it
    # unless the keyword hit is on the same product... here keywords don't hit.
    go_range = {"versionEndExcluding": "1.23.10"}
    vuln = Vulnerability(
        cve_id="CVE-2026-000003",
        title="golang flaw",
        description="A Go issue.",
        tags={"affected": [{"vendor": "golang", "product": "go", "ranges": [go_range]}]},
    )
    specs = [AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": "==8.5.13"})]
    assert match_vulnerability(vuln, specs) == []


# --- Hot reload: re-correlation of existing matches on inventory change ---


@pytest.fixture()
def db_session(tmp_path):
    engine = get_engine(str(tmp_path / "match.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        yield session


def _php_vuln(db_session, ranges, cve_id="CVE-2026-300001"):
    entry = {"vendor": "php", "product": "php", "ranges": ranges}
    vuln = Vulnerability(
        cve_id=cve_id,
        title="PHP remote code execution",
        description="Crafted request on php.",
        tags={"affected": [entry]},
    )
    db_session.add(vuln)
    db_session.flush()
    return vuln


def test_rematch_supersedes_alert_of_stale_match(db_session):
    # CVE fixed in 8.5.13; the asset used to run an affected window.
    vuln = _php_vuln(db_session, [{"versionEndExcluding": "8.5.13"}])
    old = AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": ">=8.5,<8.5.13"})
    match = persist_match(db_session, vuln, match_vulnerability(vuln, [old])[0])
    alert = Alert(match_id=match.id, priority="P1", reasons=["confirmed match"])
    db_session.add(alert)
    db_session.commit()
    # Inventory now pins the patched version: the CVE no longer overlaps.
    new = AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": "==8.5.13"})
    counts = rematch_inventory(db_session, [new])
    db_session.commit()
    assert counts["matches"] == 0
    assert counts["superseded_alerts"] == 1
    db_session.refresh(alert)
    assert alert.superseded_by == alert.id  # self-supersede: out of the active set
    # The match row is kept for history because the alert still references it.
    assert db_session.get(Match, match.id) is not None


def test_rematch_removes_alert_free_stale_match(db_session):
    vuln = _php_vuln(db_session, [{"versionEndExcluding": "8.5.13"}])
    old = AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": ">=8.5,<8.5.13"})
    match = persist_match(db_session, vuln, match_vulnerability(vuln, [old])[0])
    db_session.commit()
    new = AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": "==8.5.13"})
    counts = rematch_inventory(db_session, [new])
    db_session.commit()
    assert counts["removed_matches"] == 1
    assert db_session.get(Match, match.id) is None


def test_rematch_adds_match_when_new_pin_is_vulnerable(db_session):
    # CVE affects [8.5.0, 8.5.14); old pin was the patched 8.5.14 -> no match.
    vuln = _php_vuln(
        db_session, [{"versionStartIncluding": "8.5.0", "versionEndExcluding": "8.5.14"}]
    )
    old = AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": "==8.5.14"})
    assert match_vulnerability(vuln, [old]) == []
    # After a downgrade/pin change to 8.5.13 the asset is affected again.
    new = AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": "==8.5.13"})
    counts = rematch_inventory(db_session, [new])
    db_session.commit()
    assert counts["matches"] == 1
    remaining = db_session.scalars(select(Match).where(Match.vulnerability_id == vuln.id)).all()
    assert len(remaining) == 1


def test_reload_inventory_recorrelates_end_to_end(db_session, tmp_path, monkeypatch):
    inv = tmp_path / "inventory.yaml"
    inv.write_text(
        "assets:\n"
        "  - name: web-01\n"
        "    identifiers:\n"
        "      keywords: [php]\n"
        "    version_ranges:\n"
        "      php: '==8.5.13'\n"
    )
    settings = Settings(
        sqlite_path=str(tmp_path / "reload.db"), inventory_path=str(inv), api_token="t"
    )
    vuln = _php_vuln(db_session, [{"versionEndExcluding": "8.5.13"}])
    old = AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": ">=8.5,<8.5.13"})
    match = persist_match(db_session, vuln, match_vulnerability(vuln, [old])[0])
    db_session.add(Alert(match_id=match.id, priority="P2", reasons=["confirmed match"]))
    db_session.commit()
    monkeypatch.setattr("cti.scheduler.dispatcher.dispatch_alert", lambda *a, **k: None)
    out = reload_inventory(db_session, settings)
    db_session.commit()
    assert out["assets"] == 1
    assert out["vulnerabilities"] == 1
    assert out["superseded_alerts"] == 1
    assert out["matches"] == 0
    assert out["notified"] == 0  # nothing left to notify: no re-notification storm


def test_reload_inventory_scopes_out_old_unmatched_vulns(db_session, tmp_path, monkeypatch):
    inv = tmp_path / "inventory.yaml"
    inv.write_text(
        "assets:\n"
        "  - name: web-01\n"
        "    identifiers:\n"
        "      keywords: [php]\n"
        "    version_ranges:\n"
        "      php: '==8.5.13'\n"
    )
    settings = Settings(
        sqlite_path=str(tmp_path / "reload-scope.db"),
        inventory_path=str(inv),
        api_token="t",
        rematch_window_days=30,
    )
    # Old, unmatched, non-KEV vulnerability: outside the reload scope.
    old_vuln = _php_vuln(db_session, [{"versionEndExcluding": "8.5.13"}], cve_id="CVE-2020-000001")
    old_vuln.updated_at = datetime(2020, 1, 1)
    # Recent vulnerability with an existing match: inside the scope.
    recent = _php_vuln(db_session, [{"versionEndExcluding": "8.5.13"}], cve_id="CVE-2026-300002")
    recent.updated_at = datetime.now(UTC).replace(tzinfo=None)
    old_spec = AssetSpec(name="web-01", keywords=["php"], version_ranges={"php": ">=8.5,<8.5.13"})
    match = persist_match(db_session, recent, match_vulnerability(recent, [old_spec])[0])
    db_session.add(Alert(match_id=match.id, priority="P2", reasons=["confirmed match"]))
    db_session.commit()
    monkeypatch.setattr("cti.scheduler.dispatcher.dispatch_alert", lambda *a, **k: None)
    out = reload_inventory(db_session, settings)
    db_session.commit()
    assert out["vulnerabilities"] == 1  # only the scoped vulnerability
    assert out["superseded_alerts"] == 1
    # The old unmatched vulnerability was not re-evaluated at all.
    assert db_session.scalars(
        select(Match).where(Match.vulnerability_id == old_vuln.id)
    ).all() == []


def test_reload_inventory_full_scope_when_window_zero(db_session, tmp_path, monkeypatch):
    inv = tmp_path / "inventory.yaml"
    inv.write_text(
        "assets:\n"
        "  - name: web-01\n"
        "    identifiers:\n"
        "      keywords: [php]\n"
        "    version_ranges:\n"
        "      php: '==8.5.13'\n"
    )
    settings = Settings(
        sqlite_path=str(tmp_path / "reload-full.db"),
        inventory_path=str(inv),
        api_token="t",
        rematch_window_days=0,  # cti rematch: full re-correlation
    )
    old_vuln = _php_vuln(db_session, [{"versionEndExcluding": "8.5.13"}], cve_id="CVE-2020-000001")
    old_vuln.updated_at = datetime(2020, 1, 1)
    db_session.commit()
    monkeypatch.setattr("cti.scheduler.dispatcher.dispatch_alert", lambda *a, **k: None)
    out = reload_inventory(db_session, settings)
    db_session.commit()
    # Full scope: even the old unmatched CVE is re-evaluated (and stays unmatched
    # because the pinned 8.5.13 is the fixed version).
    assert out["vulnerabilities"] == 1
    assert out["matches"] == 0
