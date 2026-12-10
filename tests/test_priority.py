"""Unit tests for the deterministic priority engine (PHP2Shell acceptance scenario).

Acceptance (PRD): a KEV + CERT-FR, HTTP-exploitable, CVSS 9.2 flaw matching an
internet-facing PHP 8.3 asset must be P0; the AI analyzer never sets P0.
"""

import pytest
from sqlalchemy import select

from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Asset, Match, Vulnerability
from cti.pipeline.priority import apply_decision, compute_priority

PHP2SHELL = {
    "kev": True,
    "certfr_alert": True,
    "http_exploitable": True,
    "cvss_score": 9.2,
    "epss_score": 0.5,
    "exposure": "internet-facing",
    "match_confirmed": True,
}


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "test.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        db_session.add(Vulnerability(cve_id="CVE-2026-109618"))
        db_session.add(Asset(name="web-01", exposure="internet-facing"))
        db_session.flush()
        yield db_session


def test_php2shell_is_p0():
    decision = compute_priority(**PHP2SHELL)
    assert decision.level == "P0"
    assert "KEV/CERT-FR alert" in decision.reasons
    assert "internet-facing exposure" in decision.reasons
    assert "confirmed match" in decision.reasons


def test_no_match_is_p3():
    decision = compute_priority(
        kev=True,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=9.2,
        epss_score=0.9,
        exposure="internet-facing",
        match_confirmed=False,
    )
    assert decision.level == "P3"


def test_internal_asset_caps_at_p1():
    decision = compute_priority(**{**PHP2SHELL, "exposure": "internal"})
    assert decision.level == "P1"


def test_high_cvss_high_epss_is_p1():
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=8.5,
        epss_score=0.3,
        exposure="internal",
        match_confirmed=True,
    )
    assert decision.level == "P1"


def test_http_exploitable_high_cvss_is_p1():
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=True,
        cvss_score=9.5,
        epss_score=0.0,
        exposure="internal",
        match_confirmed=True,
    )
    assert decision.level == "P1"
    assert "HTTP-exploitable" in decision.reasons


def test_ai_confirms_exploitability_branch():
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=8.5,
        epss_score=0.0,
        exposure="internal",
        match_confirmed=True,
        ai_analysis={"http_exploitable": True, "confidence": 0.9},
    )
    assert decision.level == "P1"
    assert "AI confirms exploitability" in decision.reasons


def test_ai_low_confidence_ignored():
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=8.5,
        epss_score=0.0,
        exposure="internal",
        match_confirmed=True,
        ai_analysis={"http_exploitable": True, "confidence": 0.5},
    )
    assert decision.level == "P2"


def test_ai_never_sets_p0():
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=9.9,
        epss_score=0.0,
        exposure="internet-facing",
        match_confirmed=True,
        ai_analysis={"http_exploitable": True, "confidence": 1.0},
    )
    assert decision.level == "P1"


def test_apply_decision_dedup_and_escalation(session):
    match = Match(
        vulnerability_id=session.scalar(select(Vulnerability.id)),
        asset_id=session.scalar(select(Asset.id)),
    )
    session.add(match)
    session.flush()

    alert_p1, notify_p1 = apply_decision(
        session, match, compute_priority(**{**PHP2SHELL, "exposure": "internal"})
    )
    assert alert_p1.priority == "P1"
    assert notify_p1 is True

    alert_p0, notify_p0 = apply_decision(session, match, compute_priority(**PHP2SHELL))
    assert alert_p0.priority == "P0"
    assert notify_p0 is True

    alert_again, notify_again = apply_decision(session, match, compute_priority(**PHP2SHELL))
    assert alert_again.id == alert_p0.id
    assert notify_again is False


def test_deescalation_updates_reasons_without_new_notification(session):
    match = Match(
        vulnerability_id=session.scalar(select(Vulnerability.id)),
        asset_id=session.scalar(select(Asset.id)),
    )
    session.add(match)
    session.flush()

    alert, notify = apply_decision(session, match, compute_priority(**PHP2SHELL))
    assert notify is True

    softer = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=5.0,
        epss_score=0.0,
        exposure="internet-facing",
        match_confirmed=True,
    )
    alert_same, notify_same = apply_decision(session, match, softer)
    assert alert_same.id == alert.id
    assert notify_same is False


# ------------------------------------------- AI false-positive filter (P2->P3)


def test_ai_not_relevant_downgrades_confirmed_p2_to_p3():
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=7.0,
        epss_score=0.0,
        exposure="internal",
        match_confirmed=True,
        ai_analysis={"relevant": False, "http_exploitable": False, "confidence": 0.9},
    )
    assert decision.level == "P3"
    assert decision.reasons[0] == "AI: not relevant for this asset"


def test_ai_not_relevant_low_confidence_stays_p2():
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=7.0,
        epss_score=0.0,
        exposure="internal",
        match_confirmed=True,
        ai_analysis={"relevant": False, "http_exploitable": False, "confidence": 0.5},
    )
    assert decision.level == "P2"


def test_ai_not_relevant_never_downgrades_kev_signal():
    decision = compute_priority(
        **PHP2SHELL,
        ai_analysis={"relevant": False, "http_exploitable": False, "confidence": 0.99},
    )
    assert decision.level == "P0"  # KEV + internet-facing + confirmed: P0 branch first


def test_apply_decision_ai_downgrade_supersedes_without_notify(session):
    from cti.pipeline.priority import PriorityDecision

    match = Match(
        vulnerability_id=session.scalar(select(Vulnerability.id)),
        asset_id=session.scalar(select(Asset.id)),
    )
    session.add(match)
    session.flush()
    alert, notify = apply_decision(
        session,
        match,
        compute_priority(
            kev=False,
            certfr_alert=False,
            http_exploitable=False,
            cvss_score=7.0,
            epss_score=0.0,
            exposure="internal",
            match_confirmed=True,
        ),
    )
    assert alert.priority == "P2"
    assert notify is True
    session.flush()

    downgraded, notify2 = apply_decision(
        session, match, PriorityDecision("P3", ["AI: not relevant for this asset"]), kind="alert"
    )
    assert notify2 is False
    assert downgraded.id == alert.id
    assert downgraded.superseded_by == downgraded.id  # self-supersede: out of the active set
    active = session.scalar(
        select(Alert).where(Alert.match_id == match.id, Alert.superseded_by.is_(None))
    )
    assert active is None
    # a later re-ingestion with the same (cached) AI verdict stays downgraded:
    # P3 again -> no new alert, no notification
    alert3, notify3 = apply_decision(
        session, match, PriorityDecision("P3", ["AI: not relevant for this asset"]), kind="alert"
    )
    assert notify3 is False
    active = session.scalar(
        select(Alert).where(Alert.match_id == match.id, Alert.superseded_by.is_(None))
    )
    assert active is None
