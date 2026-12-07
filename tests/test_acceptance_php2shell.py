"""MVP acceptance test (PRD, issue #6): PHP2Shell end-to-end replay.

Replays the PHP2Shell timeline (CVE-2026-109618, KEV + CERT-FR alert,
CVSS 9.2, patched 2026-10-21) through the full pipeline — ingest, match,
priority, dispatch — with mocked connectors and channels.

Assertions:
- P0 alert for web-01 (internet-facing PHP 8.3.12) with SMS + email recorded
- No alert for api-01 (internal Go)
- The scenario passes with the Mistral analyzer unavailable (degraded mode)
- A second replay produces no duplicate notifications (dedup, FR-6)
"""


import pytest
from sqlalchemy import select

from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Asset, Match, Notification, Vulnerability
from cti.notify import dispatcher
from cti.pipeline.match import AssetSpec
from cti.pipeline.normalize import upsert_vulnerability
from cti.scheduler import _decide, process_new_vulnerabilities

CVE_ID = "CVE-2026-109618"


# ---------------------------------------------------------------- fixtures


def nvd_record():
    """NVD record of the PHP2Shell flaw, as fetched on 2026-10-21."""
    payload = {
        "id": CVE_ID,
        "descriptions": [
            {
                "lang": "en",
                "value": (
                    "PHP2Shell: pre-auth remote code execution in the PHP core, "
                    "exploitable through a crafted HTTP request without authentication."
                ),
            }
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "baseScore": 9.2,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                }
            ]
        },
        "published": "2026-10-21T08:00:00.000Z",
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "8.3.0",
                                "versionEndExcluding": "8.3.36",
                            }
                        ],
                    }
                ],
            }
        ],
    }
    return RawRecord(source="nvd", external_id=CVE_ID, payload=payload)


def kev_record():
    return RawRecord(
        source="kev",
        external_id=CVE_ID,
        payload={
            "cveID": CVE_ID,
            "vendorProject": "PHP",
            "product": "PHP",
            "vulnerabilityName": "PHP2Shell pre-auth RCE",
            "dateAdded": "2026-10-21T00:00:00.000Z",
            "shortDescription": "Pre-auth remote code execution in the PHP core.",
        },
    )


def certfr_record():
    return RawRecord(
        source="certfr",
        external_id="alerte:CERTFR-2026-ALE-014",
        payload={
            "kind": "alerte",
            "external_id": "CERTFR-2026-ALE-014",
            "title": "Alerte CERTFR-2026-ALE-014 : PHP2Shell (CVE-2026-109618)",
            "summary": "Vulnerabilite critique PHP2Shell CVE-2026-109618 pre-auth RCE.",
            "link": "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-014/",
            "published": "2026-10-21",
        },
    )


def demo_specs():
    """Demo inventory (PRD MVP acceptance): web-01 PHP 8.3 internet-facing,
    api-01 Go 1.23 internal."""
    return [
        AssetSpec(
            name="web-01",
            kind="runtime",
            keywords=["php"],
            identifiers={
                "keywords": ["php"],
                "cpe": ["cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"],
                "versions": {"php": ["8.3.12"]},
            },
            version_ranges={"php": ">=8.3,<8.3.36"},
            exposure="internet-facing",
            criticality="high",
            owner="dotinfra",
        ),
        AssetSpec(
            name="api-01",
            kind="runtime",
            keywords=["go", "golang"],
            identifiers={
                "keywords": ["go", "golang"],
                "cpe": ["cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"],
                "versions": {"go": ["1.23.5"]},
            },
            version_ranges={"go": ">=1.23,<1.23.10"},
            exposure="internal",
            criticality="medium",
            owner="dotinfra",
        ),
    ]


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "acceptance.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


@pytest.fixture()
def settings(tmp_path):
    return Settings(
        sqlite_path=str(tmp_path / "acceptance.db"),
        sms_provider="free",
        sms_user="12345678",
        sms_password="api-key",
        smtp_host="smtp.tem.scaleway.com",
        smtp_user="project-id",
        smtp_password="secret-key",
        email_from="cti@example.com",
        email_to=["oncall@example.com"],
    )


@pytest.fixture()
def channels(monkeypatch):
    """Mock SMS and email channels; record every send."""
    sent = {"sms": [], "email": []}

    def fake_sms(settings, body):
        sent["sms"].append(body)
        return "sms-1"

    def fake_email(settings, subject, body):
        sent["email"].append(subject)
        return "email-1"

    monkeypatch.setattr(dispatcher.sms_channel, "send_sms", fake_sms)
    monkeypatch.setattr(dispatcher.email_channel, "send_email", fake_email)
    return sent


def replay(session, settings, specs, analyzer=None):
    """Ingest the 2026-10-21 records then run match -> priority -> dispatch."""
    for record in (nvd_record(), kev_record(), certfr_record()):
        upsert_vulnerability(session, record)
    session.commit()
    vulns = list(session.scalars(select(Vulnerability)))
    return process_new_vulnerabilities(session, settings, vulns, specs, analyzer)


# ------------------------------------------------------------------- tests


def test_php2shell_p0_sms_and_email(session, settings, channels):
    counts = replay(session, settings, demo_specs())
    assert counts["vulnerabilities"] == 1

    vuln = session.scalar(select(Vulnerability))
    assert vuln.kev is True
    assert vuln.certfr_alert is True
    assert vuln.cvss_score == 9.2
    assert vuln.http_exploitable is True

    web = session.scalar(select(Asset).where(Asset.name == "web-01"))
    match = session.scalar(select(Match).where(Match.asset_id == web.id))
    assert match.confidence == "confirmed"

    alerts = {
        (a.priority, session.get(Match, a.match_id).asset_id): a
        for a in session.scalars(select(Alert))
    }
    assert ("P0", web.id) in alerts

    api = session.scalar(select(Asset).where(Asset.name == "api-01"))
    assert api is None or all(mid != api.id for (_, mid) in alerts)

    notifications = list(
        session.scalars(
            select(Notification).where(Notification.status == "sent")
        )
    )
    channels_sent = {(n.channel) for n in notifications}
    assert channels_sent == {"sms", "email"}
    assert len(channels["sms"]) == 1
    assert len(channels["email"]) == 1
    assert CVE_ID in channels["sms"][0]


def test_php2shell_degraded_mode_without_analyzer(session, settings, channels):
    """No Mistral API key: the pipeline must degrade to keyword-only and still
    produce the P0 SMS + email (PRD MVP acceptance)."""
    settings = Settings(
        sqlite_path=settings.sqlite_path,
        mistral_api_key=None,
        sms_user=settings.sms_user,
        sms_password=settings.sms_password,
        smtp_host=settings.smtp_host,
        smtp_user=settings.smtp_user,
        smtp_password=settings.smtp_password,
        email_from=settings.email_from,
        email_to=settings.email_to,
    )
    counts = replay(session, settings, demo_specs())
    assert counts["notified"] == 1
    assert len(channels["sms"]) == 1
    assert len(channels["email"]) == 1


def test_php2shell_analyzer_unavailable_degrades(session, settings, channels):
    """Analyzer present but its API unavailable: no alert is blocked."""

    settings = Settings(
        sqlite_path=settings.sqlite_path,
        mistral_api_key="key",
        sms_user=settings.sms_user,
        sms_password=settings.sms_password,
        smtp_host=settings.smtp_host,
        smtp_user=settings.smtp_user,
        smtp_password=settings.smtp_password,
        email_from=settings.email_from,
        email_to=settings.email_to,
    )

    class BrokenAnalyzer:
        def analyze_match(self, vuln, match, asset, decision):
            raise RuntimeError("mistral api down")

    counts = replay(session, settings, demo_specs(), analyzer=BrokenAnalyzer())
    assert counts["notified"] == 1
    assert len(channels["sms"]) == 1


def test_php2shell_dedup_on_second_replay(session, settings, channels):
    replay(session, settings, demo_specs())
    first_sms, first_email = len(channels["sms"]), len(channels["email"])
    assert (first_sms, first_email) == (1, 1)

    counts = replay(session, settings, demo_specs())
    assert counts["notified"] == 0
    assert len(channels["sms"]) == 1
    assert len(channels["email"]) == 1

    notifications = list(session.scalars(select(Notification)))
    assert len(notifications) == 2  # one sms + one email, no duplicates


def test_php2shell_p0_enriched_resend_after_ai(session, settings, channels):
    """P0 with an available analyzer (PRD U1): the immediate SMS + email are
    sent first, then an enriched copy is re-sent once the AI analysis is
    available; the enriched variant is deduped on replay like the plain one."""

    class FakeAnalyzer:
        def analyze_match(self, vuln, match, asset, decision):
            return {
                "relevant": True,
                "http_exploitable": True,
                "confidence": 0.95,
                "summary": "Pre-auth RCE in the PHP core, actively exploited.",
            }

    counts = replay(session, settings, demo_specs(), analyzer=FakeAnalyzer())
    assert counts["notified"] == 1
    # immediate send + enriched re-send on both P0 channels
    assert len(channels["sms"]) == 2
    assert len(channels["email"]) == 2
    assert CVE_ID in channels["sms"][0]  # immediate SMS
    assert "actively exploited" in channels["sms"][1]  # AI summary in the enriched SMS
    assert "[AI]" in channels["email"][1]  # enriched email subject

    rows = {(n.channel, n.status) for n in session.scalars(select(Notification))}
    assert rows == {
        ("sms", "sent"),
        ("email", "sent"),
        ("sms_enriched", "sent"),
        ("email_enriched", "sent"),
    }

    # second replay: alert unchanged -> no new alert, no re-send of any variant
    counts = replay(session, settings, demo_specs(), analyzer=FakeAnalyzer())
    assert counts["notified"] == 0
    assert len(channels["sms"]) == 2
    assert len(channels["email"]) == 2
    assert len(list(session.scalars(select(Notification)))) == 4


def test_enriched_dispatch_p1_resends_email_only(session, settings, channels):
    """P1 routing applies to the enriched re-send too: email only, no SMS."""
    vuln = Vulnerability(cve_id="CVE-2026-000002", title="t", cvss_score=8.5)
    asset = Asset(name="api-01", exposure="internal")
    session.add_all([vuln, asset])
    session.flush()
    match = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
    session.add(match)
    session.flush()
    alert = Alert(match_id=match.id, priority="P1", reasons=["confirmed match"])
    session.add(alert)
    session.flush()

    ai = {"relevant": True, "http_exploitable": False, "confidence": 0.9, "summary": "Some summary"}
    sent = dispatcher.dispatch_alert_enriched(session, settings, alert, vuln, asset, None, ai)
    assert sent == ["email_enriched"]
    assert len(channels["email"]) == 1 and len(channels["sms"]) == 0
    assert "[AI]" in channels["email"][0]
    row = session.scalar(select(Notification).where(Notification.channel == "email_enriched"))
    assert row.status == "sent"
    # dedup: a second call sends nothing
    assert dispatcher.dispatch_alert_enriched(session, settings, alert, vuln, asset, None, ai) == []
    assert len(channels["email"]) == 1


def test_priority_p0_requires_confirmed_internet_kev():
    decision = _decide(
        Vulnerability(
            cve_id=CVE_ID,
            kev=True,
            certfr_alert=True,
            http_exploitable=True,
            cvss_score=9.2,
            epss_score=0.5,
        ),
        Asset(exposure="internet-facing"),
        match_confirmed=True,
    )
    assert decision.level == "P0"
