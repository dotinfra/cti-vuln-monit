"""Free Mobile SMS production tests (FR-6, issue #9).

Covers: 402 rate limit with logged retry + email fallback recorded in the
notification row, 403 with an operator-facing error, escalation
re-notification (P1 -> P0 sends SMS again, unchanged alerts stay silent),
and the AI one-line summary in the SMS content.
"""

import httpx
import pytest
import respx
from sqlalchemy import select

from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Asset, Notification, Vulnerability
from cti.notify import dispatcher
from cti.notify.sms import FREE_MOBILE_ENDPOINT, SmsError, send_sms
from cti.pipeline.match import AssetSpec
from cti.pipeline.normalize import upsert_vulnerability
from cti.scheduler import process_new_vulnerabilities

CVE_ID = "CVE-2026-109621"


def nvd_record(cve=CVE_ID, cvss=8.5):
    return RawRecord(
        source="nvd",
        external_id=cve,
        payload={
            "id": cve,
            "descriptions": [{"lang": "en", "value": "PHP pre-auth RCE via crafted HTTP request."}],
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"baseScore": cvss, "vectorString": "AV:N"}}]
            },
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": "8.3.0",
                                    "versionEndExcluding": "8.3.36",
                                }
                            ]
                        }
                    ]
                }
            ],
        },
    )


def php_spec():
    return AssetSpec(
        name="web-01",
        keywords=["php"],
        identifiers={
            "keywords": ["php"],
            "cpe": ["cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"],
            "versions": {"php": ["8.3.12"]},
        },
        version_ranges={"php": ">=8.3,<8.3.36"},
        exposure="internet-facing",
    )


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "sms.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


@pytest.fixture()
def settings(tmp_path):
    return Settings(
        sqlite_path=str(tmp_path / "sms.db"),
        sms_provider="free",
        sms_user="12345678",
        sms_password="api-key",
        smtp_host="smtp.tem.scaleway.com",
        smtp_user="proj",
        smtp_password="secret",
        email_from="cti@example.com",
        email_to=["oncall@example.com"],
    )


# ------------------------------------------------------------ 402 handling


@respx.mock
def test_sms_402_raises_retryable_error():
    respx.post(FREE_MOBILE_ENDPOINT).mock(return_value=httpx.Response(402))
    with pytest.raises(SmsError) as exc_info:
        send_sms(
            Settings(sms_provider="free", sms_user="1", sms_password="k"), "hello"
        )
    assert exc_info.value.retryable is True
    assert "rate limited" in str(exc_info.value)


@respx.mock
def test_sms_402_email_fallback_recorded(session, settings, monkeypatch, caplog):
    """A P0 whose SMS hits the 402 rate limit: failure recorded, email
    fallback sent immediately, and the fallback noted in the notification
    rows. The parallel email must not break."""
    sent_email = []
    monkeypatch.setattr(
        dispatcher.email_channel,
        "send_email",
        lambda s, subject, body: sent_email.append(subject) or "email-1",
    )
    respx.post(FREE_MOBILE_ENDPOINT).mock(return_value=httpx.Response(402))

    upsert_vulnerability(session, nvd_record())
    upsert_vulnerability(
        session,
        RawRecord(
            source="kev",
            external_id=CVE_ID,
            payload={"cveID": CVE_ID, "dateAdded": "2026-10-22T00:00:00.000Z"},
        ),
    )
    session.commit()
    vuln = session.scalar(select(Vulnerability))
    with caplog.at_level("WARNING"):
        process_new_vulnerabilities(session, settings, [vuln], [php_spec()])
    session.commit()

    sms_row = session.scalar(
        select(Notification).where(Notification.channel == "sms")
    )
    assert sms_row.status == "failed"
    # Client-safe error: type + provider status only, never the raw exception
    # message (it can embed the request URL / SMS API key — CodeQL finding).
    assert sms_row.error == "SmsError (HTTP 402)"
    assert "rate limited" in caplog.text  # full detail stays in the server logs

    email_rows = list(
        session.scalars(select(Notification).where(Notification.channel == "email"))
    )
    assert len(email_rows) == 1
    assert email_rows[0].status == "sent"
    assert "SMS indisponible" in sent_email[0]
    assert "rate limited" in caplog.text


# ------------------------------------------------------------ 403 handling


@respx.mock
def test_sms_403_clear_operator_error():
    respx.post(FREE_MOBILE_ENDPOINT).mock(return_value=httpx.Response(403))
    with pytest.raises(SmsError) as exc_info:
        send_sms(
            Settings(sms_provider="free", sms_user="1", sms_password="bad"), "hello"
        )
    assert exc_info.value.retryable is False
    assert "option is not activated" in str(exc_info.value)
    assert "wrong credentials" in str(exc_info.value)


@respx.mock
def test_sms_403_recorded_and_pipeline_continues(session, settings, monkeypatch):
    monkeypatch.setattr(
        dispatcher.email_channel, "send_email", lambda s, sub, body: "email-1"
    )
    respx.post(FREE_MOBILE_ENDPOINT).mock(return_value=httpx.Response(403))

    upsert_vulnerability(session, nvd_record())
    upsert_vulnerability(
        session,
        RawRecord(
            source="kev",
            external_id=CVE_ID,
            payload={"cveID": CVE_ID, "dateAdded": "2026-10-22T00:00:00.000Z"},
        ),
    )
    session.commit()
    vuln = session.scalar(select(Vulnerability))
    process_new_vulnerabilities(session, settings, [vuln], [php_spec()])
    session.commit()

    sms_row = session.scalar(select(Notification).where(Notification.channel == "sms"))
    assert sms_row.status == "failed"
    # sanitized: type + HTTP status only (the detailed operator message is in
    # the server logs, not in the API-served Notification.error)
    assert sms_row.error == "SmsError (HTTP 403)"

    email_row = session.scalar(
        select(Notification).where(Notification.channel == "email")
    )
    assert email_row.status == "sent"  # parallel email unaffected


# ------------------------------------------------- escalation re-notification


def test_p1_to_p0_escalation_sends_sms_again(session, settings, monkeypatch):
    """Acceptance: a P1 -> P0 escalation re-sends the SMS; an unchanged
    P1 alert replayed stays silent (no duplicate SMS)."""
    sms_bodies = []
    monkeypatch.setattr(
        dispatcher.sms_channel,
        "send_sms",
        lambda s, body: sms_bodies.append(body) or "sent",
    )
    monkeypatch.setattr(
        dispatcher.email_channel, "send_email", lambda s, sub, body: "email-1"
    )

    upsert_vulnerability(session, nvd_record())  # P1 (cvss 8.5, epss 0)
    session.commit()
    vuln = session.scalar(select(Vulnerability))
    process_new_vulnerabilities(session, settings, [vuln], [php_spec()])
    session.commit()
    assert len(sms_bodies) == 0  # P1: email only, no SMS

    # Replay unchanged: no new notification at all.
    process_new_vulnerabilities(session, settings, [vuln], [php_spec()])
    session.commit()
    assert len(sms_bodies) == 0

    # Escalate: KEV arrives -> P0 -> SMS sent.
    upsert_vulnerability(
        session,
        RawRecord(
            source="kev",
            external_id=CVE_ID,
            payload={"cveID": CVE_ID, "dateAdded": "2026-10-22T00:00:00.000Z"},
        ),
    )
    session.commit()
    session.expire_all()
    vuln = session.scalar(select(Vulnerability))
    process_new_vulnerabilities(session, settings, [vuln], [php_spec()])
    session.commit()
    assert len(sms_bodies) == 1
    assert CVE_ID in sms_bodies[0]

    # Unchanged P0 replay stays silent.
    process_new_vulnerabilities(session, settings, [vuln], [php_spec()])
    session.commit()
    assert len(sms_bodies) == 1


# ------------------------------------------------------- SMS AI summary


def test_sms_includes_ai_summary_when_available():
    """The P0 SMS body embeds the one-line AI summary via build_body."""
    alert = Alert(priority="P0", reasons=["KEV", "confirmed match"])
    vuln = Vulnerability(cve_id=CVE_ID, title="PHP RCE", description="desc")
    asset = Asset(name="web-01", exposure="internet-facing")
    ai = {"summary": "Pre-auth RCE confirmed exploitable over HTTP."}
    body = dispatcher.build_body(alert, vuln, asset, None, ai)
    assert "AI summary: Pre-auth RCE confirmed exploitable over HTTP." in body


def test_sms_without_ai_has_no_placeholder():
    alert = Alert(priority="P0", reasons=["KEV"])
    vuln = Vulnerability(cve_id=CVE_ID, title="PHP RCE", description="desc")
    asset = Asset(name="web-01")
    body = dispatcher.build_body(alert, vuln, asset, None, None)
    assert "AI summary" not in body
