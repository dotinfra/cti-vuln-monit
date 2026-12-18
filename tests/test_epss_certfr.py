"""EPSS refresh and CERT-FR alert ingestion tests (FR-1/FR-5, issue #7).

Covers: CERT-FR feed fixtures (alert vs advisory) and certfr_alert flagging,
EPSS daily refresh of known CVEs with epss_updated_at, the CERT-FR alert
escalation path (existing P1 raised to P0 with re-notification), and the
scheduler missed-run configuration (coalesce / max_instances / misfire).
"""


import feedparser
import httpx
import pytest
import respx
from sqlalchemy import select

from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.connectors.certfr import FEEDS, CertFrConnector
from cti.connectors.epss import EPSS_URL, EpssConnector
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Notification, Vulnerability
from cti.notify import dispatcher
from cti.pipeline.match import AssetSpec
from cti.pipeline.normalize import upsert_vulnerability
from cti.pipeline.priority import compute_priority
from cti.scheduler import process_new_vulnerabilities

CVE_ID = "CVE-2026-109620"


# ----------------------------------------------------------------- fixtures


RSS_ALERT = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CERT-FR alertes</title>
<item>
  <title>Alerte CERTFR-2026-ALE-015 : RCE PHP (CVE-2026-109620)</title>
  <link>https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-015/</link>
  <description>Faille CVE-2026-109620 pre-auth RCE dans le moteur PHP.</description>
  <pubDate>Tue, 21 Oct 2026 12:00:00 +0000</pubDate>
  <guid>CERTFR-2026-ALE-015</guid>
</item>
</channel></rss>"""

RSS_AVIS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CERT-FR avis</title>
<item>
  <title>Avis CERTFR-2026-AVI-900 : multiples vulnerabilites dans tomcat</title>
  <link>https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-900/</link>
  <description>Avis traitant de CVE-2026-109620 parmi d autres failles.</description>
  <pubDate>Tue, 21 Oct 2026 10:00:00 +0000</pubDate>
  <guid>CERTFR-2026-AVI-900</guid>
</item>
</channel></rss>"""


def certfr_record(kind="alerte", cve=CVE_ID, ref="CERTFR-2026-ALE-015"):
    return RawRecord(
        source="certfr",
        external_id=f"{kind}:{ref}",
        payload={
            "kind": kind,
            "title": f"{kind} {ref} : RCE ({cve})",
            "summary": f"Faille {cve} pre-auth RCE dans le moteur PHP.",
            "link": f"https://www.cert.ssi.gouv.fr/{kind}/{ref}/",
            "published": "2026-10-21",
        },
    )


def epss_record(cve=CVE_ID, score=0.94):
    return RawRecord(
        source="epss",
        external_id=cve,
        payload={"cve": cve, "epss": score, "percentile": "0.99", "date": "2026-10-21"},
    )


def php_spec(name="web-01"):
    return AssetSpec(
        name=name,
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
    )


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "epss-certfr.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


@pytest.fixture()
def settings(tmp_path):
    return Settings(sqlite_path=str(tmp_path / "epss-certfr.db"))


@pytest.fixture()
def channels(monkeypatch):
    sent = {"sms": [], "email": []}

    monkeypatch.setattr(
        dispatcher.sms_channel, "send_sms", lambda s, body: sent["sms"].append(body) or "sms-1"
    )
    monkeypatch.setattr(
        dispatcher.email_channel,
        "send_email",
        lambda s, subject, body: sent["email"].append(subject) or "email-1",
    )
    return sent


# ------------------------------------------------- CERT-FR feed fixtures


def test_certfr_connector_parses_alerte_and_avis(monkeypatch):
    """feedparser downloads via urllib (not httpx), so respx cannot intercept
    it; the connector logic is tested by mocking feedparser.parse with real
    parsed feeds (no network)."""
    feeds_by_url = {
        FEEDS["alerte"]: feedparser.parse(RSS_ALERT),
        FEEDS["avis"]: feedparser.parse(RSS_AVIS),
        FEEDS["actualite"]: feedparser.parse(empty_rss_xml()),
    }
    monkeypatch.setattr(
        "cti.connectors.certfr.feedparser.parse",
        lambda url, **kwargs: feeds_by_url[url],
    )
    records = CertFrConnector(httpx.Client()).fetch()
    kinds = {r.payload["kind"] for r in records}
    assert kinds == {"alerte", "avis"}
    alerte = next(r for r in records if r.payload["kind"] == "alerte")
    assert alerte.external_id.startswith("alerte:")
    assert "CERTFR-2026-ALE-015" in alerte.payload["title"]
    assert "CVE-2026-109620" in alerte.payload["title"]


def test_certfr_connector_sends_validators_and_skips_304(monkeypatch):
    """Conditional requests: stored per-feed ETag/Last-Modified are passed to
    feedparser (which sends If-None-Match/If-Modified-Since); a feed answered
    304 contributes no records, and fresh validators are stored back."""
    calls = []
    alerte_304 = feedparser.FeedParserDict(
        {"status": 304, "etag": '"a2"', "modified": "Wed, 22 Oct 2026 08:00:00 GMT", "entries": []}
    )
    avis_200 = feedparser.parse(RSS_AVIS)
    avis_200["etag"] = '"v9"'
    avis_200["modified"] = "Wed, 22 Oct 2026 09:00:00 GMT"
    feeds_by_url = {
        FEEDS["alerte"]: alerte_304,
        FEEDS["avis"]: avis_200,
        FEEDS["actualite"]: feedparser.parse(empty_rss_xml()),
    }

    def fake_parse(url, etag=None, modified=None):
        calls.append({"url": url, "etag": etag, "modified": modified})
        return feeds_by_url[url]

    monkeypatch.setattr("cti.connectors.certfr.feedparser.parse", fake_parse)
    connector = CertFrConnector(
        httpx.Client(),
        http_state={
            "alerte": {"etag": '"a1"', "modified": "Tue, 21 Oct 2026 12:00:00 GMT"},
        },
    )
    records = connector.fetch()
    # The 304 alert feed is skipped; only the advisory entry comes back.
    assert [r.payload["kind"] for r in records] == ["avis"]
    # The stored validators were sent for the alert feed.
    alerte_call = next(c for c in calls if c["url"] == FEEDS["alerte"])
    assert alerte_call["etag"] == '"a1"'
    assert alerte_call["modified"] == "Tue, 21 Oct 2026 12:00:00 GMT"
    # Validators are stored per feed: alert refreshed from the 304 headers,
    # advisory stored from the 200 response.
    assert connector.http_state["alerte"]["etag"] == '"a2"'
    assert connector.http_state["avis"] == {
        "etag": '"v9"',
        "modified": "Wed, 22 Oct 2026 09:00:00 GMT",
    }


def empty_rss_xml():
    return "<?xml version='1.0'?><rss version='2.0'><channel><title>x</title></channel></rss>"


def test_certfr_one_feed_failing_does_not_discard_the_others(monkeypatch):
    """A feed answering HTTP 500 (or raising) must not discard the other feeds:
    its validators are left untouched so the next run re-fetches it fully, and
    the connector is marked truncated."""
    avis_500 = feedparser.FeedParserDict({"status": 500, "entries": []})
    feeds_by_url = {
        FEEDS["alerte"]: avis_500,
        FEEDS["avis"]: feedparser.parse(RSS_AVIS),
        FEEDS["actualite"]: feedparser.parse(empty_rss_xml()),
    }

    def fake_parse(url, etag=None, modified=None):
        if url == FEEDS["alerte"]:
            raise OSError("connection reset")
        return feeds_by_url[url]

    monkeypatch.setattr("cti.connectors.certfr.feedparser.parse", fake_parse)
    connector = CertFrConnector(
        httpx.Client(),
        http_state={"alerte": {"etag": '"a1"', "modified": "Tue, 21 Oct 2026 12:00:00 GMT"}},
    )
    records = connector.fetch()
    assert [r.payload["kind"] for r in records] == ["avis"]
    assert connector.truncated is True
    # the failed feed kept its previous validators (retried next run)
    assert connector.http_state["alerte"] == {
        "etag": '"a1"',
        "modified": "Tue, 21 Oct 2026 12:00:00 GMT",
    }


def test_certfr_alerte_sets_flag_avis_does_not(session):
    alerte = certfr_record("alerte")
    avis = certfr_record("avis", ref="CERTFR-2026-AVI-900")
    upsert_vulnerability(session, alerte)
    upsert_vulnerability(session, avis)
    session.commit()
    vuln = session.scalar(select(Vulnerability).where(Vulnerability.cve_id == CVE_ID))
    assert vuln.certfr_alert is True


def test_avis_only_does_not_set_certfr_alert_flag(session):
    upsert_vulnerability(session, certfr_record("avis", cve="CVE-2026-300001"))
    session.commit()
    vuln = session.scalar(
        select(Vulnerability).where(Vulnerability.cve_id == "CVE-2026-300001")
    )
    assert vuln.certfr_alert is False
    assert vuln is not None


# ------------------------------------------------------------ EPSS refresh


@respx.mock
def test_epss_connector_chunks_known_cves():
    route = respx.get(EPSS_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {"cve": "CVE-1", "epss": 0.5},
                    {"cve": "CVE-2", "epss": 0.7},
                ]
            },
        )
    )
    records = EpssConnector(httpx.Client()).fetch(cves=["CVE-1", "CVE-2"])
    assert [r.external_id for r in records] == ["CVE-1", "CVE-2"]
    assert route.called


def test_epss_refresh_updates_score_and_timestamp(session):
    upsert_vulnerability(session, certfr_record("avis", cve=CVE_ID))
    session.commit()
    before = session.scalar(select(Vulnerability))
    assert before.epss_score == 0.0

    upsert_vulnerability(session, epss_record())
    session.commit()
    vuln = session.scalar(select(Vulnerability))
    assert vuln.epss_score == 0.94
    assert vuln.epss_updated_at is not None


def test_epss_refresh_only_known_cves(session):
    """fetch(cves=...) with an empty list returns no records (only known CVEs
    are refreshed by the daily job)."""
    assert EpssConnector(httpx.Client()).fetch(cves=[]) == []


@respx.mock
def test_epss_chunk_failure_keeps_records_so_far_and_marks_truncated():
    """A chunk failing after earlier chunks succeeded must not discard the
    scores already retrieved: they are returned with truncated=True; EPSS has
    no cursor and re-queries the full CVE list on the next daily run."""
    route = respx.get(EPSS_URL)
    route.side_effect = [
        httpx.Response(200, json={"data": [{"cve": "CVE-1", "epss": 0.5}]}),
        httpx.Response(500),
    ]
    cves = ["CVE-1"] + [f"CVE-{i}" for i in range(2, 102)]  # two chunks of 100
    conn = EpssConnector(httpx.Client())
    records = conn.fetch(cves=cves)
    assert [r.external_id for r in records] == ["CVE-1"]
    assert route.call_count == 2
    assert conn.truncated is True


@respx.mock
def test_epss_first_chunk_failure_raises():
    respx.get(EPSS_URL).mock(return_value=httpx.Response(500))
    with pytest.raises(httpx.HTTPStatusError):
        EpssConnector(httpx.Client()).fetch(cves=["CVE-1"])


@respx.mock
def test_osv_detail_failure_skips_that_vuln_and_marks_truncated():
    """One OSV advisory detail failing must not discard the others already
    fetched: the vuln is skipped this cycle (re-queried next run) and the
    connector is marked truncated."""
    from cti.connectors.osv import QUERY_BATCH_URL, VULN_URL, OsvConnector

    respx.post(QUERY_BATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": ["GHSA-1", "GHSA-2"]}]})
    )
    respx.get(f"{VULN_URL}/GHSA-1").mock(return_value=httpx.Response(200, json={"id": "GHSA-1"}))
    respx.get(f"{VULN_URL}/GHSA-2").mock(return_value=httpx.Response(500))
    conn = OsvConnector(httpx.Client())
    records = conn.fetch(packages=[{"name": "pkg", "ecosystem": "PyPI"}])
    assert [r.external_id for r in records] == ["GHSA-1"]
    assert conn.truncated is True


# ------------------------------------------- CERT-FR alert escalation path


def test_certfr_alert_escalates_p1_to_p0_and_renotifies(session, settings, channels):
    """Acceptance: a CERT-FR alert on an already-matched internet-facing asset
    raises the existing P1 alert to P0 and triggers SMS + email again."""
    # Day 1: NVD-only record (no KEV, no CERT-FR): P1 via CVSS/EPSS thresholds.
    nvd = RawRecord(
        source="nvd",
        external_id=CVE_ID,
        payload={
            "id": CVE_ID,
            "descriptions": [{"lang": "en", "value": "PHP pre-auth RCE via crafted HTTP request."}],
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"baseScore": 8.5, "vectorString": "AV:N"}}]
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
    upsert_vulnerability(session, nvd)
    upsert_vulnerability(session, epss_record(score=0.5))
    session.commit()
    vuln = session.scalar(select(Vulnerability))
    process_new_vulnerabilities(session, settings, [vuln], [php_spec()])
    session.commit()

    alert_p1 = session.scalar(select(Alert))
    assert alert_p1.priority == "P1"
    assert len(channels["email"]) == 1
    assert len(channels["sms"]) == 0

    # Day 2: CERT-FR publishes an alert for the same CVE -> P0 + re-notify.
    upsert_vulnerability(session, certfr_record("alerte"))
    session.commit()
    session.expire_all()
    vuln = session.scalar(select(Vulnerability))
    assert vuln.certfr_alert is True
    process_new_vulnerabilities(session, settings, [vuln], [php_spec()])
    session.commit()

    alerts = list(session.scalars(select(Alert)))
    active = [a for a in alerts if a.superseded_by is None]
    assert len(active) == 1
    assert active[0].priority == "P0"
    superseded = [a for a in alerts if a.superseded_by is not None]
    assert len(superseded) == 1
    assert superseded[0].priority == "P1"

    # Re-notification: the P0 alert dispatches SMS + email again (FR-6).
    assert len(channels["sms"]) == 1
    assert len(channels["email"]) == 2

    notifications = list(session.scalars(select(Notification)))
    assert len(notifications) == 3  # P1 email + P0 sms + P0 email


def test_escalation_requires_internet_facing():
    decision = compute_priority(
        kev=False,
        certfr_alert=True,
        http_exploitable=True,
        cvss_score=8.5,
        epss_score=0.5,
        exposure="internal",
        match_confirmed=True,
    )
    assert decision.level == "P1"


# ------------------------------------------- scheduler missed-run config


def test_scheduler_jobs_handle_missed_runs():
    from cti.scheduler import build_scheduler

    settings = Settings(scheduler_enabled=False, sqlite_path="/tmp/sched-test.db")
    scheduler = build_scheduler(settings)
    jobs = {job.id: job for job in scheduler.get_jobs()}
    assert set(jobs) == {
        "certfr",
        "nvd-kev-ghsa-cveorg-ubuntu",
        "osv",
        "epss",
        "digest",
        "archive-consolidate",
        "snapshot",
    }
    for job in jobs.values():
        assert job.max_instances == 1
        assert job.coalesce is True
        # misfire_grace_time comes from scheduler job_defaults (applied on start)
        assert scheduler._job_defaults["misfire_grace_time"] == 300
