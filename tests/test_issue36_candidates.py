"""Issue #36: unconfirmed keyword-only matches ("no inventory match") are
candidates, not alerts.

- The pipeline persists the Match but creates no Alert and dispatches nothing
  for unconfirmed matches; the alert appears (and notifies) only when the
  match later becomes confirmed.
- Alert.kind (alert|candidate) distinguishes them; a boot migration in
  init_db reclassifies pre-existing P3 rows on older databases.
- Exposure surfaces (MCP get_asset_exposure, REST /v1/alerts,
  /v1/vulnerabilities?asset=, /v1/assets) exclude candidates by default and
  expose them via confirmed_only=false / unconfirmed_candidates.
- The daily digest skips candidate notifications and prints a single
  "N unconfirmed candidate(s)" summary line instead.
- Metrics split kinds: cti_alerts{priority,kind} plus cti_candidates gauge.
"""

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from cti.api import create_app
from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Asset, Match, Notification, Vulnerability
from cti.metrics import get_metrics, record_db_gauges, reset_metrics
from cti.notify import dispatcher
from cti.pipeline.match import AssetSpec
from cti.pipeline.normalize import upsert_vulnerability
from cti.scheduler import process_new_vulnerabilities

TOKEN = "test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def items(response, name):
    """Extract the _embedded collection items from a HAL response."""
    return response.json()["_embedded"][name]



CVE_CONFIRMED = "CVE-2026-200001"  # PHP, CPE-confirmed on web-01
CVE_CANDIDATE = "CVE-2026-200002"  # WordPress, keyword-only ("php" in text)


def nvd_record(cve, product, description, cvss=8.5):
    vendor = "php" if product == "php" else "wordpress"
    return RawRecord(
        source="nvd",
        external_id=cve,
        payload={
            "id": cve,
            "descriptions": [{"lang": "en", "value": description}],
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"baseScore": cvss, "vectorString": "AV:N"}}]
            },
            "lastModified": "2026-12-02T06:00:00.000Z",
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": "1.0",
                                    "versionEndExcluding": "9.9",
                                }
                            ]
                        }
                    ]
                }
            ],
        },
    )


def web_spec(confirm_wordpress: bool = False):
    identifiers = {
        "keywords": ["php"],
        "cpe": ["cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"],
        "versions": {"php": ["8.3.12"]},
    }
    version_ranges = {"php": ">=8.3,<8.3.36"}
    if confirm_wordpress:
        identifiers["cpe"].append("cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*")
        identifiers["versions"]["wordpress"] = ["6.5.0"]
        version_ranges["wordpress"] = ">=6.0,<9.9"
    return AssetSpec(
        name="web-01",
        kind="runtime",
        keywords=["php"],
        identifiers=identifiers,
        version_ranges=version_ranges,
        exposure="internet-facing",
        criticality="high",
    )


@pytest.fixture()
def engine(tmp_path):
    eng = get_engine(str(tmp_path / "issue36.db"))
    init_db(eng)
    return eng


@pytest.fixture()
def session(engine):
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


@pytest.fixture()
def settings(tmp_path):
    return Settings(
        sqlite_path=str(tmp_path / "issue36.db"),
        api_token=TOKEN,
        scheduler_enabled=False,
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
    sent = {"sms": [], "email": []}
    monkeypatch.setattr(
        dispatcher.sms_channel, "send_sms", lambda s, b: sent["sms"].append(b) or "sms-1"
    )
    def fake_email(s, subj, b):
        sent["email"].append((subj, b))
        return "email-1"

    monkeypatch.setattr(dispatcher.email_channel, "send_email", fake_email)
    return sent


@pytest.fixture(autouse=True)
def _clean_registry():
    reset_metrics()
    yield
    reset_metrics()


def seed(session, settings, confirm_wordpress: bool = False):
    """One confirmed PHP CVE and one keyword-only WordPress CVE on web-01."""
    upsert_vulnerability(
        session, nvd_record(CVE_CONFIRMED, "php", "PHP pre-auth RCE via crafted HTTP request.")
    )
    upsert_vulnerability(
        session,
        nvd_record(
            CVE_CANDIDATE,
            "wordpress",
            "WordPress plugin flaw; a php snippet is embedded in the advisory text.",
        ),
    )
    session.commit()
    vulns = list(session.scalars(select(Vulnerability)))
    counts = process_new_vulnerabilities(session, settings, vulns, [web_spec(confirm_wordpress)])
    session.commit()
    return counts


# ------------------------------------------------------------- pipeline


def test_unconfirmed_match_creates_no_alert(session, settings):
    counts = seed(session, settings)
    assert counts["matches"] == 2
    assert counts["candidates"] == 1
    assert counts["notified"] == 1  # only the confirmed PHP match

    alerts = list(session.scalars(select(Alert)))
    assert len(alerts) == 1
    assert alerts[0].kind == "alert"
    assert alerts[0].priority == "P2"  # confirmed, below P1 thresholds

    matches = {m.confidence for m in session.scalars(select(Match))}
    assert matches == {"confirmed", "low"}


def test_escalation_when_match_later_becomes_confirmed(session, settings, channels):
    counts = seed(session, settings)
    assert counts["candidates"] == 1
    assert not session.scalars(select(Alert).where(Alert.kind == "candidate")).all()

    # Inventory updated: wordpress is now a declared, version-pinned product.
    counts = seed(session, settings, confirm_wordpress=True)
    assert counts["candidates"] == 0
    assert counts["notified"] == 1  # the newly confirmed match notifies (FR-6)
    alert = session.scalar(select(Alert).where(Alert.kind == "alert", Alert.priority == "P2"))
    assert alert is not None
    web = session.scalar(select(Asset).where(Asset.name == "web-01"))
    match = session.scalar(
        select(Match).where(Match.asset_id == web.id, Match.confidence == "confirmed")
    )
    # both CVEs are now confirmed matches on web-01
    assert session.scalar(
        select(Alert).where(Alert.match_id == match.id, Alert.superseded_by.is_(None))
    ) is not None


# ----------------------------------------------------- boot migration


def test_boot_migration_marks_existing_unconfirmed_alerts(engine, session):
    asset = Asset(name="legacy")
    vuln_confirmed = Vulnerability(cve_id="CVE-2026-300001", cvss_score=8.0)
    vuln_low = Vulnerability(cve_id="CVE-2026-300002", cvss_score=10.0)
    session.add_all([asset, vuln_confirmed, vuln_low])
    session.flush()
    m_confirmed = Match(
        vulnerability_id=vuln_confirmed.id, asset_id=asset.id, confidence="confirmed"
    )
    m_low = Match(vulnerability_id=vuln_low.id, asset_id=asset.id, confidence="low")
    session.add_all([m_confirmed, m_low])
    session.flush()
    # simulate pre-0.23 rows: kind left NULL by the additive-column migration
    session.add(Alert(match_id=m_confirmed.id, priority="P2", kind=None))
    session.add(Alert(match_id=m_low.id, priority="P3", kind=None))
    session.commit()
    session.close()

    init_db(engine)  # boot migration

    factory = make_session_factory(engine)
    with factory() as s:
        kinds = {a.priority: a.kind for a in s.scalars(select(Alert))}
        assert kinds == {"P2": "alert", "P3": "candidate"}


# ------------------------------------------------------------- REST


@pytest.fixture()
def app(tmp_path):
    settings = Settings(
        sqlite_path=str(tmp_path / "api36.db"),
        api_token=TOKEN,
        scheduler_enabled=False,
    )
    return create_app(settings)


@pytest.fixture()
def client(app):
    return TestClient(app)


def seed_app(app, with_legacy_candidate: bool = False):
    factory = app.state.session_factory
    settings = app.state.settings
    with factory() as db_session:
        counts = seed(db_session, settings)
        if with_legacy_candidate:
            # simulate a pre-0.23 P3 alert migrated to kind=candidate
            web = db_session.scalar(select(Asset).where(Asset.name == "web-01"))
            low = db_session.scalar(
                select(Match).where(Match.asset_id == web.id, Match.confidence == "low")
            )
            db_session.add(
                Alert(
                    match_id=low.id,
                    priority="P3",
                    kind="candidate",
                    reasons=["no inventory match"],
                )
            )
        db_session.commit()
    return counts


def test_rest_alerts_confirmed_only_default(client, app):
    seed_app(app, with_legacy_candidate=True)
    body = items(client.get("/v1/alerts", headers=AUTH), "alerts")
    assert len(body) == 1
    assert body[0]["kind"] == "alert"
    assert body[0]["priority"] == "P2"

    body = items(
        client.get("/v1/alerts", params={"confirmed_only": "false"}, headers=AUTH), "alerts"
    )
    assert {a["kind"] for a in body} == {"alert", "candidate"}
    assert {a["priority"] for a in body} == {"P2", "P3"}


def test_rest_alert_detail_exposes_kind(client, app):
    seed_app(app, with_legacy_candidate=True)
    alerts = items(
        client.get("/v1/alerts", params={"confirmed_only": "false"}, headers=AUTH), "alerts"
    )
    candidate = next(a for a in alerts if a["kind"] == "candidate")
    detail = client.get(f"/v1/alerts/{candidate['id']}", headers=AUTH).json()
    assert detail["kind"] == "candidate"
    assert detail["reasons"] == ["no inventory match"]


def test_rest_vulnerabilities_asset_filter_confirmed_only(client, app):
    seed_app(app)
    body = items(
        client.get("/v1/vulnerabilities", params={"asset": "web-01"}, headers=AUTH),
        "vulnerabilities",
    )
    assert {v["cve_id"] for v in body} == {CVE_CONFIRMED}

    body = items(
        client.get(
            "/v1/vulnerabilities",
            params={"asset": "web-01", "confirmed_only": "false"},
            headers=AUTH,
        ),
        "vulnerabilities",
    )
    assert {v["cve_id"] for v in body} == {CVE_CONFIRMED, CVE_CANDIDATE}


def test_rest_assets_counts_candidates(client, app):
    seed_app(app)
    body = items(client.get("/v1/assets", headers=AUTH), "assets")
    web = next(a for a in body if a["name"] == "web-01")
    assert web["matches"] == 2
    assert web["unconfirmed_candidates"] == 1


# ------------------------------------------------------------- MCP

mcp = pytest.importorskip("mcp", reason="mcp extra required for the MCP test")


def _mcp_session(client):
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    }
    response = client.post("/mcp", json=init, headers=AUTH, follow_redirects=True)
    assert response.status_code == 200
    headers = {**AUTH, "mcp-session-id": response.headers["mcp-session-id"]}
    client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers=headers,
        follow_redirects=True,
    )
    return headers


def _mcp_call(client, headers, req_id, tool, arguments):
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        },
        headers=headers,
        follow_redirects=True,
    )
    for line in response.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])["result"]
    raise AssertionError("no SSE data in MCP response")


@pytest.fixture()
def mcp_app(tmp_path):
    settings = Settings(
        sqlite_path=str(tmp_path / "mcp36.db"),
        api_token=TOKEN,
        scheduler_enabled=False,
        mcp_allowed_hosts=["testserver"],
    )
    return create_app(settings)


def test_mcp_get_asset_exposure_excludes_candidates_by_default(mcp_app):
    with TestClient(mcp_app) as client:
        factory = mcp_app.state.session_factory
        with factory() as db_session:
            seed(db_session, mcp_app.state.settings)
        headers = _mcp_session(client)

        result = _mcp_call(
            client, headers, 2, "get_asset_exposure", {"asset_name": "web-01"}
        )
        assert result["isError"] is False
        payload = json.loads(result["content"][0]["text"])
        assert [a["cve_id"] for a in payload["alerts"]] == [CVE_CONFIRMED]
        assert payload["alerts"][0]["kind"] == "alert"
        assert payload["unconfirmed_candidates"] == 1

        result = _mcp_call(
            client,
            headers,
            3,
            "get_asset_exposure",
            {"asset_name": "web-01", "confirmed_only": False},
        )
        payload = json.loads(result["content"][0]["text"])
        by_cve = {a["cve_id"]: a for a in payload["alerts"]}
        assert set(by_cve) == {CVE_CONFIRMED, CVE_CANDIDATE}
        assert by_cve[CVE_CANDIDATE]["kind"] == "candidate"
        assert by_cve[CVE_CANDIDATE]["priority"] == "P3"
        assert by_cve[CVE_CANDIDATE]["reasons"] == ["no inventory match"]
        assert payload["unconfirmed_candidates"] == 1


# ------------------------------------------------------------- digest


def test_digest_skips_candidates_and_prints_counter(session, settings, channels):
    seed(session, settings)
    web = session.scalar(select(Asset).where(Asset.name == "web-01"))
    low = session.scalar(
        select(Match).where(Match.asset_id == web.id, Match.confidence == "low")
    )
    confirmed = session.scalar(
        select(Match).where(Match.asset_id == web.id, Match.confidence == "confirmed")
    )
    alert = session.scalar(select(Alert).where(Alert.match_id == confirmed.id))
    # legacy candidate alert with a pending digest notification (pre-0.23 prod row)
    candidate_alert = Alert(
        match_id=low.id, priority="P3", kind="candidate", reasons=["no inventory match"]
    )
    session.add(candidate_alert)
    session.flush()
    # the confirmed P2 alert already got a pending digest notification from the
    # pipeline (dispatch_alert); only the legacy candidate needs one added here
    session.add(Notification(alert_id=candidate_alert.id, channel="digest", status="pending"))
    session.commit()

    count = dispatcher.send_daily_digest(session, settings)
    session.commit()

    assert count == 1
    assert len(channels["email"]) == 1
    subject, body = channels["email"][0]
    assert "1 alert(s)" in subject
    assert CVE_CONFIRMED in body
    assert CVE_CANDIDATE not in body
    assert "1 unconfirmed candidate(s) (no inventory match) not listed" in body

    statuses = {
        n.alert_id: n.status for n in session.scalars(select(Notification))
    }
    assert statuses[alert.id] == "sent"
    assert statuses[candidate_alert.id] == "skipped"


# ------------------------------------------------------------- metrics


def test_metrics_split_alert_kinds_and_candidate_gauge(session, settings, engine):
    seed(session, settings)
    web = session.scalar(select(Asset).where(Asset.name == "web-01"))
    low = session.scalar(
        select(Match).where(Match.asset_id == web.id, Match.confidence == "low")
    )
    session.add(
        Alert(match_id=low.id, priority="P3", kind="candidate", reasons=["no inventory match"])
    )
    session.commit()

    factory = make_session_factory(engine)
    registry = get_metrics()
    record_db_gauges(registry, factory)
    text = registry.render_prometheus()
    gauges = {}
    for line in text.splitlines():
        if line.startswith("cti_alerts{"):
            labels = line.split("{", 1)[1].split("}", 1)[0]
            gauges[labels] = float(line.rsplit(" ", 1)[1])
    assert gauges['acknowledged="false",kind="alert",priority="P2"'] == 1
    assert gauges['acknowledged="false",kind="candidate",priority="P3"'] == 1
    assert gauges['acknowledged="false",kind="alert",priority="P3"'] == 0
    assert gauges['acknowledged="true",kind="alert",priority="P2"'] == 0
    assert "cti_candidates 1" in text
