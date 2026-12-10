"""REST API advanced filter tests (FR-7, issue #10).

Covers: auth (401 without token), the asset/priority/since filters with
Match/Alert joins, GET /v1/alerts/{id} notification history, consistent
pagination, and empty-result behaviour.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from cti import __version__
from cti.api import create_app
from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.db.models import Alert, Vulnerability
from cti.pipeline.match import AssetSpec
from cti.pipeline.normalize import upsert_vulnerability
from cti.scheduler import process_new_vulnerabilities


def items(response, name):
    """Extract the _embedded collection items from a HAL response."""
    return response.json()["_embedded"][name]


TOKEN = "test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def nvd_record(cve, cvss=8.5, description="PHP pre-auth RCE via crafted HTTP request."):
    return RawRecord(
        source="nvd",
        external_id=cve,
        payload={
            "id": cve,
            "descriptions": [{"lang": "en", "value": description}],
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"baseScore": cvss, "vectorString": "AV:N"}}]
            },
            "lastModified": "2026-10-22T06:00:00.000Z",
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


def php_spec(name="web-01", exposure="internet-facing"):
    return AssetSpec(
        name=name,
        keywords=["php"],
        identifiers={
            "keywords": ["php"],
            "cpe": ["cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"],
            "versions": {"php": ["8.3.12"]},
        },
        version_ranges={"php": ">=8.3,<8.3.36"},
        exposure=exposure,
    )


def go_spec(name="api-01", exposure="internal"):
    return AssetSpec(
        name=name,
        keywords=["go"],
        identifiers={
            "keywords": ["go"],
            "cpe": ["cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"],
            "versions": {"go": ["1.23.5"]},
        },
        version_ranges={"go": ">=1.23,<1.23.10"},
        exposure=exposure,
    )


@pytest.fixture()
def app(tmp_path):
    settings = Settings(
        sqlite_path=str(tmp_path / "api.db"),
        api_token=TOKEN,
    )
    return create_app(settings)


@pytest.fixture()
def client(app):
    return TestClient(app)


@pytest.fixture()
def session(app):
    factory = app.state.session_factory
    with factory() as db_session:
        yield db_session


@pytest.fixture()
def seeded(app, tmp_path):
    """Three CVEs: two matched on web-01 (P0 via KEV, P1), one on api-01 (P2).
    Returns (app, expected_cves_by_asset)."""
    factory = app.state.session_factory
    settings = app.state.settings
    with factory() as db_session:
        cve_p0, cve_p1, cve_p2 = "CVE-2026-000001", "CVE-2026-000002", "CVE-2026-000003"
        upsert_vulnerability(db_session, nvd_record(cve_p0, cvss=9.2))
        upsert_vulnerability(db_session, nvd_record(cve_p1, cvss=8.5))
        upsert_vulnerability(
            db_session, nvd_record(cve_p2, cvss=5.0, description="A Go flaw in golang.")
        )
        # cve_p2 must only match api-01 (Go): rebuild its CPE accordingly.
        go_record = nvd_record(cve_p2, cvss=5.0, description="A Go flaw in golang.")
        go_record.payload["configurations"] = [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "criteria": "cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "1.23.0",
                                "versionEndExcluding": "1.23.10",
                            }
                        ]
                    }
                ]
            }
        ]
        upsert_vulnerability(db_session, go_record)
        upsert_vulnerability(
            db_session,
            RawRecord(
                source="kev",
                external_id=cve_p0,
                payload={"cveID": cve_p0, "dateAdded": "2026-10-22T00:00:00.000Z"},
            ),
        )
        db_session.commit()
        vulns = list(db_session.scalars(select(Vulnerability)))
        specs = [php_spec("web-01", "internet-facing"), go_spec("api-01", "internal")]
        process_new_vulnerabilities(db_session, settings, vulns, specs)
        db_session.commit()
    return {"p0": cve_p0, "p1": cve_p1, "p2": cve_p2}


# ------------------------------------------------------------------- auth


def test_vulnerabilities_requires_token(client):
    assert client.get("/v1/vulnerabilities").status_code == 401
    assert client.get("/v1/vulnerabilities", headers=AUTH).status_code == 200


def test_alerts_requires_token(client):
    assert client.get("/v1/alerts").status_code == 401


def test_alert_detail_requires_token(client):
    assert client.get("/v1/alerts/1").status_code == 401


def test_wrong_token_rejected(client):
    response = client.get("/v1/vulnerabilities", headers={"Authorization": "Bearer nope"})
    assert response.status_code == 401


def test_health_is_public(client):
    assert client.get("/v1/health").status_code == 200


# --------------------------------------------------------------- filters


def test_filter_by_asset(client, seeded):
    response = client.get("/v1/vulnerabilities", params={"asset": "web-01"}, headers=AUTH)
    assert response.status_code == 200
    cves = {v["cve_id"] for v in items(response, "vulnerabilities")}
    assert cves == {seeded["p0"], seeded["p1"]}


def test_filter_by_asset_other(client, seeded):
    response = client.get("/v1/vulnerabilities", params={"asset": "api-01"}, headers=AUTH)
    cves = {v["cve_id"] for v in items(response, "vulnerabilities")}
    assert cves == {seeded["p2"]}


def test_filter_by_priority(client, seeded):
    response = client.get(
        "/v1/vulnerabilities", params={"priority": "P0"}, headers=AUTH
    )
    cves = {v["cve_id"] for v in items(response, "vulnerabilities")}
    assert cves == {seeded["p0"]}


def test_filter_by_priority_p2(client, seeded):
    # Both non-KEV confirmed matches (cvss 8.5 PHP and cvss 5.0 Go) land on P2.
    response = client.get(
        "/v1/vulnerabilities", params={"priority": "P2"}, headers=AUTH
    )
    cves = {v["cve_id"] for v in items(response, "vulnerabilities")}
    assert cves == {seeded["p1"], seeded["p2"]}


def test_filter_by_asset_and_priority(client, seeded):
    response = client.get(
        "/v1/vulnerabilities",
        params={"asset": "web-01", "priority": "P2"},
        headers=AUTH,
    )
    cves = {v["cve_id"] for v in items(response, "vulnerabilities")}
    assert cves == {seeded["p1"]}


def test_filter_by_since(client, seeded):
    # Fixtures carry lastModified=2026-10-22T06:00Z (naive-UTC in the DB).
    after_all = "2026-10-23T00:00:00Z"
    response = client.get("/v1/vulnerabilities", params={"since": after_all}, headers=AUTH)
    assert items(response, "vulnerabilities") == []

    before_all = "2026-10-21T00:00:00Z"
    response = client.get("/v1/vulnerabilities", params={"since": before_all}, headers=AUTH)
    assert len(items(response, "vulnerabilities")) == 3

    # Naive (timezone-less) timestamps are accepted too.
    response = client.get(
        "/v1/vulnerabilities", params={"since": "2026-10-21T00:00:00"}, headers=AUTH
    )
    assert len(items(response, "vulnerabilities")) == 3


def test_filter_unknown_asset_empty(client, seeded):
    response = client.get(
        "/v1/vulnerabilities", params={"asset": "nonexistent"}, headers=AUTH
    )
    assert items(response, "vulnerabilities") == []


def test_filter_unknown_priority_empty(client, seeded):
    response = client.get("/v1/vulnerabilities", params={"priority": "P3"}, headers=AUTH)
    assert items(response, "vulnerabilities") == []


def test_existing_filters_still_work(client, seeded):
    response = client.get("/v1/vulnerabilities", params={"kev": "true"}, headers=AUTH)
    cves = {v["cve_id"] for v in items(response, "vulnerabilities")}
    assert cves == {seeded["p0"]}


# ------------------------------------------------------- alert detail


def test_alert_detail_with_notification_history(client, seeded, session):
    alerts = list(session.scalars(select(Alert)))
    p0_alert = next(a for a in alerts if a.priority == "P0")
    response = client.get(f"/v1/alerts/{p0_alert.id}", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["priority"] == "P0"
    assert body["cve_id"] == seeded["p0"]
    assert body["asset"] == "web-01"
    history = body["notification_history"]
    assert {n["channel"] for n in history} == {"sms", "email"}


def test_alert_detail_404(client, seeded):
    response = client.get("/v1/alerts/99999", headers=AUTH)
    assert response.status_code == 404


# ------------------------------------------------------------ pagination


def test_pagination_limit_offset(client, seeded):
    response = client.get(
        "/v1/vulnerabilities", params={"limit": 1, "offset": 0}, headers=AUTH
    )
    assert len(items(response, "vulnerabilities")) == 1
    response = client.get(
        "/v1/vulnerabilities", params={"limit": 1, "offset": 1}, headers=AUTH
    )
    assert len(items(response, "vulnerabilities")) == 1
    ids_page1 = items(
        client.get("/v1/vulnerabilities", params={"limit": 2, "offset": 0}, headers=AUTH),
        "vulnerabilities",
    )
    ids_page2 = items(
        client.get("/v1/vulnerabilities", params={"limit": 2, "offset": 2}, headers=AUTH),
        "vulnerabilities",
    )
    assert len(ids_page1) == 2
    assert len(ids_page2) == 1
    all_cves = {v["cve_id"] for v in ids_page1 + ids_page2}
    assert all_cves == {seeded["p0"], seeded["p1"], seeded["p2"]}


def test_assets_pagination(client, seeded):
    response = client.get("/v1/assets", params={"limit": 1, "offset": 0}, headers=AUTH)
    assert len(items(response, "assets")) == 1
    response = client.get("/v1/assets", params={"limit": 1, "offset": 1}, headers=AUTH)
    assert len(items(response, "assets")) == 1


def test_alerts_pagination(client, seeded):
    response = client.get("/v1/alerts", params={"limit": 2, "offset": 0}, headers=AUTH)
    assert len(items(response, "alerts")) == 2


def test_version_endpoint_requires_token(client):
    assert client.get("/v1/version").status_code == 401
    # no CTI_IMAGE_TAG/CTI_CHART_VERSION in tests
    response = client.get("/v1/version", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["app"] == __version__
    assert body["image"] == "unknown"
    assert body["chart"] == "unknown"


def test_docs_and_openapi_require_token(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers=AUTH).status_code == 200


def test_metrics_requires_token(client):
    # /metrics exposes internal posture (alert counts, versions, routes): 401 without token.
    assert client.get("/metrics").status_code == 401


def test_metrics_expose_version_info(client):
    response = client.get("/metrics", headers=AUTH)
    assert response.status_code == 200
    expected = f'cti_version_info{{version="{__version__}"}} 1'
    assert expected in response.text


def test_metrics_middleware_quiet_on_client_disconnect():
    """A client disconnecting mid-request (gateway timeout) must not raise:
    the middleware answers 499 and logs at INFO, no ERROR traceback."""
    import asyncio

    import pytest
    from starlette.requests import Request

    from cti.api import ApiMetricsMiddleware
    from cti.metrics import get_metrics

    class FakeApp:
        def __init__(self):
            self.state = type("State", (), {"metrics": get_metrics()})()

        async def __call__(self, scope, receive, send):
            raise AssertionError("downstream should not run")

    async def call_next_disconnect(request):
        raise RuntimeError("No response returned.")

    async def call_next_real_bug(request):
        raise RuntimeError("a genuine bug")

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/inventory/reload",
        "scheme": "https",
        "server": ("cti.example.com", 443),
        "headers": [],
        "app": FakeApp(),
    }
    request = Request(scope)
    middleware = ApiMetricsMiddleware(app=FakeApp())
    response = asyncio.run(middleware.dispatch(request, call_next_disconnect))
    assert response.status_code == 499
    with pytest.raises(RuntimeError, match="a genuine bug"):
        asyncio.run(middleware.dispatch(request, call_next_real_bug))


def test_inventory_reload_requires_token(client):
    response = client.post("/v1/inventory/reload")
    assert response.status_code == 401


# ------------------------------------------------- test notifications (admin)


def test_test_notifications_requires_token(client):
    response = client.post("/v1/admin/test-notifications")
    assert response.status_code == 401


def test_test_notifications_sends_sms_and_email(client, monkeypatch):
    from cti.notify import dispatcher

    sent = {"sms": [], "email": []}
    monkeypatch.setattr(
        dispatcher.sms_channel, "send_sms", lambda s, body: sent["sms"].append(body) or "sms-test"
    )
    monkeypatch.setattr(
        dispatcher.email_channel,
        "send_email",
        lambda s, subj, body: sent["email"].append(subj) or "email-test",
    )
    response = client.post("/v1/admin/test-notifications", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["sms"]["status"] == "sent"
    assert body["sms"]["provider_message_id"] == "sms-test"
    assert body["email"]["status"] == "sent"
    assert len(sent["sms"]) == 1 and len(sent["email"]) == 1


def test_test_notifications_channel_failure_is_reported_not_raised(client, monkeypatch):
    from cti.notify import dispatcher
    from cti.notify.sms import SmsError

    def broken_sms(settings, body):
        raise SmsError("Free Mobile SMS rejected (403): wrong credentials", status_code=403)

    monkeypatch.setattr(dispatcher.sms_channel, "send_sms", broken_sms)
    monkeypatch.setattr(
        dispatcher.email_channel, "send_email", lambda s, subj, body: "email-test"
    )
    response = client.post("/v1/admin/test-notifications", headers=AUTH)
    assert response.status_code == 200  # the failing channel does not fail the request
    body = response.json()
    assert body["sms"]["status"] == "failed"
    assert "403" in body["sms"]["error"]
    # CodeQL information-exposure: the raw exception message must not be
    # echoed to the client (it can embed the request URL / credentials).
    assert "wrong credentials" not in body["sms"]["error"]
    assert body["sms"]["error"] == "SmsError (HTTP 403)"
    assert body["email"]["status"] == "sent"


def test_test_notifications_reports_real_provider_ids(client, app, monkeypatch):
    # Issue #41 regression: with both channels configured and only the
    # transports mocked, the endpoint must report "sent" with a non-empty
    # provider_message_id per channel — not "skipped" with "".
    settings = Settings(
        sqlite_path=app.state.settings.sqlite_path,
        api_token=TOKEN,
        smtp_host="smtp.example.com",
        smtp_port=587,
        email_from="noreply@example.com",
        email_to=["oncall@example.com"],
        sms_provider="free",
        sms_user="12345678",
        sms_password="api-key",
    )
    monkeypatch.setattr(app.state, "settings", settings)

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            pass

        def starttls(self):
            pass

        def login(self, user, password):
            pass

        def sendmail(self, frm, to, msg):
            pass

    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            pass

    class FakeHttpxClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, params=None, json=None, auth=None):
            return FakeResponse()

    monkeypatch.setattr("smtplib.SMTP", FakeSMTP)
    monkeypatch.setattr("cti.notify.sms.httpx.Client", FakeHttpxClient)

    response = client.post("/v1/admin/test-notifications", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["sms"]["status"] == "sent"
    assert body["sms"]["provider_message_id"].startswith("free-")
    assert body["email"]["status"] == "sent"
    assert body["email"]["provider_message_id"].startswith("<")
    assert "@example.com>" in body["email"]["provider_message_id"]


def test_inventory_reload_recorrelates(client):
    # The fixture inventory (tests/fixtures/inventory.yaml) declares 2 assets.
    response = client.post("/v1/inventory/reload", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["assets"] == 2
    expected = {"vulnerabilities", "matches", "superseded_alerts", "removed_matches", "notified"}
    assert expected <= set(body)


# ------------------------------------------------------------- alert ack


def test_ack_alert(client, seeded):
    alerts = items(client.get("/v1/alerts", headers=AUTH), "alerts")
    assert alerts
    alert_id = alerts[0]["id"]
    assert alerts[0]["acknowledged_at"] is None
    assert alerts[0]["acknowledged_by"] is None

    r = client.post(f"/v1/alerts/{alert_id}/ack", headers=AUTH, json={"by": "nicolas"})
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == alert_id
    assert body["acknowledged_by"] == "nicolas"
    assert body["acknowledged_at"]

    acked = items(client.get("/v1/alerts?acknowledged=true", headers=AUTH), "alerts")
    assert [a["id"] for a in acked] == [alert_id]
    unacked = items(client.get("/v1/alerts?acknowledged=false", headers=AUTH), "alerts")
    assert alert_id not in [a["id"] for a in unacked]

    detail = client.get(f"/v1/alerts/{alert_id}", headers=AUTH).json()
    assert detail["acknowledged_by"] == "nicolas"


def test_ack_alert_requires_token(client, seeded):
    alerts = items(client.get("/v1/alerts", headers=AUTH), "alerts")
    assert client.post(f"/v1/alerts/{alerts[0]['id']}/ack").status_code == 401


def test_ack_unknown_alert_404(client, seeded):
    assert client.post("/v1/alerts/999999/ack", headers=AUTH).status_code == 404
