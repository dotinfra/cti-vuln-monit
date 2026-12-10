"""HAL/HATEOAS API tests: entry point, _links/_embedded, uniform errors,
uniform query conventions (limit/offset + next/prev, sort, fields), and the
application/hal+json media type on every API response (except /metrics)."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from cti.api import create_app
from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.db.models import Alert, Vulnerability
from cti.pipeline.match import AssetSpec
from cti.pipeline.normalize import upsert_vulnerability
from cti.scheduler import process_new_vulnerabilities

TOKEN = "hal-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
HAL = "application/hal+json"


def nvd_record(cve, cvss=8.5):
    return RawRecord(
        source="nvd",
        external_id=cve,
        payload={
            "id": cve,
            "descriptions": [{"lang": "en", "value": "PHP pre-auth RCE."}],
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


@pytest.fixture()
def client(tmp_path):
    settings = Settings(sqlite_path=str(tmp_path / "hal.db"), api_token=TOKEN)
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client, app


@pytest.fixture()
def seeded(client):
    test_client, app = client
    factory = app.state.session_factory
    with factory() as session:
        upsert_vulnerability(session, nvd_record("CVE-2026-100001", cvss=9.2))
        upsert_vulnerability(session, nvd_record("CVE-2026-100002", cvss=7.1))
        session.commit()
        vulns = list(session.scalars(select(Vulnerability)))
        specs = [
            AssetSpec(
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
        ]
        process_new_vulnerabilities(session, app.state.settings, vulns, specs)
        session.commit()
    return test_client, app


def test_root_entry_point_lists_starting_links(client):
    test_client, _ = client
    r = test_client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(HAL)
    links = r.json()["_links"]
    assert links["self"]["href"].endswith("/")
    for name in ("health", "version", "vulnerabilities", "assets", "alerts", "metrics"):
        assert name in links and links[name]["href"]
    # actions carry their HTTP method explicitly
    assert links["inventory:reload"]["method"] == "POST"
    assert links["admin:snapshot"]["method"] == "POST"
    assert links["admin:test-notifications"]["method"] == "POST"


def test_health_public_and_version_authenticated_are_hal(client):
    test_client, _ = client
    r = test_client.get("/v1/health")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(HAL)
    assert "_links" in r.json() and "self" in r.json()["_links"]
    assert test_client.get("/v1/version").status_code == 401
    r = test_client.get("/v1/version", headers=AUTH)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(HAL)


def test_collection_has_embedded_items_page_and_pagination_links(seeded):
    test_client, _ = seeded
    r = test_client.get("/v1/vulnerabilities?limit=1&offset=0", headers=AUTH)
    assert r.headers["content-type"].startswith(HAL)
    body = r.json()
    assert set(body["_embedded"]["vulnerabilities"][0]["_links"]) >= {"self", "collection"}
    assert body["page"] == {"total": 2, "limit": 1, "offset": 0}
    assert "next" in body["_links"] and "prev" not in body["_links"]
    r2 = test_client.get("/v1/vulnerabilities?limit=1&offset=1", headers=AUTH)
    assert "prev" in r2.json()["_links"] and "next" not in r2.json()["_links"]


def test_sort_and_fields_conventions(seeded):
    test_client, _ = seeded
    r = test_client.get("/v1/vulnerabilities?sort=-cvss_score", headers=AUTH)
    scores = [v["cvss_score"] for v in r.json()["_embedded"]["vulnerabilities"]]
    assert scores == sorted(scores, reverse=True)
    r = test_client.get("/v1/vulnerabilities?fields=cve_id", headers=AUTH)
    item = r.json()["_embedded"]["vulnerabilities"][0]
    assert "cve_id" in item and "title" not in item and "_links" in item


def test_alert_resource_has_related_links_embedded_and_ack_action(seeded):
    test_client, app = seeded
    factory = app.state.session_factory
    with factory() as session:
        alert = session.scalars(select(Alert)).first()
        alert_id = alert.id
    r = test_client.get(f"/v1/alerts/{alert_id}", headers=AUTH)
    body = r.json()
    assert body["_links"]["self"]["href"].endswith(f"/v1/alerts/{alert_id}")
    assert body["_links"]["ack"]["method"] == "POST"
    assert body["_links"]["asset"]["href"].endswith("/v1/assets/web-01")
    assert body["_links"]["vulnerability"]["href"].endswith("cve_id=CVE-2026-100001")
    assert body["_embedded"]["asset"]["name"] == "web-01"
    assert "vulnerability" in body["_embedded"]


def test_alert_collection_items_link_to_detail_and_ack(seeded):
    test_client, _ = seeded
    r = test_client.get("/v1/alerts", headers=AUTH)
    item = r.json()["_embedded"]["alerts"][0]
    assert item["_links"]["self"]["href"].endswith(f"/v1/alerts/{item['id']}")
    assert item["_links"]["ack"]["method"] == "POST"


def test_asset_detail_resource_and_404(seeded):
    test_client, _ = seeded
    r = test_client.get("/v1/assets/web-01", headers=AUTH)
    assert r.status_code == 200
    assert r.json()["name"] == "web-01"
    assert r.json()["_links"]["alerts"]["href"].endswith("/v1/alerts?asset=web-01")
    r = test_client.get("/v1/assets/nope", headers=AUTH)
    assert r.status_code == 404
    assert r.headers["content-type"].startswith(HAL)
    err = r.json()["error"]
    assert err["status"] == 404 and err["code"] == "not_found" and err["message"]


def test_errors_are_uniform(seeded):
    test_client, _ = seeded
    # 401 unauthenticated
    r = test_client.get("/v1/alerts")
    assert r.status_code == 401
    assert r.headers["content-type"].startswith(HAL)
    assert r.json()["error"]["code"] == "unauthorized"
    # 404 unknown route
    r = test_client.get("/v1/does-not-exist", headers=AUTH)
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
    # 422 invalid query (limit above max)
    r = test_client.get("/v1/alerts?limit=99999", headers=AUTH)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"


def test_ack_action_returns_hal_resource_with_method(seeded):
    test_client, app = seeded
    factory = app.state.session_factory
    with factory() as session:
        alert_id = session.scalars(select(Alert)).first().id
    r = test_client.post(f"/v1/alerts/{alert_id}/ack", headers=AUTH, json={"by": "hal"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(HAL)
    body = r.json()
    assert body["acknowledged_by"] == "hal"
    assert body["_links"]["self"]["method"] == "POST"
    assert body["_links"]["alert"]["href"].endswith(f"/v1/alerts/{alert_id}")


def test_metrics_stays_prometheus_text(seeded):
    test_client, _ = seeded
    r = test_client.get("/metrics", headers=AUTH)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
