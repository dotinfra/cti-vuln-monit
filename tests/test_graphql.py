"""GraphQL API tests (/graphql): bearer auth on everything (only REST
/v1/health stays public), introspection enabled, queries/mutations over the
shared cti.queries data, and uniform errors (extensions.code)."""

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

TOKEN = "gql-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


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
    settings = Settings(sqlite_path=str(tmp_path / "gql.db"), api_token=TOKEN)
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client, app


@pytest.fixture()
def seeded(client):
    test_client, app = client
    factory = app.state.session_factory
    with factory() as session:
        upsert_vulnerability(session, nvd_record("CVE-2026-200001", cvss=9.2))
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


def gql(client, query, headers=AUTH, variables=None):
    return client.post(
        "/graphql", json={"query": query, "variables": variables or {}}, headers=headers
    )


def test_graphql_requires_token(client):
    test_client, _ = client
    r = test_client.post("/graphql", json={"query": "{ version { app } }"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"


def test_health_stays_public(client):
    test_client, _ = client
    assert test_client.get("/v1/health").status_code == 200


def test_introspection_enabled(seeded):
    test_client, _ = seeded
    r = gql(test_client, "{ __schema { queryType { name } mutationType { name } } }")
    assert r.status_code == 200
    body = r.json()
    assert "errors" not in body
    assert body["data"]["__schema"]["queryType"]["name"] == "Query"
    assert body["data"]["__schema"]["mutationType"]["name"] == "Mutation"


def test_queries_over_shared_data(seeded):
    test_client, app = seeded
    r = gql(test_client, "{ version { app } assets { name matches } sources { source } }")
    assert r.status_code == 200
    data = r.json()["data"]
    assert data["assets"][0]["name"] == "web-01"
    assert any(s["source"] == "nvd" for s in data["sources"])

    r = gql(
        test_client,
        "{ alerts { id priority cveId asset acknowledgedAt } "
        'vulnerabilities(cveId: "CVE-2026-200001") { cveId cvssScore kev } }',
    )
    body = r.json()
    assert "errors" not in body
    alerts = body["data"]["alerts"]
    assert alerts and alerts[0]["cveId"] == "CVE-2026-200001" and alerts[0]["asset"] == "web-01"
    assert body["data"]["vulnerabilities"][0]["cvssScore"] == 9.2

    alert_id = alerts[0]["id"]
    r = gql(test_client, f"{{ alert(id: {alert_id}) {{ id kind reasons }} }}")
    assert r.json()["data"]["alert"]["id"] == alert_id


def test_alert_not_found_uniform_error(seeded):
    test_client, _ = seeded
    r = gql(test_client, "{ alert(id: 99999) { id } }")
    assert r.status_code == 200  # GraphQL 200 + errors[]
    err = r.json()["errors"][0]
    assert err["extensions"]["code"] == "NOT_FOUND"
    assert err["extensions"]["http"] == 404


def test_mutation_ack_alert(seeded):
    test_client, app = seeded
    factory = app.state.session_factory
    with factory() as session:
        alert_id = session.scalars(select(Alert)).first().id
    r = gql(
        test_client,
        'mutation($id: Int!) { ackAlert(id: $id, by: "graphql") { id acknowledgedBy } }',
        variables={"id": alert_id},
    )
    body = r.json()
    assert "errors" not in body
    assert body["data"]["ackAlert"]["acknowledgedBy"] == "graphql"
    with factory() as session:
        assert session.get(Alert, alert_id).acknowledged_by == "graphql"

    r = gql(test_client, "mutation { ackAlert(id: 99999) { id } }")
    assert r.json()["errors"][0]["extensions"]["code"] == "NOT_FOUND"


def test_mutation_reload_inventory(seeded):
    test_client, _ = seeded
    r = gql(test_client, "mutation { reloadInventory { assets matches notified } }")
    body = r.json()
    assert "errors" not in body
    assert body["data"]["reloadInventory"]["assets"] >= 1
