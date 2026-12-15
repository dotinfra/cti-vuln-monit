"""MCP server tests (FR-8, issue #11): streamable HTTP packaging of the five
tools, bearer-token protection of the mount, graceful absence of the mcp
package, and the DNS-rebinding host allowlist."""

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from cti.api import create_app
from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.db.models import Vulnerability
from cti.pipeline.match import AssetSpec
from cti.pipeline.normalize import upsert_vulnerability
from cti.scheduler import process_new_vulnerabilities

TOKEN = "mcp-test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
CVE_ID = "CVE-2026-109625"

pytest.importorskip("mcp", reason="mcp extra required for these tests")


def make_settings(tmp_path):
    return Settings(
        sqlite_path=str(tmp_path / "mcp.db"),
        api_token=TOKEN,
        scheduler_enabled=False,
        mcp_allowed_hosts=["testserver"],
    )


def parse_sse(text: str) -> dict | None:
    for line in text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    return None


@pytest.fixture()
def client(tmp_path):
    app = create_app(make_settings(tmp_path))
    with TestClient(app) as test_client:
        yield test_client, app


def mcp_session(client):
    """Initialize an MCP session over streamable HTTP; returns auth+session headers."""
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
    session_id = response.headers.get("mcp-session-id")
    assert session_id
    headers = {**AUTH, "mcp-session-id": session_id}
    client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers=headers,
        follow_redirects=True,
    )
    return headers


def seed(app):
    factory = app.state.session_factory
    settings = app.state.settings
    with factory() as session:
        upsert_vulnerability(
            session,
            RawRecord(
                source="nvd",
                external_id=CVE_ID,
                payload={
                    "id": CVE_ID,
                    "descriptions": [{"lang": "en", "value": "PHP pre-auth RCE."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.2, "vectorString": "AV:N"}}
                        ]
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
            ),
        )
        session.commit()
        vuln = session.scalar(select(Vulnerability))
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
        process_new_vulnerabilities(session, settings, [vuln], specs)
        session.commit()


# ---------------------------------------------------------------- auth


def test_mcp_requires_bearer_token(client):
    test_client, _ = client
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    response = test_client.post("/mcp", json=init, follow_redirects=True)
    assert response.status_code == 401
    response = test_client.post(
        "/mcp", json=init, headers={"Authorization": "Bearer wrong"}, follow_redirects=True
    )
    assert response.status_code == 401


def test_mcp_with_token_initializes(client):
    test_client, _ = client
    headers = mcp_session(test_client)
    assert headers.get("mcp-session-id")


# ------------------------------------------------------- five tools


def test_mcp_lists_tools(client):
    test_client, _ = client
    headers = mcp_session(test_client)
    response = test_client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        headers=headers,
        follow_redirects=True,
    )
    tools = parse_sse(response.text)["result"]["tools"]
    assert sorted(t["name"] for t in tools) == [
        "acknowledge_alert",
        "get_alert",
        "get_alert_history",
        "get_asset_exposure",
        "get_connector_log",
        "get_version",
        "list_alerts",
        "list_assets",
        "list_sources",
        "query_vulnerabilities",
        "reload_inventory",
        "test_notifications",
    ]


def _call_tool(test_client, headers, tool_id, name, arguments):
    response = test_client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": tool_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        headers=headers,
        follow_redirects=True,
    )
    return parse_sse(response.text)["result"]


def test_mcp_list_sources(client):
    test_client, _ = client
    headers = mcp_session(test_client)
    result = _call_tool(test_client, headers, 20, "list_sources", {})
    assert result["isError"] is False
    import json as _json

    payload = _json.loads(result["content"][0]["text"])
    names = [s["source"] for s in payload["sources"]]
    assert names == ["nvd", "kev", "osv", "certfr", "epss", "ghsa", "cveorg", "ubuntu", "sbom"]
    assert all("log_available" in s for s in payload["sources"])
    # last run timestamps (connector_state <source>_last_run_ok / _last_run_failed)
    assert all("last_run_ok" in s and "last_run_failed" in s for s in payload["sources"])


def test_mcp_get_connector_log_unknown_source(client):
    test_client, _ = client
    headers = mcp_session(test_client)
    result = _call_tool(test_client, headers, 21, "get_connector_log", {"source": "nope"})
    assert result["isError"] is False
    assert "unknown source" in result["content"][0]["text"]


def test_mcp_get_connector_log_reads_bucket(client, monkeypatch):
    test_client, app = client
    app.state.settings.s3_access_key = "k"
    app.state.settings.s3_secret_key = "s"
    monkeypatch.setattr(
        "cti.storage.object_storage.ObjectStorage.get_bytes",
        lambda self, key: b"l1\nl2\nl3",
    )
    headers = mcp_session(test_client)
    result = _call_tool(test_client, headers, 22, "get_connector_log", {"source": "ghsa"})
    assert result["isError"] is False
    import json as _json

    payload = _json.loads(result["content"][0]["text"])
    assert payload["source"] == "ghsa"
    assert payload["key"] == "logs/ghsa.log"
    assert payload["lines"] == ["l1", "l2", "l3"]


def test_mcp_query_vulnerabilities(client):
    test_client, app = client
    seed(app)
    headers = mcp_session(test_client)
    response = test_client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "query_vulnerabilities", "arguments": {"cve_id": CVE_ID}},
        },
        headers=headers,
        follow_redirects=True,
    )
    result = parse_sse(response.text)["result"]
    assert result["isError"] is False
    assert CVE_ID in result["content"][0]["text"]


def test_mcp_get_version(client):
    test_client, _ = client
    headers = mcp_session(test_client)
    response = test_client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "get_version", "arguments": {}},
        },
        headers=headers,
        follow_redirects=True,
    )
    result = parse_sse(response.text)["result"]
    assert result["isError"] is False
    text = result["content"][0]["text"]
    assert '"app"' in text and '"image"' in text and '"chart"' in text


def test_mcp_test_notifications(client, monkeypatch):
    from cti.notify import dispatcher

    sent = {"sms": 0, "email": 0}
    monkeypatch.setattr(
        dispatcher.sms_channel, "send_sms", lambda s, body: sent.__setitem__("sms", 1) or "sms-1"
    )
    def fake_email(s, subj, body):
        sent["email"] = 1
        return "email-1"

    monkeypatch.setattr(dispatcher.email_channel, "send_email", fake_email)
    test_client, _ = client
    headers = mcp_session(test_client)
    response = test_client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "test_notifications", "arguments": {}},
        },
        headers=headers,
        follow_redirects=True,
    )
    result = parse_sse(response.text)["result"]
    assert result["isError"] is False
    payload = json.loads(result["content"][0]["text"])
    assert payload["sms"]["status"] == "sent"
    assert payload["email"]["status"] == "sent"
    assert sent == {"sms": 1, "email": 1}


def test_mcp_get_asset_exposure(client):
    test_client, app = client
    seed(app)
    headers = mcp_session(test_client)
    response = test_client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "get_asset_exposure", "arguments": {"asset_name": "web-01"}},
        },
        headers=headers,
        follow_redirects=True,
    )
    result = parse_sse(response.text)["result"]
    assert result["isError"] is False
    assert "web-01" in result["content"][0]["text"]


def test_mcp_get_alert_history(client):
    test_client, app = client
    seed(app)
    headers = mcp_session(test_client)
    response = test_client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "get_alert_history", "arguments": {"cve_id": CVE_ID}},
        },
        headers=headers,
        follow_redirects=True,
    )
    result = parse_sse(response.text)["result"]
    assert result["isError"] is False
    assert "P0" in result["content"][0]["text"] or "P1" in result["content"][0]["text"]


def test_mcp_reload_inventory(client, tmp_path):
    test_client, app = client
    inventory = tmp_path / "inventory.yaml"
    inventory.write_text(
        "assets:\n  - name: web-01\n    identifiers:\n      keywords: [php]\n"
    )
    app.state.settings.inventory_path = str(inventory)
    headers = mcp_session(test_client)
    response = test_client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "reload_inventory", "arguments": {}},
        },
        headers=headers,
        follow_redirects=True,
    )
    result = parse_sse(response.text)["result"]
    assert result["isError"] is False
    assert "web-01" in result["content"][0]["text"] or "1" in result["content"][0]["text"]


def test_mcp_reload_persists_assets_for_exposure(client, tmp_path):
    """Issue #29: reload_inventory via MCP must persist the assets in the DB so
    that get_asset_exposure finds them even before any vulnerability match."""
    test_client, app = client
    inventory = tmp_path / "inventory.yaml"
    inventory.write_text(
        "assets:\n  - name: kubernetes\n    identifiers:\n      keywords: [kubernetes]\n"
    )
    app.state.settings.inventory_path = str(inventory)
    headers = mcp_session(test_client)
    result = None
    for tool, args, req_id in (
        ("reload_inventory", {}, 10),
        ("get_asset_exposure", {"asset_name": "kubernetes"}, 11),
    ):
        response = test_client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": args},
            },
            headers=headers,
            follow_redirects=True,
        )
        result = parse_sse(response.text)["result"]
        assert result["isError"] is False
    assert "unknown asset" not in result["content"][0]["text"]
    assert "kubernetes" in result["content"][0]["text"]


def test_mcp_unknown_asset_returns_error_payload(client):
    test_client, _ = client
    headers = mcp_session(test_client)
    response = test_client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "get_asset_exposure",
                "arguments": {"asset_name": "ghost"},
            },
        },
        headers=headers,
        follow_redirects=True,
    )
    result = parse_sse(response.text)["result"]
    assert "unknown asset" in result["content"][0]["text"]


# ------------------------------------------------- graceful absence


def test_app_starts_without_mcp_package(tmp_path, monkeypatch):
    """With the mcp import broken, create_app must still succeed and the app
    must answer REST endpoints (graceful absence, architecture doc 6.4)."""
    import cti.api.mcp as mcp_module

    original = mcp_module._make_mcp_server

    def broken():
        return None, "simulated missing mcp package"

    monkeypatch.setattr(mcp_module, "_make_mcp_server", broken)
    app = create_app(make_settings(tmp_path))
    assert getattr(app.state, "mcp_subapp", None) is None
    with TestClient(app) as test_client:
        response = test_client.get("/v1/health")
        assert response.status_code == 200
        response = test_client.get(
            "/v1/vulnerabilities", headers={"Authorization": f"Bearer {TOKEN}"}
        )
        assert response.status_code == 200
    monkeypatch.setattr(mcp_module, "_make_mcp_server", original)


def test_mcp_acknowledge_alert(client):
    test_client, app = client
    seed(app)
    headers = mcp_session(test_client)
    from sqlalchemy import select as _select

    from cti.db.models import Alert

    with app.state.session_factory() as session:
        alert_id = session.scalar(_select(Alert.id).where(Alert.superseded_by.is_(None)))
    result = _call_tool(
        test_client, headers, 30, "acknowledge_alert", {"alert_id": alert_id, "by": "nicolas"}
    )
    payload = json.loads(result["content"][0]["text"])
    assert payload["id"] == alert_id
    assert payload["acknowledged_by"] == "nicolas"
    assert payload["acknowledged_at"]

    # history reflects the ack (robust to both MCP serializations: one JSON
    # blob or one content block per list item)
    result = _call_tool(test_client, headers, 31, "get_alert_history", {"cve_id": CVE_ID})
    raw = " ".join(c.get("text", "") for c in result["content"])
    assert "nicolas" in raw
    assert "acknowledged_by" in raw

    # unknown alert -> error payload, not a crash
    result = _call_tool(test_client, headers, 32, "acknowledge_alert", {"alert_id": 999999})
    payload = json.loads(result["content"][0]["text"])
    assert "error" in payload


def _tool_items(result):
    """FastMCP serializes a list return as one text content item per element."""
    return [json.loads(c["text"]) for c in result["content"]]


def test_mcp_list_assets_list_alerts_get_alert(client):
    test_client, app = client
    seed(app)
    headers = mcp_session(test_client)

    result = _call_tool(test_client, headers, 30, "list_assets", {})
    assert result["isError"] is False
    assets = _tool_items(result)
    assert any(a["name"] == "web-01" and a["matches"] >= 1 for a in assets)

    result = _call_tool(test_client, headers, 31, "list_alerts", {})
    assert result["isError"] is False
    alerts = _tool_items(result)
    assert alerts and alerts[0]["cve_id"] == CVE_ID and alerts[0]["asset"] == "web-01"

    result = _call_tool(test_client, headers, 32, "list_alerts", {"priority": "P3"})
    alerts_p3 = _tool_items(result)
    assert all(a["priority"] == "P3" for a in alerts_p3)

    alert_id = alerts[0]["id"]
    result = _call_tool(test_client, headers, 33, "get_alert", {"alert_id": alert_id})
    assert result["isError"] is False
    detail = json.loads(result["content"][0]["text"])
    assert detail["id"] == alert_id
    assert detail["cve_id"] == CVE_ID
    assert "notification_history" in detail

    result = _call_tool(test_client, headers, 34, "get_alert", {"alert_id": 99999})
    assert "alert not found" in result["content"][0]["text"]
