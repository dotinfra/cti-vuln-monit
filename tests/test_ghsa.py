"""Tests for the GHSA connector."""

from __future__ import annotations

from unittest.mock import MagicMock

from cti.connectors.ghsa import GhsaConnector


def _mock_response(json_data, status_code=200, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data
    resp.headers = headers or {}
    resp.raise_for_status = MagicMock()
    return resp


def test_ghsa_fetch_returns_records():
    client = MagicMock()
    # GET /advisories returns a bare JSON array (no {"items": ...} envelope)
    client.get.return_value = _mock_response([
        {
            "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
            "identifiers": [{"type": "CVE", "value": "CVE-2026-124275"}],
            "summary": "RCE",
            "severity": "high",
        },
        {
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "cve_id": "CVE-2026-126533",
            "summary": "Token leak",
            "severity": "critical",
        },
    ])
    conn = GhsaConnector(client)
    records = conn.fetch()
    assert len(records) == 2
    assert records[0].source == "ghsa"
    assert records[0].external_id == "GHSA-xxxx-yyyy-zzzz"


def test_ghsa_fetch_304_returns_none():
    client = MagicMock()
    client.get.return_value = _mock_response([], status_code=304)
    conn = GhsaConnector(client)
    assert conn.fetch() is None


def test_ghsa_fetch_with_cve_filter():
    client = MagicMock()
    client.get.return_value = _mock_response([])
    conn = GhsaConnector(client)
    conn.fetch(cves=["CVE-2026-124275"])
    call_params = client.get.call_args.kwargs.get("params", {})
    assert call_params.get("cve_id") == "CVE-2026-124275"
