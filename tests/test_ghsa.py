"""Tests for the GHSA connector."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import httpx
import pytest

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


def test_ghsa_updated_filter_timestamp_format():
    """GitHub rejects microseconds in the updated date filter with HTTP 422."""
    import re

    client = MagicMock()
    client.get.return_value = _mock_response([])
    conn = GhsaConnector(client)
    conn.fetch()
    params = client.get.call_args.kwargs["params"]
    assert re.fullmatch(r">=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", params["updated"])


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def test_ghsa_paginates_until_window_exhausted():
    """Full pages are followed (page param) until an advisory older than the
    lookback window is met: nothing updated inside the window is skipped."""
    recent = _iso(datetime.now(UTC))
    old = _iso(datetime.now(UTC) - timedelta(days=10))
    page1 = [{"ghsa_id": f"GHSA-p1-{i:03d}", "updated_at": recent} for i in range(100)]
    page2 = [{"ghsa_id": "GHSA-old-1", "updated_at": old}]
    client = MagicMock()
    client.get.side_effect = [_mock_response(page1), _mock_response(page2)]
    conn = GhsaConnector(client)
    records = conn.fetch()
    assert len(records) == 100
    assert client.get.call_count == 2
    pages = [c.kwargs["params"]["page"] for c in client.get.call_args_list]
    assert pages == [1, 2]


def test_ghsa_dedups_across_pages():
    """An advisory updated while paging can appear on two pages: dedup by ghsa_id."""
    recent = _iso(datetime.now(UTC))
    dup = {"ghsa_id": "GHSA-dup", "updated_at": recent}
    page1 = [dup] + [{"ghsa_id": f"GHSA-x-{i:03d}", "updated_at": recent} for i in range(99)]
    page2 = [dup, {"ghsa_id": "GHSA-new", "updated_at": recent}]  # partial page: stop
    client = MagicMock()
    client.get.side_effect = [_mock_response(page1), _mock_response(page2)]
    conn = GhsaConnector(client)
    records = conn.fetch()
    ids = [r.external_id for r in records]
    assert len(ids) == 101
    assert len(set(ids)) == 101
    assert "GHSA-dup" in ids and "GHSA-new" in ids


def test_ghsa_stops_at_first_out_of_window_advisory():
    """The list is sorted by updated desc: the first advisory older than the
    window ends the fetch even mid-page."""
    recent = _iso(datetime.now(UTC))
    old = _iso(datetime.now(UTC) - timedelta(days=10))
    client = MagicMock()
    client.get.return_value = _mock_response(
        [
            {"ghsa_id": "GHSA-new-1", "updated_at": recent},
            {"ghsa_id": "GHSA-old-1", "updated_at": old},
            {"ghsa_id": "GHSA-old-2", "updated_at": old},
        ]
    )
    conn = GhsaConnector(client)
    records = conn.fetch()
    assert [r.external_id for r in records] == ["GHSA-new-1"]
    assert client.get.call_count == 1


def test_ghsa_page_failure_keeps_records_so_far_and_marks_truncated():
    """A page failing after page 1 succeeded must not discard the advisories
    already retrieved: they are returned with truncated=True; the lookback
    window overlaps on the next run, so nothing is skipped."""
    recent = _iso(datetime.now(UTC))
    page1 = [{"ghsa_id": f"GHSA-p1-{i:03d}", "updated_at": recent} for i in range(100)]
    client = MagicMock()
    client.get.side_effect = [_mock_response(page1), httpx.ConnectError("boom")]
    conn = GhsaConnector(client)
    records = conn.fetch()
    assert len(records) == 100
    assert conn.truncated is True
    assert client.get.call_count == 2


def test_ghsa_first_page_failure_raises():
    client = MagicMock()
    client.get.side_effect = httpx.ConnectError("boom")
    conn = GhsaConnector(client)
    with pytest.raises(httpx.ConnectError):
        conn.fetch()
