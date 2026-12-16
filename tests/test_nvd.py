"""NVD connector tests (FR-1, issue #2): API key header, incremental
lastModStartDate window, pagination, and 403/429 exponential backoff."""

from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

from cti.connectors.nvd import API_URL, NvdConnector

NOW = datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)


def page(cve_ids, total=None, page_size=None):
    total = total if total is not None else len(cve_ids)
    return {
        "totalResults": total,
        "resultsPerPage": page_size if page_size is not None else len(cve_ids),
        "vulnerabilities": [{"cve": {"id": c}} for c in cve_ids],
    }


def make_connector(**kwargs):
    kwargs.setdefault("backoff_base", 0.0)  # no real sleeping in tests
    return NvdConnector(httpx.Client(), **kwargs)


def test_api_key_sent_as_header():
    connector = make_connector(api_key="secret-key")
    assert connector._headers == {"apiKey": "secret-key"}


def test_no_api_key_no_header():
    assert make_connector()._headers == {}


@respx.mock
def test_fetch_returns_records_and_window_end():
    respx.get(API_URL).mock(return_value=httpx.Response(200, json=page(["CVE-1"])))
    records, anchor = make_connector(api_key="k").fetch()
    assert [r.external_id for r in records] == ["CVE-1"]
    assert anchor is not None
    assert anchor.tzinfo is not None


@respx.mock
def test_incremental_window_uses_last_mod_since():
    respx.get(API_URL).mock(return_value=httpx.Response(200, json=page([])))
    since = NOW - timedelta(minutes=30)
    make_connector().fetch(last_mod_since=since)
    params = dict(respx.get(API_URL).calls.last.request.url.params)
    assert params["lastModStartDate"] == "2026-10-23T11:30:00.000"


@respx.mock
def test_default_window_is_lookback():
    respx.get(API_URL).mock(return_value=httpx.Response(200, json=page([])))
    with_freeze = make_connector(lookback_hours=48)
    with_freeze.fetch()
    params = dict(respx.get(API_URL).calls.last.request.url.params)
    start = datetime.strptime(params["lastModStartDate"], "%Y-%m-%dT%H:%M:%S.000")
    end = datetime.strptime(params["lastModEndDate"], "%Y-%m-%dT%H:%M:%S.000")
    assert end - start == timedelta(hours=48)


@respx.mock
def test_window_capped_at_120_days():
    respx.get(API_URL).mock(return_value=httpx.Response(200, json=page([])))
    make_connector(lookback_hours=24 * 400).fetch()
    params = dict(respx.get(API_URL).calls.last.request.url.params)
    start = datetime.strptime(params["lastModStartDate"], "%Y-%m-%dT%H:%M:%S.000")
    end = datetime.strptime(params["lastModEndDate"], "%Y-%m-%dT%H:%M:%S.000")
    assert timedelta(days=119) < end - start <= timedelta(days=120)


@respx.mock
def test_pagination_follows_start_index():
    route = respx.get(API_URL)
    route.side_effect = [
        httpx.Response(200, json=page([f"CVE-{i}" for i in range(2000)], total=2500)),
        httpx.Response(200, json=page([f"CVE-{i}" for i in range(2000, 2500)])),
    ]
    records, _ = make_connector().fetch()
    assert len(records) == 2500
    first = dict(route.calls[0].request.url.params)
    second = dict(route.calls[1].request.url.params)
    assert first["startIndex"] == "0"
    assert second["startIndex"] == "2000"


@respx.mock
def test_rate_limit_retried_with_backoff():
    route = respx.get(API_URL)
    route.side_effect = [
        httpx.Response(429),
        httpx.Response(200, json=page(["CVE-1"])),
    ]
    records, _ = make_connector(backoff_base=0.01).fetch()
    assert len(records) == 1
    assert route.call_count == 2


@respx.mock
def test_rate_limit_persistent_raises():
    respx.get(API_URL).mock(return_value=httpx.Response(403))
    with pytest.raises(httpx.HTTPStatusError):
        make_connector(backoff_base=0.0).fetch()


@respx.mock
def test_page_failure_mid_window_returns_partial_and_no_anchor():
    """A page failing after earlier pages succeeded must not discard the
    records already retrieved: they are returned with truncated=True and the
    anchor is None, so the caller does not advance lastModStartDate and the
    next run re-fetches the whole window (idempotent overlap, no holes)."""
    route = respx.get(API_URL)
    route.side_effect = [
        httpx.Response(200, json=page(["CVE-1", "CVE-2"], total=4, page_size=2)),
        httpx.Response(500),
    ]
    connector = make_connector()
    records, anchor = connector.fetch()
    assert [r.external_id for r in records] == ["CVE-1", "CVE-2"]
    assert anchor is None
    assert connector.truncated is True
    assert route.call_count == 2


@respx.mock
def test_first_page_failure_raises_and_keeps_anchor_unset():
    respx.get(API_URL).mock(return_value=httpx.Response(500))
    connector = make_connector(backoff_base=0.0)
    with pytest.raises(httpx.HTTPStatusError):
        connector.fetch()
    assert connector.truncated is False


@respx.mock
def test_fetch_by_ids_mode():
    route = respx.get(API_URL).mock(return_value=httpx.Response(200, json=page(["CVE-9"])))
    records, anchor = make_connector(api_key="k").fetch(cves=["CVE-9"])
    assert [r.external_id for r in records] == ["CVE-9"]
    assert anchor is None
    params = dict(route.calls.last.request.url.params)
    assert params["cveId"] == "CVE-9"


def test_backoff_delays_double():
    connector = make_connector(backoff_base=6.0, max_retries=3)
    assert connector._backoff(0) == 6.0
    assert connector._backoff(1) == 12.0
    assert connector._backoff(2) == 24.0
