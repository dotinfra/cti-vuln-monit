"""Observability tests (NFR-4): metrics registry, Prometheus exposition,
hand-encoded remote-write 1.0 payload (protobuf + snappy block, no CRC prefix), Cockpit push,
and the instrumentation points (ingestion, webhooks, notifications, API).

The remote-write decoders below are minimal test-side parsers (varint/protobuf
fields, literal-only snappy) used to verify the encoder byte-for-byte.
"""

import hashlib
import hmac
import json
import struct
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from cti.api import create_app
from cti.config import Settings
from cti.connectors.kev import KEV_URL
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Asset, ConnectorState, Match, Notification, Vulnerability
from cti.metrics import (
    CockpitPusher,
    MetricsRegistry,
    encode_write_request,
    flush_metrics,
    get_metrics,
    init_ai_metric_series,
    init_metric_series,
    record_db_gauges,
    reset_metrics,
    snappy_compress,
)
from cti.notify import dispatcher
from cti.scheduler import run_pipeline_once


@pytest.fixture(autouse=True)
def _clean_registry():
    reset_metrics()
    yield
    reset_metrics()


# ------------------------------------------------------- test-side decoders


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while True:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def _parse_fields(buf: bytes) -> list[tuple[int, int, object]]:
    pos = 0
    fields = []
    while pos < len(buf):
        tag, pos = _read_varint(buf, pos)
        field, wire = tag >> 3, tag & 7
        if wire == 0:
            value, pos = _read_varint(buf, pos)
        elif wire == 1:
            value = buf[pos : pos + 8]
            pos += 8
        elif wire == 2:
            length, pos = _read_varint(buf, pos)
            value = buf[pos : pos + length]
            pos += length
        else:
            raise AssertionError(f"unsupported wire type {wire}")
        fields.append((field, wire, value))
    return fields


def _snappy_decompress(data: bytes) -> bytes:
    """Decode a literal-only snappy block stream (remote-write 1.0 body: no CRC prefix)."""
    pos = 0
    length, pos = _read_varint(data, pos)
    out = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        assert tag & 3 == 0, "test decoder handles literals only"
        size = tag >> 2
        if size < 60:
            chunk_len = size + 1
        else:
            nbytes = size - 59
            chunk_len = int.from_bytes(data[pos : pos + nbytes], "little") + 1
            pos += nbytes
        out += data[pos : pos + chunk_len]
        pos += chunk_len
    assert len(out) == length
    return bytes(out)


def _decode_write_request(payload: bytes) -> list[dict]:
    """Decode a WriteRequest into [{labels, value, timestamp}]."""
    series = []
    for field, wire, value in _parse_fields(payload):
        assert (field, wire) == (1, 2), "WriteRequest.timeseries"
        labels = {}
        sample = {}
        for f, w, v in _parse_fields(value):
            if (f, w) == (1, 2):  # Label
                name = next(x for ff, ww, x in _parse_fields(v) if (ff, ww) == (1, 2))
                label_value = next(x for ff, ww, x in _parse_fields(v) if (ff, ww) == (2, 2))
                labels[name.decode()] = label_value.decode()
            elif (f, w) == (2, 2):  # Sample
                for ff, ww, x in _parse_fields(v):
                    if (ff, ww) == (1, 1):
                        sample["value"] = struct.unpack("<d", x)[0]
                    elif (ff, ww) == (2, 0):
                        sample["timestamp"] = x
        series.append(
            {"labels": labels, "value": sample["value"], "timestamp": sample["timestamp"]}
        )
    return series


def _series_map(registry: MetricsRegistry) -> dict:
    return {
        (s["name"], tuple(sorted(s["labels"].items()))): s["value"] for s in registry.snapshot()
    }


# ------------------------------------------------------------- codec tests


def test_snappy_round_trip():
    payload = b"hello cockpit " * 5000  # > 64 KiB, exercises multi-literal path
    compressed = snappy_compress(payload)
    # Remote-write 1.0 body: the stream starts directly with the snappy
    # preamble (uncompressed-length varint), there is no 4-byte CRC prefix.
    assert compressed[0] & 0x80  # 70000 bytes => multi-byte preamble
    assert _snappy_decompress(compressed) == payload


def test_encode_write_request_structure():
    registry = MetricsRegistry()
    registry.inc_counter("cti_test_total", {"source": "kev"}, 3)
    registry.set_gauge("cti_test_gauge", 1.5, {"source": "kev"})
    registry.observe_histogram("cti_test_seconds", 0.2)
    registry.observe_histogram("cti_test_seconds", 7.0)
    payload = encode_write_request(registry.snapshot(), timestamp_ms=1_700_000_000_000)
    series = _decode_write_request(payload)
    by_name = {}
    for s in series:
        by_name.setdefault(s["labels"]["__name__"], []).append(s)
    assert by_name["cti_test_total"][0]["labels"] == {"__name__": "cti_test_total", "source": "kev"}
    assert by_name["cti_test_total"][0]["value"] == 3.0
    assert by_name["cti_test_total"][0]["timestamp"] == 1_700_000_000_000
    assert by_name["cti_test_gauge"][0]["value"] == 1.5
    buckets = {s["labels"]["le"]: s["value"] for s in by_name["cti_test_seconds_bucket"]}
    assert buckets["0.25"] == 1.0  # 0.2 falls in le=0.25
    assert buckets["+Inf"] == 2.0
    assert by_name["cti_test_seconds_count"][0]["value"] == 2.0
    assert by_name["cti_test_seconds_sum"][0]["value"] == 7.2


def test_render_prometheus_text_format():
    registry = MetricsRegistry()
    registry.inc_counter("cti_x_total", {"source": "kev"}, 2)
    registry.observe_histogram("cti_h_seconds", 0.5)
    text = registry.render_prometheus()
    assert "# TYPE cti_x_total counter" in text
    assert 'cti_x_total{source="kev"} 2' in text
    assert "# TYPE cti_h_seconds histogram" in text
    assert 'cti_h_seconds_bucket{le="0.5"} 1' in text
    assert 'cti_h_seconds_bucket{le="+Inf"} 1' in text
    assert "cti_h_seconds_sum 0.5" in text
    assert "cti_h_seconds_count 1" in text


# ------------------------------------------------------------- pusher tests

PUSH_URL = "https://11111111-2222-3333-4444-555555555555.metrics.cockpit.fr-par.scw.cloud/api/v1/push"


def _settings(tmp_path, **kwargs) -> Settings:
    return Settings(sqlite_path=str(tmp_path / "m.db"), **kwargs)


@respx.mock
def test_cockpit_push_sends_remote_write(tmp_path):
    route = respx.post(PUSH_URL).mock(return_value=httpx.Response(200))
    settings = _settings(
        tmp_path,
        cockpit_push_url=PUSH_URL,
        cockpit_access_key="test-ak",
        cockpit_secret_key="test-sk",
        cockpit_project_id="11111111-2222-3333-4444-555555555555",
    )
    registry = MetricsRegistry()
    registry.inc_counter("cti_x_total", {"source": "kev"}, 2)
    pusher = CockpitPusher(settings, registry)
    assert pusher.enabled
    assert pusher.push_once() is True
    request = route.calls[0].request
    assert request.headers["X-Auth-Token"] == "test-sk"
    assert "X-Scw-Signature" not in request.headers
    assert "X-Scw-Access-Key" not in request.headers
    assert request.headers["Content-Type"] == "application/x-protobuf"
    assert request.headers["Content-Encoding"] == "snappy"
    assert request.headers["X-Prometheus-Remote-Write-Version"] == "0.1.0"
    body = _snappy_decompress(request.content)
    names = {s["labels"]["__name__"] for s in _decode_write_request(body)}
    assert "cti_x_total" in names
    # Push self-metrics are recorded after the payload is built (next push).
    snap = _series_map(registry)
    assert snap[("cti_metrics_push_total", (("status", "ok"),))] == 1.0
    assert ("cti_metrics_push_duration_seconds_count", ()) in snap


@respx.mock
def test_cockpit_push_failure_is_best_effort(tmp_path):
    respx.post(PUSH_URL).mock(return_value=httpx.Response(500))
    settings = _settings(
        tmp_path, cockpit_push_url=PUSH_URL, cockpit_access_key="test-ak",
        cockpit_secret_key="test-sk", cockpit_project_id="proj",
    )
    registry = MetricsRegistry()
    assert CockpitPusher(settings, registry).push_once() is False
    assert _series_map(registry)[("cti_metrics_push_total", (("status", "error"),))] == 1.0


@respx.mock
def test_cockpit_push_network_error_does_not_raise(tmp_path):
    respx.post(PUSH_URL).mock(side_effect=httpx.ConnectError("boom"))
    settings = _settings(
        tmp_path, cockpit_push_url=PUSH_URL, cockpit_access_key="test-ak",
        cockpit_secret_key="test-sk", cockpit_project_id="proj",
    )
    assert CockpitPusher(settings, MetricsRegistry()).push_once() is False


def test_cockpit_push_disabled_without_config(tmp_path):
    settings = _settings(tmp_path)  # no URL/token
    pusher = CockpitPusher(settings, MetricsRegistry())
    assert not pusher.enabled
    assert pusher.push_once() is False
    assert flush_metrics(settings) is False


def test_cockpit_push_enabled_with_url_and_secret_key_only(tmp_path):
    # The push endpoint only needs the secret key (X-Auth-Token); the access
    # key and project id are not sent.
    settings = _settings(tmp_path, cockpit_push_url=PUSH_URL, cockpit_secret_key="test-sk")
    assert CockpitPusher(settings, MetricsRegistry()).enabled


# -------------------------------------------------- instrumentation tests


def _signed_post(client, source, payload, secret="test-secret"):
    body = json.dumps(payload).encode()
    timestamp = str(int(time.time()))
    signature = hmac.new(
        secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    return client.post(
        f"/v1/webhooks/{source}",
        content=body,
        headers={"x-timestamp": timestamp, "x-signature": signature},
    )


def test_webhook_metrics_recorded():
    with TestClient(create_app()) as client:
        assert _signed_post(client, "cve-report", {"cve_id": "CVE-2026-109618"}).status_code == 202
        bad = _signed_post(client, "cve-report", {"cve_id": "CVE-2026-109618"}, secret="wrong")
        assert bad.status_code == 403
        # undeclared source: the metric label collapses to "unknown" so random
        # path segments cannot grow the registry (cardinality DoS)
        undeclared = _signed_post(client, "not-declared", {"cve_id": "CVE-2026-109618"})
        assert undeclared.status_code == 202
    snap = _series_map(get_metrics())
    accepted = ("cti_webhook_events_total", (("result", "accepted"), ("source", "cve-report")))
    rejected = (
        "cti_webhook_events_total",
        (("result", "invalid_signature"), ("source", "cve-report")),
    )
    unknown = ("cti_webhook_events_total", (("result", "accepted"), ("source", "unknown")))
    assert snap[accepted] == 1.0
    assert snap[rejected] == 1.0
    assert snap[unknown] == 1.0
    assert snap[("cti_webhook_ack_seconds_count", ())] == 2.0
    assert snap[("cti_webhook_ack_seconds_bucket", (("le", "+Inf"),))] == 2.0


def test_api_middleware_counts_requests():
    with TestClient(create_app()) as client:
        client.get("/v1/health")
        client.get("/v1/health")
        response = client.get("/metrics", headers={"Authorization": "Bearer test-token"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "cti_vulnerabilities_total" in response.text
    snap = _series_map(get_metrics())
    assert (
        snap[("cti_api_requests_total", (("route", "/v1/health"), ("status", "200")))] == 2.0
    )
    assert snap[("cti_api_request_duration_seconds_count", (("route", "/v1/health"),))] == 2.0


def test_dispatch_records_notification_metrics(tmp_path, monkeypatch):
    engine = get_engine(str(tmp_path / "d.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    settings = _settings(tmp_path)
    monkeypatch.setattr(dispatcher.sms_channel, "send_sms", lambda s, body: "sms-1")
    monkeypatch.setattr(dispatcher.email_channel, "send_email", lambda s, subj, body: "email-1")
    with factory() as session:
        vuln = Vulnerability(cve_id="CVE-2026-109618", title="PHP2Shell", cvss_score=9.2)
        asset = Asset(name="web-01", exposure="internet-facing")
        session.add_all([vuln, asset])
        session.flush()
        match = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
        session.add(match)
        session.flush()
        alert = Alert(match_id=match.id, priority="P0", reasons=["KEV"])
        session.add(alert)
        session.flush()
        channels = dispatcher.dispatch_alert(session, settings, alert, vuln, asset)
        session.commit()
    assert channels == ["sms", "email"]
    snap = _series_map(get_metrics())
    for channel in ("sms", "email"):
        key = (
            "cti_notifications_total",
            (("channel", channel), ("priority", "P0"), ("status", "sent")),
        )
        assert snap[key] == 1.0
    assert session.scalar(select(Notification)) is not None


def _kev_feed():
    return {
        "title": "CISA KEV",
        "catalogVersion": "2026.10.23",
        "count": 1,
        "dateReleased": "2026-10-23T00:00:00.000Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-109618",
                "vendorProject": "PHP",
                "product": "PHP",
                "vulnerabilityName": "PHP2Shell pre-auth RCE",
                "dateAdded": "2026-10-21T00:00:00.000Z",
                "shortDescription": "Pre-auth remote code execution in PHP.",
                "requiredAction": "Patch",
                "dueDate": "2026-11-04",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "",
                "cwes": [],
            }
        ],
    }


@respx.mock
def test_pipeline_ingestion_metrics(tmp_path, monkeypatch):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=_kev_feed()))
    # Never hit the real SMS/email providers from the test.
    monkeypatch.setattr(dispatcher.sms_channel, "send_sms", lambda s, body: "sms-1")
    monkeypatch.setattr(dispatcher.email_channel, "send_email", lambda s, subj, body: "email-1")
    settings = _settings(tmp_path)
    summary = run_pipeline_once(settings, sources=["kev"])
    assert summary["kev"] == 1
    snap = _series_map(get_metrics())
    assert snap[("cti_ingestion_records_total", (("source", "kev"),))] == 1.0
    assert snap[("cti_source_last_success_timestamp_seconds", (("source", "kev"),))] > 0
    assert snap[("cti_ingestion_fetch_duration_seconds_count", (("source", "kev"),))] == 1.0
    assert snap[("cti_pipeline_duration_seconds_count", ())] == 1.0
    assert snap[("cti_pipeline_vulnerabilities_total", ())] == 1.0
    # issue #36: the KEV entry only keyword-matches the fixture inventory
    # (no CPE), so it is an unconfirmed candidate: counted, never alerted
    assert snap[("cti_candidates_total", (("asset", "web-01"),))] == 1.0
    assert not any(name == "cti_alerts_total" for name, _ in snap)


@respx.mock
def test_pipeline_ingestion_failure_metric(tmp_path):
    respx.get(KEV_URL).mock(return_value=httpx.Response(500))
    settings = _settings(tmp_path)
    summary = run_pipeline_once(settings, sources=["kev"])
    assert summary["kev"] == 0
    snap = _series_map(get_metrics())
    assert snap[("cti_ingestion_failures_total", (("source", "kev"),))] == 1.0
    assert ("cti_source_last_success_timestamp_seconds", (("source", "kev"),)) not in snap


@respx.mock
def test_pipeline_kev_304_skips_ingestion_and_persists_validators(tmp_path, monkeypatch):
    """Conditional fetch end-to-end: a 200 stores the ETag in connector_state;
    the next run re-sends it as If-None-Match, gets 304, ingests nothing and
    counts cti_ingestion_not_modified_total."""
    monkeypatch.setattr(dispatcher.sms_channel, "send_sms", lambda s, body: "sms-1")
    monkeypatch.setattr(dispatcher.email_channel, "send_email", lambda s, subj, body: "email-1")
    route = respx.get(KEV_URL).mock(
        side_effect=[
            httpx.Response(200, json=_kev_feed(), headers={"ETag": '"kev-1"'}),
            httpx.Response(304),
        ]
    )
    settings = _settings(tmp_path)
    summary = run_pipeline_once(settings, sources=["kev"])
    assert summary["kev"] == 1

    factory = make_session_factory(get_engine(settings.sqlite_path))
    with factory() as session:
        state = session.get(ConnectorState, "kev_http_state")
        assert state is not None
        assert json.loads(state.value)["etag"] == '"kev-1"'

    summary = run_pipeline_once(settings, sources=["kev"])
    assert summary["kev"] == 0
    snap = _series_map(get_metrics())
    assert snap[("cti_ingestion_not_modified_total", (("source", "kev"),))] == 1.0
    assert snap[("cti_ingestion_records_total", (("source", "kev"),))] == 1.0
    assert route.calls.last.request.headers["If-None-Match"] == '"kev-1"'


# ------------------------------------------------- DB gauges & dashboard


def _seed_db(tmp_path):
    engine = get_engine(str(tmp_path / "g.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        vuln = Vulnerability(cve_id="CVE-2026-109618", title="PHP2Shell", cvss_score=9.2)
        asset = Asset(name="web-01", exposure="internet-facing")
        session.add_all([vuln, asset])
        session.flush()
        match = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
        session.add(match)
        session.flush()
        session.add(Alert(match_id=match.id, priority="P0", reasons=["KEV"]))
        session.commit()
    return factory


def test_record_db_gauges_and_metrics_endpoint(tmp_path):
    factory = _seed_db(tmp_path)
    settings = Settings(sqlite_path=str(tmp_path / "g.db"))
    with TestClient(create_app(settings)) as client:
        response = client.get("/metrics", headers={"Authorization": "Bearer test-token"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "# TYPE cti_vulnerabilities_total gauge" in response.text
    assert "cti_vulnerabilities_total 1" in response.text
    assert 'cti_alerts{acknowledged="false",kind="alert",priority="P0"} 1' in response.text
    snap = _series_map(get_metrics())
    assert snap[("cti_vulnerabilities_total", ())] == 1.0
    active_p0 = ("cti_alerts", (("acknowledged", "false"), ("kind", "alert"), ("priority", "P0")))
    assert snap[active_p0] == 1.0
    record_db_gauges(get_metrics(), factory)  # idempotent refresh
    assert _series_map(get_metrics())[("cti_vulnerabilities_total", ())] == 1.0


def test_record_db_gauges_splits_acknowledged(tmp_path):
    """The cti_alerts gauge carries an acknowledged label: active (non-acked)
    alerts land on acknowledged="false", manually acked ones (FR-6) on
    acknowledged="true" — the Grafana dashboard shows the active panels with
    acknowledged="false" and a dedicated acknowledged widget with
    acknowledged="true". Superseded alerts are not counted at all."""
    engine = get_engine(str(tmp_path / "ack.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        vuln = Vulnerability(cve_id="CVE-2026-000001", title="t", cvss_score=8.0)
        asset = Asset(name="web-01")
        session.add_all([vuln, asset])
        session.flush()
        m1 = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
        m2 = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
        m3 = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
        session.add_all([m1, m2, m3])
        session.flush()
        active = Alert(match_id=m1.id, priority="P0", kind="alert", reasons=["KEV"])
        acked = Alert(
            match_id=m2.id, priority="P1", kind="alert", reasons=["KEV"],
            acknowledged_at=datetime.now(UTC), acknowledged_by="alice",
        )
        old = Alert(match_id=m3.id, priority="P2", kind="alert", reasons=["epss"])
        session.add_all([active, acked, old])
        session.flush()
        old.superseded_by = active.id  # escalation: the P2 row is history only
        session.commit()
    record_db_gauges(get_metrics(), factory)
    snap = _series_map(get_metrics())
    def key(ack, prio):
        return ("cti_alerts", (("acknowledged", ack), ("kind", "alert"), ("priority", prio)))

    assert snap[key("false", "P0")] == 1.0
    assert snap[key("true", "P1")] == 1.0
    assert snap[key("false", "P1")] == 0.0
    assert snap[key("true", "P0")] == 0.0
    # superseded alert counted nowhere
    assert snap[key("false", "P2")] == 0.0
    assert snap[key("true", "P2")] == 0.0
    # all priority x kind x ack series pre-created at 0 so dashboards stay stable
    assert snap[key("true", "P3")] == 0.0
    text = get_metrics().render_prometheus()
    assert 'cti_alerts{acknowledged="true",kind="alert",priority="P1"} 1' in text
    assert 'cti_alerts{acknowledged="false",kind="alert",priority="P0"} 1' in text


def test_record_db_gauges_sums_multiple_acknowledged_same_priority(tmp_path):
    """Regression: the GROUP BY must be on acknowledged_at IS NULL, not on the
    raw timestamp. Otherwise each distinct ack timestamp forms its own group and
    set_gauge (overwrite semantics) keeps only the last group's count, so
    cti_alerts{acknowledged="true"} undercounted as soon as two alerts of the
    same priority were acked at different times (Grafana widget showed 1)."""
    engine = get_engine(str(tmp_path / "ack-multi.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    ack_base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    with factory() as session:
        vuln = Vulnerability(cve_id="CVE-2026-000002", title="t", cvss_score=9.0)
        asset = Asset(name="web-01")
        session.add_all([vuln, asset])
        session.flush()
        for i in range(3):  # 3 acknowledged P0 alerts, distinct timestamps
            m = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
            session.add(m)
            session.flush()
            session.add(
                Alert(
                    match_id=m.id, priority="P0", kind="alert", reasons=["KEV"],
                    acknowledged_at=ack_base + timedelta(minutes=i), acknowledged_by="alice",
                )
            )
        for _ in range(2):  # 2 active (unacknowledged) P0 alerts
            m = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
            session.add(m)
            session.flush()
            session.add(Alert(match_id=m.id, priority="P0", kind="alert", reasons=["KEV"]))
        session.commit()
    record_db_gauges(get_metrics(), factory)
    snap = _series_map(get_metrics())

    def key(ack, prio):
        return ("cti_alerts", (("acknowledged", ack), ("kind", "alert"), ("priority", prio)))

    assert snap[key("true", "P0")] == 3.0
    assert snap[key("false", "P0")] == 2.0
    text = get_metrics().render_prometheus()
    assert 'cti_alerts{acknowledged="true",kind="alert",priority="P0"} 3' in text
    assert 'cti_alerts{acknowledged="false",kind="alert",priority="P0"} 2' in text


def test_init_ai_metric_series_precreates_zero_series():
    registry = MetricsRegistry()
    settings = Settings(sqlite_path=":memory:", ai_daily_token_budget=123_456)
    init_ai_metric_series(registry, settings)
    snap = _series_map(registry)
    for status in ("ok", "error", "cache_hit", "budget_exhausted"):
        assert snap[("cti_ai_analyses_total", (("status", status),))] == 0.0
    for direction in ("prompt", "completion"):
        assert snap[("cti_ai_tokens_total", (("direction", direction),))] == 0.0
    assert snap[("cti_ai_tokens_used_today", ())] == 0.0
    assert snap[("cti_ai_daily_token_budget", ())] == 123_456.0
    text = registry.render_prometheus()
    assert 'cti_ai_analyses_total{status="ok"} 0' in text
    assert 'cti_ai_tokens_total{direction="prompt"} 0' in text
    assert "cti_ai_tokens_used_today 0" in text
    assert "cti_ai_daily_token_budget 123456" in text


def test_init_metric_series_precreates_all_dashboard_series():
    registry = MetricsRegistry()
    settings = Settings(sqlite_path=":memory:", ai_daily_token_budget=400_000)
    init_metric_series(
        registry,
        settings,
        assets=["nextcloud"],
        webhook_sources=["cve-report"],
        api_routes=["/v1/health"],
    )
    snap = _series_map(registry)
    for source in ("nvd", "kev", "osv", "certfr", "epss"):
        assert snap[("cti_ingestion_records_total", (("source", source),))] == 0.0
        assert snap[("cti_ingestion_failures_total", (("source", source),))] == 0.0
        assert snap[("cti_ingestion_partial_total", (("source", source),))] == 0.0
        assert snap[("cti_ingestion_not_modified_total", (("source", source),))] == 0.0
        assert (
            snap[("cti_ingestion_fetch_duration_seconds_count", (("source", source),))] == 0.0
        )
    # freshness gauge is seeded at boot time, not 0 (age would read as ~56 years)
    assert snap[("cti_source_last_success_timestamp_seconds", (("source", "kev"),))] > 0.0
    for key in ("vulnerabilities", "matches", "candidates", "notified"):
        assert snap[("cti_pipeline_" + key + "_total", ())] == 0.0
    assert snap[("cti_pipeline_duration_seconds_count", ())] == 0.0
    for priority in ("P0", "P1", "P2", "P3"):
        assert snap[("cti_alerts_total", (("kind", "alert"), ("priority", priority)))] == 0.0
    assert snap[("cti_candidates_total", (("asset", "nextcloud"),))] == 0.0
    for result in ("accepted", "missing_headers", "stale_timestamp", "invalid_signature"):
        assert (
            snap[("cti_webhook_events_total", (("result", result), ("source", "cve-report")))]
            == 0.0
        )
    assert snap[("cti_webhook_ack_seconds_count", ())] == 0.0
    assert (
        snap[
            (
                "cti_notifications_total",
                (("channel", "sms"), ("priority", "P0"), ("status", "sent")),
            )
        ]
        == 0.0
    )
    for status in ("sent", "failed"):
        assert snap[("cti_digest_items_total", (("status", status),))] == 0.0
    assert snap[("cti_digest_candidates_skipped_total", ())] == 0.0
    assert (
        snap[("cti_test_notifications_total", (("channel", "email"), ("status", "failed")))]
        == 0.0
    )
    assert snap[("cti_admin_actions_total", (("action", "snapshot"),))] == 0.0
    assert snap[("cti_api_requests_total", (("route", "/v1/health"), ("status", "200")))] == 0.0
    assert snap[("cti_api_request_duration_seconds_count", (("route", "/v1/health"),))] == 0.0
    assert snap[("cti_snapshots_total", ())] == 0.0
    assert snap[("cti_snapshot_failures_total", ())] == 0.0
    assert snap[("cti_snapshot_duration_seconds_count", ())] == 0.0
    for status in ("ok", "error"):
        assert snap[("cti_metrics_push_total", (("status", status),))] == 0.0
    assert snap[("cti_metrics_push_duration_seconds_count", ())] == 0.0
    text = registry.render_prometheus()
    assert 'cti_ingestion_records_total{source="nvd"} 0' in text
    assert 'cti_alerts_total{kind="alert",priority="P0"} 0' in text
    assert "cti_pipeline_matches_total 0" in text
    assert 'cti_metrics_push_total{status="ok"} 0' in text


def test_ai_metric_series_initialized_at_app_boot(tmp_path):
    # The registry is in-process: without the boot init, the cti_* series
    # would be absent from /metrics and Cockpit pushes (Grafana "no data")
    # until the first event after a pod restart.
    settings = Settings(sqlite_path=str(tmp_path / "ai.db"), ai_daily_token_budget=400_000)
    with TestClient(create_app(settings)) as client:
        response = client.get("/metrics", headers={"Authorization": "Bearer test-token"})
    assert response.status_code == 200
    for status in ("ok", "error", "cache_hit", "budget_exhausted"):
        assert f'cti_ai_analyses_total{{status="{status}"}} 0' in response.text
    for direction in ("prompt", "completion"):
        assert f'cti_ai_tokens_total{{direction="{direction}"}} 0' in response.text
    assert "cti_ai_tokens_used_today 0" in response.text
    assert "cti_ai_daily_token_budget 400000" in response.text
    # non-AI series are pre-created too
    assert 'cti_ingestion_records_total{source="nvd"} 0' in response.text
    assert 'cti_alerts_total{kind="alert",priority="P0"} 0' in response.text
    assert 'cti_metrics_push_total{status="ok"} 0' in response.text
    assert 'cti_api_requests_total{route="/v1/health",status="200"} 0' in response.text


@respx.mock
def test_cockpit_push_includes_db_gauges(tmp_path):
    route = respx.post(PUSH_URL).mock(return_value=httpx.Response(200))
    factory = _seed_db(tmp_path)
    settings = Settings(
        sqlite_path=str(tmp_path / "g.db"), cockpit_push_url=PUSH_URL,
        cockpit_access_key="test-ak", cockpit_secret_key="test-sk", cockpit_project_id="proj",
    )
    registry = MetricsRegistry()
    assert CockpitPusher(settings, registry, session_factory=factory).push_once() is True
    body = _snappy_decompress(route.calls[0].request.content)
    series = _decode_write_request(body)
    gauges = {
        s["labels"]["__name__"]: s["value"] for s in series if s["labels"].get("priority") is None
    }
    assert gauges["cti_vulnerabilities_total"] == 1.0
    assert any(
        s["labels"]["__name__"] == "cti_alerts" and s["labels"].get("priority") == "P0"
        for s in series
    )


def test_grafana_dashboard_json_is_importable():
    path = (
        Path(__file__).parent.parent
        / "deploy/grafana/cti-vuln-monit-business-metrics.json"
    )
    dashboard = json.loads(path.read_text())
    assert dashboard["schemaVersion"] >= 38
    assert dashboard["uid"] == "cti-vuln-monit-business"
    vars_ = dashboard["templating"]["list"]
    assert any(v["name"] == "DS" and v["type"] == "datasource" for v in vars_)
    panels = dashboard["panels"]
    ids = [p["id"] for p in panels]
    assert len(ids) == len(set(ids))
    query_panels = [p for p in panels if p["type"] in ("timeseries", "stat")]
    assert len(query_panels) >= 20
    for panel in query_panels:
        assert panel["datasource"]["uid"] == "${DS}"
        for target in panel["targets"]:
            assert "cti_" in target["expr"] or target["expr"] == "vector(5)"
            assert target["expr"].count("(") == target["expr"].count(")")
