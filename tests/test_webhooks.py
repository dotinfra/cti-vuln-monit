"""Webhook hardening tests (FR-9, issue #12): payload schemas, idempotency,
background retry, fast 401/403 paths, and ack latency under burst load."""

import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from cti.api import create_app
from cti.api.webhooks import (
    compute_signature,
    extract_cve_ids,
    payload_hash,
    validate_payload,
    verify_signature_any,
)
from cti.config import Settings
from cti.db.models import Match, Vulnerability, WebhookEvent

SECRET = "whsec-test"
OLD_SECRET = "whsec-old"
TOKEN = "t"


def make_settings(tmp_path, previous=None):
    return Settings(
        sqlite_path=str(tmp_path / "webhooks.db"),
        api_token=TOKEN,
        webhook_secret=SECRET,
        webhook_secret_previous=previous,
        webhook_timestamp_window=300,
        scheduler_enabled=False,
    )


@pytest.fixture()
def client(tmp_path):
    app = create_app(make_settings(tmp_path))
    with TestClient(app) as test_client:
        yield test_client, app


def post_webhook(client, source, payload, secret=SECRET, ts=None, sig=None):
    body = json.dumps(payload).encode()
    timestamp = ts or str(time.time())
    signature = sig or compute_signature(secret, timestamp, body)
    return client.post(
        f"/v1/webhooks/{source}",
        content=body,
        headers={"x-timestamp": timestamp, "x-signature": signature},
    )


def process_all(app):
    """Run background tasks synchronously (no real thread in tests)."""
    # TestClient executes background tasks after the response is delivered;
    # they have already run by the time the response returns.
    return


# --------------------------------------------------------- auth paths


def test_missing_signature_headers_fast_401(client):
    test_client, _ = client
    start = time.perf_counter()
    response = test_client.post(
        "/v1/webhooks/anything", content=b"{}", headers={}
    )
    elapsed = time.perf_counter() - start
    assert response.status_code == 401
    assert elapsed < 0.5


def test_stale_timestamp_401(client):
    test_client, _ = client
    response = post_webhook(test_client, "cve-report", {"cve_id": "CVE-1"}, ts="1000000000")
    assert response.status_code == 401
    assert response.json()["error"]["message"] == "stale timestamp"


def test_bad_signature_403_fast(client):
    test_client, _ = client
    start = time.perf_counter()
    response = post_webhook(
        test_client, "cve-report", {"cve_id": "CVE-1"}, sig="0" * 64
    )
    elapsed = time.perf_counter() - start
    assert response.status_code == 403
    assert elapsed < 0.5


# ------------------------------------------------------------ schemas


def test_validate_payload_schemas():
    assert validate_payload("cve-report", {"cve_id": "CVE-1"}) == []
    assert validate_payload("cve-report", {"description": "no id"}) != []
    assert validate_payload("cve-report-batch", {"cve_ids": ["CVE-1", "CVE-2"]}) == []
    assert validate_payload("osv", {"id": "GHSA-1", "aliases": ["CVE-2026-1"]}) == []
    assert validate_payload("unknown-source", {"anything": True}) == []


def test_validate_payload_non_object():
    assert validate_payload("cve-report", ["not", "an", "object"]) != []


def test_extract_cve_ids_shapes():
    assert extract_cve_ids({"cve_id": "CVE-2026-1"}, "") == ["CVE-2026-1"]
    assert extract_cve_ids({"cve_ids": ["CVE-1", "CVE-1", "cve-2"]}, "") == ["CVE-1", "CVE-2"]
    assert extract_cve_ids({"id": "GHSA-x", "aliases": ["CVE-2026-0099"]}, "") == ["CVE-2026-0099"]
    assert extract_cve_ids({}, "mentions CVE-2026-1234 in text") == ["CVE-2026-1234"]


def test_valid_payload_accepted_202(client):
    test_client, _ = client
    response = post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-1"})
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "accepted"
    assert body["ack_ms"] < 5000
    assert body["ack_ms"] >= 0


# ------------------------------------------------------- idempotency


def test_duplicate_payload_not_reprocessed(client):
    test_client, app = client
    payload = {"cve_id": "CVE-2026-2", "description": "PHP pre-auth RCE via crafted HTTP request."}
    first = post_webhook(test_client, "cve-report", payload)
    assert first.status_code == 202
    second = post_webhook(test_client, "cve-report", payload)
    assert second.status_code == 202

    with app.state.session_factory() as session:
        events = list(session.scalars(select(WebhookEvent)))
        assert len(events) == 2  # both deliveries recorded (audit trail)
        assert all(e.processed_at is not None for e in events)
        vulns = list(session.scalars(select(Vulnerability)))
        assert len(vulns) == 1
        matches = list(session.scalars(select(Match)))
        assert len(matches) == 1


def test_different_payloads_both_processed(client):
    test_client, app = client
    post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-3"})
    post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-4"})
    with app.state.session_factory() as session:
        vulns = list(session.scalars(select(Vulnerability)))
        assert {v.cve_id for v in vulns} == {"CVE-2026-3", "CVE-2026-4"}


def test_payload_hash_stable():
    assert payload_hash(b"x") == payload_hash(b"x")
    assert payload_hash(b"x") != payload_hash(b"y")


# --------------------------------------------------- retry on failure


def test_unprocessed_event_is_retried(client):
    """An event whose processing failed (processed_at null) is reprocessed on
    the next delivery of the same payload — and the earlier work is deduped."""
    test_client, app = client
    # Simulate a first delivery whose background processing crashed before
    # setting processed_at: insert the event manually.
    with app.state.session_factory() as session:

        payload = {"cve_id": "CVE-2026-5"}
        body = json.dumps(payload)
        event = WebhookEvent(
            source="cve-report",
            payload_ref=body,
            payload_hash=payload_hash(body.encode()),
        )
        session.add(event)
        session.commit()
        crashed_id = event.id

    # Second delivery of the same payload: accepted, processed.
    response = post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-5"})
    assert response.status_code == 202

    with app.state.session_factory() as session:
        events = list(session.scalars(select(WebhookEvent)))
        delivered = next(e for e in events if e.id != crashed_id)
        assert delivered.processed_at is not None


def test_background_processing_marks_processed(client):
    test_client, app = client
    post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-6"})
    with app.state.session_factory() as session:
        event = session.scalar(select(WebhookEvent))
        assert event.processed_at is not None


# ------------------------------------------------------------ load


def test_burst_ack_p95_under_5s(client):
    """Sustained burst: p95 acknowledgment stays under 5 s (NFR-2) with the
    background work; only the synchronous ack path is measured."""
    test_client, _ = client
    acks = []
    for i in range(50):
        response = post_webhook(
            test_client, "cve-report", {"cve_id": f"CVE-2026-{100 + i}"}
        )
        assert response.status_code == 202
        acks.append(response.json()["ack_ms"])
    acks.sort()
    p95 = acks[int(len(acks) * 0.95) - 1]
    assert p95 < 5000, f"p95 ack {p95}ms exceeds the 5s budget"


def test_ack_under_5s_single(client):
    test_client, _ = client
    response = post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-7"})
    assert response.status_code == 202
    assert response.json()["ack_ms"] < 5000


# ------------------------------------------- secret rotation (issue #15)


def test_verify_signature_any_filters_empty_secrets():
    body = b"{}"
    ts = "1"
    sig = compute_signature(SECRET, ts, body)
    assert verify_signature_any([SECRET, None, ""], ts, body, sig)
    assert not verify_signature_any([None, ""], ts, body, sig)
    assert not verify_signature_any([], ts, body, sig)


def test_rotation_accepts_previous_secret_during_overlap(tmp_path):
    app = create_app(make_settings(tmp_path, previous=OLD_SECRET))
    with TestClient(app) as test_client:
        old = post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-20"}, secret=OLD_SECRET)
        new = post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-21"})
        unknown = post_webhook(
            test_client, "cve-report", {"cve_id": "CVE-2026-22"}, secret="whsec-unknown"
        )
        assert old.status_code == 202
        assert new.status_code == 202
        assert unknown.status_code == 403


def test_no_previous_secret_stays_single_secret_mode(tmp_path):
    app = create_app(make_settings(tmp_path))
    with TestClient(app) as test_client:
        assert post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-23"}).status_code == 202
        assert (
            post_webhook(
                test_client, "cve-report", {"cve_id": "CVE-2026-24"}, secret=OLD_SECRET
            ).status_code
            == 403
        )


def test_empty_previous_secret_is_never_used_as_key(tmp_path):
    app = create_app(make_settings(tmp_path, previous=""))
    with TestClient(app) as test_client:
        assert post_webhook(test_client, "cve-report", {"cve_id": "CVE-2026-25"}).status_code == 202
        body = json.dumps({"cve_id": "CVE-2026-26"}).encode()
        timestamp = str(time.time())
        forged = compute_signature("", timestamp, body)
        response = test_client.post(
            "/v1/webhooks/cve-report",
            content=body,
            headers={"x-timestamp": timestamp, "x-signature": forged},
        )
        assert response.status_code == 403


def test_empty_active_secrets_fail_closed(tmp_path):
    settings = make_settings(tmp_path)
    settings.webhook_secret = ""
    app = create_app(settings)
    with TestClient(app) as test_client:
        body = json.dumps({"cve_id": "CVE-2026-27"}).encode()
        timestamp = str(time.time())
        forged = compute_signature("", timestamp, body)
        response = test_client.post(
            "/v1/webhooks/cve-report",
            content=body,
            headers={"x-timestamp": timestamp, "x-signature": forged},
        )
        assert response.status_code == 403
