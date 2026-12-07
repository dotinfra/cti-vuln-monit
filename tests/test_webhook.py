"""Webhook HMAC acceptance tests (FR-9): ack under 5 s, signature and window enforcement."""

import hashlib
import hmac
import json
import time

from fastapi.testclient import TestClient

from cti.api import create_app

SECRET = "test-secret"


def _signed_post(client, source, payload, *, timestamp=None, secret=SECRET):
    body = json.dumps(payload).encode()
    timestamp = timestamp or str(int(time.time()))
    signature = hmac.new(
        secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    return client.post(
        f"/v1/webhooks/{source}",
        content=body,
        headers={"x-timestamp": timestamp, "x-signature": signature},
    )


def test_webhook_accepted_with_ack_under_5s():
    with TestClient(create_app()) as client:
        response = _signed_post(
            client,
            "generic",
            {"cve_id": "CVE-2026-109618", "description": "PHP pre-auth RCE"},
        )
        assert response.status_code == 202
        data = response.json()
        assert data["ack_ms"] < 5000
        assert data["event_id"] > 0


def test_webhook_rejects_invalid_signature():
    with TestClient(create_app()) as client:
        response = _signed_post(
            client, "generic", {"cve_id": "CVE-2026-109618"}, secret="wrong-secret"
        )
        assert response.status_code == 403


def test_webhook_rejects_stale_timestamp():
    with TestClient(create_app()) as client:
        response = _signed_post(
            client,
            "generic",
            {"cve_id": "CVE-2026-109618"},
            timestamp=str(int(time.time()) - 3600),
        )
        assert response.status_code == 401


def test_webhook_rejects_missing_headers():
    with TestClient(create_app()) as client:
        response = client.post(
            "/v1/webhooks/generic", content=b"{}", headers={}
        )
        assert response.status_code == 401


def test_health_unauthenticated():
    with TestClient(create_app()) as client:
        assert client.get("/v1/health").status_code == 200


def test_api_requires_token():
    with TestClient(create_app()) as client:
        assert client.get("/v1/vulnerabilities").status_code == 401
        headers = {"Authorization": "Bearer test-token"}
        assert client.get("/v1/vulnerabilities", headers=headers).status_code == 200
        assert client.get("/v1/vulnerabilities", headers={
            "Authorization": "Bearer wrong"
        }).status_code == 401
