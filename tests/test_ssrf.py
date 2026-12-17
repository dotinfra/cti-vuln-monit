"""Tests for SSRF protection on user-supplied URLs (CodeQL full SSRF)."""

from __future__ import annotations

import json
from unittest.mock import patch

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from cti.api import create_app
from cti.api.ssrf import UnsafeUrlError, resolve_fetch_url, validate_fetch_url
from cti.config import Settings

TOKEN = "test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def _client(tmp_path, **overrides) -> TestClient:
    settings = Settings(
        sqlite_path=str(tmp_path / "test.db"),
        api_token=TOKEN,
        scheduler_enabled=False,
        inventory_path=str(tmp_path / "inventory.yaml"),
        rules_path=str(tmp_path / "rules"),
        **overrides,
    )
    (tmp_path / "inventory.yaml").write_text("assets: []\n")
    (tmp_path / "rules").mkdir(exist_ok=True)
    return TestClient(create_app(settings))


class TestValidateFetchUrl:
    def test_rejects_non_http_scheme(self):
        with pytest.raises(UnsafeUrlError, match="scheme"):
            validate_fetch_url("file:///etc/passwd")
        with pytest.raises(UnsafeUrlError, match="scheme"):
            validate_fetch_url("ftp://example.com/sbom.json")
        with pytest.raises(UnsafeUrlError, match="scheme"):
            validate_fetch_url("gopher://127.0.0.1:6379/_INFO")

    def test_rejects_empty_hostname(self):
        with pytest.raises(UnsafeUrlError, match="no hostname"):
            validate_fetch_url("http://")

    def test_rejects_loopback_ip(self):
        with pytest.raises(UnsafeUrlError, match="non-public"):
            validate_fetch_url("http://127.0.0.1/admin")
        with pytest.raises(UnsafeUrlError, match="non-public"):
            validate_fetch_url("http://[::1]/")

    def test_rejects_private_ip(self):
        with pytest.raises(UnsafeUrlError, match="non-public"):
            validate_fetch_url("http://10.0.0.1/sbom.json")
        with pytest.raises(UnsafeUrlError, match="non-public"):
            validate_fetch_url("http://192.168.1.1/sbom.json")
        with pytest.raises(UnsafeUrlError, match="non-public"):
            validate_fetch_url("http://172.16.0.1/sbom.json")

    def test_rejects_link_local_metadata(self):
        with pytest.raises(UnsafeUrlError, match="non-public"):
            validate_fetch_url("http://169.254.169.254/latest/meta-data/")

    def test_rejects_zero_address(self):
        with pytest.raises(UnsafeUrlError, match="non-public"):
            validate_fetch_url("http://0.0.0.0/")

    def test_allowlist_blocks_non_listed_host(self):
        with pytest.raises(UnsafeUrlError, match="allowlist"):
            validate_fetch_url(
                "https://evil.example.com/sbom.json",
                allowlist=["trusted.example.com"],
            )

    def test_allowlist_allows_listed_host_and_subdomain(self):
        with patch("socket.getaddrinfo") as mock_gai:
            mock_gai.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
            url = validate_fetch_url(
                "https://cdn.trusted.example.com/sbom.json",
                allowlist=["trusted.example.com"],
            )
            assert url == "https://cdn.trusted.example.com/sbom.json"

    def test_allows_public_host(self):
        with patch("socket.getaddrinfo") as mock_gai:
            mock_gai.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
            url = validate_fetch_url("https://example.com/sbom.json")
            assert url == "https://example.com/sbom.json"

    def test_rejects_when_any_resolved_ip_is_private(self):
        with patch("socket.getaddrinfo") as mock_gai:
            mock_gai.return_value = [
                (2, 1, 6, "", ("93.184.216.34", 443)),
                (2, 1, 6, "", ("10.0.0.5", 443)),
            ]
            with pytest.raises(UnsafeUrlError, match="non-public"):
                validate_fetch_url("https://example.com/sbom.json")

    def test_rejects_unresolvable_host(self):
        with patch("socket.getaddrinfo", side_effect=__import__("socket").gaierror("no DNS")):
            with pytest.raises(UnsafeUrlError, match="cannot resolve"):
                validate_fetch_url("https://nonexistent.invalid/sbom.json")


ALLOWED_SBOM_URL = "https://trusted.example.com/sbom.json"

SBOM_DOCUMENT = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {
            "type": "library",
            "name": "lodash",
            "version": "4.17.21",
            "purl": "pkg:npm/lodash@4.17.21",
        }
    ],
}


def _public_dns():
    return patch(
        "socket.getaddrinfo",
        return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
    )


class TestResolveFetchUrl:
    def test_exact_match_returns_allowlisted_entry(self):
        with _public_dns():
            resolved = resolve_fetch_url(
                ALLOWED_SBOM_URL, allowlist=[ALLOWED_SBOM_URL]
            )
        assert resolved == ALLOWED_SBOM_URL

    def test_rejects_url_not_exact_match(self):
        with _public_dns():
            with pytest.raises(UnsafeUrlError, match="exact full-URL match"):
                resolve_fetch_url(
                    "https://trusted.example.com/other.json",
                    allowlist=[ALLOWED_SBOM_URL],
                )

    def test_rejects_any_url_when_allowlist_empty(self):
        with _public_dns():
            with pytest.raises(UnsafeUrlError, match="disabled"):
                resolve_fetch_url("https://example.com/sbom.json", allowlist=[])

    def test_still_runs_validation_checks(self):
        with pytest.raises(UnsafeUrlError, match="non-public"):
            resolve_fetch_url(
                "http://169.254.169.254/latest/meta-data/",
                allowlist=["http://169.254.169.254/latest/meta-data/"],
            )


class TestSbomEndpointSsrf:
    def test_rejects_loopback_url(self, tmp_path):
        client = _client(tmp_path)
        resp = client.post(
            "/v1/sbom",
            content=json.dumps({"url": "http://127.0.0.1:9999/sbom.json"}),
            headers={**AUTH, "Content-Type": "application/json"},
        )
        assert resp.status_code == 422
        assert "unsafe SBOM URL" in resp.text

    def test_rejects_private_ip_url(self, tmp_path):
        client = _client(tmp_path)
        resp = client.post(
            "/v1/sbom",
            content=json.dumps({"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}),
            headers={**AUTH, "Content-Type": "application/json"},
        )
        assert resp.status_code == 422
        assert "unsafe SBOM URL" in resp.text

    def test_rejects_file_scheme(self, tmp_path):
        client = _client(tmp_path)
        resp = client.post(
            "/v1/sbom",
            content=json.dumps({"url": "file:///etc/passwd"}),
            headers={**AUTH, "Content-Type": "application/json"},
        )
        assert resp.status_code == 422
        assert "unsafe SBOM URL" in resp.text

    def test_allowlist_enforced(self, tmp_path):
        client = _client(tmp_path, sbom_url_allowlist=[ALLOWED_SBOM_URL])
        resp = client.post(
            "/v1/sbom",
            content=json.dumps({"url": "https://untrusted.example.org/sbom.json"}),
            headers={**AUTH, "Content-Type": "application/json"},
        )
        assert resp.status_code == 422
        assert "allowlist" in resp.text

    def test_url_ingestion_disabled_by_default(self, tmp_path):
        client = _client(tmp_path)
        with _public_dns():
            resp = client.post(
                "/v1/sbom",
                content=json.dumps({"url": "https://example.com/sbom.json"}),
                headers={**AUTH, "Content-Type": "application/json"},
            )
        assert resp.status_code == 422
        assert "disabled" in resp.text

    def test_rejects_allowlisted_host_but_wrong_path(self, tmp_path):
        client = _client(tmp_path, sbom_url_allowlist=[ALLOWED_SBOM_URL])
        with _public_dns():
            resp = client.post(
                "/v1/sbom",
                content=json.dumps({"url": "https://trusted.example.com/other.json"}),
                headers={**AUTH, "Content-Type": "application/json"},
            )
        assert resp.status_code == 422
        assert "exact full-URL match" in resp.text

    @respx.mock
    def test_allowlisted_url_ingests_sbom(self, tmp_path):
        respx.get(ALLOWED_SBOM_URL).mock(
            return_value=httpx.Response(200, json=SBOM_DOCUMENT)
        )
        client = _client(tmp_path, sbom_url_allowlist=[ALLOWED_SBOM_URL])
        with _public_dns():
            resp = client.post(
                "/v1/sbom",
                content=json.dumps({"url": ALLOWED_SBOM_URL}),
                headers={**AUTH, "Content-Type": "application/json"},
            )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["format"] == "cyclonedx"
        assert body["components"] == 1
