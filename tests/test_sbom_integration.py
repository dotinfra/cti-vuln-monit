"""End-to-end integration test for SBOM ingestion (issue #27).

A SBOM goes in, correlated alerts come out: components from the SBOM are
persisted as inventory assets, matched against known CVEs, and the matches
flow through the standard priority/notification pipeline.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from cti.api import create_app
from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Asset, Match, Vulnerability
from cti.pipeline.normalize import upsert_vulnerability

TOKEN = "test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}

CYCLONEDX_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {"component": {"name": "my-app", "version": "1.0.0"}},
    "components": [
        {
            "type": "library",
            "name": "openssl",
            "version": "3.0.13",
            "purl": "pkg:deb/debian/openssl@3.0.13",
            "cpe": "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
        },
        {
            "type": "library",
            "name": "lodash",
            "version": "4.17.20",
            "purl": "pkg:npm/lodash@4.17.20",
        },
    ],
}

SPDX_SBOM = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "my-app",
    "packages": [
        {
            "name": "openssl",
            "SPDXID": "SPDXRef-Package-openssl",
            "versionInfo": "3.0.13",
            "externalRefs": [
                {
                    "referenceCategory": "SECURITY",
                    "referenceType": "cpe23Type",
                    "referenceLocator": "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
                }
            ],
        },
        {
            "name": "lodash",
            "SPDXID": "SPDXRef-Package-lodash",
            "versionInfo": "4.17.20",
        },
    ],
}


def _nvd_record(cve: str, product: str, version_start: str, version_end: str) -> RawRecord:
    return RawRecord(
        source="nvd",
        external_id=cve,
        payload={
            "id": cve,
            "descriptions": [{"lang": "en", "value": f"Vulnerability in {product}"}],
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": 9.8, "vectorString": "AV:N/AC:L/PR:N/UI:N"}}
                ]
            },
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "criteria": f"cpe:2.3:a:{product}:{product}:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": version_start,
                                    "versionEndExcluding": version_end,
                                }
                            ]
                        }
                    ]
                }
            ],
        },
    )


@pytest.fixture
def client(tmp_path):
    settings = Settings(
        sqlite_path=str(tmp_path / "test.db"),
        api_token=TOKEN,
        scheduler_enabled=False,
        inventory_path=str(tmp_path / "inventory.yaml"),
        rules_path=str(tmp_path / "rules"),
    )
    (tmp_path / "inventory.yaml").write_text("assets: []\n")
    (tmp_path / "rules").mkdir(exist_ok=True)
    app = create_app(settings)
    return TestClient(app)


@pytest.fixture
def session_factory(tmp_path):
    settings = Settings(
        sqlite_path=str(tmp_path / "test.db"),
        api_token=TOKEN,
        scheduler_enabled=False,
        inventory_path=str(tmp_path / "inventory.yaml"),
        rules_path=str(tmp_path / "rules"),
    )
    (tmp_path / "inventory.yaml").write_text("assets: []\n")
    (tmp_path / "rules").mkdir(exist_ok=True)
    engine = get_engine(settings.sqlite_path)
    init_db(engine)
    return make_session_factory(engine), settings


def test_sbom_endpoint_ingests_cyclonedx_and_correlates(client, session_factory):
    """POST /v1/sbom with a CycloneDX doc creates assets and correlates CVEs."""
    factory, settings = session_factory
    with factory() as session:
        upsert_vulnerability(
            session,
            _nvd_record("CVE-2025-1111", "openssl", "3.0.0", "3.0.14"),
        )
        session.commit()

    resp = client.post(
        "/v1/sbom",
        content=json.dumps(CYCLONEDX_SBOM),
        headers={**AUTH, "Content-Type": "application/json"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["format"] == "cyclonedx"
    assert body["components"] == 2
    assert body["assets"] == 2

    with factory() as session:
        assets = session.scalars(select(Asset)).all()
        asset_names = {a.name for a in assets}
        assert "sbom:openssl" in asset_names
        assert "sbom:lodash" in asset_names
        matches = session.scalars(select(Match)).all()
        assert len(matches) >= 1
        alerts = session.scalars(select(Alert).where(Alert.superseded_by.is_(None))).all()
        assert any(
            session.get(Vulnerability, session.get(Match, a.match_id).vulnerability_id).cve_id
            == "CVE-2025-1111"
            for a in alerts
        )


def test_sbom_endpoint_ingests_spdx_same_inventory(client, session_factory):
    """A SPDX SBOM produces the same asset names as an equivalent CycloneDX."""
    factory, _ = session_factory
    resp = client.post(
        "/v1/sbom",
        content=json.dumps(SPDX_SBOM),
        headers={**AUTH, "Content-Type": "application/json"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["format"] == "spdx"
    with factory() as session:
        assets = session.scalars(select(Asset)).all()
        names = {a.name for a in assets}
        assert "sbom:openssl" in names
        assert "sbom:lodash" in names


def test_sbom_ingestion_is_idempotent(client, session_factory):
    """Re-importing the same SBOM does not duplicate assets (issue #27)."""
    factory, _ = session_factory
    for _ in range(2):
        resp = client.post(
            "/v1/sbom",
            content=json.dumps(CYCLONEDX_SBOM),
            headers={**AUTH, "Content-Type": "application/json"},
        )
        assert resp.status_code == 200
    with factory() as session:
        assets = session.scalars(select(Asset)).all()
        names = [a.name for a in assets]
        assert len(names) == len(set(names)), "duplicate assets after re-import"


def test_sbom_rejects_unknown_format(client):
    resp = client.post(
        "/v1/sbom",
        content=json.dumps({"foo": "bar"}),
        headers={**AUTH, "Content-Type": "application/json"},
    )
    assert resp.status_code == 422
    assert "unrecognized SBOM format" in resp.text


def test_sbom_requires_auth(client):
    resp = client.post(
        "/v1/sbom",
        content=json.dumps(CYCLONEDX_SBOM),
        headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 401


def test_cli_sbom_import(tmp_path, monkeypatch):
    """cti sbom-import imports a local SBOM file and reports counts."""
    import subprocess
    import sys

    sbom_path = tmp_path / "sbom.json"
    sbom_path.write_text(json.dumps(CYCLONEDX_SBOM))
    db_path = tmp_path / "cli.db"
    (tmp_path / "inventory.yaml").write_text("assets: []\n")
    (tmp_path / "rules").mkdir(exist_ok=True)

    env = {
        "CTI_SQLITE_PATH": str(db_path),
        "CTI_API_TOKEN": TOKEN,
        "CTI_SCHEDULER_ENABLED": "false",
        "CTI_INVENTORY_PATH": str(tmp_path / "inventory.yaml"),
        "CTI_RULES_PATH": str(tmp_path / "rules"),
        "PATH": "/usr/bin:/bin",
    }
    result = subprocess.run(
        [sys.executable, "-m", "cti", "sbom-import", str(sbom_path)],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )
    assert result.returncode == 0, result.stderr
    assert "cyclonedx" in result.stdout
    assert "2 components" in result.stdout
