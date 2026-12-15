"""Tests for the SBOM parsers (CycloneDX and SPDX, issue #27)."""

from __future__ import annotations

import json

import pytest

from cti.sbom import (
    SbomParseError,
    components_to_asset_specs,
    detect_format,
    parse_cyclonedx,
    parse_sbom,
    parse_spdx,
)

CYCLONEDX_SAMPLE = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "component": {"name": "my-app", "version": "1.2.3", "type": "application"}
    },
    "components": [
        {
            "type": "library",
            "name": "openssl",
            "version": "3.0.13",
            "purl": "pkg:deb/debian/openssl@3.0.13",
            "cpe": "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
            "license": {"expression": "Apache-2.0"},
            "supplier": {"name": "OpenSSL Foundation"},
        },
        {
            "type": "library",
            "name": "lodash",
            "version": "4.17.21",
            "purl": "pkg:npm/lodash@4.17.21",
        },
        {
            "type": "library",
            "name": "no-version-lib",
        },
    ],
    "dependencies": [
        {"ref": "pkg:npm/my-app@1.2.3", "dependsOn": ["pkg:npm/lodash@4.17.21"]},
    ],
}

SPDX_SAMPLE = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "my-app",
    "documentDescribes": ["SPDXRef-Package-my-app"],
    "packages": [
        {
            "name": "openssl",
            "SPDXID": "SPDXRef-Package-openssl",
            "versionInfo": "3.0.13",
            "licenseConcluded": "Apache-2.0",
            "supplier": "Organization: OpenSSL Foundation",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:deb/debian/openssl@3.0.13",
                },
                {
                    "referenceCategory": "SECURITY",
                    "referenceType": "cpe23Type",
                    "referenceLocator": "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
                },
            ],
        },
        {
            "name": "lodash",
            "SPDXID": "SPDXRef-Package-lodash",
            "versionInfo": "4.17.21",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:npm/lodash@4.17.21",
                }
            ],
        },
    ],
    "relationships": [
        {
            "spdxElementId": "SPDXRef-Package-my-app",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": "SPDXRef-Package-lodash",
        }
    ],
}


class TestDetectFormat:
    def test_cyclonedx(self):
        assert detect_format(CYCLONEDX_SAMPLE) == "cyclonedx"

    def test_spdx(self):
        assert detect_format(SPDX_SAMPLE) == "spdx"

    def test_unknown(self):
        with pytest.raises(SbomParseError, match="unrecognized SBOM format"):
            detect_format({"foo": "bar"})


class TestParseCycloneDX:
    def test_full_document(self):
        doc = parse_cyclonedx(CYCLONEDX_SAMPLE)
        assert doc.format == "cyclonedx"
        assert doc.spec_version == "1.5"
        assert doc.name == "my-app"
        assert doc.version == "1.2.3"
        assert len(doc.components) == 3
        openssl = doc.components[0]
        assert openssl.name == "openssl"
        assert openssl.version == "3.0.13"
        assert openssl.purl == "pkg:deb/debian/openssl@3.0.13"
        assert openssl.cpe.startswith("cpe:2.3:a:openssl")
        assert openssl.license == "Apache-2.0"
        assert openssl.supplier == "OpenSSL Foundation"
        assert len(doc.dependencies) == 1

    def test_missing_spec_version(self):
        bad = {"bomFormat": "CycloneDX", "components": []}
        with pytest.raises(SbomParseError, match="specVersion"):
            parse_cyclonedx(bad)

    def test_not_cyclonedx(self):
        with pytest.raises(SbomParseError, match="not a CycloneDX"):
            parse_cyclonedx({"bomFormat": "Other", "specVersion": "1.5"})

    def test_component_without_name_skipped(self):
        doc = parse_cyclonedx(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"version": "1.0"}, {"name": "ok", "version": "2.0"}],
            }
        )
        assert len(doc.components) == 1
        assert doc.components[0].name == "ok"

    def test_license_as_list(self):
        doc = parse_cyclonedx(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"name": "x", "version": "1.0", "license": [{"name": "MIT"}]}
                ],
            }
        )
        assert doc.components[0].license == "MIT"


class TestParseSPDX:
    def test_full_document(self):
        doc = parse_spdx(SPDX_SAMPLE)
        assert doc.format == "spdx"
        assert doc.spec_version == "SPDX-2.3"
        assert doc.name == "my-app"
        assert len(doc.components) == 2
        openssl = doc.components[0]
        assert openssl.name == "openssl"
        assert openssl.version == "3.0.13"
        assert openssl.purl == "pkg:deb/debian/openssl@3.0.13"
        assert openssl.license == "Apache-2.0"
        assert openssl.supplier == "OpenSSL Foundation"
        assert openssl.cpe.startswith("cpe:2.3:a:openssl")
        assert len(doc.dependencies) == 1

    def test_not_spdx(self):
        with pytest.raises(SbomParseError, match="not an SPDX"):
            parse_spdx({"spdxVersion": "FOO-1.0"})

    def test_package_without_name_skipped(self):
        doc = parse_spdx(
            {
                "spdxVersion": "SPDX-2.3",
                "packages": [{"versionInfo": "1.0"}, {"name": "ok", "versionInfo": "2.0"}],
            }
        )
        assert len(doc.components) == 1
        assert doc.components[0].name == "ok"


class TestParseSbom:
    def test_auto_detect_cyclonedx(self):
        doc = parse_sbom(json.dumps(CYCLONEDX_SAMPLE))
        assert doc.format == "cyclonedx"

    def test_auto_detect_spdx(self):
        doc = parse_sbom(json.dumps(SPDX_SAMPLE))
        assert doc.format == "spdx"

    def test_dict_input(self):
        doc = parse_sbom(CYCLONEDX_SAMPLE)
        assert doc.format == "cyclonedx"

    def test_bytes_input(self):
        doc = parse_sbom(json.dumps(SPDX_SAMPLE).encode())
        assert doc.format == "spdx"

    def test_invalid_json(self):
        with pytest.raises(SbomParseError, match="invalid JSON"):
            parse_sbom("{not json")

    def test_non_object(self):
        with pytest.raises(SbomParseError, match="JSON object"):
            parse_sbom("[1, 2, 3]")

    def test_unknown_format(self):
        with pytest.raises(SbomParseError, match="unrecognized SBOM format"):
            parse_sbom({"hello": "world"})


class TestComponentsToAssetSpecs:
    def test_cyclonedx_components(self):
        doc = parse_cyclonedx(CYCLONEDX_SAMPLE)
        specs = components_to_asset_specs(doc, owner="test")
        assert len(specs) == 3
        openssl_spec = next(s for s in specs if s.name == "sbom:openssl")
        assert openssl_spec.kind == "library"
        assert openssl_spec.owner == "test"
        assert openssl_spec.identifiers["versions"]["openssl"] == ["3.0.13"]
        assert openssl_spec.identifiers["purl"] == "pkg:deb/debian/openssl@3.0.13"
        assert openssl_spec.version_ranges["openssl"] == "==3.0.13"

    def test_spdx_components(self):
        doc = parse_spdx(SPDX_SAMPLE)
        specs = components_to_asset_specs(doc)
        assert len(specs) == 2
        lodash_spec = next(s for s in specs if s.name == "sbom:lodash")
        assert lodash_spec.identifiers["versions"]["lodash"] == ["4.17.21"]

    def test_equivalence_cyclonedx_spdx(self):
        """A CycloneDX and an SPDX SBOM describing the same components produce
        the same asset names and versions (acceptance criterion)."""
        cdx = parse_cyclonedx(CYCLONEDX_SAMPLE)
        spdx = parse_spdx(SPDX_SAMPLE)
        cdx_specs = {s.name: s.identifiers["versions"] for s in components_to_asset_specs(cdx)}
        spdx_specs = {s.name: s.identifiers["versions"] for s in components_to_asset_specs(spdx)}
        for name in ("sbom:openssl", "sbom:lodash"):
            assert name in cdx_specs
            assert name in spdx_specs
            assert cdx_specs[name] == spdx_specs[name]


class TestIdempotentIngestion:
    """Re-importing the same SBOM must not duplicate assets (issue #27)."""

    def test_dedup_components(self):
        doc1 = parse_cyclonedx(CYCLONEDX_SAMPLE)
        doc2 = parse_cyclonedx(CYCLONEDX_SAMPLE)
        specs1 = components_to_asset_specs(doc1)
        specs2 = components_to_asset_specs(doc2)
        names1 = {s.name for s in specs1}
        names2 = {s.name for s in specs2}
        assert names1 == names2
