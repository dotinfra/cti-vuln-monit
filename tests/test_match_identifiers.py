"""Identifier + version-range matching tests (FR-4, issue #5).

Acceptance: a CVE affecting PHP 8.3 only must confirm against a PHP 8.3.12
inventory asset, and must NOT confirm against a PHP 8.4 asset or a Go asset.
"""

from cti.db.models import Vulnerability
from cti.pipeline.match import AssetSpec, match_vulnerability
from cti.pipeline.normalize import _nvd_affected


def nvd_cve_php2shell(cve_id="CVE-2026-109618"):
    """NVD payload skeleton with CPE configurations for PHP 8.3."""
    return {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": "PHP2Shell pre-auth RCE in PHP core."}],
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "8.3.0",
                                "versionEndExcluding": "8.3.36",
                            }
                        ],
                    }
                ],
            }
        ],
    }


def php_asset(name="web-01", versions=("8.3.12",)):
    return AssetSpec(
        name=name,
        keywords=["php"],
        identifiers={
            "cpe": ["cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"],
            "keywords": ["php"],
            "versions": {"php": list(versions)},
        },
        version_ranges={"php": ">=8.3,<8.3.36"},
        exposure="internet-facing",
    )


def go_asset():
    return AssetSpec(
        name="api-01",
        keywords=["go", "golang"],
        identifiers={
            "cpe": ["cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*"],
            "keywords": ["go", "golang"],
            "versions": {"go": ["1.23.5"]},
        },
    )


def vuln_with_affected(cve_payload):
    affected = _nvd_affected(cve_payload)
    return Vulnerability(
        cve_id=cve_payload["id"],
        title="PHP2Shell pre-auth RCE in PHP core",
        description="Remote code execution through a crafted HTTP request.",
        tags={"affected": affected},
    )


def test_nvd_affected_extraction():
    affected = _nvd_affected(nvd_cve_php2shell())
    assert len(affected) == 1
    entry = affected[0]
    assert entry["vendor"] == "php"
    assert entry["product"] == "php"
    assert entry["ranges"] == [
        {"versionStartIncluding": "8.3.0", "versionEndExcluding": "8.3.36"}
    ]


def test_php_8_3_12_confirmed():
    vuln = vuln_with_affected(nvd_cve_php2shell())
    results = match_vulnerability(vuln, [php_asset()])
    assert len(results) == 1
    assert results[0].confidence == "confirmed"
    assert results[0].matched_identifiers["product"] == "php"
    assert results[0].matched_identifiers["version_ok"] is True


def test_php_8_4_out_of_range_not_confirmed():
    vuln = vuln_with_affected(nvd_cve_php2shell())
    results = match_vulnerability(vuln, [php_asset(versions=("8.4.2",))])
    assert len(results) == 1
    # Keyword hit only: low-confidence candidate, not a confirmed match
    assert results[0].confidence == "low"
    assert "keywords" in results[0].matched_identifiers


def test_go_asset_unaffected():
    vuln = vuln_with_affected(nvd_cve_php2shell())
    assert match_vulnerability(vuln, [go_asset()]) == []


def test_all_versions_cpe_confirms_without_explicit_versions():
    payload = nvd_cve_php2shell()
    payload["configurations"][0]["nodes"][0]["cpeMatch"] = [
        {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
        }
    ]
    vuln = vuln_with_affected(payload)
    results = match_vulnerability(vuln, [php_asset()])
    assert results[0].confidence == "confirmed"


def test_keyword_only_fallback_is_low_confidence():
    vuln = Vulnerability(
        cve_id="CVE-2026-000001",
        title="PHP flaw without configurations",
        description="A PHP issue.",
        tags={},
    )
    results = match_vulnerability(vuln, [php_asset()])
    assert len(results) == 1
    assert results[0].confidence == "low"


def test_unconfirmed_match_is_p3_in_priority():
    from cti.pipeline.priority import compute_priority

    decision = compute_priority(
        kev=True,
        certfr_alert=True,
        http_exploitable=True,
        cvss_score=9.9,
        epss_score=0.9,
        exposure="internet-facing",
        match_confirmed=False,
    )
    assert decision.level == "P3"


def test_cpe_confirmed_by_version_range_overlap_without_exact_versions():
    # No identifiers.versions: confirmation falls back to the version_ranges
    # window overlapping the CVE bounds (patch-precision, SemVer-compatible).
    asset = php_asset(versions=())
    asset.identifiers = {"cpe": ["cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"], "keywords": ["php"]}
    vuln = vuln_with_affected(nvd_cve_php2shell())
    results = match_vulnerability(vuln, [asset])
    assert len(results) == 1
    assert results[0].confidence == "confirmed"
    assert results[0].matched_identifiers["version_range"] == ">=8.3,<8.3.36"


def test_cpe_not_confirmed_and_suppressed_when_range_outside_cve():
    # Asset declares PHP >= 8.4,< 8.5 (no exact versions): the PHP2Shell CVE
    # ([8.3.0, 8.3.36)) does not overlap -> no confirmed match AND the keyword
    # fallback is filtered out by the version range.
    asset = php_asset(versions=())
    asset.identifiers = {"cpe": ["cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"], "keywords": ["php"]}
    asset.version_ranges = {"php": ">=8.4,<8.5"}
    vuln = vuln_with_affected(nvd_cve_php2shell())
    assert match_vulnerability(vuln, [asset]) == []


def test_multiple_cpe_bounds_any_match():
    payload = nvd_cve_php2shell()
    payload["configurations"][0]["nodes"][0]["cpeMatch"] = [
        {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "7.4.0",
            "versionEndExcluding": "8.0.0",
        },
        {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "8.3.0",
            "versionEndExcluding": "8.3.36",
        },
    ]
    vuln = vuln_with_affected(payload)
    results = match_vulnerability(vuln, [php_asset(versions=("8.3.12",))])
    assert results[0].confidence == "confirmed"
