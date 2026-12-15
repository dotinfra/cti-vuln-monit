"""SBOM ingestion (issue #27): CycloneDX and SPDX parsers.

A SBOM (CycloneDX JSON >= 1.5 or SPDX JSON >= 2.3) becomes an inventory
source: every listed component enters the versioned inventory, then is
correlated to the existing vulnerability alerts (CVE / KEV / EPSS / OSV).

Both parsers produce the same normalized component list so a CycloneDX and
an SPDX SBOM describing the same software yield the same inventory.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass
class SbomComponent:
    """One normalized component extracted from a SBOM."""

    name: str
    version: str
    purl: str = ""
    license: str = ""
    supplier: str = ""
    cpe: str = ""
    source_format: str = ""  # "cyclonedx" | "spdx"


@dataclass
class SbomDocument:
    """Normalized SBOM: metadata plus the component list."""

    format: str  # "cyclonedx" | "spdx"
    spec_version: str
    name: str = ""
    version: str = ""
    components: list[SbomComponent] = field(default_factory=list)
    dependencies: list[dict] = field(default_factory=list)


class SbomParseError(ValueError):
    """Raised when a document is not a recognized SBOM format."""


def detect_format(document: dict) -> str:
    """Detect the SBOM format of a parsed JSON document."""
    if "bomFormat" in document and document.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if "spdxVersion" in document and str(document.get("spdxVersion", "")).startswith("SPDX-"):
        return "spdx"
    raise SbomParseError(
        "unrecognized SBOM format: expected CycloneDX (bomFormat=CycloneDX) "
        "or SPDX (spdxVersion=SPDX-*)"
    )


def _cyclonedx_version(document: dict) -> str:
    return str(document.get("specVersion", ""))


def parse_cyclonedx(document: dict) -> SbomDocument:
    """Parse a CycloneDX JSON document (spec >= 1.5)."""
    if document.get("bomFormat") != "CycloneDX":
        raise SbomParseError("not a CycloneDX document (bomFormat != CycloneDX)")
    spec_version = _cyclonedx_version(document)
    if not spec_version:
        raise SbomParseError("CycloneDX document missing specVersion")
    meta = document.get("metadata", {}) or {}
    components_raw = document.get("components", []) or []
    dependencies = document.get("dependencies", []) or []
    components: list[SbomComponent] = []
    for comp in components_raw:
        name = comp.get("name", "")
        version = str(comp.get("version", "") or "")
        if not name:
            continue
        components.append(
            SbomComponent(
                name=name,
                version=version,
                purl=comp.get("purl", "") or "",
                license=_cyclonedx_license(comp),
                supplier=_cyclonedx_supplier(comp),
                cpe=comp.get("cpe", "") or "",
                source_format="cyclonedx",
            )
        )
    return SbomDocument(
        format="cyclonedx",
        spec_version=spec_version,
        name=meta.get("component", {}).get("name", "") or "",
        version=str(meta.get("component", {}).get("version", "") or ""),
        components=components,
        dependencies=dependencies,
    )


def _cyclonedx_license(comp: dict) -> str:
    lic = comp.get("license", {})
    if isinstance(lic, dict):
        return lic.get("expression", "") or (lic.get("name", "") or "")
    if isinstance(lic, list) and lic:
        first = lic[0]
        if isinstance(first, dict):
            return first.get("expression", "") or (first.get("name", "") or "")
    return ""


def _cyclonedx_supplier(comp: dict) -> str:
    supplier = comp.get("supplier", {}) or {}
    return supplier.get("name", "") or ""


def _spdx_version(document: dict) -> str:
    return str(document.get("spdxVersion", ""))


def parse_spdx(document: dict) -> SbomDocument:
    """Parse an SPDX JSON document (spec >= 2.3)."""
    spdx_version = _spdx_version(document)
    if not spdx_version.startswith("SPDX-"):
        raise SbomParseError("not an SPDX document (spdxVersion missing or not SPDX-*)")
    packages = document.get("packages", []) or []
    relationships = document.get("relationships", []) or []
    components: list[SbomComponent] = []
    for pkg in packages:
        name = pkg.get("name", "")
        version = str(pkg.get("versionInfo", "") or "")
        if not name:
            continue
        components.append(
            SbomComponent(
                name=name,
                version=version,
                purl=pkg.get("externalRefs", [{}])[0].get("referenceLocator", "")
                if _spdx_has_purl(pkg)
                else "",
                license=(
                    pkg.get("licenseConcluded", "")
                    or pkg.get("licenseDeclared", "")
                    or ""
                ),
                supplier=pkg.get("supplier", "").replace("Organization: ", "")
                if pkg.get("supplier")
                else "",
                cpe=_spdx_cpe(pkg),
                source_format="spdx",
            )
        )
    deps = [
        {
            "ref": rel.get("spdxElementId", ""),
            "dependsOn": rel.get("relatedSpdxElement", ""),
            "type": rel.get("relationshipType", ""),
        }
        for rel in relationships
        if rel.get("relationshipType") == "DEPENDS_ON"
    ]
    return SbomDocument(
        format="spdx",
        spec_version=spdx_version,
        name=document.get("name", "") or "",
        version=(
            document.get("documentDescribes", [""])[0]
            if document.get("documentDescribes")
            else ""
        ),
        components=components,
        dependencies=deps,
    )


def _spdx_has_purl(pkg: dict) -> bool:
    for ref in pkg.get("externalRefs", []) or []:
        if ref.get("referenceType") == "purl":
            return True
    return False


def _spdx_purl(pkg: dict) -> str:
    for ref in pkg.get("externalRefs", []) or []:
        if ref.get("referenceType") == "purl":
            return ref.get("referenceLocator", "")
    return ""


def _spdx_cpe(pkg: dict) -> str:
    for ref in pkg.get("externalRefs", []) or []:
        if ref.get("referenceType") == "cpe23Type":
            return ref.get("referenceLocator", "")
    return ""


def parse_sbom(raw: str | bytes | dict) -> SbomDocument:
    """Parse a SBOM document (JSON string, bytes, or already-parsed dict).

    Auto-detects CycloneDX vs SPDX. Raises SbomParseError on unknown formats.
    """
    if isinstance(raw, dict):
        document = raw
    else:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        try:
            document = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SbomParseError(f"invalid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise SbomParseError("SBOM document must be a JSON object")
    fmt = detect_format(document)
    if fmt == "cyclonedx":
        return parse_cyclonedx(document)
    return parse_spdx(document)


def components_to_asset_specs(
    doc: SbomDocument, owner: str = "sbom"
) -> list:
    """Convert SBOM components into AssetSpec entries for the inventory.

    Each component becomes an asset whose name is ``sbom:<component-name>``
    (namespaced to avoid clashing with manually-declared assets) and whose
    identifiers carry the exact version, purl and cpe for matching.
    """
    from .pipeline.match import AssetSpec

    specs = []
    for comp in doc.components:
        identifiers: dict = {"versions": {comp.name: [comp.version] if comp.version else []}}
        if comp.purl:
            identifiers["purl"] = comp.purl
        if comp.cpe:
            identifiers["cpe"] = [comp.cpe]
        specs.append(
            AssetSpec(
                name=f"sbom:{comp.name}",
                kind="library",
                keywords=[comp.name.lower()],
                version_ranges={comp.name: f"=={comp.version}"} if comp.version else {},
                exposure="internal",
                criticality="medium",
                owner=owner,
                identifiers=identifiers,
            )
        )
    return specs
