"""Ubuntu OVAL connector (security-metadata.canonical.com).

Polls the Canonical OVAL CVE feed, one file per Ubuntu release present in the
inventory (assets declaring os: {family: ubuntu, release: <codename>}; falls
back to CTI_UBUNTU_RELEASE when the inventory declares none):

    https://security-metadata.canonical.com/oval/com.ubuntu.<release>.cve.oval.xml.bz2

Unlike the former ubuntu.com/security/cves.json polling, the OVAL files carry
HTTP validators (ETag / Last-Modified), so each release is fetched with a
conditional GET: HTTP 304 means the feed is unchanged and costs one tiny
request. When the file changed, it is decompressed and parsed, and only the
CVEs whose release is **vulnerable and not yet fixed** are emitted (a package
criterion without a fixed-version state). Packages with a fix bound
(evr "less than" <fixed>) are still emitted with status "released" so the
matcher keeps the precise versionEndExcluding range. Emitted records use the
ubuntu.com tracker payload shape, so the normalize handler is unchanged.

The per-release cursor is the JSON map {release: last validator} of the last
processed OVAL file; the validators themselves live in http_state["oval"].
A release whose download fails after another release succeeded does not abort
the run: the records fetched so far are returned with `truncated=True` and the
cursor only advances over the successful releases. If the very first request
fails, fetch() raises and the cycle is skipped with the cursor untouched.

Focus mode (fetch(cves=[...])) is unchanged: one ubuntu.com/security/cves.json
call per CVE id.
"""

from __future__ import annotations

import bz2
import json
import logging
import time
import xml.etree.ElementTree as ET

import httpx

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

OVAL_URL_TEMPLATE = (
    "https://security-metadata.canonical.com/oval/com.ubuntu.{release}.cve.oval.xml.bz2"
)
# Focus mode only (fetch(cves=[...])): per-CVE endpoint of the Ubuntu tracker.
UBUNTU_CVES_URL = "https://ubuntu.com/security/cves.json"

OVAL_NS = {
    "oval": "http://oval.mitre.org/XMLSchema/oval-definitions-5",
    "linux": "http://oval.mitre.org/XMLSchema/oval-definitions-5#linux",
}

# Ubuntu source packages that map to the linux_kernel CPE so kernel CVEs
# match inventory assets declaring cpe:2.3:o:linux:linux_kernel.
KERNEL_SOURCE_PACKAGES = {"linux", "linux-signed", "linux-meta"}


def _local(tag: str) -> str:
    """Strip the XML namespace of an OVAL tag."""
    return tag.rsplit("}", 1)[-1]


def _resolve_value(el: ET.Element, variables: dict[str, list[str]]) -> str | None:
    """Text of an OVAL value element, following var_ref into the variables
    section when the text is not inline (Canonical emits package names and
    versions as constant variables)."""
    text = (el.text or "").strip()
    if text:
        return text
    ref = el.get("var_ref")
    if ref and ref in variables and variables[ref]:
        return variables[ref][0]
    return None


def parse_oval_cves(data: bytes, release: str) -> list[dict]:
    """Parse a Canonical CVE OVAL document (bz2-compressed) and return one
    tracker-shaped payload per CVE that is vulnerable and not yet fixed for
    `release`. Packages with a published fix keep status "released" and the
    fixed version in the status description; packages without a fix get
    status "needed" (all versions affected).

    Real-feed shape (verified against com.ubuntu.resolute.cve.oval.xml.bz2):
    definitions are class="vulnerability", criteria hold an applicability
    extend_definition plus package criteria; tests are linux-def dpkginfo_test
    whose objects carry the package name via <name var_ref=...> resolved in
    the <variables> section; a dpkginfo_state with <evr operation="less than">
    means "vulnerable when installed version < fixed" (fix published)."""
    root = ET.fromstring(bz2.decompress(data))

    tests: dict[str, ET.Element] = {}
    tests_el = root.find("oval:tests", OVAL_NS)
    if tests_el is not None:
        for test in tests_el:
            if test.get("id"):
                tests[test.get("id")] = test
    objects: dict[str, ET.Element] = {}
    objects_el = root.find("oval:objects", OVAL_NS)
    if objects_el is not None:
        for obj in objects_el:
            if obj.get("id"):
                objects[obj.get("id")] = obj
    states: dict[str, ET.Element] = {}
    states_el = root.find("oval:states", OVAL_NS)
    if states_el is not None:
        for state in states_el:
            if state.get("id"):
                states[state.get("id")] = state
    variables: dict[str, list[str]] = {}
    variables_el = root.find("oval:variables", OVAL_NS)
    if variables_el is not None:
        for var in variables_el:
            if var.get("id"):
                variables[var.get("id")] = [
                    (v.text or "").strip() for v in var if _local(v.tag) == "value"
                ]

    payloads: list[dict] = []
    definitions_el = root.find("oval:definitions", OVAL_NS)
    if definitions_el is None:
        return payloads
    for definition in definitions_el:
        if _local(definition.tag) != "definition":
            continue
        metadata = definition.find("oval:metadata", OVAL_NS)
        if metadata is None:
            continue
        cve_id = None
        for ref in metadata.findall("oval:reference", OVAL_NS):
            if ref.get("source") == "CVE" and ref.get("ref_id"):
                cve_id = ref.get("ref_id").upper()
                break
        if not cve_id:
            title = metadata.findtext("oval:title", default="", namespaces=OVAL_NS)
            if title.startswith("CVE-"):
                cve_id = title.split()[0].upper()
        if not cve_id:
            continue
        description = (
            metadata.findtext("oval:description", default="", namespaces=OVAL_NS) or ""
        ).strip()

        packages: dict[str, dict] = {}
        criteria = definition.find("oval:criteria", OVAL_NS)
        if criteria is None:
            continue
        for criterion in criteria.iter():
            if _local(criterion.tag) != "criterion":
                continue
            test = tests.get(criterion.get("test_ref", ""))
            if test is None:
                continue  # extend_definition (e.g. not-affected): not a package criterion
            object_ref = None
            state_ref = None
            for child in test:
                if _local(child.tag) == "object":
                    object_ref = child.get("object_ref")
                elif _local(child.tag) == "state":
                    state_ref = child.get("state_ref")
            obj = objects.get(object_ref or "")
            if obj is None:
                continue
            name = None
            for child in obj:
                if _local(child.tag) == "name":
                    name = _resolve_value(child, variables)
            if not name:
                continue
            fixed = None
            if state_ref:
                state = states.get(state_ref)
                if state is not None:
                    for child in state:
                        if _local(child.tag) == "evr" and child.get("operation") == "less than":
                            fixed = _resolve_value(child, variables)
            entry = packages.setdefault(name, {"name": name, "statuses": []})
            entry["statuses"].append(
                {
                    "release_codename": release,
                    "status": "released" if fixed else "needed",
                    "description": fixed or "",
                    "component": None,
                    "pocket": "security" if fixed else None,
                }
            )
        # Keep only CVEs still vulnerable for this release: at least one
        # package without a published fix. A CVE fixed for every listed
        # package is not re-emitted.
        if not any(s["status"] == "needed" for p in packages.values() for s in p["statuses"]):
            continue
        payloads.append(
            {
                "id": cve_id,
                "published": None,
                "updated_at": None,
                "description": description,
                "priority": None,
                "status": "active",
                "packages": list(packages.values()),
                "_release": release,
            }
        )
    return payloads


class UbuntuConnector(Connector):
    name = "ubuntu"

    def __init__(self, client, releases: list[str] | None = None):
        super().__init__(client)
        if releases is None:
            from ..config import get_settings

            releases = [get_settings().ubuntu_release]
        self.releases = sorted({r.lower() for r in releases})

    def _cursors(self) -> dict[str, str]:
        if not self.cursor:
            return {}
        try:
            data = json.loads(self.cursor)
        except ValueError, TypeError:
            return {}
        return data if isinstance(data, dict) else {}

    def _get(self, url: str, headers: dict[str, str]) -> httpx.Response:
        """One GET with a single retry on transient 5xx / network errors."""
        last_error: Exception | None = None
        for attempt in range(2):
            try:
                response = self._client.get(url, headers=headers, timeout=120)
            except httpx.HTTPError as exc:
                last_error = exc
            else:
                if response.is_success or response.status_code == 304:
                    return response
                last_error = httpx.HTTPStatusError(
                    f"ubuntu: HTTP {response.status_code}",
                    request=response.request,
                    response=response,
                )
                if response.status_code < 500:
                    raise last_error  # client error: retrying is pointless
            if attempt == 0:
                logger.warning("ubuntu: GET %s failed (%s), retrying once", url, last_error)
                time.sleep(2)
        raise last_error  # type: ignore[misc]

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord] | None:
        """OVAL bulk fetch over the inventory releases, or None when every
        release answered 304. `cves` = focus list (one per-CVE tracker call
        each)."""
        self.truncated = False
        if cves:
            records = []
            for cve_id in cves:
                response = self._client.get(f"{UBUNTU_CVES_URL}/{cve_id.upper()}.json", timeout=30)
                if response.status_code == 404:
                    continue
                response.raise_for_status()
                records.append(
                    RawRecord(source="ubuntu", external_id=cve_id.upper(), payload=response.json())
                )
            return records

        cursors = self._cursors()
        validators: dict[str, dict] = dict(self.http_state.get("oval", {}))
        records: list[RawRecord] = []
        any_change = False
        for release in self.releases:
            url = OVAL_URL_TEMPLATE.format(release=release)
            headers = {}
            stored = validators.get(release, {})
            if stored.get("etag"):
                headers["If-None-Match"] = stored["etag"]
            if stored.get("last_modified"):
                headers["If-Modified-Since"] = stored["last_modified"]
            try:
                response = self._get(url, headers)
            except Exception as exc:
                if not records:
                    raise  # nothing retrieved: skip the cycle, cursor untouched
                logger.warning(
                    "ubuntu: OVAL fetch for %s failed (%s); keeping the %d records "
                    "fetched so far, next run retries %s",
                    release,
                    exc,
                    len(records),
                    release,
                )
                self.truncated = True
                continue
            if response.status_code == 304:
                continue  # feed unchanged since the last processed file
            any_change = True
            validators[release] = {
                "etag": response.headers.get("etag"),
                "last_modified": response.headers.get("last-modified"),
            }
            cursors[release] = response.headers.get("last-modified") or response.headers.get("etag")
            for payload in parse_oval_cves(response.content, release):
                records.append(
                    RawRecord(source="ubuntu", external_id=payload["id"], payload=payload)
                )
        if not any_change:
            return None  # every release answered 304: nothing new
        self.http_state["oval"] = validators
        self.cursor = json.dumps(cursors, sort_keys=True)
        logger.info(
            "ubuntu: %d vulnerable/not-fixed CVE records over releases %s (cursor=%s%s)",
            len(records),
            ",".join(self.releases),
            self.cursor,
            ", truncated" if self.truncated else "",
        )
        return records
