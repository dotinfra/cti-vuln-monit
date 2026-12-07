"""Raw source payload archive (Tier C, issues #4 and #20).

Hot layout: each fetched record is appended to a daily JSONL object in the
bucket, one file per source per day, under archive/<source>/<YYYY-MM-DD>.jsonl.
The write is non-blocking for ingestion: failures are logged, never fatal.

Cold layout: once a month is complete, consolidate_completed_months() bundles
all its daily objects into one tar.zst per source under
archive/cold/<source>-<YYYY-MM>.tar.zst and deletes the daily objects only
after the uploaded bundle has been read back and verified.
load_archive_records() reads hot JSONL and cold tar.zst transparently
(streaming decompression), so rebuild replay needs no path changes.
"""

from __future__ import annotations

import io
import json
import logging
import re
import tarfile
from datetime import UTC, datetime

import zstandard

from ..config import Settings
from .object_storage import ObjectStorage

logger = logging.getLogger(__name__)


def day_key(settings: Settings, source: str, day: datetime | None = None) -> str:
    day = day or datetime.now(UTC)
    return f"{settings.archive_prefix}/{source}/{day.strftime('%Y-%m-%d')}.jsonl"


def record_line(record) -> str:
    """One JSONL line per raw record: source, external_id, payload, ts."""
    return json.dumps(
        {
            "source": record.source,
            "external_id": record.external_id,
            "payload": record.payload,
            "archived_at": datetime.now(UTC).isoformat(),
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def archive_records(
    records: list, settings: Settings, storage: ObjectStorage, day: datetime | None = None
) -> str | None:
    """Append a batch of records to the daily JSONL object of each source.

    Existing object content is fetched and rewritten with the new lines
    appended (S3 has no native append). Returns the number of records
    archived; on any storage failure the error is logged and None is
    returned — ingestion continues (NFR-2: archive is best effort).
    """
    if not records:
        return None
    by_key: dict[str, list] = {}
    for record in records:
        by_key.setdefault(day_key(settings, record.source, day), []).append(record)
    archived = 0
    for key, batch in by_key.items():
        try:
            existing = b""
            if key in storage.list_keys(prefix=key):
                existing = storage.get_bytes(key)
            lines = existing + b"".join(
                (record_line(r) + "\n").encode() for r in batch
            )
            storage.put_bytes(key, lines)
            archived += len(batch)
        except Exception as exc:  # noqa: BLE001 - archive is best effort
            logger.warning("archive write failed for %s: %s", key, exc)
    return str(archived) if archived else None


COLD_BUNDLE_SUFFIX = ".tar.zst"

_COLD_NAME_RE = re.compile(r"^(?P<source>.+)-(?P<month>\d{4}-\d{2})\.tar\.zst$")


def cold_prefix(settings: Settings) -> str:
    return f"{settings.archive_prefix}/cold/"


def cold_bundle_key(settings: Settings, source: str, month: str) -> str:
    """Cold object key for one source and one month, e.g. archive/cold/kev-2026-10.tar.zst."""
    return f"{cold_prefix(settings)}{source}-{month}{COLD_BUNDLE_SUFFIX}"


def _cold_name_parts(name: str) -> tuple[str, str] | None:
    """(source, month) encoded in a cold object name, or None."""
    match = _COLD_NAME_RE.match(name)
    if match is None:
        return None
    try:
        datetime.strptime(match["month"], "%Y-%m")
    except ValueError:
        return None
    return match["source"], match["month"]


def _day_key_month(key: str, prefix: str) -> str | None:
    """Month (YYYY-MM) of a hot daily object key, or None if not a daily key."""
    rest = key[len(prefix) :]
    if "/" not in rest or not rest.endswith(".jsonl"):
        return None
    date = rest.rsplit("/", 1)[1][: -len(".jsonl")]
    try:
        return datetime.strptime(date, "%Y-%m-%d").strftime("%Y-%m")
    except ValueError:
        return None


def _is_completed_month(month: str, now: datetime) -> bool:
    return (now.year, now.month) > (int(month[:4]), int(month[5:7]))


def archive_sources(settings: Settings, storage: ObjectStorage) -> list[str]:
    """Distinct sources present in the hot archive."""
    prefix = settings.archive_prefix + "/"
    sources = set()
    for key in storage.list_keys(prefix=prefix):
        if key.startswith(cold_prefix(settings)):
            continue
        rest = key[len(prefix) :]
        if "/" in rest:
            sources.add(rest.split("/", 1)[0])
    return sorted(sources)


def _build_cold_bundle(members: dict[str, bytes]) -> bytes:
    """tar.zst payload; members are keyed by their path relative to the archive prefix."""
    buffer = io.BytesIO()
    writer = zstandard.ZstdCompressor().stream_writer(buffer, closefd=False)
    with tarfile.open(fileobj=writer, mode="w|") as tar:
        for name in sorted(members):
            data = members[name]
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    writer.close()
    return buffer.getvalue()


def _read_cold_bundle(storage: ObjectStorage, key: str) -> dict[str, bytes]:
    """Stream a cold bundle back into {member name: bytes} (streaming zstd decompression)."""
    if hasattr(storage, "get_stream"):
        body = storage.get_stream(key)
    else:
        body = io.BytesIO(storage.get_bytes(key))
    reader = zstandard.ZstdDecompressor().stream_reader(body)
    members: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=reader, mode="r|") as tar:
            for member in tar:
                if member.isfile():
                    members[member.name] = tar.extractfile(member).read()
    finally:
        reader.close()
        if hasattr(body, "close"):
            body.close()
    return members


def consolidate_source_month(
    settings: Settings,
    storage: ObjectStorage,
    source: str,
    month: str,
    now: datetime | None = None,
) -> dict:
    """Bundle all hot daily objects of one completed month into a single cold tar.zst.

    Idempotent: an already bundled month is only re-verified. The daily objects
    are deleted only after the bundle stored in the bucket has been read back
    and matches them byte-for-byte.
    """
    now = now or datetime.now(UTC)
    archive_prefix = settings.archive_prefix + "/"
    day_keys = sorted(
        key
        for key in storage.list_keys(prefix=f"{archive_prefix}{source}/")
        if _day_key_month(key, archive_prefix) == month
    )
    bundle = cold_bundle_key(settings, source, month)
    result = {"source": source, "month": month, "bundle": bundle, "days": len(day_keys)}
    if not _is_completed_month(month, now):
        result["status"] = "skipped-month-not-completed"
        return result
    if not day_keys:
        result["status"] = (
            "already-consolidated" if bundle in storage.list_keys(prefix=bundle) else "empty"
        )
        return result
    expected = {key[len(archive_prefix):]: storage.get_bytes(key) for key in day_keys}
    result["records"] = sum(data.count(b"\n") for data in expected.values())
    bundle_exists = bundle in storage.list_keys(prefix=bundle)
    try:
        existing = _read_cold_bundle(storage, bundle) if bundle_exists else None
    except Exception as exc:  # noqa: BLE001 - a corrupt bundle must never delete dailies
        logger.warning("cold bundle %s unreadable (%s); keeping daily objects", bundle, exc)
        result["status"] = "mismatch-kept-dailies"
        return result
    if existing is not None:
        if existing != expected:
            logger.warning("cold bundle %s does not match its daily objects; keeping both", bundle)
            result["status"] = "mismatch-kept-dailies"
            return result
        status = "verified-existing"
    else:
        storage.put_bytes(bundle, _build_cold_bundle(expected))
        try:
            actual = _read_cold_bundle(storage, bundle)
        except Exception as exc:  # noqa: BLE001
            actual = None
            logger.error("cold bundle %s unreadable after upload (%s)", bundle, exc)
        if actual != expected:
            storage.delete_key(bundle)
            result["status"] = "verify-failed-bundle-removed"
            logger.error("cold bundle %s failed verification; daily objects kept", bundle)
            return result
        status = "bundled"
    for key in day_keys:
        storage.delete_key(key)
    result["status"] = status
    logger.info(
        "consolidated %s/%s: %s daily objects -> %s (%s records)",
        source,
        month,
        len(day_keys),
        bundle,
        result["records"],
    )
    return result


def consolidate_completed_months(
    settings: Settings,
    storage: ObjectStorage,
    now: datetime | None = None,
    sources: list[str] | None = None,
) -> list[dict]:
    """Consolidate every completed month of every (or the given) source.

    Returns one summary dict per (source, month) found in the hot archive.
    """
    now = now or datetime.now(UTC)
    wanted = set(sources) if sources else None
    prefix = settings.archive_prefix + "/"
    by_month: dict[tuple[str, str], int] = {}
    for key in storage.list_keys(prefix=prefix):
        if key.startswith(cold_prefix(settings)):
            continue
        source = key[len(prefix) :].split("/", 1)[0]
        month = _day_key_month(key, prefix)
        if month is None or not _is_completed_month(month, now):
            continue
        if wanted is not None and source not in wanted:
            continue
        by_month[(source, month)] = by_month.get((source, month), 0) + 1
    return [
        consolidate_source_month(settings, storage, source, month, now=now)
        for (source, month) in sorted(by_month)
    ]


def load_archive_records(
    settings: Settings, storage: ObjectStorage, sources: list[str] | None = None
) -> list[dict]:
    """Read every archived record (optionally per source) for rebuild replay.

    Reads both tiers transparently: hot daily JSONL objects and cold monthly
    tar.zst bundles (streaming decompression).
    """
    from ..connectors.base import RawRecord

    out: list = []
    wanted = set(sources) if sources else None
    prefix = settings.archive_prefix + "/"
    cold_pfx = cold_prefix(settings)

    def feed(text: str) -> None:
        for line in text.splitlines():
            if not line.strip():
                continue
            data = json.loads(line)
            out.append(
                RawRecord(
                    source=data["source"],
                    external_id=data["external_id"],
                    payload=data.get("payload", {}),
                )
            )

    for key in storage.list_keys(prefix=prefix):
        if key.startswith(cold_pfx) or not key.endswith(".jsonl"):
            continue
        source = key[len(prefix) :].split("/", 1)[0]
        if wanted is not None and source not in wanted:
            continue
        feed(storage.get_bytes(key).decode())
    for key in storage.list_keys(prefix=cold_pfx):
        if not key.endswith(COLD_BUNDLE_SUFFIX):
            continue
        parts = _cold_name_parts(key[len(cold_pfx) :])
        if parts is None:
            continue
        source, _month = parts
        if wanted is not None and source not in wanted:
            continue
        for member in _read_cold_bundle(storage, key).values():
            feed(member.decode())
    return out
