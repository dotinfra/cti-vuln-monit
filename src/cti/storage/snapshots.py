"""Daily SQLite snapshots to Object Storage (RPO 24 h, architecture doc, section 11)."""

from __future__ import annotations

import logging
import os
import sqlite3
import tempfile
import time
from datetime import UTC, datetime

from ..config import Settings, get_settings
from ..metrics import get_metrics
from .object_storage import ObjectStorage

logger = logging.getLogger(__name__)


def _backup_sqlite(db_path: str, target_path: str) -> None:
    source = sqlite3.connect(db_path)
    try:
        destination = sqlite3.connect(target_path)
        try:
            source.backup(destination)
        finally:
            destination.close()
    finally:
        source.close()


def snapshot_sqlite(settings: Settings | None = None, storage: ObjectStorage | None = None) -> str:
    """Consistent backup of the SQLite database, uploaded to Object Storage. Returns the S3 key."""
    settings = settings or get_settings()
    metrics = get_metrics()
    started = time.perf_counter()
    if not os.path.exists(settings.sqlite_path):
        raise FileNotFoundError(settings.sqlite_path)
    timestamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    key = f"{settings.snapshot_prefix}/cti-{timestamp}.db"
    storage = storage or ObjectStorage(settings)
    handle = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    temp_path = handle.name
    handle.close()
    try:
        _backup_sqlite(settings.sqlite_path, temp_path)
        storage.put_file(temp_path, key)
    except Exception:
        metrics.inc_counter("cti_snapshot_failures_total")
        raise
    finally:
        os.unlink(temp_path)
    metrics.observe_histogram("cti_snapshot_duration_seconds", time.perf_counter() - started)
    metrics.inc_counter("cti_snapshots_total")
    logger.info("snapshot uploaded: %s", key)
    prune_snapshots(settings, storage)
    return key


def prune_snapshots(settings: Settings | None = None, storage: ObjectStorage | None = None) -> int:
    """Keep only the last snapshot_retention snapshots. Returns the number of deleted keys."""
    settings = settings or get_settings()
    storage = storage or ObjectStorage(settings)
    keys = sorted(storage.list_keys(settings.snapshot_prefix))
    excess = len(keys) - settings.snapshot_retention
    if excess <= 0:
        return 0
    for key in keys[:excess]:
        storage.delete_key(key)
    logger.info("pruned %d snapshot(s)", excess)
    return excess
