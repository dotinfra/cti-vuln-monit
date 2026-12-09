"""Per-connector log capture, stored one file per connector on the bucket.

Each pipeline run captures the log records emitted by a connector while it
fetches and uploads them as `logs/<source>.log` (overwritten each run, so the
object always holds the latest cycle). The MCP tools `list_sources` and
`get_connector_log` read them back.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

logger = logging.getLogger(__name__)

LOGS_PREFIX = "logs"


class ListHandler(logging.Handler):
    """logging.Handler that accumulates formatted records in memory."""

    def __init__(self):
        super().__init__()
        self.lines: list[str] = []
        self.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


def connector_logger_name(source: str) -> str:
    return f"cti.connectors.{source}"


def connector_log_key(source: str) -> str:
    return f"{LOGS_PREFIX}/{source}.log"


def upload_connector_log(settings, source: str, lines: list[str]) -> str | None:
    """Upload the captured lines as logs/<source>.log. Returns the object key,
    or None when Object Storage is not configured or the upload failed."""
    if not settings.s3_access_key:
        return None
    from ..storage.object_storage import ObjectStorage

    header = f"# cti-vuln-monit connector log: {source} (run {datetime.now(UTC).isoformat()})\n"
    body = header + "\n".join(lines) + ("\n" if lines else "")
    try:
        return ObjectStorage(settings).put_bytes(connector_log_key(source), body.encode())
    except Exception as exc:  # noqa: BLE001 - logging must never break ingestion
        logger.warning("upload connector log %s failed: %s", source, exc)
        return None


def read_connector_log(settings, source: str, max_bytes: int = 65536) -> str:
    """Read logs/<source>.log (tail if larger than max_bytes). Raises when the
    object does not exist or Object Storage is not configured."""
    from ..storage.object_storage import ObjectStorage

    data = ObjectStorage(settings).get_bytes(connector_log_key(source))
    return data[-max_bytes:].decode("utf-8", errors="replace")
