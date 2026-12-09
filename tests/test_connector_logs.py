"""Tests for per-connector log capture/upload (src/cti/connectors/logs.py)."""

from __future__ import annotations

import logging
from unittest.mock import patch

from cti.config import Settings
from cti.connectors.logs import (
    ListHandler,
    connector_log_key,
    read_connector_log,
    upload_connector_log,
)


def test_list_handler_captures_formatted_records():
    handler = ListHandler()
    log = logging.getLogger("cti.connectors.ghsa")
    log.addHandler(handler)
    try:
        log.warning("ghsa fetch failed: boom")
    finally:
        log.removeHandler(handler)
    assert len(handler.lines) == 1
    assert "ghsa fetch failed: boom" in handler.lines[0]


def test_upload_writes_one_file_per_connector():
    settings = Settings(s3_access_key="k", s3_secret_key="s")
    with patch(
        "cti.storage.object_storage.ObjectStorage.put_bytes", return_value="logs/ghsa.log"
    ) as put:
        key = upload_connector_log(settings, "ghsa", ["line1", "line2"])
    assert key == "logs/ghsa.log"
    assert put.call_args.args[0] == "logs/ghsa.log"
    assert b"line1" in put.call_args.args[1] and b"line2" in put.call_args.args[1]


def test_upload_skipped_without_s3():
    assert upload_connector_log(Settings(), "ghsa", ["x"]) is None


def test_read_returns_object_content():
    settings = Settings(s3_access_key="k", s3_secret_key="s")
    with patch(
        "cti.storage.object_storage.ObjectStorage.get_bytes", return_value=b"a\nb\nc"
    ):
        assert read_connector_log(settings, "kev") == "a\nb\nc"
    assert connector_log_key("kev") == "logs/kev.log"
