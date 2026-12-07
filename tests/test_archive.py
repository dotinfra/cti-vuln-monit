"""Tier C archive tests (issues #4 and #20): daily JSONL layout, non-fatal write
failures, cold monthly tar.zst consolidation, and rebuild replay across hot
+ cold segments."""

import io
import json
from datetime import UTC, datetime

import pytest

from cti.config import Settings
from cti.connectors.base import RawRecord
from cti.db import get_engine, init_db, make_session_factory
from cti.pipeline.normalize import upsert_vulnerability
from cti.storage.archive import (
    _build_cold_bundle,
    _read_cold_bundle,
    archive_records,
    cold_bundle_key,
    consolidate_completed_months,
    consolidate_source_month,
    day_key,
    load_archive_records,
    record_line,
)


class FakeStorage:
    """In-memory S3 stand-in exposing the ObjectStorage surface used here."""

    def __init__(self):
        self.objects: dict[str, bytes] = {}

    def put_bytes(self, key, data):
        self.objects[key] = data
        return key

    def list_keys(self, prefix):
        return [k for k in self.objects if k.startswith(prefix)]

    def get_bytes(self, key):
        return self.objects[key]

    def get_stream(self, key):
        return io.BytesIO(self.objects[key])

    def delete_key(self, key):
        del self.objects[key]


def record(cve_id="CVE-2026-109618", source="kev"):
    return RawRecord(
        source=source,
        external_id=cve_id,
        payload={"cveID": cve_id, "dateAdded": "2026-10-21T00:00:00.000Z"},
    )


def make_settings(tmp_path):
    return Settings(sqlite_path=str(tmp_path / "test.db"), s3_access_key="test")


def test_day_key_layout():
    settings = Settings(archive_prefix="archive")
    day = datetime(2026, 10, 23, tzinfo=UTC)
    assert day_key(settings, "kev", day) == "archive/kev/2026-10-23.jsonl"


def test_record_line_roundtrip():
    line = json.loads(record_line(record()))
    assert line["source"] == "kev"
    assert line["external_id"] == "CVE-2026-109618"
    assert line["payload"]["cveID"] == "CVE-2026-109618"
    assert "archived_at" in line


def test_archive_creates_one_object_per_source_per_day():
    settings = Settings(archive_prefix="archive")
    storage = FakeStorage()
    result = archive_records(
        [record("CVE-1", "kev"), record("CVE-2", "kev"), record("CVE-3", "nvd")],
        settings,
        storage,
        day=datetime(2026, 10, 23, tzinfo=UTC),
    )
    assert result == "3"
    assert sorted(storage.objects) == [
        "archive/kev/2026-10-23.jsonl",
        "archive/nvd/2026-10-23.jsonl",
    ]
    kev_lines = storage.objects["archive/kev/2026-10-23.jsonl"].decode().splitlines()
    assert len(kev_lines) == 2


def test_archive_appends_to_existing_object():
    settings = Settings(archive_prefix="archive")
    storage = FakeStorage()
    day = datetime(2026, 10, 23, tzinfo=UTC)
    archive_records([record("CVE-1", "kev")], settings, storage, day=day)
    archive_records([record("CVE-2", "kev")], settings, storage, day=day)
    lines = storage.objects["archive/kev/2026-10-23.jsonl"].decode().splitlines()
    assert [json.loads(line)["external_id"] for line in lines] == ["CVE-1", "CVE-2"]


def test_archive_failure_is_logged_not_fatal(caplog):
    class BrokenStorage(FakeStorage):
        def list_keys(self, prefix):
            raise RuntimeError("s3 unavailable")

    settings = Settings(archive_prefix="archive")
    with caplog.at_level("WARNING"):
        result = archive_records(
            [record("CVE-1", "kev")],
            settings,
            BrokenStorage(),
            day=datetime(2026, 10, 23, tzinfo=UTC),
        )
    assert result is None
    assert "archive write failed" in caplog.text


def test_archive_empty_batch_is_noop():
    settings = Settings(archive_prefix="archive")
    storage = FakeStorage()
    assert archive_records([], settings, storage) is None
    assert storage.objects == {}


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "test.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


def test_rebuild_from_archive_reproduces_state(tmp_path, session):
    from sqlalchemy import select

    from cti.db.models import Vulnerability

    settings = make_settings(tmp_path)
    storage = FakeStorage()
    records = [record("CVE-1"), record("CVE-2"), record("CVE-3", "nvd")]
    archive_records(records, settings, storage, day=datetime(2026, 10, 23, tzinfo=UTC))

    replayed = load_archive_records(settings, storage)
    assert len(replayed) == 3
    count = 0
    for raw in replayed:
        upsert_vulnerability(session, raw)
        count += 1
    session.commit()

    cves = set(session.scalars(select(Vulnerability.cve_id)))
    assert cves == {"CVE-1", "CVE-2", "CVE-3"}
    vuln = session.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-1"))
    assert vuln.kev is True


def test_load_archive_filters_by_source(tmp_path):
    settings = make_settings(tmp_path)
    storage = FakeStorage()
    archive_records(
        [record("CVE-1", "kev"), record("CVE-2", "nvd")],
        settings,
        storage,
        day=datetime(2026, 10, 23, tzinfo=UTC),
    )
    kev_only = load_archive_records(settings, storage, sources=["kev"])
    assert [r.external_id for r in kev_only] == ["CVE-1"]


def _day(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%d").replace(tzinfo=UTC)


def _archive_on(settings, storage, source, cve_id, ts):
    archive_records([record(cve_id, source)], settings, storage, day=_day(ts))


def test_cold_bundle_key_layout():
    settings = Settings(archive_prefix="archive")
    assert cold_bundle_key(settings, "kev", "2026-10") == "archive/cold/kev-2026-10.tar.zst"


def test_consolidate_bundles_completed_month_and_deletes_dailies():
    settings = Settings(archive_prefix="archive")
    storage = FakeStorage()
    for i, ts in enumerate(("2026-10-05", "2026-10-17", "2026-10-31")):
        _archive_on(settings, storage, "kev", f"CVE-10-{i}", ts)
    _archive_on(settings, storage, "kev", "CVE-11-0", "2026-11-03")
    _archive_on(settings, storage, "nvd", "CVE-10-0", "2026-10-09")

    now = datetime(2026, 11, 30, tzinfo=UTC)
    results = consolidate_completed_months(settings, storage, now=now)
    assert {(r["source"], r["month"], r["status"]) for r in results} == {
        ("kev", "2026-10", "bundled"),
        ("nvd", "2026-10", "bundled"),
    }

    bundle = cold_bundle_key(settings, "kev", "2026-10")
    assert bundle in storage.objects
    assert not any(k.startswith("archive/kev/2026-10") for k in storage.objects)
    assert "archive/kev/2026-11-03.jsonl" in storage.objects
    assert "archive/nvd/2026-10-09.jsonl" not in storage.objects
    members = _read_cold_bundle(storage, bundle)
    oct_days = ("2026-10-05", "2026-10-17", "2026-10-31")
    assert sorted(members) == [f"kev/{ts}.jsonl" for ts in oct_days]
    assert b"CVE-10-0" in members["kev/2026-10-05.jsonl"]
    assert results[0]["records"] == 3 or results[1]["records"] == 3


def test_consolidate_skips_incomplete_month():
    settings = Settings(archive_prefix="archive")
    storage = FakeStorage()
    _archive_on(settings, storage, "kev", "CVE-11-0", "2026-11-28")
    now = datetime(2026, 11, 30, tzinfo=UTC)
    results = consolidate_completed_months(settings, storage, now=now)
    assert results == []
    assert "archive/kev/2026-11-28.jsonl" in storage.objects
    direct = consolidate_source_month(settings, storage, "kev", "2026-11", now=now)
    assert direct["status"] == "skipped-month-not-completed"


def test_consolidate_re_runs_are_idempotent():
    settings = Settings(archive_prefix="archive")
    storage = FakeStorage()
    _archive_on(settings, storage, "kev", "CVE-10-0", "2026-10-05")
    now = datetime(2026, 12, 1, tzinfo=UTC)
    consolidate_completed_months(settings, storage, now=now)
    bundle = cold_bundle_key(settings, "kev", "2026-10")
    first_blob = storage.objects[bundle]

    assert consolidate_completed_months(settings, storage, now=now) == []
    again = consolidate_source_month(settings, storage, "kev", "2026-10", now=now)
    assert again["status"] == "already-consolidated"
    assert storage.objects[bundle] == first_blob
    assert sorted(storage.objects) == [bundle]


def test_consolidate_verifies_existing_bundle_before_deleting_dailies():
    settings = Settings(archive_prefix="archive")
    storage = FakeStorage()
    _archive_on(settings, storage, "kev", "CVE-10-0", "2026-10-05")
    _archive_on(settings, storage, "kev", "CVE-10-1", "2026-10-06")
    bundle = cold_bundle_key(settings, "kev", "2026-10")
    expected = {
        f"kev/{ts}.jsonl": storage.objects[f"archive/kev/{ts}.jsonl"]
        for ts in ("2026-10-05", "2026-10-06")
    }
    storage.put_bytes(bundle, _build_cold_bundle(expected))

    result = consolidate_source_month(
        settings, storage, "kev", "2026-10", now=datetime(2026, 12, 1, tzinfo=UTC)
    )
    assert result["status"] == "verified-existing"
    assert sorted(storage.objects) == [bundle]


def test_consolidate_keeps_dailies_when_existing_bundle_mismatches(caplog):
    settings = Settings(archive_prefix="archive")
    storage = FakeStorage()
    _archive_on(settings, storage, "kev", "CVE-10-0", "2026-10-05")
    bundle = cold_bundle_key(settings, "kev", "2026-10")
    bogus = b'{"source":"kev","external_id":"OTHER","payload":{}}\n'
    storage.put_bytes(bundle, _build_cold_bundle({"kev/2026-10-05.jsonl": bogus}))
    with caplog.at_level("WARNING"):
        result = consolidate_source_month(
            settings, storage, "kev", "2026-10", now=datetime(2026, 12, 1, tzinfo=UTC)
        )
    assert result["status"] == "mismatch-kept-dailies"
    assert "archive/kev/2026-10-05.jsonl" in storage.objects
    assert bundle in storage.objects


def test_consolidate_removes_unverifiable_bundle_and_keeps_dailies():
    class TruncatingStorage(FakeStorage):
        def get_stream(self, key):
            return io.BytesIO(self.objects[key][:-8])

    settings = Settings(archive_prefix="archive")
    storage = TruncatingStorage()
    _archive_on(settings, storage, "kev", "CVE-10-0", "2026-10-05")
    bundle = cold_bundle_key(settings, "kev", "2026-10")
    result = consolidate_source_month(
        settings, storage, "kev", "2026-10", now=datetime(2026, 12, 1, tzinfo=UTC)
    )
    assert result["status"] == "verify-failed-bundle-removed"
    assert bundle not in storage.objects
    assert "archive/kev/2026-10-05.jsonl" in storage.objects


def test_rebuild_replay_across_hot_and_cold_segments(tmp_path, session):
    from sqlalchemy import select

    from cti.db.models import Vulnerability

    settings = make_settings(tmp_path)
    storage = FakeStorage()
    _archive_on(settings, storage, "kev", "CVE-OLD-1", "2026-10-05")
    _archive_on(settings, storage, "kev", "CVE-OLD-2", "2026-10-20")
    _archive_on(settings, storage, "nvd", "CVE-OLD-3", "2026-10-09")
    _archive_on(settings, storage, "kev", "CVE-NEW-1", "2026-11-02")
    consolidate_completed_months(settings, storage, now=datetime(2026, 12, 1, tzinfo=UTC))

    replayed = load_archive_records(settings, storage)
    assert sorted(r.external_id for r in replayed) == [
        "CVE-NEW-1",
        "CVE-OLD-1",
        "CVE-OLD-2",
        "CVE-OLD-3",
    ]
    assert load_archive_records(settings, storage, sources=["nvd"])[0].external_id == "CVE-OLD-3"
    assert load_archive_records(settings, storage, sources=["osv"]) == []

    for raw in replayed:
        upsert_vulnerability(session, raw)
    session.commit()
    cves = set(session.scalars(select(Vulnerability.cve_id)))
    assert cves == {"CVE-OLD-1", "CVE-OLD-2", "CVE-OLD-3", "CVE-NEW-1"}
