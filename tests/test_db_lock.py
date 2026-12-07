"""SQLite write-lock hardening (prod incident: MCP reload_inventory failed with
"database is locked" while a pipeline run held the write lock).

Two layers:
- busy_timeout=30 s on every connection (get_engine): a writer waits for the
  SQLite write lock instead of failing after ~5 s — covers external writers
  too (kubectl exec cti rematch, one-shot CLI on the same PVC);
- db.write_lock: an in-process threading lock serializing the pod's long write
  sections (pipeline run, inventory reload, digest, webhook background) so
  they never contend with each other.
"""

import sqlite3
import threading
import time

from sqlalchemy import select, text

from cti.config import Settings
from cti.db import BUSY_TIMEOUT_SECONDS, get_engine, init_db, make_session_factory, write_lock
from cti.db.models import Asset
from cti.scheduler import reload_inventory


def test_busy_timeout_pragma_applied(tmp_path):
    engine = get_engine(str(tmp_path / "lock.db"))
    with engine.connect() as conn:
        value = conn.execute(text("PRAGMA busy_timeout")).scalar()
    assert value == BUSY_TIMEOUT_SECONDS * 1000


def test_write_lock_serializes_threads():
    counter = {"n": 0}

    def worker():
        for _ in range(100):
            with write_lock:
                counter["n"] += 1

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert counter["n"] == 200


def _inventory(tmp_path):
    path = tmp_path / "inventory.yaml"
    path.write_text("assets:\n  - name: web-01\n    identifiers:\n      keywords: [php]\n")
    return str(path)


def _settings(tmp_path):
    return Settings(
        sqlite_path=str(tmp_path / "lock.db"),
        api_token="t",
        scheduler_enabled=False,
        inventory_path=_inventory(tmp_path),
    )


def test_reload_waits_for_external_writer(tmp_path):
    """Acceptance: an external writer holding the SQLite write lock for ~1 s
    (simulating `kubectl exec cti rematch`) must not make reload_inventory
    fail — busy_timeout makes it wait."""
    engine = get_engine(str(tmp_path / "lock.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    settings = _settings(tmp_path)
    db_path = str(tmp_path / "lock.db")

    def hold_write_lock():
        conn = sqlite3.connect(db_path, timeout=5)
        conn.execute("BEGIN EXCLUSIVE")
        time.sleep(1.0)
        conn.rollback()
        conn.close()

    holder = threading.Thread(target=hold_write_lock)
    holder.start()
    time.sleep(0.2)  # make sure the exclusive lock is held before reloading
    with factory() as session:
        result = reload_inventory(session, settings)
        session.commit()
    holder.join()

    assert result["assets"] == 1
    with factory() as session:
        assert session.scalar(select(Asset).where(Asset.name == "web-01")) is not None


def test_reload_holds_the_inprocess_write_lock(tmp_path):
    """reload_inventory must take db.write_lock: a thread holding it delays
    the reload until release (no "database is locked" contention in-pod)."""
    engine = get_engine(str(tmp_path / "lock.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    settings = _settings(tmp_path)

    write_lock.acquire()
    done = {"ok": False}

    def do_reload():
        with factory() as session:
            reload_inventory(session, settings)
            session.commit()
        done["ok"] = True

    t = threading.Thread(target=do_reload)
    t.start()
    time.sleep(0.5)
    assert done["ok"] is False  # still waiting for the lock
    write_lock.release()
    t.join(timeout=30)
    assert done["ok"] is True
