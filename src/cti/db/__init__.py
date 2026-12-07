"""Database engine, session factory and schema initialization (Tier B, SQLite WAL)."""

import threading

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

# In-process single-writer lock. The serve pod runs the scheduler, webhook
# background tasks and the API/MCP handlers in one process, all sharing the
# same SQLite file through the connection pool: without this lock two write
# transactions (e.g. a pipeline run and an MCP reload_inventory) can collide
# and one fails with "database is locked". Long write sections hold this lock
# (see scheduler.run_pipeline_once / reload_inventory / run_digest_once and
# webhooks.process_webhook_event); short writes rely on busy_timeout below,
# which also covers external writers (kubectl exec cti rematch, one-shot CLI).
write_lock = threading.Lock()

# How long a connection waits for the SQLite write lock before failing
# (pysqlite's connect timeout, mirrored as a PRAGMA for clarity).
BUSY_TIMEOUT_SECONDS = 30


def get_engine(path: str):
    engine = create_engine(
        f"sqlite:///{path}",
        future=True,
        connect_args={"timeout": BUSY_TIMEOUT_SECONDS},
    )

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_conn, _record):
        dbapi_conn.execute("PRAGMA journal_mode=WAL")
        dbapi_conn.execute("PRAGMA synchronous=NORMAL")
        dbapi_conn.execute("PRAGMA foreign_keys=ON")
        dbapi_conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_SECONDS * 1000}")

    return engine


def make_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def init_db(engine) -> None:
    """Create the schema and apply lightweight in-place migrations.

    SQLite has no ALTER-driven migrations here by design (Tier B is
    rebuildable, NFR-2), but additive columns must appear on existing
    databases without a full rebuild — _add_missing_columns handles them.
    """
    from .models import Base

    Base.metadata.create_all(engine)
    _add_missing_columns(engine)
    _mark_candidate_alerts(engine)


def _mark_candidate_alerts(engine) -> None:
    """Issue #36 boot migration: alerts whose match is not a confirmed inventory
    match (keyword-only) are candidates, not alerts. Runs at every boot so
    pre-existing P3 rows on older databases are reclassified without a rebuild;
    rows already carrying an explicit kind are left untouched."""
    from sqlalchemy import text

    with engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE alerts SET kind = 'candidate' "
                "WHERE (kind IS NULL OR kind = 'alert') AND match_id IN "
                "(SELECT id FROM matches WHERE confidence <> 'confirmed')"
            )
        )
        conn.execute(text("UPDATE alerts SET kind = 'alert' WHERE kind IS NULL"))


def _add_missing_columns(engine) -> None:
    """Add columns introduced after the first release to existing tables."""
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    with engine.begin() as conn:
        for table in inspector.get_table_names():
            existing = {c["name"] for c in inspector.get_columns(table)}
            model_columns = _model_columns_for(table)
            for name, column in model_columns.items():
                if name in existing:
                    continue
                coltype = column.type.compile(engine.dialect)
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {coltype}"))


def _model_columns_for(table: str) -> dict:
    from .models import Base

    for mapper in Base.registry.mappers:
        if mapper.class_.__tablename__ == table:
            return {c.name: c for c in mapper.class_.__table__.columns}
    return {}
