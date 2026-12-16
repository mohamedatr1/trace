"""Database engine/session setup (SQLAlchemy 2). Portable sqlite/postgres."""
from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker

from .config import get_settings

_settings = get_settings()
DATABASE_URL = _settings.database_url

_connect_args = {}
if DATABASE_URL.startswith("sqlite"):
    # timeout: wait up to 30s for a locked DB instead of failing instantly.
    _connect_args = {"check_same_thread": False, "timeout": 30}

engine = create_engine(DATABASE_URL, connect_args=_connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
Base = declarative_base()


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_connection, _record):
    # WAL + busy_timeout: a killed/crashed writer must not wedge later
    # startups behind a stale rollback journal (observed multi-minute
    # startup hangs after forced kills). WAL also improves reader/writer
    # concurrency for the dashboard + scheduler on the same file.
    if DATABASE_URL.startswith("sqlite"):
        try:
            cur = dbapi_connection.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
        except Exception:
            pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    from . import models  # noqa: F401  (register mappers)

    Base.metadata.create_all(bind=engine)
