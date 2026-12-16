"""Database engine/session setup (SQLAlchemy 2). Portable sqlite/postgres."""
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session as SASession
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
_IS_POSTGRES = engine.dialect.name == "postgresql"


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


@event.listens_for(SASession, "after_begin")
def _rls_after_begin(session, _transaction, connection):
    """Apply the tenant RLS scope at transaction start (PostgreSQL only).

    ``session.info["rls_workspace_ids"]`` is set by the request/auth layer
    (or ``app.rls.set_scope``). Sessions created directly via SessionLocal
    (worker, scripts, startup) have no key and run as system scope ``'*'``.
    The GUC is transaction-local, so every new transaction re-applies it.
    """
    if not _IS_POSTGRES:
        return
    scope = session.info.get("rls_workspace_ids", "*")
    if scope is None:
        scope = ""
    connection.execute(
        text("SELECT set_config('trace.workspace_ids', :val, true)"),
        {"val": str(scope)},
    )


def get_db():
    db = SessionLocal()
    # Request-scoped sessions start deny-all on Postgres. The auth
    # dependency (or a public/token endpoint) raises the scope explicitly.
    db.info["rls_workspace_ids"] = ""
    try:
        yield db
    finally:
        db.close()


def init_db():
    from . import models  # noqa: F401  (register mappers)

    Base.metadata.create_all(bind=engine)
