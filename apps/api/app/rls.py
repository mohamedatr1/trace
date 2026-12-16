"""PostgreSQL Row-Level Security (defense-in-depth multi-tenant isolation).

SQLite is unaffected: every helper is a no-op there. On PostgreSQL each
workspace-scoped table has a ``trace_workspace_isolation`` policy keyed on
the transaction-local GUC ``trace.workspace_ids``:

* ``'*'``            system/bypass scope (worker, scripts, direct SessionLocal)
* ``'ws1,ws2,...'``  tenant scope (request authenticated as a user)
* ``''``/unset       deny all tenant rows

Request-scoped DB sessions (``db.get_db``) start deny-all; the auth
dependency (or a public/token endpoint) sets the scope explicitly.
"""
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SASession

RLS_SETTING = "trace.workspace_ids"
POLICY_NAME = "trace_workspace_isolation"

# Tables whose policy matches on the ``workspace_id`` column.
TENANT_WORKSPACE_TABLES = (
    "workspace_members",
    "investigations",
    "collection_runs",
    "entities",
    "relationships",
    "evidence",
    "observations",
    "watches",
    "alerts",
    "reports",
    "agent_runs",
    "jobs",
    "search_terms",
    "model_usage",
    "eval_runs",
    "benchmark_runs",
    "audit_events",
)
# ``workspaces`` uses its primary key ``id`` as the workspace id.
TENANT_ID_TABLES = ("workspaces",)
# ``report_versions`` has no workspace_id: scope is derived via reports.
REPORT_VERSION_TABLES = ("report_versions",)

PROTECTED_TABLES = TENANT_WORKSPACE_TABLES + REPORT_VERSION_TABLES + TENANT_ID_TABLES

_SCOPE = f"coalesce(current_setting('{RLS_SETTING}', true), '')"


def _dialect_name(bind) -> str:
    if bind is None:
        return ""
    if isinstance(bind, SASession):
        try:
            bind = bind.get_bind()
        except Exception:
            return ""
    dialect = getattr(bind, "dialect", None)
    return getattr(dialect, "name", "") or ""


def is_postgres(bind) -> bool:
    return _dialect_name(bind) == "postgresql"


def _norm_scope(ids_or_star) -> str:
    if ids_or_star == "*":
        return "*"
    if ids_or_star is None:
        return ""
    if isinstance(ids_or_star, str):
        val = ids_or_star.strip()
        return "*" if val == "*" else val
    seen = []
    for wid in ids_or_star:
        wid = str(wid or "").strip()
        if wid and wid not in seen:
            seen.append(wid)
    return ",".join(seen)


def set_scope(db, ids_or_star) -> str:
    """Set the tenant scope for ``db`` (transaction-local on Postgres)."""
    val = _norm_scope(ids_or_star)
    db.info["rls_workspace_ids"] = val
    if not is_postgres(db):
        return val
    db.execute(text(f"SELECT set_config('{RLS_SETTING}', :val, true)"), {"val": val})
    return val


def allow_all(db) -> str:
    """System/bypass scope: all workspaces visible (trusted/server paths)."""
    return set_scope(db, "*")


def apply_connection_scope(connection, value: str) -> None:
    connection.execute(
        text(f"SELECT set_config('{RLS_SETTING}', :val, true)"), {"val": str(value or "")}
    )


def policy_expression(table: str) -> str:
    if table in TENANT_ID_TABLES:
        return f"({_SCOPE} = '*' OR id = ANY(string_to_array({_SCOPE}, ',')))"
    if table in REPORT_VERSION_TABLES:
        # Static policy SQL only: _SCOPE is a hardcoded module constant and
        # no user input is interpolated here.
        return (
            f"({_SCOPE} = '*' OR EXISTS (SELECT 1 FROM reports r "  # nosec B608
            f"WHERE r.id = report_versions.report_id AND "
            f"r.workspace_id = ANY(string_to_array({_SCOPE}, ','))))"
        )
    return (
        f"({_SCOPE} = '*' OR workspace_id = ANY(string_to_array({_SCOPE}, ',')))"
    )


def _resolve_connection(bind):
    if isinstance(bind, Engine):
        return None
    if isinstance(bind, SASession):
        return bind.get_bind()
    return bind


def enable_rls(bind):
    """Enable + FORCE RLS and (re)create the isolation policy on every
    existing protected table. Idempotent. No-op outside PostgreSQL.
    Returns the list of tables updated.
    """
    if not is_postgres(bind):
        return []
    if isinstance(bind, Engine):
        with bind.begin() as conn:
            return enable_rls(conn)
    conn = _resolve_connection(bind)
    existing = set(sa_inspect(conn).get_table_names())
    applied = []
    for table in PROTECTED_TABLES:
        if table not in existing:
            continue
        expr = policy_expression(table)
        conn.exec_driver_sql(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        conn.exec_driver_sql(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        conn.exec_driver_sql(
            f'DROP POLICY IF EXISTS {POLICY_NAME} ON "{table}"'
        )
        conn.exec_driver_sql(
            f'CREATE POLICY {POLICY_NAME} ON "{table}" FOR ALL '
            f"USING ({expr}) WITH CHECK ({expr})"
        )
        applied.append(table)
    return applied


def disable_rls(bind):
    """Drop policies and disable RLS on every protected table. No-op outside
    PostgreSQL. Returns the list of tables updated.
    """
    if not is_postgres(bind):
        return []
    if isinstance(bind, Engine):
        with bind.begin() as conn:
            return disable_rls(conn)
    conn = _resolve_connection(bind)
    existing = set(sa_inspect(conn).get_table_names())
    removed = []
    for table in PROTECTED_TABLES:
        if table not in existing:
            continue
        conn.exec_driver_sql(f'DROP POLICY IF EXISTS {POLICY_NAME} ON "{table}"')
        conn.exec_driver_sql(f'ALTER TABLE "{table}" NO FORCE ROW LEVEL SECURITY')
        conn.exec_driver_sql(f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY')
        removed.append(table)
    return removed
