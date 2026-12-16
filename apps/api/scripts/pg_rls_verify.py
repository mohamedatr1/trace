r"""Standalone PostgreSQL Row-Level Security verification script.

Usage (from repo root):
    apps\api\.venv\Scripts\python.exe apps\api\scripts\pg_rls_verify.py

Creates a throwaway database ``trace_rls_test`` owned by a NON-superuser,
NOBYPASSRLS role ``trace_rls_app``; creates the schema on PostgreSQL; enables
RLS policies; drives the API TestClient as that role to register two users /
workspaces and run cross-tenant checks; then exercises RLS directly through
SessionLocal (scoped session vs system session); finally drops the database
and role. Exits 0 on success, 1 on failure.
"""
import os
import sys
import traceback
from pathlib import Path

API_ROOT = Path(__file__).resolve().parent.parent
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))

PG_HOST = "127.0.0.1"
PG_PORT = 55432
DB_NAME = "trace_rls_test"
ROLE = "trace_rls_app"
ROLE_PW = "trace_rls_app_pw"
APP_URL = f"postgresql+psycopg2://{ROLE}:{ROLE_PW}@{PG_HOST}:{PG_PORT}/{DB_NAME}"

_app_engine = None


def _admin_conn(dbname="postgres"):
    import psycopg2

    conn = psycopg2.connect(host=PG_HOST, port=PG_PORT, user="postgres", dbname=dbname)
    conn.autocommit = True
    return conn


def setup_pg():
    conn = _admin_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = %s AND pid <> pg_backend_pid()",
                (DB_NAME,),
            )
            cur.execute(f'DROP DATABASE IF EXISTS "{DB_NAME}"')
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (ROLE,))
            if cur.fetchone():
                cur.execute(f'DROP ROLE IF EXISTS "{ROLE}"')
            cur.execute(
                f'CREATE ROLE "{ROLE}" LOGIN PASSWORD %s '
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE",
                (ROLE_PW,),
            )
            cur.execute(f'CREATE DATABASE "{DB_NAME}" OWNER "{ROLE}"')
    finally:
        conn.close()
    print(f"[setup] created database {DB_NAME} owned by role {ROLE} (NOSUPERUSER NOBYPASSRLS)")


def cleanup_pg():
    global _app_engine
    try:
        if _app_engine is not None:
            _app_engine.dispose()
            _app_engine = None
    except Exception:
        pass
    try:
        conn = _admin_conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = %s AND pid <> pg_backend_pid()",
                    (DB_NAME,),
                )
                cur.execute(f'DROP DATABASE IF EXISTS "{DB_NAME}"')
                cur.execute(f'DROP ROLE IF EXISTS "{ROLE}"')
        finally:
            conn.close()
        print(f"[cleanup] dropped database {DB_NAME} and role {ROLE}")
    except Exception as exc:
        print(f"[cleanup] warning: {exc}")


def run_checks():
    global _app_engine
    # Configure the app for the throwaway PG database BEFORE importing it.
    os.environ["DATABASE_URL"] = APP_URL
    os.environ["WORKER_INTERVAL_MINUTES"] = "0"
    os.environ["TRACE_DISABLE_DOCS"] = "1"
    for key in (
        "LLM_API_KEY", "LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL",
        "LLM_MODEL_FAST", "LLM_MODEL_SMART", "TRACE_PROXY_URL", "TRACE_USE_DOH",
    ):
        os.environ[key] = ""

    from fastapi.testclient import TestClient
    from sqlalchemy import text

    from app import rls
    from app.db import Base, SessionLocal, engine, init_db
    import app.models as models  # noqa: F401
    from app.main import app as fastapi_app

    _app_engine = engine

    Base.metadata.drop_all(bind=engine)
    init_db()
    applied = rls.enable_rls(engine)
    print(f"[schema] created tables + RLS enabled/forced on {len(applied)} protected tables")
    assert "evidence" in applied and "workspaces" in applied and "report_versions" in applied

    # Prove the connecting role is a table owner, not superuser, no BYPASSRLS.
    with engine.connect() as conn:
        who = conn.execute(text(
            "SELECT current_user, "
            "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user), "
            "(SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user), "
            "(SELECT tableowner FROM pg_tables WHERE tablename = 'evidence' "
            " AND schemaname = current_schema())"
        )).fetchone()
    print(f"[role] current_user={who[0]} rolsuper={who[1]} rolbypassrls={who[2]} "
          f"tableowner(evidence)={who[3]}")
    assert who[0] == ROLE and who[1] is False and who[2] is False and who[3] == ROLE

    with TestClient(fastapi_app) as client:
        def register(email, name):
            r = client.post("/api/v1/auth/register",
                            json={"email": email, "password": "secret1234",
                                  "display_name": name})
            assert r.status_code == 201, (r.status_code, r.text[:500])
            data = r.json()
            headers = {"Authorization": f"Bearer {data['access_token']}"}
            r2 = client.get("/api/v1/workspaces", headers=headers)
            assert r2.status_code == 200, r2.text[:300]
            wss = r2.json()
            assert len(wss) == 1, wss
            return data["user"], headers, wss[0]

        alice, ah, aws = register("alice@rls.test", "Alice")
        bob, bh, bws = register("bob@rls.test", "Bob")
        assert aws["id"] != bws["id"]
        print(f"[api] registered alice ws={aws['id']} bob ws={bws['id']} (each own Default Workspace)")

        def upload(headers, ws_id, name, content):
            r = client.post(
                "/api/v1/evidence/upload",
                headers=headers,
                data={"workspace_id": ws_id},
                files={"file": (name, content.encode("utf-8"), "text/plain")},
            )
            assert r.status_code == 201, (r.status_code, r.text[:500])
            return r.json()

        a_ev = upload(ah, aws["id"], "alice.txt", "alice evidence content")
        b_ev = upload(bh, bws["id"], "bob.txt", "bob evidence content")
        print(f"[api] uploaded evidence alice={a_ev['id']} bob={b_ev['id']} as RLS-subject role")

        # Route-level cross-tenant access still returns 404.
        r = client.get(f"/api/v1/evidence/{b_ev['id']}", headers=ah)
        assert r.status_code == 404, (r.status_code, r.text[:300])
        r = client.get(f"/api/v1/audit?workspace_id={bws['id']}", headers=ah)
        assert r.status_code == 404, (r.status_code, r.text[:300])
        r = client.get(f"/api/v1/admin/workspace-export?workspace_id={bws['id']}", headers=ah)
        assert r.status_code == 404, (r.status_code, r.text[:300])
        print("[api] cross-tenant routes: evidence GET -> 404, audit -> 404, export -> 404")

        # Authenticated member listing stays within own workspace.
        r = client.get("/api/v1/evidence", headers=ah)
        assert r.status_code == 200, r.text[:300]
        ids = {row["id"] for row in r.json()}
        assert a_ev["id"] in ids and b_ev["id"] not in ids

    ws_a, ws_b = aws["id"], bws["id"]
    ev_a, ev_b = a_ev["id"], b_ev["id"]

    # Scope A: sees only A rows.
    s = SessionLocal()
    try:
        rls.set_scope(s, [ws_a])
        rows = s.query(models.Evidence).all()
        ids = {e.id for e in rows}
        assert ev_a in ids and ev_b not in ids
        assert all(e.workspace_id == ws_a for e in rows)
        print(f"[db] scope=wsA sees {len(rows)} evidence row(s), only workspace A")
    finally:
        s.close()

    # Scope A attempting to insert into workspace B is blocked by RLS.
    s = SessionLocal()
    try:
        rls.set_scope(s, [ws_a])
        s.add(models.Evidence(
            workspace_id=ws_b, source_id="rls_test", title="cross-tenant",
            content_hash="c" * 64, meta={}))
        blocked = False
        try:
            s.commit()
        except Exception as exc:
            blocked = True
            first_line = str(exc).splitlines()[0][:160]
            s.rollback()
            print(f"[db] cross-tenant INSERT blocked: {type(exc).__name__}: {first_line}")
        assert blocked, "cross-tenant INSERT was NOT blocked by RLS"
    finally:
        s.close()

    # Scope B: sees only B rows.
    s = SessionLocal()
    try:
        rls.set_scope(s, [ws_b])
        rows = s.query(models.Evidence).all()
        ids = {e.id for e in rows}
        assert ev_b in ids and ev_a not in ids
        print(f"[db] scope=wsB sees {len(rows)} evidence row(s), only workspace B")
    finally:
        s.close()

    # Request-like deny-all scope (empty string) returns nothing.
    s = SessionLocal()
    try:
        s.info["rls_workspace_ids"] = ""
        rows = s.query(models.Evidence).all()
        assert rows == []
        print("[db] scope='' (request default deny) sees 0 evidence rows")
    finally:
        s.close()

    # System scope via raw SessionLocal (no info key -> default '*') sees both.
    s = SessionLocal()
    try:
        rows = s.query(models.Evidence).all()
        ids = {e.id for e in rows}
        assert ev_a in ids and ev_b in ids
        print(f"[db] system scope (raw SessionLocal) sees {len(rows)} evidence rows across both workspaces")
    finally:
        s.close()

    print("[result] PG RLS verification PASSED")


def main():
    try:
        setup_pg()
        run_checks()
        return 0
    except Exception:
        traceback.print_exc()
        return 1
    finally:
        cleanup_pg()


if __name__ == "__main__":
    sys.exit(main())
