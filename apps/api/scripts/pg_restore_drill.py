"""PostgreSQL backup/restore drill for TRACE (real pg_dump/pg_restore).

Usage (from repo root, with the API venv Python):
    apps\\api\\.venv\\Scripts\\python.exe apps\\api\\scripts\\pg_restore_drill.py

What it does:
  1. Creates throwaway PostgreSQL database ``trace_drill_src`` and runs
     ``alembic upgrade head`` against it (expects ``0004_rls``).
  2. Verifies RLS is enabled/forced on all 19 protected tables.
  3. Seeds realistic data (two users/workspaces, investigation, evidence with
     search terms, entities/relationships, watch/alert, report + versions,
     hash-chained audit events, model_usage, job).
  4. Runs the application's real ``app.adminops.run_backup()`` (pg_dump -Fc),
     asserting kind == "pg_dump" and a non-empty archive. Existing backups in
     ``apps/api/backups`` are snapshotted first and any pruned by retention are
     restored, and the newly-created drill dump is removed at the end.
  5. Drops the source database (simulated loss), creates
     ``trace_drill_restore``, restores with ``pg_restore --no-owner
     --no-privileges --exit-on-error``.
  6. Verifies row counts for every table, alembic version, RLS policy count
     (19) and relrowsecurity/relforcerowsecurity, and audit chain integrity
     via ``app.models.verify_audit_chain`` for the workspace and global chains.
  7. Boots a fresh app process against the restored DB (TestClient lifespan:
     ``ensure_stamped`` is a no-op at head) and checks ``/health``.
  8. Drops both drill databases and removes temporary files. Exits 0 on
     success, 1 on failure. Prints ``PG_RESTORE_DRILL_RESULT=<json>``.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

API_ROOT = Path(__file__).resolve().parent.parent
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))

PG_BIN = Path(os.environ.get("PG_BIN", r"D:\Ledger\.pg\pgsql\bin"))
PG_HOST = os.environ.get("PG_HOST", "127.0.0.1")
PG_PORT = str(os.environ.get("PG_PORT", "55432"))
PG_USER = os.environ.get("PG_USER", "postgres")
SRC_DB = "trace_drill_src"
RESTORE_DB = "trace_drill_restore"
TEMP_ROOT = Path(os.environ.get(
    "TRACE_DRILL_TMP", r"C:\Users\IT DOCTOR\AppData\Local\Temp\ocx"))
ALICE_EMAIL = "alice.drill@trace.local"
ALICE_PASSWORD = "DrillPass-Alice-2026!"
BOB_EMAIL = "bob.drill@trace.local"
BOB_PASSWORD = "DrillPass-Bob-2026!"
SEARCH_TOKEN = "zephyrion"

_EXPECTED_PROTECTED_COUNT = 19


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def db_url(name: str) -> str:
    return f"postgresql://{PG_USER}@{PG_HOST}:{PG_PORT}/{name}"


def pg_exe(name: str) -> str:
    suffix = ".exe" if os.name == "nt" else ""
    candidate = PG_BIN / (name + suffix)
    if candidate.exists():
        return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    raise RuntimeError(f"PostgreSQL binary not found: {name} (PG_BIN={PG_BIN})")


def psql(sql: str, db: str = "postgres", check: bool = True) -> subprocess.CompletedProcess:
    cmd = [
        pg_exe("psql"), "-h", PG_HOST, "-p", PG_PORT, "-U", PG_USER,
        "-d", db, "-v", "ON_ERROR_STOP=1", "-X", "-q", "-tAc", sql,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if check and proc.returncode != 0:
        raise RuntimeError(f"psql failed (rc={proc.returncode}): {proc.stderr.strip()[:500]}")
    return proc


def drop_db(name: str) -> None:
    psql(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        f"WHERE datname = '{name}' AND pid <> pg_backend_pid();",
        check=False,
    )
    psql(f'DROP DATABASE IF EXISTS "{name}";')


def create_db(name: str) -> None:
    psql(f'CREATE DATABASE "{name}";')


def cleanup_app_engine() -> None:
    try:
        from app import db as appdb
        appdb.engine.dispose()
    except Exception:
        pass


def alembic_upgrade(db_name: str) -> dict:
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url(db_name)
    env["WORKER_INTERVAL_MINUTES"] = "0"
    env["TRACE_DISABLE_DOCS"] = "1"
    env["RATE_LIMIT_PER_MIN"] = "0"
    cmd = [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "head"]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(API_ROOT), env=env,
                          capture_output=True, text=True, timeout=300)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    if proc.returncode != 0:
        raise RuntimeError(
            f"alembic upgrade head failed (rc={proc.returncode}): "
            f"{(proc.stdout + proc.stderr)[-1200:]}")
    return {
        "command": " ".join(cmd),
        "returncode": proc.returncode,
        "duration_ms": elapsed_ms,
        "stdout_tail": proc.stdout.strip()[-400:],
        "stderr_tail": proc.stderr.strip()[-400:],
    }

def check_schema(db_name: str) -> dict:
    from sqlalchemy import create_engine, text

    engine = create_engine(db_url(db_name), future=True)
    try:
        with engine.connect() as conn:
            has_alembic = conn.execute(
                text("SELECT to_regclass('public.alembic_version') IS NOT NULL")
            ).scalar()
            version = None
            if has_alembic:
                row = conn.execute(text(
                    "SELECT version_num FROM alembic_version")).fetchall()
                version = row[0][0] if row else None
            rls_rows = conn.execute(text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relkind = 'r'"
            )).fetchall()
            rls_map = {r[0]: (bool(r[1]), bool(r[2])) for r in rls_rows}
            policy_rows = conn.execute(text(
                "SELECT tablename FROM pg_policies WHERE schemaname = 'public' "
                "AND policyname = 'trace_workspace_isolation'"
            )).fetchall()
            policy_tables = sorted(r[0] for r in policy_rows)
            table_names = [r[0] for r in conn.execute(text(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                "ORDER BY tablename"
            )).fetchall()]
        enabled = sorted(t for t, (en, _fo) in rls_map.items() if en)
        forced = sorted(t for t, (en, fo) in rls_map.items() if en and fo)
        return {
            "alembic_version": version,
            "rls_enabled_tables": enabled,
            "rls_forced_tables": forced,
            "rls_enabled_count": len(enabled),
            "rls_forced_count": len(forced),
            "policy_count": len(policy_tables),
            "policy_tables": policy_tables,
            "table_count": len(table_names),
            "table_names": table_names,
        }
    finally:
        engine.dispose()


def table_counts(db_name: str) -> dict:
    from sqlalchemy import create_engine, text

    engine = create_engine(db_url(db_name), future=True)
    try:
        with engine.connect() as conn:
            tables = [r[0] for r in conn.execute(text(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                "ORDER BY tablename"
            )).fetchall()]
            counts = {}
            for t in tables:
                counts[t] = int(conn.execute(
                    text(f'SELECT count(*) FROM "{t}"')).scalar() or 0)
        return counts
    finally:
        engine.dispose()


def assert_rls_ok(schema: dict, expected_protected: list, label: str) -> None:
    assert schema["alembic_version"] == "0004_rls", (
        f"{label}: alembic_version={schema['alembic_version']!r}, expected '0004_rls'")
    expected = set(expected_protected)
    assert len(expected) == _EXPECTED_PROTECTED_COUNT, (
        f"unexpected protected table list length {len(expected)}")
    assert set(schema["rls_forced_tables"]) == expected, (
        f"{label}: RLS not enabled+forced on all protected tables; "
        f"missing={sorted(expected - set(schema['rls_forced_tables']))}")
    assert schema["rls_enabled_count"] == _EXPECTED_PROTECTED_COUNT, schema["rls_enabled_count"]
    assert schema["rls_forced_count"] == _EXPECTED_PROTECTED_COUNT, schema["rls_forced_count"]
    assert schema["policy_count"] == _EXPECTED_PROTECTED_COUNT, (
        f"{label}: policy_count={schema['policy_count']}")
    assert set(schema["policy_tables"]) == expected, (
        f"{label}: policy tables mismatch "
        f"missing={sorted(expected - set(schema['policy_tables']))} "
        f"extra={sorted(set(schema['policy_tables']) - expected)}")

def seed_data() -> dict:
    """Seed via TestClient + models against trace_drill_src (env already set)."""
    from fastapi.testclient import TestClient

    from app.db import SessionLocal
    from app.main import app as fastapi_app
    import app.models as models

    out = {}
    with TestClient(fastapi_app) as client:
        def post(path, payload, token=None, expect=201):
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            r = client.post("/api/v1" + path, json=payload, headers=headers)
            assert r.status_code == expect, (
                f"POST {path} -> {r.status_code}: {r.text[:400]}")
            return r

        def patch(path, payload, token, expect=200):
            r = client.patch("/api/v1" + path, json=payload,
                             headers={"Authorization": f"Bearer {token}"})
            assert r.status_code == expect, (
                f"PATCH {path} -> {r.status_code}: {r.text[:400]}")
            return r

        # --- register two users ---
        r = post("/auth/register", {
            "email": ALICE_EMAIL, "password": ALICE_PASSWORD,
            "display_name": "Alice Drill",
        })
        alice = r.json()
        alice_token = alice["access_token"]
        alice_id = alice["user"]["id"]
        assert alice["user"]["role"] == "owner", alice["user"]

        r = post("/auth/register", {
            "email": BOB_EMAIL, "password": BOB_PASSWORD,
            "display_name": "Bob Drill",
        })
        bob = r.json()
        bob_id = bob["user"]["id"]
        assert bob["user"]["role"] == "analyst", bob["user"]

        # --- workspace / investigation ---
        r = post("/workspaces", {"name": "Drill Alpha Workspace"}, alice_token)
        ws = r.json()
        ws_id = ws["id"]

        r = post("/investigations", {
            "workspace_id": ws_id,
            "title": "Drill Investigation: Acme Exposure",
            "scope": "External exposure assessment for acme-drill.example",
            "targets": ["acme-drill.example"],
        }, alice_token)
        inv = r.json()
        inv_id = inv["id"]

        # --- evidence uploads (multipart -> evidence + search_terms + entity) ---
        uploads = [
            ("acme_findings.txt",
             "Acme Drill exposure report.\n"
             "Unique codename: zephyrion.\n"
             "Domain acme-drill.example resolves to 203.0.113.42.\n"
             "Contact leak marker: obsidian-cobalt-77.\n"),
            ("acme_second_note.txt",
             "Follow-up note for zephyrion assessment.\n"
             "Additional registration detail for acme-drill.example.\n"),
        ]
        evidence_ids = []
        upload_results = []
        for filename, text_body in uploads:
            r = client.post(
                "/api/v1/evidence/upload",
                headers={"Authorization": f"Bearer {alice_token}"},
                data={"workspace_id": ws_id, "investigation_id": inv_id},
                files={"file": (filename, text_body.encode("utf-8"), "text/plain")},
            )
            assert r.status_code == 201, (
                f"upload {filename} -> {r.status_code}: {r.text[:400]}")
            body = r.json()
            evidence_ids.append(body["id"])
            upload_results.append({
                "id": body["id"], "title": body["title"],
                "content_kind": body["content_kind"], "bytes": body["bytes"],
                "content_hash": body["content_hash"],
            })

        # Prove search works against the seeded data before backup.
        r = client.get(f"/api/v1/search?q={SEARCH_TOKEN}&workspace_id={ws_id}",
                       headers={"Authorization": f"Bearer {alice_token}"})
        assert r.status_code == 200, f"search -> {r.status_code}: {r.text[:300]}"
        search_results = r.json().get("results") or []
        assert search_results, "seeded search returned no results"
        assert any(x.get("kind") == "evidence" for x in search_results), search_results

        # --- watch via API ---
        r = post("/monitoring/watch", {
            "workspace_id": ws_id, "target": "acme-drill.example",
        }, alice_token)
        watch = r.json()
        watch_id = watch["id"]

        # --- report + version history via API ---
        r = post("/reports", {
            "workspace_id": ws_id, "investigation_id": inv_id,
            "title": "Acme Drill Assessment",
            "body": "Initial findings mention zephyrion and acme-drill.example.",
        }, alice_token)
        report = r.json()
        report_id = report["id"]
        assert report["version"] == 1
        r = patch(f"/reports/{report_id}", {
            "body": "Final findings mention zephyrion and 203.0.113.42.",
            "status": "final",
        }, alice_token)
        report_v2 = r.json()
        assert report_v2["version"] == 2

        # --- models-seeded rows + hash-chained audit events ---
        db = SessionLocal()
        try:
            ent_domain = models.Entity(
                workspace_id=ws_id, type="domain",
                normalized_value="acme-drill.example",
                display_value="acme-drill.example",
                confidence=0.95, verification="verified",
                meta={"source": "drill_seed"})
            ent_ip = models.Entity(
                workspace_id=ws_id, type="ip",
                normalized_value="203.0.113.42",
                display_value="203.0.113.42",
                confidence=0.9, verification="verified",
                meta={"source": "drill_seed"})
            db.add_all([ent_domain, ent_ip])
            db.flush()
            rel = models.Relationship(
                workspace_id=ws_id, investigation_id=inv_id,
                source_entity_id=ent_domain.id, target_entity_id=ent_ip.id,
                type="resolves_to", confidence=0.9,
                evidence_ids=[evidence_ids[0]])
            db.add(rel)
            db.flush()
            models.record_audit(db, ws_id, alice_id, "entity.create",
                                {"entity_id": ent_domain.id, "type": "domain"})
            models.record_audit(db, ws_id, alice_id, "relationship.create",
                                {"relationship_id": rel.id, "type": "resolves_to"})

            dedupe = __import__("hashlib").sha256(
                f"{ws_id}|acme-drill.example|dns_change|203.0.113.42".encode()
            ).hexdigest()
            alert = models.Alert(
                workspace_id=ws_id, watch_id=watch_id,
                target="acme-drill.example", change_type="dns_change",
                old_value="198.51.100.7", new_value="203.0.113.42",
                dedupe_hash=dedupe, evidence_id=evidence_ids[0])
            db.add(alert)
            db.flush()
            models.record_audit(db, ws_id, alice_id, "monitoring.alert",
                                {"alert_id": alert.id, "target": alert.target,
                                 "change_type": alert.change_type})

            usage = models.ModelUsage(
                workspace_id=ws_id, user_id=alice_id,
                provider="local-extractive", model="trace-extractive-v1",
                mode="extractive", prompt_tokens=1280,
                completion_tokens=256, est_cost_usd=0.0)
            db.add(usage)
            db.flush()
            models.record_audit(db, ws_id, alice_id, "copilot.ask",
                                {"mode": "extractive", "provider": "local-extractive"})

            job = models.Job(
                workspace_id=ws_id, kind="collect",
                payload={"target": "acme-drill.example",
                         "investigation_id": inv_id, "sources": ["dns"]},
                status="queued", created_by=alice_id,
                attempts=0, max_attempts=3)
            db.add(job)
            db.flush()
            models.record_audit(db, ws_id, alice_id, "job.create",
                                {"job_id": job.id, "kind": "collect"})
            db.commit()

            valid_ws, n_ws = models.verify_audit_chain(db, ws_id)
            valid_global, n_global = models.verify_audit_chain(db, None)
            assert valid_ws and n_ws > 0, (valid_ws, n_ws)
            assert valid_global and n_global > 0, (valid_global, n_global)
            out.update({
                "entity_ids": [ent_domain.id, ent_ip.id],
                "relationship_id": rel.id,
                "alert_id": alert.id,
                "model_usage_id": usage.id,
                "job_id": job.id,
            })
        finally:
            db.close()

        out.update({
            "alice_id": alice_id, "bob_id": bob_id,
            "workspace_id": ws_id, "investigation_id": inv_id,
            "watch_id": watch_id, "report_id": report_id,
            "evidence_ids": evidence_ids, "uploads": upload_results,
            "report_version": report_v2["version"],
            "search_result_count": len(search_results),
            "audit_chain_seed": {
                "workspace_valid": valid_ws, "workspace_events": n_ws,
                "global_valid": valid_global, "global_events": n_global,
            },
        })
        return out

def run_backup_drill(drill_tmp: Path) -> dict:
    """Call the real adminops.run_backup() while preserving pre-existing backups."""
    from app import adminops

    backups_dir = adminops.API_ROOT / "backups"
    safety_dir = drill_tmp / "backups_safety"
    preexisting = []
    backup_result = None
    new_backup_path = None
    restore_copy = drill_tmp / "drill_backup.dump"
    error = None
    t0 = time.perf_counter()
    try:
        # Copy existing backups aside so retention pruning cannot destroy them.
        if backups_dir.exists():
            for p in backups_dir.glob("trace-*"):
                if p.is_file():
                    safety_dir.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, safety_dir / p.name)
                    preexisting.append(p.name)

        backup_result = adminops.run_backup()
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        assert backup_result.get("kind") == "pg_dump", backup_result
        new_backup_path = Path(backup_result["path"])
        assert new_backup_path.exists() and new_backup_path.is_file(), backup_result
        size = new_backup_path.stat().st_size
        assert size > 0 and size == backup_result.get("bytes"), (
            backup_result, size)
        shutil.copy2(new_backup_path, restore_copy)
        assert restore_copy.exists() and restore_copy.stat().st_size == size
    except Exception as exc:
        error = exc
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    finally:
        # Remove only the drill-created dump; restore any pre-existing backups
        # that run_backup's 14-file retention pruned.
        removed_new = None
        if new_backup_path is not None:
            try:
                if new_backup_path.exists():
                    new_backup_path.unlink()
                removed_new = True
            except OSError:
                removed_new = False
        restored = []
        if backups_dir.exists() and safety_dir.exists():
            for p in safety_dir.iterdir():
                if not p.is_file():
                    continue
                target = backups_dir / p.name
                if not target.exists():
                    shutil.copy2(p, target)
                    restored.append(p.name)
        if error is not None:
            raise error
        return {
            "kind": backup_result["kind"],
            "backup_path": str(new_backup_path),
            "backup_bytes": size,
            "backup_bytes_mb": round(size / (1024 * 1024), 3),
            "duration_ms": elapsed_ms,
            "preexisting_backups": sorted(preexisting),
            "preexisting_pruned_and_restored": sorted(restored),
            "drill_dump_removed_from_backups_dir": removed_new,
            "restore_copy": str(restore_copy),
        }


def restore_drill(source_db: str, target_db: str, dump_path: Path) -> dict:
    # Simulate loss of the source database.
    t0 = time.perf_counter()
    drop_db(source_db)
    src_exists = psql(
        f"SELECT count(*) FROM pg_database WHERE datname = '{source_db}';"
    ).stdout.strip()
    drop_ms = round((time.perf_counter() - t0) * 1000, 1)
    assert src_exists == "0", f"source DB still exists: {src_exists}"
    psql(f'DROP DATABASE IF EXISTS "{target_db}";')
    create_db(target_db)

    cmd = [
        pg_exe("pg_restore"), "-h", PG_HOST, "-p", PG_PORT, "-U", PG_USER,
        "-d", target_db, "--no-owner", "--no-privileges", "--exit-on-error",
        str(dump_path),
    ]
    t1 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    restore_ms = round((time.perf_counter() - t1) * 1000, 1)
    if proc.returncode != 0:
        raise RuntimeError(
            f"pg_restore failed (rc={proc.returncode}): "
            f"{(proc.stdout + proc.stderr)[-1500:]}")
    return {
        "source_dropped": True,
        "drop_duration_ms": drop_ms,
        "target_created": target_db,
        "pg_restore_command": " ".join(cmd),
        "pg_restore_returncode": proc.returncode,
        "restore_duration_ms": restore_ms,
        "pg_restore_stderr_tail": proc.stderr.strip()[-500:],
        "source_db_exists_after_drop": False,
    }

def verify_restored(target_db: str, source_counts: dict, seed: dict) -> dict:
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import sessionmaker

    from app import rls
    import app.models as models

    schema = check_schema(target_db)
    assert_rls_ok(schema, list(rls.PROTECTED_TABLES), "restored")

    counts = table_counts(target_db)
    expected_tables = set(source_counts) - {"alembic_version"}
    actual_tables = set(counts) - {"alembic_version"}
    assert actual_tables == expected_tables, (
        f"table set mismatch missing={sorted(expected_tables - actual_tables)} "
        f"extra={sorted(actual_tables - expected_tables)}")
    mismatches = {}
    for t in sorted(expected_tables):
        if counts.get(t) != source_counts.get(t):
            mismatches[t] = {"source": source_counts.get(t), "restored": counts.get(t)}
    assert not mismatches, f"row count mismatches: {mismatches}"

    # Minimum expectations for the seeded domain tables.
    minimums = {
        "users": 2, "workspaces": 3, "workspace_members": 3,
        "investigations": 1, "evidence": 2, "entities": 3,
        "relationships": 1, "watches": 1, "alerts": 1, "reports": 1,
        "report_versions": 2, "model_usage": 1, "jobs": 1,
        "search_terms": 2, "audit_events": 10,
    }
    for t, minimum in minimums.items():
        assert counts.get(t, 0) >= minimum, (
            f"{t}: restored count {counts.get(t)} < expected minimum {minimum}")

    engine = create_engine(db_url(target_db), future=True)
    try:
        TargetSession = sessionmaker(bind=engine, autoflush=False,
                                     autocommit=False, future=True)
        db = TargetSession()
        try:
            valid_ws, n_ws = models.verify_audit_chain(db, seed["workspace_id"])
            valid_global, n_global = models.verify_audit_chain(db, None)
            ver = db.execute(text(
                "SELECT version_num FROM alembic_version")).scalar()
        finally:
            db.close()
    finally:
        engine.dispose()
    assert valid_ws and n_ws == seed["audit_chain_seed"]["workspace_events"], (
        valid_ws, n_ws, seed["audit_chain_seed"])
    assert valid_global and n_global == seed["audit_chain_seed"]["global_events"], (
        valid_global, n_global, seed["audit_chain_seed"])
    assert ver == "0004_rls", ver

    return {
        "alembic_version": schema["alembic_version"],
        "table_count": schema["table_count"],
        "row_counts_match_source": True,
        "row_counts": counts,
        "core_counts": {t: counts.get(t) for t in sorted(minimums)},
        "rls": {
            "protected_table_count": len(rls.PROTECTED_TABLES),
            "rls_enabled_count": schema["rls_enabled_count"],
            "rls_forced_count": schema["rls_forced_count"],
            "policy_count": schema["policy_count"],
            "evidence_rls_enabled": "evidence" in schema["rls_enabled_tables"],
            "evidence_rls_forced": "evidence" in schema["rls_forced_tables"],
        },
        "audit_chain_restored": {
            "workspace_valid": valid_ws, "workspace_events": n_ws,
            "global_valid": valid_global, "global_events": n_global,
        },
    }


def boot_check(target_db: str) -> dict:
    """Fresh process boots the app against restored DB; ensure_stamped is no-op."""
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url(target_db)
    env["WORKER_INTERVAL_MINUTES"] = "0"
    env["TRACE_DISABLE_DOCS"] = "1"
    env["RATE_LIMIT_PER_MIN"] = "0"
    env["TRACE_HOST_PROBE"] = "0"
    for key in ("LLM_API_KEY", "LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL",
                "LLM_MODEL_FAST", "LLM_MODEL_SMART", "TRACE_PROXY_URL",
                "TRACE_USE_DOH", "NVD_API_KEY", "HIBP_API_KEY", "VT_API_KEY"):
        env[key] = ""
    code = r'''
import json
from fastapi.testclient import TestClient
from app.main import app
from app import adminops

with TestClient(app) as c:
    h = c.get("/health")
    h2 = c.get("/api/v1/health")
    ms = adminops.migrate_status()
    print("DRILL_BOOT_RESULT:" + json.dumps({
        "health_status": h.status_code,
        "health": h.json(),
        "api_health_status": h2.status_code,
        "api_health": h2.json(),
        "head": ms.get("head"),
        "current": ms.get("current"),
        "up_to_date": ms.get("up_to_date"),
        "table_count": ms.get("table_count"),
        "database_url_kind": ms.get("database_url_kind"),
    }))
'''
    t0 = time.perf_counter()
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(API_ROOT),
                          env=env, capture_output=True, text=True, timeout=180)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    line = next((ln for ln in proc.stdout.splitlines()
                 if ln.startswith("DRILL_BOOT_RESULT:")), None)
    if proc.returncode != 0 or not line:
        raise RuntimeError(
            f"boot check failed (rc={proc.returncode}): "
            f"stdout={proc.stdout[-800:]} stderr={proc.stderr[-800:]}")
    data = json.loads(line[len("DRILL_BOOT_RESULT:"):])
    assert data["health_status"] == 200, data
    assert data["api_health_status"] == 200, data
    assert data["current"] == "0004_rls" and data["up_to_date"] is True, data
    assert data["database_url_kind"] == "postgres", data
    return {
        **data,
        "duration_ms": elapsed_ms,
        "ensure_stamped_noop": bool(data["up_to_date"]),
    }

def main() -> int:
    # Ensure PostgreSQL client/server binaries are discoverable on PATH
    # before importing the app (adminops.run_backup uses shutil.which("pg_dump")).
    if PG_BIN.exists():
        os.environ["PATH"] = str(PG_BIN) + os.pathsep + os.environ.get("PATH", "")
    os.environ["WORKER_INTERVAL_MINUTES"] = "0"
    os.environ["TRACE_DISABLE_DOCS"] = "1"
    os.environ["RATE_LIMIT_PER_MIN"] = "0"
    os.environ["TRACE_HOST_PROBE"] = "0"
    for key in ("LLM_API_KEY", "LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL",
                "LLM_MODEL_FAST", "LLM_MODEL_SMART", "TRACE_PROXY_URL",
                "TRACE_USE_DOH", "NVD_API_KEY", "HIBP_API_KEY", "VT_API_KEY"):
        os.environ[key] = ""

    started = now()
    t_start = time.perf_counter()
    summary = {
        "drill": "pg_backup_restore",
        "started_at": started,
        "postgres": {"host": PG_HOST, "port": PG_PORT, "user": PG_USER,
                     "pg_bin": str(PG_BIN)},
        "source_db": SRC_DB,
        "restore_db": RESTORE_DB,
        "steps": {},
        "timings_ms": {},
    }
    exit_code = 0
    drill_tmp = None
    try:
        try:
            TEMP_ROOT.mkdir(parents=True, exist_ok=True)
            drill_tmp = Path(tempfile.mkdtemp(prefix="trace_pg_drill_",
                                              dir=str(TEMP_ROOT)))
        except Exception:
            drill_tmp = Path(tempfile.mkdtemp(prefix="trace_pg_drill_"))
        summary["temp_dir"] = str(drill_tmp)

        # Pre-clean any stale drill databases from an earlier aborted run.
        drop_db(SRC_DB)
        drop_db(RESTORE_DB)

        # 1. Fresh source DB + alembic upgrade head
        t0 = time.perf_counter()
        create_db(SRC_DB)
        create_ms = round((time.perf_counter() - t0) * 1000, 1)
        alembic = alembic_upgrade(SRC_DB)
        summary["steps"]["create_source_db"] = {
            "db": SRC_DB, "duration_ms": create_ms}
        summary["steps"]["alembic_upgrade"] = alembic
        summary["timings_ms"]["alembic_upgrade"] = alembic["duration_ms"]

        # 2. Verify source schema: alembic 0004_rls + RLS on 19 tables
        from app import rls
        src_schema = check_schema(SRC_DB)
        assert_rls_ok(src_schema, list(rls.PROTECTED_TABLES), "source")
        summary["steps"]["source_schema"] = {
            "alembic_version": src_schema["alembic_version"],
            "table_count": src_schema["table_count"],
            "rls_enabled_count": src_schema["rls_enabled_count"],
            "rls_forced_count": src_schema["rls_forced_count"],
            "policy_count": src_schema["policy_count"],
            "evidence_rls_enabled": "evidence" in src_schema["rls_enabled_tables"],
            "evidence_rls_forced": "evidence" in src_schema["rls_forced_tables"],
        }

        # 3. Seed realistic data through the app (TestClient + models)
        os.environ["DATABASE_URL"] = db_url(SRC_DB)
        t0 = time.perf_counter()
        seed = seed_data()
        summary["steps"]["seed"] = {
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "workspace_id": seed["workspace_id"],
            "investigation_id": seed["investigation_id"],
            "report_id": seed["report_id"],
            "watch_id": seed["watch_id"],
            "evidence_ids": seed["evidence_ids"],
            "uploads": seed["uploads"],
            "search_result_count": seed["search_result_count"],
            "report_version": seed["report_version"],
            "audit_chain_seed": seed["audit_chain_seed"],
        }

        # Count source rows, then close app engine before any drop.
        t0 = time.perf_counter()
        source_counts = table_counts(SRC_DB)
        summary["steps"]["source_counts"] = {
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "row_counts": source_counts,
        }
        cleanup_app_engine()

        # 4. Real app backup via adminops.run_backup()
        backup = run_backup_drill(drill_tmp)
        summary["steps"]["backup"] = backup
        summary["timings_ms"]["backup"] = backup["duration_ms"]

        # 5. Simulate loss of source DB + restore into fresh target DB
        restore = restore_drill(SRC_DB, RESTORE_DB, Path(backup["restore_copy"]))
        summary["steps"]["restore"] = restore
        summary["timings_ms"]["restore"] = restore["restore_duration_ms"]

        # 6. Verify restored DB data, schema, RLS, audit chains
        t0 = time.perf_counter()
        verify = verify_restored(RESTORE_DB, source_counts, seed)
        summary["steps"]["verify_restored"] = {
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            **verify,
        }

        # 7. Fresh process boot against restored DB (ensure_stamped no-op)
        boot = boot_check(RESTORE_DB)
        summary["steps"]["app_boot_restored"] = boot
        summary["timings_ms"]["app_boot_restored"] = boot["duration_ms"]
        summary["ok"] = True
    except Exception as exc:
        exit_code = 1
        summary["ok"] = False
        summary["error"] = f"{type(exc).__name__}: {exc}"
        summary["traceback"] = traceback.format_exc()
        print(summary["traceback"], file=sys.stderr)
    finally:
        # 8. Cleanup: drop both drill databases and remove temp files.
        cleanup_detail = {}
        try:
            cleanup_app_engine()
        except Exception:
            pass
        for name in (RESTORE_DB, SRC_DB):
            try:
                drop_db(name)
                cleanup_detail[f"dropped_{name}"] = True
            except Exception as exc:
                cleanup_detail[f"dropped_{name}"] = False
                cleanup_detail[f"drop_error_{name}"] = str(exc)[:300]
        if drill_tmp is not None:
            try:
                shutil.rmtree(drill_tmp, ignore_errors=True)
                cleanup_detail["temp_removed"] = not drill_tmp.exists()
            except Exception as exc:
                cleanup_detail["temp_removed"] = False
                cleanup_detail["temp_error"] = str(exc)[:300]
        summary["steps"]["cleanup"] = cleanup_detail
        summary["finished_at"] = now()
        summary["total_duration_ms"] = round((time.perf_counter() - t_start) * 1000, 1)
        summary["exit_code"] = exit_code

    print("PG_RESTORE_DRILL_RESULT=" + json.dumps(summary, indent=2, default=str))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())