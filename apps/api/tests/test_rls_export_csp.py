"""Tests for PostgreSQL RLS helpers (SQLite-safe), workspace export
completeness, CSV formula-injection neutralization, and generated CSP /
security headers (Caddy, nginx, next.config.mjs)."""
import csv
import io
import json
import os
from pathlib import Path

import pytest

from app import adminops, rls, routes


# ------------------------------- export completeness -------------------------------

def test_workspace_export_includes_all_bundle_sections(client, user_a, workspace_a):
    from app.db import SessionLocal
    from app.models import (
        AgentRun,
        Alert,
        AuditEvent,
        BenchmarkRun,
        CollectionRun,
        Entity,
        EvalRun,
        Evidence,
        Investigation,
        Job,
        ModelUsage,
        Observation,
        Report,
        ReportVersion,
        Relationship,
        SearchTerm,
        Watch,
        record_audit,
    )

    ws = workspace_a["id"]
    uid = user_a["user"]["id"]
    db = SessionLocal()
    try:
        inv = Investigation(workspace_id=ws, title="Export Investigation",
                            scope="scope", targets=["example.com"], status="draft",
                            owner_id=uid)
        db.add(inv)
        db.flush()

        ent1 = Entity(workspace_id=ws, type="domain", normalized_value="a.example.com",
                      display_value="a.example.com", confidence=0.9,
                      verification="verified", meta={"k": "v"})
        ent2 = Entity(workspace_id=ws, type="ip", normalized_value="192.0.2.1",
                      display_value="192.0.2.1", confidence=0.8,
                      verification="unverified", meta={})
        db.add_all([ent1, ent2])
        db.flush()

        ev = Evidence(workspace_id=ws, investigation_id=inv.id, source_id="dns",
                      title="DNS evidence", content_hash="a" * 64,
                      raw_excerpt="excerpt", meta={"m": 1})
        db.add(ev)
        db.flush()

        rel = Relationship(workspace_id=ws, investigation_id=inv.id,
                           source_entity_id=ent1.id, target_entity_id=ent2.id,
                           type="resolves_to", confidence=0.8, evidence_ids=[ev.id])
        db.add(rel)
        db.flush()

        run = CollectionRun(workspace_id=ws, investigation_id=inv.id, user_id=uid,
                            target_raw="a.example.com", target_type="domain",
                            status="completed", sources=[{"source_id": "dns", "status": "ok"}])
        db.add(run)
        db.flush()

        watch = Watch(workspace_id=ws, user_id=uid, target="a.example.com",
                      normalized_target="a.example.com", target_type="domain")
        db.add(watch)
        db.flush()

        obs = Observation(workspace_id=ws, watch_id=watch.id, target="a.example.com",
                          source_id="dns", value_hash="b" * 64, meta={"v": 1},
                          evidence_id=ev.id)
        db.add(obs)
        db.flush()

        alert = Alert(workspace_id=ws, watch_id=watch.id, target="a.example.com",
                      change_type="changed", old_value="1", new_value="2",
                      dedupe_hash="d" * 64, evidence_id=ev.id)
        db.add(alert)
        db.flush()

        report = Report(workspace_id=ws, investigation_id=inv.id, title="Export Report",
                        body="report body v1", status="draft", version=1, created_by=uid)
        db.add(report)
        db.flush()
        rv = ReportVersion(report_id=report.id, version=1, title="Export Report",
                           body="report body v1", status="draft", created_by=uid)
        db.add(rv)
        db.flush()

        job = Job(workspace_id=ws, kind="collect", payload={"target": "a.example.com"},
                  status="queued", created_by=uid)
        db.add(job)
        db.flush()

        agent_run = AgentRun(workspace_id=ws, user_id=uid, agent_name="planner",
                             target="q", status="completed", output={"plan": []})
        db.add(agent_run)
        db.flush()

        eval_run = EvalRun(workspace_id=ws, triggered_by=uid,
                           summary={"score": 1}, cases=[{"name": "c"}])
        db.add(eval_run)
        db.flush()

        bench_run = BenchmarkRun(workspace_id=ws, triggered_by=uid,
                                 summary={"counts": {}}, metrics={"health": {"ok": True}})
        db.add(bench_run)
        db.flush()

        usage = ModelUsage(workspace_id=ws, user_id=uid, provider="test-provider",
                           model="test-model", mode="extractive", prompt_tokens=10,
                           completion_tokens=5, est_cost_usd=0.001)
        db.add(usage)
        db.flush()

        term = SearchTerm(workspace_id=ws, term="evidence", evidence_id=ev.id, tf=1)
        db.add(term)
        db.flush()

        audit = record_audit(db, ws, uid, "export.test", {"k": "v"})
        db.commit()

        expected_ids = {
            "investigation": inv.id, "evidence": ev.id, "watch": watch.id,
            "observation": obs.id, "alert": alert.id, "report": report.id,
            "report_version": rv.id, "job": job.id, "agent_run": agent_run.id,
            "eval_run": eval_run.id, "bench_run": bench_run.id,
            "usage": usage.id, "term": term.id, "run": run.id,
            "entity": ent1.id, "relationship": rel.id,
        }
        audit_id = audit.id
        audit_hash = audit.hash
        audit_prev = audit.prev_hash
    finally:
        db.close()

    r = client.get(f"/api/v1/admin/workspace-export?workspace_id={ws}",
                   headers=user_a["headers"])
    assert r.status_code == 200, r.text[:500]
    bundle = r.json()

    # Existing keys/shapes unchanged.
    assert bundle["workspace_id"] == ws
    assert isinstance(bundle["generated_at"], str)
    assert any(e["id"] == expected_ids["entity"] and "normalized_value" in e
               for e in bundle["entities"])
    assert any(e["id"] == expected_ids["evidence"] and "content_hash" in e
               for e in bundle["evidence"])
    assert any(x["id"] == expected_ids["relationship"] and "source_entity_id" in x
               for x in bundle["relationships"])

    # New sections present.
    for key in ("investigations", "collection_runs", "watches", "observations",
                "alerts", "reports", "jobs", "agent_runs", "eval_runs",
                "benchmark_runs", "model_usage", "audit_events", "search_terms"):
        assert key in bundle, f"missing export section: {key}"
        assert isinstance(bundle[key], list), f"{key} must be a list"

    assert any(i["id"] == expected_ids["investigation"] for i in bundle["investigations"])
    assert any(c["id"] == expected_ids["run"] for c in bundle["collection_runs"])
    assert any(w["id"] == expected_ids["watch"] for w in bundle["watches"])
    assert any(o["id"] == expected_ids["observation"] for o in bundle["observations"])
    assert any(a["id"] == expected_ids["alert"] for a in bundle["alerts"])

    rep = next(x for x in bundle["reports"] if x["id"] == expected_ids["report"])
    assert rep["body"] == "report body v1"
    assert rep["versions"] and rep["versions"][0]["body"] == "report body v1"
    assert "report_versions" in bundle and any(
        v["id"] == expected_ids["report_version"] and v["body"] == "report body v1"
        for v in bundle["report_versions"])

    assert any(j["id"] == expected_ids["job"] for j in bundle["jobs"])
    assert any(a["id"] == expected_ids["agent_run"] for a in bundle["agent_runs"])
    assert any(e["id"] == expected_ids["eval_run"] for e in bundle["eval_runs"])
    assert any(b["id"] == expected_ids["bench_run"] for b in bundle["benchmark_runs"])
    assert any(u["id"] == expected_ids["usage"] and u["model"] == "test-model"
               and u["prompt_tokens"] == 10 for u in bundle["model_usage"])
    assert any(t["id"] == expected_ids["term"] and t["term"] == "evidence"
               for t in bundle["search_terms"])

    audit = next(a for a in bundle["audit_events"] if a["id"] == audit_id)
    assert audit["action"] == "export.test"
    assert audit["detail"] == {"k": "v"}
    assert audit["hash"] == audit_hash
    assert audit["prev_hash"] == audit_prev


# ------------------------------- CSV formula injection -------------------------------

def test_csv_export_neutralizes_formula_cells(client, user_a, workspace_a):
    from app.db import SessionLocal
    from app.models import Evidence, Investigation

    ws = workspace_a["id"]
    db = SessionLocal()
    try:
        inv = Investigation(workspace_id=ws, title="CSV Investigation",
                            targets=[], status="draft")
        db.add(inv)
        db.flush()
        db.add_all([
            Evidence(workspace_id=ws, investigation_id=inv.id, source_id="test",
                     title="=cmd|'/C calc'!A0", content_hash="1" * 64,
                     raw_excerpt="+SUM(1,1)", meta={}),
            Evidence(workspace_id=ws, investigation_id=inv.id, source_id="test",
                     title="Benign Title", content_hash="2" * 64,
                     raw_excerpt="benign excerpt text", meta={}),
        ])
        db.commit()
        inv_id = inv.id
    finally:
        db.close()

    r = client.get(f"/api/v1/reports/{inv_id}/export?format=csv",
                   headers=user_a["headers"])
    assert r.status_code == 200, r.text[:300]
    assert r.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r.text)))
    header, data = rows[0], rows[1:]
    assert header[0] == "section"
    evidence_rows = [row for row in data if row[0] == "evidence"]
    assert len(evidence_rows) == 2

    dangerous = next(row for row in evidence_rows if row[2].endswith("calc'!A0"))
    assert dangerous[2] == "'=cmd|'/C calc'!A0"
    assert dangerous[6] == "'+SUM(1,1)"

    benign = next(row for row in evidence_rows if row[2] == "Benign Title")
    assert benign[2] == "Benign Title"
    assert benign[6] == "benign excerpt text"

    # No CSV cell starts with a plain formula trigger.
    for row in data:
        for cell in row:
            assert not (cell and cell[0] in ("=", "+", "-", "@", "\t", "\r")), cell


def test_csv_safe_helper_covers_prefixes_and_benign_values():
    assert routes._csv_safe("=1+1") == "'=1+1"
    assert routes._csv_safe("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert routes._csv_safe("-2+3") == "'-2+3"
    assert routes._csv_safe("@cmd") == "'@cmd"
    assert routes._csv_safe("\t=1+1") == "'\t=1+1"
    assert routes._csv_safe("\r=1+1") == "'\r=1+1"
    assert routes._csv_safe("  =cmd") == "'  =cmd"
    assert routes._csv_safe("benign") == "benign"
    assert routes._csv_safe("hello = world") == "hello = world"
    assert routes._csv_safe("") == ""
    assert routes._csv_safe(123) == 123
    assert routes._csv_safe(None) is None


# ------------------------------- CSP / security headers -------------------------------

def test_deployment_configs_include_csp_and_security_headers():
    cfgs = adminops.deployment_configs(backend_port=8000, web_port=3000, host="127.0.0.1")
    caddy = cfgs["caddyfile"]
    nginx = cfgs["nginx_conf"]

    expected = [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "X-Frame-Options",
        "Permissions-Policy",
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    ]
    for text, name in ((caddy, "caddy"), (nginx, "nginx")):
        for needle in expected:
            assert needle in text, f"{name} missing {needle!r}"

    assert 'header Content-Security-Policy "' in caddy
    assert 'header X-Content-Type-Options "nosniff"' in caddy
    assert 'add_header Content-Security-Policy "' in nginx
    assert "always;" in nginx
    assert 'add_header X-Content-Type-Options "nosniff" always;' in nginx


def test_next_config_declares_csp_and_security_headers():
    cfg_path = Path(__file__).resolve().parents[2] / "web" / "next.config.mjs"
    assert cfg_path.exists(), f"next.config.mjs not found at {cfg_path}"
    text = cfg_path.read_text(encoding="utf-8")
    for needle in (
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "X-Frame-Options",
        "Permissions-Policy",
        "default-src 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
        "headers()",
        "/(.*)",
    ):
        assert needle in text, f"next.config.mjs missing {needle!r}"


# ------------------------------- PostgreSQL RLS (optional live test) -------------------------------

PG_ADMIN_URL = "postgresql://postgres@127.0.0.1:55432/trace_rls_test"
PG_TEST_ROLE = "trace_rls_pytest"
PG_TEST_PASSWORD = "trace_rls_pytest_pw"


def _pg_test_available():
    try:
        import psycopg2  # noqa: F401
    except Exception as exc:
        return False, f"psycopg2 driver unavailable: {exc}"
    try:
        from sqlalchemy import create_engine, text

        eng = create_engine(PG_ADMIN_URL, connect_args={"connect_timeout": 2})
        try:
            with eng.connect() as conn:
                conn.execute(text("SELECT 1"))
        finally:
            eng.dispose()
        return True, ""
    except Exception as exc:
        return False, f"Postgres test database unavailable: {exc}"


def test_postgres_row_level_security():
    ok, reason = _pg_test_available()
    if not ok:
        pytest.skip(reason)

    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import sessionmaker

    from app.models import Evidence, Workspace

    admin_engine = create_engine(PG_ADMIN_URL)
    role_engine = None
    try:
        with admin_engine.begin() as conn:
            conn.execute(text(
                "DO $$ BEGIN "
                f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='{PG_TEST_ROLE}') THEN "
                f"CREATE ROLE {PG_TEST_ROLE} LOGIN PASSWORD '{PG_TEST_PASSWORD}' "
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE; "
                "END IF; END $$;"
            ))
            conn.execute(text(
                f"ALTER ROLE {PG_TEST_ROLE} LOGIN NOSUPERUSER NOBYPASSRLS"
            ))
            conn.execute(text(f"GRANT ALL ON SCHEMA public TO {PG_TEST_ROLE}"))

        role_url = (
            f"postgresql://{PG_TEST_ROLE}:{PG_TEST_PASSWORD}@127.0.0.1:55432/trace_rls_test"
        )
        role_engine = create_engine(role_url, connect_args={"connect_timeout": 3})
        try:
            with role_engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception as exc:
            pytest.skip(f"Postgres non-superuser role connection unavailable: {exc}")

        Base = __import__("app.db", fromlist=["Base"]).Base
        Base.metadata.drop_all(bind=role_engine)
        Base.metadata.create_all(bind=role_engine)
        applied = rls.enable_rls(role_engine)
        assert "evidence" in applied
        assert "workspaces" in applied
        assert "report_versions" in applied

        # The test role is the table owner and not superuser/bypassrls;
        # FORCE ROW LEVEL SECURITY makes the owner subject to the policies.
        with role_engine.connect() as conn:
            row = conn.execute(text(
                "SELECT current_user, "
                "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user), "
                "(SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user), "
                "(SELECT tableowner FROM pg_tables WHERE tablename = 'evidence' "
                " AND schemaname = current_schema())"
            )).fetchone()
        assert row[0] == PG_TEST_ROLE
        assert row[1] is False and row[2] is False
        assert row[3] == PG_TEST_ROLE

        S = sessionmaker(bind=role_engine, autoflush=False, autocommit=False, future=True)

        # System scope ('*') seeds two workspaces/evidence rows.
        s = S()
        try:
            rls.set_scope(s, "*")
            wa = Workspace(name="rls-ws-a")
            wb = Workspace(name="rls-ws-b")
            s.add_all([wa, wb])
            s.flush()
            ea = Evidence(workspace_id=wa.id, source_id="test", title="A",
                          content_hash="a" * 64, meta={})
            eb = Evidence(workspace_id=wb.id, source_id="test", title="B",
                          content_hash="b" * 64, meta={})
            s.add_all([ea, eb])
            s.flush()
            wa_id, wb_id = wa.id, wb.id
            ea_id, eb_id = ea.id, eb.id
            s.commit()
        finally:
            s.close()

        # Tenant A scope sees only workspace A evidence, and only workspace A.
        s = S()
        try:
            rls.set_scope(s, [wa_id])
            assert [e.id for e in s.query(Evidence).all()] == [ea_id]
            assert [w.id for w in s.query(Workspace).all()] == [wa_id]
        finally:
            s.close()

        # Inserting evidence into workspace B under scope A is rejected.
        s_bad = S()
        try:
            rls.set_scope(s_bad, [wa_id])
            s_bad.add(Evidence(workspace_id=wb_id, source_id="test", title="cross",
                               content_hash="c" * 64, meta={}))
            with pytest.raises(Exception):
                s_bad.commit()
            s_bad.rollback()
        finally:
            s_bad.close()

        # Scope B sees only workspace B.
        s = S()
        try:
            rls.set_scope(s, [wb_id])
            assert [e.id for e in s.query(Evidence).all()] == [eb_id]
        finally:
            s.close()

        # Empty/unset scope denies all tenant rows.
        s = S()
        try:
            rls.set_scope(s, "")
            assert s.query(Evidence).all() == []
            assert s.query(Workspace).all() == []
        finally:
            s.close()

        # System scope sees both workspaces' rows.
        s = S()
        try:
            rls.set_scope(s, "*")
            assert sorted(e.id for e in s.query(Evidence).all()) == sorted([ea_id, eb_id])
        finally:
            s.close()
    finally:
        if role_engine is not None:
            try:
                Base_meta = __import__("app.db", fromlist=["Base"]).Base
                Base_meta.metadata.drop_all(bind=role_engine)
            except Exception:
                pass
            role_engine.dispose()
        try:
            with admin_engine.begin() as conn:
                conn.execute(text(f"DROP OWNED BY {PG_TEST_ROLE}"))
                conn.execute(text(f"DROP ROLE IF EXISTS {PG_TEST_ROLE}"))
        except Exception:
            pass
        admin_engine.dispose()
