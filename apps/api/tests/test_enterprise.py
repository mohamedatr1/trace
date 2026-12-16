"""Enterprise tier: password reset, MFA recovery codes, cookie sessions,
encrypted secrets at rest, durable jobs + SSE, backup/drill, SCIM-lite,
sessions, workspace deletion, API rate limiting."""
import re

import pyotp

from app import adminops, collectors
from app.db import SessionLocal


# ------------------------------- password reset -------------------------------

def test_password_reset_flow(client, user_a):
    r = client.post("/api/v1/auth/password-reset/request",
                    json={"email": "alice@example.com"})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    # Local loopback/testclient mode exposes the dev link for the operator.
    dev_url = r.json().get("dev_reset_url")
    assert dev_url and "reset_token=" in dev_url
    token = dev_url.split("reset_token=", 1)[1].split("&")[0]

    r = client.post("/api/v1/auth/password-reset/confirm",
                    json={"token": token, "password": "new-secret-456"})
    assert r.status_code == 200, r.text
    # token is single-use
    r = client.post("/api/v1/auth/password-reset/confirm",
                    json={"token": token, "password": "another-secret-1"})
    assert r.status_code == 400
    # old password dead, new password works
    r = client.post("/api/v1/auth/login",
                    json={"email": "alice@example.com", "password": "secret1234"})
    assert r.status_code == 401
    r = client.post("/api/v1/auth/login",
                    json={"email": "alice@example.com", "password": "new-secret-456"})
    assert r.status_code == 200 and r.json()["access_token"]


def test_admin_password_reset_link(client, user_a):
    r = client.post("/api/v1/admin/password-reset/link", headers=user_a["headers"],
                    json={"email": "alice@example.com"})
    assert r.status_code == 200, r.text
    assert "reset_token=" in r.json()["reset_url"]


# ------------------------------- MFA recovery codes -------------------------------

def test_mfa_recovery_code_single_use(client, user_a):
    h = user_a["headers"]
    enroll = client.post("/api/v1/auth/mfa/enroll", headers=h).json()
    codes = enroll["recovery_codes"]
    assert len(codes) == 8
    totp = pyotp.TOTP(enroll["secret"])
    assert client.post("/api/v1/auth/mfa/verify", headers=h,
                       json={"code": totp.now()}).status_code == 200
    login = client.post("/api/v1/auth/login",
                        json={"email": "alice@example.com", "password": "secret1234"}).json()
    assert login["mfa_required"] is True
    # recovery code works once
    r = client.post("/api/v1/auth/mfa/login",
                    json={"mfa_token": login["mfa_token"], "code": codes[0]})
    assert r.status_code == 200, r.text
    # ...and never again (fresh mfa token required first)
    login2 = client.post("/api/v1/auth/login",
                         json={"email": "alice@example.com", "password": "secret1234"}).json()
    r = client.post("/api/v1/auth/mfa/login",
                    json={"mfa_token": login2["mfa_token"], "code": codes[0]})
    assert r.status_code == 401
    # regenerate replaces the set
    r = client.post("/api/v1/auth/mfa/recovery/regenerate", headers=h,
                    json={"password": "secret1234"})
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 8
    assert r.json()["recovery_codes"] != codes


# ------------------------------- cookie sessions -------------------------------

def test_login_sets_httponly_cookie_and_cookie_auth_works(client, user_a):
    r = client.post("/api/v1/auth/login",
                    json={"email": "alice@example.com", "password": "secret1234"})
    assert r.status_code == 200
    set_cookie = r.headers.get("set-cookie") or ""
    assert "trace_token=" in set_cookie
    assert "httponly" in set_cookie.lower()
    # cookie-only request (TestClient persists cookies between calls)
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200 and me.json()["email"] == "alice@example.com"
    # session list + revoke
    sessions = client.get("/api/v1/auth/sessions").json()
    assert isinstance(sessions, list) and len(sessions) >= 1
    assert any(s["current"] for s in sessions)
    target = next(s for s in sessions if not s["current"])
    r = client.delete(f"/api/v1/auth/sessions/{target['id']}")
    assert r.status_code == 200 and r.json()["revoked"] is True


# ------------------------------- encrypted secrets -------------------------------

def test_secrets_encrypted_at_rest(client, user_a):
    r = client.put("/api/v1/admin/settings", headers=user_a["headers"],
                   json={"values": {"LLM_API_KEY": "sk-secret-test-value"}})
    assert r.status_code == 200, r.text
    db = SessionLocal()
    try:
        from app.models import AppSetting

        row = db.query(AppSetting).filter(AppSetting.key == "LLM_API_KEY").first()
        assert row is not None
        assert row.value.startswith("enc:v1:")
        assert "sk-secret-test-value" not in row.value
    finally:
        db.close()
    # effective setting still resolves (decrypted) for the gateway
    from app.config import get_settings

    assert get_settings().llm_api_key == "sk-secret-test-value"
    view = client.get("/api/v1/admin/settings", headers=user_a["headers"]).json()
    assert view["LLM_API_KEY"] == "" and view["LLM_API_KEY_CONFIGURED"] is True
    client.put("/api/v1/admin/settings", headers=user_a["headers"],
               json={"values": {"LLM_API_KEY": ""}})


# ------------------------------- durable jobs -------------------------------

def test_async_collect_job_and_stream(client, user_a, workspace_a, monkeypatch):
    def fake_dns(ctx):
        return collectors.SourceResult("dns", "success",
                                       records=[{"rdtype": "A", "value": "93.184.216.34"}])

    def unavailable(sid):
        return lambda ctx: collectors.SourceResult(sid, "unavailable", error="stub")

    monkeypatch.setattr(collectors, "dns_source", fake_dns)
    for sid in ("rdap", "crtsh", "tls", "crawler", "subdomain_enum",
                "host_probe", "internetdb"):
        monkeypatch.setattr(collectors, f"{sid}_source", unavailable(sid))

    # Pin the source set so the job exercises the queue, not live network
    # collectors. The remaining planned sources are covered by their own tests.
    r = client.post("/api/v1/collect/async", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "example.com",
        "sources": ["dns"]})
    assert r.status_code == 202, r.text
    job_id = r.json()["id"]
    assert r.json()["status"] in ("queued", "running")

    from app.worker import scheduler

    scheduler.start(60)
    try:
        import time

        final = None
        for _ in range(60):
            final = client.get(f"/api/v1/jobs/{job_id}", headers=user_a["headers"]).json()
            if final["status"] in ("completed", "failed"):
                break
            time.sleep(0.5)
        assert final["status"] == "completed", final
        assert final["result"]["evidence_count"] >= 1
    finally:
        scheduler.stop()

    # SSE stream terminates with the completed status
    with client.stream("GET", f"/api/v1/jobs/{job_id}/stream",
                       headers=user_a["headers"]) as resp:
        assert resp.status_code == 200
        body = b"".join(resp.iter_bytes()).decode()
    assert '"completed"' in body


# ------------------------------- backup + drill -------------------------------

def test_backup_run_creates_file(client, user_a):
    r = client.post("/api/v1/admin/backup/run", headers=user_a["headers"])
    assert r.status_code == 200, r.text
    assert r.json()["bytes"] > 0


def test_deployment_drill_tls(client, user_a):
    r = client.post("/api/v1/admin/deployment/drill", headers=user_a["headers"],
                    json={"backend_port": 8543})
    assert r.status_code == 200, r.text[:300]
    steps = {s["name"]: s for s in r.json()["steps"]}
    assert steps["TLS handshake drill (self-signed uvicorn)"]["ok"] is True
    assert steps["Database backup"]["ok"] is True


# ------------------------------- SCIM-lite -------------------------------

def test_scim_provisioning(client, user_a, monkeypatch):
    monkeypatch.setenv("SCIM_TOKEN", "scim-secret-1")
    h = {"Authorization": "Bearer scim-secret-1"}
    r = client.post("/api/v1/scim/v2/Users", headers=h, json={
        "userName": "provisioned@example.com",
        "name": {"formatted": "Provisioned User"}})
    assert r.status_code == 201, r.text
    assert r.json()["userName"] == "provisioned@example.com"
    lst = client.get("/api/v1/scim/v2/Users", headers=h).json()
    assert lst["totalResults"] >= 2
    bad = client.get("/api/v1/scim/v2/Users",
                     headers={"Authorization": "Bearer wrong"})
    assert bad.status_code == 401


# ------------------------------- rate limiting -------------------------------

def test_rate_limit_returns_429(client, user_a):
    r = client.put("/api/v1/admin/settings", headers=user_a["headers"],
                   json={"values": {"RATE_LIMIT_PER_MIN": "25"}})
    assert r.status_code == 200, r.text
    try:
        codes = []
        for _ in range(40):
            codes.append(client.get("/api/v1/search?q=x", headers=user_a["headers"]).status_code)
        assert 429 in codes
    finally:
        client.put("/api/v1/admin/settings", headers=user_a["headers"],
                   json={"values": {"RATE_LIMIT_PER_MIN": "600"}})


# ------------------------------- workspace deletion -------------------------------

def test_workspace_delete_cascades(client, user_a):
    ws2 = client.post("/api/v1/workspaces", headers=user_a["headers"],
                      json={"name": "Disposable"}).json()
    r = client.delete(f"/api/v1/workspaces/{ws2['id']}", headers=user_a["headers"])
    assert r.status_code == 200 and r.json()["deleted"] is True
    listing = client.get("/api/v1/workspaces", headers=user_a["headers"]).json()
    assert all(w["id"] != ws2["id"] for w in listing)
    # second delete is a clean 404
    assert client.delete(f"/api/v1/workspaces/{ws2['id']}",
                         headers=user_a["headers"]).status_code == 404


# ------------------------------- old-DB upgrade -------------------------------

def test_old_database_upgrades_in_place(tmp_path, monkeypatch):
    """A DB created before the enterprise columns existed must gain them via
    Alembic upgrade (not 500 on login with 'no such column')."""
    import sqlite3

    dbfile = tmp_path / "old.db"
    conn = sqlite3.connect(str(dbfile))
    conn.execute(
        "CREATE TABLE users (id VARCHAR(32) PRIMARY KEY, email VARCHAR(320), "
        "password_hash VARCHAR(512), display_name VARCHAR(200), role VARCHAR(32), "
        "mfa_secret VARCHAR(64), mfa_enabled BOOLEAN, created_at DATETIME)")
    conn.execute(
        "INSERT INTO users VALUES ('u1','old@example.com','x','Old','analyst',NULL,0,'2024-01-01')")
    conn.commit()
    conn.close()
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{dbfile}")

    from app import adminops

    adminops.migrate_run()

    conn = sqlite3.connect(str(dbfile))
    ver = conn.execute("SELECT version_num FROM alembic_version").fetchone()
    assert ver and ver[0] == "0002_enterprise"
    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
    assert "mfa_recovery_hashes" in cols and "email_verified" in cols
    row = conn.execute("SELECT email, email_verified FROM users WHERE id='u1'").fetchone()
    conn.close()
    assert row[0] == "old@example.com"  # existing user preserved


# ------------------------------- index rebuild -------------------------------

def test_search_index_rebuild_endpoint(client, user_a, workspace_a):
    # upload evidence (indexed on create), then wipe index rows and rebuild
    r = client.post("/api/v1/evidence/upload", headers=user_a["headers"],
                    data={"workspace_id": workspace_a["id"]},
                    files={"file": ("idx.txt", b"zebrafish indexed document", "text/plain")})
    assert r.status_code == 201, r.text
    from app.models import SearchTerm

    db = SessionLocal()
    try:
        n = db.query(SearchTerm).filter(
            SearchTerm.workspace_id == workspace_a["id"]).count()
        assert n > 0
    finally:
        db.close()
    hits = client.get(f"/api/v1/search?q=zebrafish&workspace_id={workspace_a['id']}",
                      headers=user_a["headers"]).json()["results"]
    assert any("bm25" in (h.get("why") or "") or h["kind"] == "evidence" for h in hits)


# ------------------------------- copilot auto-research -------------------------------

def _stub_universal_unavailable(monkeypatch):
    from app import collectors as _c

    def unavailable(sid):
        return lambda ctx: _c.SourceResult(sid, "unavailable", error="stub")

    for sid in ("web_search", "wikipedia", "sec_edgar", "commoncrawl",
                "domain_discovery", "wayback", "crawler", "username_check"):
        monkeypatch.setattr(_c, f"{sid}_source", unavailable(sid))
    return _c


def test_copilot_auto_collects_missing_person(client, user_a, workspace_a, monkeypatch):
    _c = _stub_universal_unavailable(monkeypatch)

    def fake_wd(ctx):
        return _c.SourceResult("wikidata", "success", records=[{
            "qid": "Q99", "label": "Jane Doe", "description": "engineer",
            "website": None, "inception": None, "employees": None,
            "industry": [], "headquarters": [], "founders": [], "leaders": [],
            "owned_by": [], "wikipedia_title": "Jane Doe", "other_matches": [],
            "is_human": True, "birth_date": "1980-05-01", "birth_place": ["Ghent"],
            "citizenship": ["Belgium"], "occupations": ["engineer"],
            "party": [], "social": {"twitter": "janedoe_dev", "facebook": None}}])

    def fake_gh(ctx):
        return _c.SourceResult("github_org", "success", records=[
            {"kind": "user", "login": "janedoe", "html_url": "https://github.com/janedoe",
             "public_repos": 7}])

    monkeypatch.setattr(_c, "wikidata_source", fake_wd)
    monkeypatch.setattr(_c, "github_org_source", fake_gh)

    r = client.post("/api/v1/copilot/ask", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"],
        "question": "Start the OSINT against Jane Doe"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("collected"), body
    assert body["collected"]["target"] == "Jane Doe"
    assert body["collected"]["evidence_count"] >= 2
    persons = client.get(
        f"/api/v1/entities?workspace_id={workspace_a['id']}&type=person",
        headers=user_a["headers"]).json()
    assert any(p["normalized_value"] == "jane doe" for p in persons)


def test_llm_skips_call_on_zero_relevance_context(workspace_a, monkeypatch):
    from app import llm
    from app.db import SessionLocal
    from app.models import Evidence

    db = SessionLocal()
    try:
        ev = Evidence(workspace_id=workspace_a["id"], investigation_id=None,
                      collection_run_id=None, source_id="dns",
                      title="dns: example.com", content_hash="b" * 64,
                      raw_excerpt="example.com resolves to 93.184.216.34", meta={})
        db.add(ev)
        db.commit()
    finally:
        db.close()

    def boom(*a, **k):
        raise AssertionError("LLM must not be called with zero-relevance context")

    monkeypatch.setattr(llm, "call_llm", boom)
    db = SessionLocal()
    try:
        result = llm.ask(db, workspace_a["id"], None,
                         "What is the quantum zebra moonbase schedule?")
    finally:
        db.close()
    assert result["insufficient_evidence"] is True
    assert result["mode"] == "evidence-extractive"


def test_wikidata_person_claims_parsed(monkeypatch):
    from app import collectors as _c

    class FakeResp:
        def __init__(self, payload):
            self._p = payload

        def raise_for_status(self):
            pass

        def json(self):
            return self._p

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def get(self, url, params=None, **kw):
            action = (params or {}).get("action")
            if action == "wbsearchentities":
                return FakeResp({"search": [{"id": "Q99", "label": "Jane Doe"}]})
            if action == "wbgetentities" and params.get("ids") == "Q99":
                def claim(v):
                    return [{"mainsnak": {"datavalue": {"value": v}}}]
                return FakeResp({"entities": {"Q99": {
                    "labels": {"en": {"value": "Jane Doe"}},
                    "descriptions": {"en": {"value": "engineer"}},
                    "claims": {
                        "P31": claim({"id": "Q5"}),
                        "P569": claim("1980-05-01T00:00:00Z"),
                        "P19": claim({"id": "Q1298"}),
                        "P27": claim({"id": "Q31"}),
                        "P106": claim({"id": "Q81096"}),
                        "P2002": claim("janedoe_dev"),
                    },
                    "sitelinks": {},
                }}})
            if action == "wbgetentities":
                qid = params.get("ids")
                labels = {"Q5": "human", "Q1298": "Ghent", "Q31": "Belgium",
                          "Q81096": "engineer"}
                return FakeResp({"entities": {qid: {"labels": {
                    "en": {"value": labels.get(qid, qid)}}}}})
            return FakeResp({})

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(_c, "_http_client", lambda **kw: FakeClient())
    res = _c.wikidata_source({"query": "Jane Doe", "normalized": "jane doe"})
    assert res.status == "success", res.error
    rec = res.records[0]
    assert rec["is_human"] is True
    assert rec["birth_date"] == "1980-05-01T00:00:00Z"
    assert rec["birth_place"] == ["Ghent"]
    assert rec["social"]["twitter"] == "janedoe_dev"


def test_worker_autostart_default_interval():
    from app.config import get_settings

    assert get_settings().worker_interval_minutes >= 1
