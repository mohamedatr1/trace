"""Control-plane tests: dashboard settings, worker, Tor control, Alembic
migration status/run, MFA TOTP flow, OIDC SSO (mocked IdP transport),
persisted reports, AI eval harness, benchmarks, preflight/configs."""
import pyotp

from app import adminops, collectors


# ------------------------------- settings / admin -------------------------------

def test_first_user_is_platform_owner_second_is_analyst(user_a, user_b):
    assert user_a["user"]["role"] == "owner"
    assert user_b["user"]["role"] == "analyst"


def test_settings_masking_and_runtime_override(client, user_a):
    r = client.get("/api/v1/admin/settings", headers=user_a["headers"])
    assert r.status_code == 200, r.text
    view = r.json()
    assert "LLM_API_KEY" in view and view["LLM_API_KEY"] == ""
    assert "LLM_API_KEY_CONFIGURED" in view

    r = client.put("/api/v1/admin/settings", headers=user_a["headers"],
                   json={"values": {"TRACE_PROXY_URL": "http://127.0.0.1:9"}})
    assert r.status_code == 200, r.text
    assert r.json()["settings"]["TRACE_PROXY_URL"] == "http://127.0.0.1:9"
    assert r.json()["settings"]["TRACE_PROXY_URL_OVERRIDDEN"] is True
    assert collectors._proxy_url() == "http://127.0.0.1:9"
    try:
        r = client.get("/api/v1/egress?refresh=true", headers=user_a["headers"])
        assert r.json()["clearnet"]["mode"] == "proxy"
    finally:
        client.put("/api/v1/admin/settings", headers=user_a["headers"],
                   json={"values": {"TRACE_PROXY_URL": ""}})
    assert collectors._proxy_url() is None


def test_settings_requires_platform_admin(client, user_a, user_b):
    r = client.get("/api/v1/admin/settings", headers=user_b["headers"])
    assert r.status_code == 403, r.text


# ------------------------------- worker -------------------------------

def test_worker_lifecycle(client, user_a):
    try:
        # Scheduler autostarts with the app (default interval 60m); normalize
        # to stopped first so the lifecycle assertions are deterministic.
        client.post("/api/v1/admin/worker/stop", headers=user_a["headers"])
        r = client.get("/api/v1/admin/worker/status", headers=user_a["headers"])
        assert r.status_code == 200 and r.json()["running"] is False
        r = client.post("/api/v1/admin/worker/start", headers=user_a["headers"],
                        json={"interval_minutes": 60})
        assert r.status_code == 200 and r.json()["running"] is True
        r = client.post("/api/v1/admin/worker/run-now", headers=user_a["headers"])
        assert r.status_code == 200, r.text
        assert r.json()["workspaces"] >= 0
    finally:
        client.post("/api/v1/admin/worker/stop", headers=user_a["headers"])
    r = client.get("/api/v1/admin/worker/status", headers=user_a["headers"])
    assert r.json()["running"] is False


# ------------------------------- Tor control (real bundle) -------------------------------

def test_tor_start_stop_real(client, user_a):
    import pytest

    status = adminops.tor_status()
    if not status["bundle_present"]:
        pytest.skip("Tor bundle not present on this host (scripts/download_tor.py provides it); "
                    "live Tor start/stop was verified on a host with the bundle")
    try:
        r = client.post("/api/v1/admin/tor/start", headers=user_a["headers"])
        assert r.status_code == 200, r.text[:300]
        assert r.json()["started"] or r.json().get("already_running")
    finally:
        out = adminops.stop_tor()
    assert out["running"] is False


# ------------------------------- migrations -------------------------------

def test_migrate_status_and_run(client, user_a):
    r = client.get("/api/v1/admin/migrate/status", headers=user_a["headers"])
    assert r.status_code == 200, r.text
    assert r.json()["head"] == "0002_enterprise"
    assert "users" in r.json()["tables"]
    r = client.post("/api/v1/admin/migrate/run", headers=user_a["headers"])
    assert r.status_code == 200, r.text
    assert r.json()["upgraded"] is True
    assert r.json()["current"] == "0002_enterprise"


# ------------------------------- MFA -------------------------------

def test_mfa_full_flow(client, user_a):
    h = user_a["headers"]
    r = client.post("/api/v1/auth/mfa/enroll", headers=h)
    assert r.status_code == 200, r.text
    enroll = r.json()
    assert enroll["secret"] and enroll["qr_svg"].startswith("data:image/svg")
    totp = pyotp.TOTP(enroll["secret"])

    r = client.post("/api/v1/auth/mfa/verify", headers=h, json={"code": "000000"})
    assert r.status_code == 401

    r = client.post("/api/v1/auth/mfa/verify", headers=h, json={"code": totp.now()})
    assert r.status_code == 200 and r.json()["mfa_enabled"] is True

    # Password login now demands the MFA step
    r = client.post("/api/v1/auth/login",
                    json={"email": "alice@example.com", "password": "secret1234"})
    assert r.status_code == 200, r.text
    assert r.json().get("mfa_required") is True
    mfa_token = r.json()["mfa_token"]

    r = client.post("/api/v1/auth/mfa/login", json={"mfa_token": mfa_token, "code": "000000"})
    assert r.status_code == 401

    r = client.post("/api/v1/auth/mfa/login",
                    json={"mfa_token": mfa_token, "code": totp.now()})
    assert r.status_code == 200 and r.json()["access_token"]

    # Disable with password + fresh code; password login works directly again
    r = client.post("/api/v1/auth/mfa/disable", headers=h,
                    json={"password": "secret1234", "code": totp.now()})
    assert r.status_code == 200 and r.json()["mfa_enabled"] is False
    r = client.post("/api/v1/auth/login",
                    json={"email": "alice@example.com", "password": "secret1234"})
    assert r.status_code == 200 and r.json().get("access_token")


# ------------------------------- OIDC SSO (mocked IdP) -------------------------------

def test_oidc_login_callback_flow(client, monkeypatch):
    from app import control

    monkeypatch.setenv("OIDC_ISSUER", "https://issuer.example")
    monkeypatch.setenv("OIDC_CLIENT_ID", "trace-client")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "test-secret")

    def fake_fetch_json(url, **kw):
        if "well-known" in url:
            return {"authorization_endpoint": "https://issuer.example/authorize",
                    "token_endpoint": "https://issuer.example/token",
                    "userinfo_endpoint": "https://issuer.example/userinfo"}
        if url == "https://issuer.example/token":
            assert kw.get("method") == "POST"
            return {"access_token": "at-123"}
        if url == "https://issuer.example/userinfo":
            return {"email": "sso.user@example.com", "name": "SSO User"}
        raise AssertionError(f"unexpected url {url}")

    monkeypatch.setattr(control, "_fetch_json", fake_fetch_json)

    r = client.get("/api/v1/auth/oidc/login", follow_redirects=False)
    assert r.status_code == 307, r.text
    loc = r.headers["location"]
    assert loc.startswith("https://issuer.example/authorize?")
    from urllib.parse import parse_qs, urlparse

    state = parse_qs(urlparse(loc).query)["state"][0]
    assert state

    r = client.get(f"/api/v1/auth/oidc/callback?code=abc&state={state}",
                   follow_redirects=False)
    assert r.status_code == 307, r.text
    # Session is established via HttpOnly cookie on the redirect response.
    set_cookie = r.headers.get("set-cookie") or ""
    assert "trace_token=" in set_cookie and "httponly" in set_cookie.lower()
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200 and me.json()["email"] == "sso.user@example.com"


# ------------------------------- persisted reports -------------------------------

def test_persisted_report_crud_and_export(client, user_a, workspace_a):
    h, ws = user_a["headers"], workspace_a["id"]
    r = client.post("/api/v1/reports", headers=h, json={
        "workspace_id": ws, "title": "Q4 surface review", "body": "Findings so far."})
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["version"] == 1

    lst = client.get(f"/api/v1/reports?workspace_id={ws}", headers=h).json()
    assert any(x["id"] == rep["id"] for x in lst)

    r = client.patch(f"/api/v1/reports/{rep['id']}", headers=h,
                     json={"body": "Findings updated.", "status": "final"})
    assert r.status_code == 200 and r.json()["version"] == 2

    vers = client.get(f"/api/v1/reports/{rep['id']}/versions", headers=h).json()
    assert [v["version"] for v in vers] == [1, 2]

    r = client.get(f"/api/v1/reports/{rep['id']}/export?format=json", headers=h)
    assert r.status_code == 200 and "Findings updated." in r.text
    r = client.get(f"/api/v1/reports/{rep['id']}/export?format=pdf", headers=h)
    assert r.status_code == 200 and r.content[:4] == b"%PDF"


# ------------------------------- eval harness -------------------------------

def test_eval_run_all_cases_pass(client, user_a, workspace_a):
    r = client.post("/api/v1/admin/eval/run", headers=user_a["headers"],
                    json={"workspace_id": workspace_a["id"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["total"] == 5
    assert body["summary"]["pass_rate"] == 1.0, body["cases"]
    names = {c["name"] for c in body["cases"]}
    assert names == {"grounded_citations", "insufficient_evidence_flag",
                     "fabricated_citation_rejected", "prompt_injection_contained",
                     "live_llm_citation_validity"}
    runs = client.get("/api/v1/admin/eval/runs", headers=user_a["headers"]).json()
    assert len(runs) >= 1


# ------------------------------- benchmarks -------------------------------

def test_benchmark_run_measures(client, user_a, workspace_a):
    r = client.post("/api/v1/admin/benchmark/run", headers=user_a["headers"],
                    json={"workspace_id": workspace_a["id"]})
    assert r.status_code == 200, r.text[:300]
    metrics = r.json()["metrics"]
    for key in ("health", "search", "graph_query", "entities_list",
                "search_concurrent_8", "report_json", "report_pdf"):
        assert key in metrics, metrics.keys()
    assert metrics["search"]["count"] >= 10
    assert metrics["search_concurrent_8"]["errors"] == 0
    assert isinstance(r.json()["summary"]["counts"]["entities"], int)
    runs = client.get("/api/v1/admin/benchmark/runs", headers=user_a["headers"]).json()
    assert len(runs) >= 1


# ------------------------------- preflight / deployment -------------------------------

def test_preflight_and_deployment_configs(client, user_a):
    r = client.get("/api/v1/admin/preflight?backend_port=8791&web_port=3791",
                   headers=user_a["headers"])
    assert r.status_code == 200, r.text
    checks = r.json()["checks"]
    assert len(checks) >= 10
    assert all("name" in c and "ok" in c and "detail" in c for c in checks)
    r = client.get("/api/v1/admin/deployment/configs?backend_port=8791&web_port=3791",
                   headers=user_a["headers"])
    assert r.status_code == 200
    cfgs = r.json()
    assert "uvicorn" in cfgs["systemd_unit"] and "8791" in cfgs["systemd_unit"]
    assert "reverse_proxy" in cfgs["caddyfile"]
    assert "nssm install trace-api" in cfgs["windows_service_ps1"]
