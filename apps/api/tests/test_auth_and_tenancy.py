"""Auth lifecycle + cross-tenant isolation."""
from conftest import auth, register


def test_register_login_me_logout(client):
    data = register(client, "carol@example.com", name="Carol")
    token = data["access_token"]
    assert data["user"]["email"] == "carol@example.com"
    assert data["user"]["display_name"] == "Carol"
    assert data["user"]["role"]
    assert data["user"]["id"]

    r = client.get("/api/v1/auth/me", headers=auth(token))
    assert r.status_code == 200 and r.json()["email"] == "carol@example.com"

    r = client.post("/api/v1/auth/login",
                    json={"email": "carol@example.com", "password": "secret1234"})
    assert r.status_code == 200 and r.json()["access_token"]

    r = client.post("/api/v1/auth/login",
                    json={"email": "carol@example.com", "password": "wrong"})
    assert r.status_code == 401

    r = client.post("/api/v1/auth/register",
                    json={"email": "carol@example.com", "password": "secret1234"})
    assert r.status_code == 409

    r = client.post("/api/v1/auth/logout", headers=auth(token))
    assert r.status_code == 200
    r = client.get("/api/v1/auth/me", headers=auth(token))
    assert r.status_code == 401


def test_register_autocreates_default_workspace(client, user_a):
    r = client.get("/api/v1/workspaces", headers=user_a["headers"])
    assert r.status_code == 200
    ws = r.json()
    assert len(ws) == 1
    assert ws[0]["name"] == "Default Workspace"
    assert ws[0]["role"] == "owner"


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    r = client.get("/api/v1/health")
    assert r.status_code == 200


def test_investigation_crud(client, user_a, workspace_a):
    h, ws = user_a["headers"], workspace_a["id"]
    r = client.post("/api/v1/investigations", headers=h,
                    json={"workspace_id": ws, "title": "Case 1",
                          "scope": "test", "targets": ["example.com"]})
    assert r.status_code == 201, r.text
    inv = r.json()
    assert inv["status"] == "draft" and inv["title"] == "Case 1"

    r = client.get(f"/api/v1/investigations/{inv['id']}", headers=h)
    assert r.status_code == 200

    r = client.patch(f"/api/v1/investigations/{inv['id']}", headers=h,
                     json={"status": "running", "title": "Case 1b"})
    assert r.status_code == 200
    assert r.json()["status"] == "running" and r.json()["title"] == "Case 1b"

    r = client.patch(f"/api/v1/investigations/{inv['id']}", headers=h,
                     json={"status": "bogus"})
    assert r.status_code == 400

    r = client.get(f"/api/v1/investigations?workspace_id={ws}", headers=h)
    assert r.status_code == 200 and len(r.json()) == 1


def test_tenant_isolation(client, user_a, user_b, workspace_a, monkeypatch):
    """User B must not read A's investigation/entities/evidence/graph."""
    import app.collectors as collectors

    # Stub collectors (unit path) so we can create A's data offline.
    def fake_dns(ctx):
        return collectors.SourceResult(
            "dns", "success",
            records=[{"rdtype": "A", "value": "93.184.216.34"}])

    def fake_empty(sid):
        return lambda ctx: collectors.SourceResult(sid, "unavailable", error="stub")

    monkeypatch.setattr(collectors, "dns_source", fake_dns)
    monkeypatch.setattr(collectors, "rdap_source", fake_empty("rdap"))
    monkeypatch.setattr(collectors, "crtsh_source", fake_empty("crtsh"))
    monkeypatch.setattr(collectors, "tls_source", fake_empty("tls"))

    ha, hb = user_a["headers"], user_b["headers"]
    ws = workspace_a["id"]
    inv = client.post("/api/v1/investigations", headers=ha,
                      json={"workspace_id": ws, "title": "Secret case"}).json()
    col = client.post("/api/v1/collect", headers=ha,
                      json={"workspace_id": ws, "investigation_id": inv["id"],
                            "target": "example.com"})
    assert col.status_code == 200, col.text
    entity_id = next(e["id"] for e in col.json()["entities"]
                     if e["normalized_value"] == "example.com")
    evidence_id = col.json()["evidence_ids"][0]

    # B: every cross-tenant read is 404 (or 403), never data.
    checks = [
        client.get(f"/api/v1/investigations/{inv['id']}", headers=hb),
        client.get(f"/api/v1/entities/{entity_id}", headers=hb),
        client.get(f"/api/v1/evidence/{evidence_id}", headers=hb),
        client.get(f"/api/v1/graph?workspace_id={ws}", headers=hb),
        client.get(f"/api/v1/investigations?workspace_id={ws}", headers=hb),
        client.get(f"/api/v1/entities?workspace_id={ws}", headers=hb),
        client.get(f"/api/v1/evidence?workspace_id={ws}", headers=hb),
        client.get(f"/api/v1/reports/{inv['id']}/export?format=json", headers=hb),
        client.get(f"/api/v1/audit?workspace_id={ws}", headers=hb),
        client.get(f"/api/v1/search?q=example.com&workspace_id={ws}", headers=hb),
    ]
    for r in checks:
        assert r.status_code in (403, 404), (r.status_code, r.text)
        assert "Secret case" not in r.text
        assert entity_id not in r.text
        assert evidence_id not in r.text

    # A still sees own data.
    assert client.get(f"/api/v1/investigations/{inv['id']}", headers=ha).status_code == 200
    assert client.get(f"/api/v1/entities/{entity_id}", headers=ha).status_code == 200
    assert client.get(f"/api/v1/evidence/{evidence_id}", headers=ha).status_code == 200
    g = client.get(f"/api/v1/graph?workspace_id={ws}", headers=ha)
    assert g.status_code == 200 and g.json()["count"] >= 2


def test_viewer_cannot_write(client, user_a, workspace_a):
    from app.db import SessionLocal
    from app.models import User, WorkspaceMember

    db = SessionLocal()
    b_user = db.query(User).filter(User.email == "alice@example.com").first()
    # Add a second login as viewer in A's workspace via direct DB row is complex;
    # instead verify role gate: create viewer member for a fresh user.
    db.close()
    from conftest import register as _reg
    data = _reg(client, "viewer@example.com", name="Vic")
    db = SessionLocal()
    vic = db.query(User).filter(User.email == "viewer@example.com").first()
    db.add(WorkspaceMember(workspace_id=workspace_a["id"], user_id=vic.id, role="viewer"))
    db.commit()
    db.close()
    vh = {"Authorization": f"Bearer {data['access_token']}"}
    # viewer may read + copilot, must not create investigation/collect
    r = client.get(f"/api/v1/workspaces", headers=vh)
    assert r.status_code == 200
    r = client.post("/api/v1/investigations", headers=vh,
                    json={"workspace_id": workspace_a["id"], "title": "nope"})
    assert r.status_code == 403
    r = client.post("/api/v1/collect", headers=vh,
                    json={"workspace_id": workspace_a["id"], "target": "example.com"})
    assert r.status_code == 403
    r = client.post("/api/v1/copilot/ask", headers=vh,
                    json={"workspace_id": workspace_a["id"],
                          "question": "what do we know?"})
    assert r.status_code == 200  # copilot allowed for viewers
