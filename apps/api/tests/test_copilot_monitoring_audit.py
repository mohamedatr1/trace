"""Copilot no-key extractive mode, monitoring dedup, audit hash chain, reports."""
import app.collectors as collectors
from app.db import SessionLocal
from app.models import AuditEvent, verify_audit_chain
from test_collect_search import stub_domain_sources


def _collect_example(client, user_a, workspace_a, monkeypatch):
    stub_domain_sources(monkeypatch)
    r = client.post("/api/v1/collect", headers=user_a["headers"],
                    json={"workspace_id": workspace_a["id"], "target": "example.com"})
    assert r.status_code == 200
    return r.json()


def test_copilot_no_key_extractive_cites_real_evidence(client, user_a, workspace_a, monkeypatch):
    body = _collect_example(client, user_a, workspace_a, monkeypatch)
    real_ids = set(body["evidence_ids"])
    h, ws = user_a["headers"], workspace_a["id"]

    r = client.post("/api/v1/copilot/ask", headers=h,
                    json={"workspace_id": ws,
                          "question": "What IP address does example.com resolve to?"})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["mode"] == "evidence-extractive"
    assert data["provider"] is None
    assert data["citations"], data
    assert set(data["citations"]) <= real_ids
    assert data["insufficient_evidence"] is False

    r = client.post("/api/v1/copilot/ask", headers=h,
                    json={"workspace_id": ws,
                          "question": "Tell me about the lunar base on Mars zeta9"})
    data = r.json()
    assert data["mode"] == "evidence-extractive"
    assert data["insufficient_evidence"] is True
    assert data["citations"] == []


def test_monitoring_dedup(client, user_a, workspace_a, monkeypatch):
    h, ws = user_a["headers"], workspace_a["id"]
    r = client.post("/api/v1/monitoring/watch", headers=h,
                    json={"workspace_id": ws, "target": "example.com"})
    assert r.status_code == 201, r.text

    state = {"dns": ["A:93.184.216.34"], "ct": ["example.com"]}
    monkeypatch.setattr(collectors, "dns_snapshot",
                        lambda tt, n: list(state["dns"]))
    monkeypatch.setattr(collectors, "crt_lite_snapshot",
                        lambda d: list(state["ct"]))

    # baseline observation: no alerts on first sight
    r1 = client.post("/api/v1/monitoring/run", headers=h, json={"workspace_id": ws})
    assert r1.status_code == 200
    assert r1.json()["alerts_count"] == 0

    # new DNS record appears -> one alert
    state["dns"] = ["A:93.184.216.34", "A:93.184.216.35"]
    r2 = client.post("/api/v1/monitoring/run", headers=h, json={"workspace_id": ws})
    assert r2.json()["alerts_count"] == 1
    assert r2.json()["alerts_created"][0]["change_type"] == "dns_record_added"

    # nothing changed -> no new alert
    r3 = client.post("/api/v1/monitoring/run", headers=h, json={"workspace_id": ws})
    assert r3.json()["alerts_count"] == 0

    # record disappears and reappears -> dedupe hash blocks the repeat alert
    state["dns"] = ["A:93.184.216.34"]
    r4 = client.post("/api/v1/monitoring/run", headers=h, json={"workspace_id": ws})
    assert r4.json()["alerts_count"] == 1  # removal is a new change_type/value
    state["dns"] = ["A:93.184.216.34", "A:93.184.216.35"]
    r5 = client.post("/api/v1/monitoring/run", headers=h, json={"workspace_id": ws})
    assert r5.json()["alerts_count"] == 0  # exact repeat change deduplicated

    alerts = client.get(f"/api/v1/monitoring/alerts?workspace_id={ws}", headers=h).json()
    assert len(alerts) == 2
    hashes = [a["dedupe_hash"] for a in alerts]
    assert len(hashes) == len(set(hashes))


def test_audit_hash_chain_verifies_and_detects_tamper(client, user_a, workspace_a, monkeypatch):
    _collect_example(client, user_a, workspace_a, monkeypatch)
    h, ws = user_a["headers"], workspace_a["id"]
    client.post("/api/v1/copilot/ask", headers=h,
                json={"workspace_id": ws, "question": "example.com IP?"})

    r = client.get(f"/api/v1/audit?workspace_id={ws}", headers=h)
    assert r.status_code == 200
    data = r.json()
    assert data["chain_valid"] is True
    actions = {e["action"] for e in data["events"]}
    assert "collect" in actions and "copilot.ask" in actions
    assert all(e["hash"] and e["prev_hash"] for e in data["events"])

    db = SessionLocal()
    ok, _n = verify_audit_chain(db, ws)
    assert ok is True
    ev = db.query(AuditEvent).filter(AuditEvent.workspace_id == ws).first()
    original = ev.detail
    ev.detail = '{"tampered": true}'
    db.commit()
    ok2, _n2 = verify_audit_chain(db, ws)
    assert ok2 is False
    ev.detail = original
    db.commit()
    db.close()


def test_report_exports(client, user_a, workspace_a, monkeypatch):
    _collect_example(client, user_a, workspace_a, monkeypatch)
    h, ws = user_a["headers"], workspace_a["id"]
    inv = client.post("/api/v1/investigations", headers=h,
                      json={"workspace_id": ws, "title": "Export case"}).json()

    r = client.get(f"/api/v1/reports/{inv['id']}/export?format=json", headers=h)
    assert r.status_code == 200
    bundle = r.json()
    assert bundle["investigation"]["id"] == inv["id"]
    assert bundle["entities"] and bundle["evidence"]
    assert all(len(e["content_hash"]) == 64 for e in bundle["evidence"])
    assert bundle["timeline"]
    assert "Limitations" not in bundle  # key is limitations (lowercase)
    assert bundle["limitations"]

    r = client.get(f"/api/v1/reports/{inv['id']}/export?format=csv", headers=h)
    assert r.status_code == 200 and "evidence" in r.text

    r = client.get(f"/api/v1/reports/{inv['id']}/export?format=html", headers=h)
    assert r.status_code == 200 and "<table>" in r.text and "TRACE" in r.text

    r = client.get(f"/api/v1/reports/{inv['id']}/export?format=xml", headers=h)
    assert r.status_code == 400
