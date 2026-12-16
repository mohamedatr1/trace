"""Live universal-search smoke: collect a company name (free text) via the
API on :8011 and report per-source results honestly (real network)."""
import sys

import httpx

B = "http://127.0.0.1:8011"
target = sys.argv[1] if len(sys.argv) > 1 else "Media Smart"
c = httpx.Client(base_url=B, timeout=300)
r = c.post("/api/v1/auth/register", json={
    "email": f"uni-{__import__('time').time_ns()}@example.com",
    "password": "uni-probe-pass-1", "display_name": "Universal Probe"})
print("register", r.status_code)
tok = r.json()["access_token"]
h = {"Authorization": f"Bearer {tok}"}
ws = c.get("/api/v1/workspaces", headers=h).json()[0]["id"]
r = c.post("/api/v1/collect", headers=h, json={"workspace_id": ws, "target": target})
print("collect", target, r.status_code)
body = r.json()
for s in body["sources"]:
    print(f" source {s['source_id']}: {s['status']} records={s['records']} err={s.get('error')}")
print("evidence:", len(body["evidence_ids"]), "entities:", len(body["entities"]),
      "relationships:", len(body["relationships"]))
for e in body["entities"][:24]:
    print(" entity", e["type"], str(e["normalized_value"])[:60], "conf", e["confidence"])
g = c.get(f"/api/v1/graph?workspace_id={ws}", headers=h).json()
print("graph:", g["count"], "nodes", len(g["edges"]), "edges")
runs = c.get(f"/api/v1/admin/agents/runs?workspace_id={ws}", headers=h)
print("agent runs:", runs.status_code,
      [(x["agent_name"], x["status"]) for x in runs.json()] if runs.status_code == 200 else runs.text[:200])
src = c.get("/api/v1/sources", headers=h).json()
print("sources:", [(s["source_id"], s["status"]) for s in src])
