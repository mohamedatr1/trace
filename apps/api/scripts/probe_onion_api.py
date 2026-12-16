import httpx

B = "http://127.0.0.1:8011"
c = httpx.Client(base_url=B, timeout=180)
r = c.post("/api/v1/auth/register", json={
    "email": "onion-probe@example.com", "password": "onion-probe-pass-1",
    "display_name": "Onion Probe"})
print("register", r.status_code)
tok = r.json()["access_token"]
h = {"Authorization": f"Bearer {tok}"}
ws = c.get("/api/v1/workspaces", headers=h).json()[0]["id"]
r = c.post("/api/v1/collect", headers=h, json={
    "workspace_id": ws,
    "target": "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/"})
print("collect onion", r.status_code)
body = r.json()
print("target_type", body.get("target_type"))
for s in body["sources"]:
    print(" source", s["source_id"], s["status"], "records", s["records"], "err", s.get("error"))
print("evidence_ids", len(body["evidence_ids"]), "entities", len(body["entities"]))
for e in body["entities"][:6]:
    print(" entity", e["type"], str(e["normalized_value"])[:70])
if body["evidence_ids"]:
    ev = c.get(f"/api/v1/evidence/{body['evidence_ids'][0]}", headers=h).json()
    print("evidence meta transport/onion:", (ev.get("meta") or {}).get("transport"),
          (ev.get("meta") or {}).get("onion"), "title:", ev.get("title"))
    print("excerpt[:160]:", (ev.get("raw_excerpt") or "")[:160].replace(chr(10), " "))
