import httpx

B = "http://127.0.0.1:8011"
c = httpx.Client(base_url=B, timeout=120)
r = c.post("/api/v1/auth/register", json={
    "email": "geo-probe@example.com", "password": "geo-probe-pass-1",
    "display_name": "Geo Probe"})
print("register", r.status_code)
tok = r.json()["access_token"]
h = {"Authorization": f"Bearer {tok}"}
ws = c.get("/api/v1/workspaces", headers=h).json()[0]["id"]
inv = c.post("/api/v1/investigations", headers=h,
             json={"workspace_id": ws, "title": "geo probe", "scope": "smoke"})
iid = inv.json()["id"]
r = c.post("/api/v1/collect", headers=h,
           json={"workspace_id": ws, "investigation_id": iid, "target": "example.com"})
print("collect", r.status_code)
for s in r.json()["sources"]:
    print(" source", s["source_id"], s["status"], "records", s["records"], s.get("error"))
g = c.get(f"/api/v1/graph?workspace_id={ws}", headers=h).json()
print("graph nodes", g["count"], "edges", len(g["edges"]))
for n in g["nodes"]:
    geo = (n.get("meta") or {}).get("geo")
    print(" node", n["type"], n["label"][:40], "geo=", geo)
eg = c.get("/api/v1/egress?refresh=true", headers=h)
print("egress", eg.status_code, eg.json())
