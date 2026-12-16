"""Phase B+C (2026-12-16): SOCKS-tunnelled host probe, Maigret-grade
username depth (soft-404 self-check + recursion), passive-DNS aggregator,
BYO-key HIBP/VirusTotal adapters, collect source filter, entity merge,
crypto/username watches, upload EXIF + optional ExifTool."""
import json
import socket
import threading

from app import collectors as _c


# ------------------------------- SOCKS tunnel -------------------------------

def _fake_socks_server(banner: bytes):
    """One-shot fake SOCKS5 server: handshake, accept connect, send banner."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        with conn:
            greeting = conn.recv(10)
            assert greeting[0] == 5
            conn.sendall(bytes([5, 0]))
            req = conn.recv(64)
            assert req[0] == 5 and req[1] == 1
            conn.sendall(bytes([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]))
            conn.sendall(banner)
            conn.settimeout(2)
            try:
                conn.recv(4096)
            except Exception:
                pass
        srv.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return port, t


def test_socks5_tunnel_and_probe():
    port, t = _fake_socks_server(b"SSH-2.0-OpenSSH_fake\r\n")
    sock = _c._tunneled_connect(f"socks5://127.0.0.1:{port}", "93.184.216.34", 22, timeout=5)
    try:
        data = sock.recv(128)
        assert b"SSH-2.0" in data
    finally:
        sock.close()
    t.join(timeout=5)


def test_host_probe_tunnels_via_proxy(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "93.184.216.0/24")
    seen = {}

    class _DummySock:
        def close(self):
            pass

    monkeypatch.setattr(_c, "_tunneled_connect", lambda *a, **k: _DummySock())
    monkeypatch.setattr(_c, "_proxy_url", lambda: "socks5h://127.0.0.1:9050")

    def fake_probe(ip, port, host="", proxy=None):
        seen.setdefault("proxies", set()).add(proxy)
        return "SSH-2.0-OpenSSH_fake" if port == 22 else None
    monkeypatch.setattr(_c, "_tcp_probe", fake_probe)
    res = _c.host_probe_source({"_target_type": "ip", "ip": "93.184.216.34"})
    assert res.status == "success"
    assert res.meta["proxied"] is True
    assert seen["proxies"] == {"socks5h://127.0.0.1:9050"}
    assert res.records[0]["banner"].startswith("SSH-2.0")


def test_host_probe_fails_closed_when_tunnel_dead(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "93.184.216.0/24")

    def boom(*a, **k):
        raise OSError("proxy unreachable")
    monkeypatch.setattr(_c, "_tunneled_connect", boom)
    monkeypatch.setattr(_c, "_proxy_url", lambda: "socks5h://127.0.0.1:9050")
    res = _c.host_probe_source({"_target_type": "ip", "ip": "93.184.216.34"})
    assert res.status == "unavailable"
    assert "fail-closed" in (res.error or "")


# ------------------------------- username depth -------------------------------

def test_username_soft404_downgrade_and_recursion(monkeypatch):
    def fake(url):
        if "github.com/torvalds" in url:
            return 200, ('<html><title>Linus</title>'
                         '<a href="https://github.com/janedoe_dev">me</a></html>')
        if "github.com/zzqxnonexist" in url:
            return 200, "<html>soft 404 homepage</html>"  # GitHub soft-404s here
        if "mastodon.social/@torvalds" in url:
            return 200, '<html><title>Linus on Mastodon</title></html>'
        return 404, ""
    monkeypatch.setattr(_c, "_fetch_profile", fake)
    res = _c.username_check_source(
        {"_target_type": "username", "username": "torvalds", "normalized": "torvalds"})
    assert res.status == "success", res.error
    sites = [r["site"] for r in res.records]
    assert "GitHub" not in sites  # downgraded: soft-404 site
    assert "Mastodon" in sites
    assert "GitHub" in res.meta["soft404_sites_downgraded"]
    assert res.meta["linked_handles"] == ["janedoe_dev"]
    assert res.meta["recursion_handles"] == ["janedoe_dev"]
    mastodon = next(r for r in res.records if r["site"] == "Mastodon")
    assert mastodon.get("title") == "Linus on Mastodon"
    assert res.meta["sites_total"] >= 80


# ------------------------------- passive DNS -------------------------------

def test_passive_dns_aggregation(monkeypatch):
    monkeypatch.setattr(_c, "crtsh_names",
                        lambda d: ["www.example.com", "api.example.com"])
    monkeypatch.setattr(_c, "_pdns_certspotter",
                        lambda d: {"api.example.com", "db.example.com"})
    monkeypatch.setattr(_c, "_pdns_wayback",
                        lambda d: {"www.example.com", "old.example.com", "other.org"})
    monkeypatch.setattr(_c, "_pdns_commoncrawl", lambda d: (_ for _ in ()).throw(RuntimeError("cc down")))
    res = _c.passive_dns_source({"_target_type": "domain", "domain": "example.com"})
    assert res.status == "success"
    by_name = {r["name"]: r for r in res.records}
    assert by_name["www.example.com"]["corroboration"] == 2
    assert by_name["api.example.com"]["corroboration"] == 2
    assert by_name["db.example.com"]["corroboration"] == 1
    assert "other.org" not in by_name  # out-of-scope names dropped
    assert res.meta["feeds"]["commoncrawl"]["status"] == "failed"
    assert res.meta["corroborated_ge2"] == 2


# ------------------------------- BYO-key adapters -------------------------------

class _FakeResp:
    def __init__(self, code, payload):
        self.status_code, self._p = code, payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._p


def _fake_client(resp):
    class FakeClient:
        def get(self, url, **kw):
            return resp

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    return lambda **kw: FakeClient()


def test_hibp_unavailable_without_key(monkeypatch):
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setattr(_c, "get_settings",
                        _settings_with({"hibp_api_key": ""}))
    res = _c.hibp_breach_source({"_target_type": "email", "email": "a@b.com"})
    assert res.status == "unavailable" and "not configured" in (res.error or "")


def _settings_with(values):
    from app.config import Settings
    s = Settings()
    for k, v in values.items():
        setattr(s, k, v)
    return lambda: s


def test_hibp_with_key(monkeypatch):
    monkeypatch.setattr(_c, "get_settings", _settings_with({"hibp_api_key": "test-key"}))
    payload = [{"Name": "ExampleLeak", "Domain": "example.com",
                "BreachDate": "2020-01-01", "PwnCount": 123,
                "DataClasses": ["Emails"], "IsVerified": True,
                "Description": "<p>Leaked <b>data</b></p>"}]
    monkeypatch.setattr(_c, "_http_client", _fake_client(_FakeResp(200, payload)))
    res = _c.hibp_breach_source({"_target_type": "email", "email": "a@b.com"})
    assert res.status == "success" and len(res.records) == 1
    assert res.records[0]["name"] == "ExampleLeak"
    assert "<" not in res.records[0]["description"]

    monkeypatch.setattr(_c, "_http_client", _fake_client(_FakeResp(404, {})))
    res = _c.hibp_breach_source({"_target_type": "email", "email": "a@b.com"})
    assert res.status == "success" and res.records == []


def test_virustotal_unavailable_and_with_key(monkeypatch):
    monkeypatch.setattr(_c, "get_settings", _settings_with({"vt_api_key": ""}))
    res = _c.virustotal_source({"_target_type": "ip", "ip": "93.184.216.34"})
    assert res.status == "unavailable"

    monkeypatch.setattr(_c, "get_settings", _settings_with({"vt_api_key": "test-key"}))
    payload = {"data": {"id": "93.184.216.34", "type": "ip_address",
                        "attributes": {"reputation": 2, "tags": ["cdn"],
                                       "last_analysis_stats": {"malicious": 0},
                                       "as_owner": "EDGECAST", "country": "US"}}}
    monkeypatch.setattr(_c, "_http_client", _fake_client(_FakeResp(200, payload)))
    res = _c.virustotal_source({"_target_type": "ip", "ip": "93.184.216.34"})
    assert res.status == "success"
    assert res.records[0]["asn"] == "EDGECAST" and res.records[0]["reputation"] == 2


# ------------------------------- collect sources filter -------------------------------

def test_collect_sources_filter_and_unknown(client, user_a, workspace_a, monkeypatch):
    def fake_dns(ctx):
        return _c.SourceResult("dns", "success",
                               records=[{"rdtype": "A", "value": "93.184.216.34"}])
    monkeypatch.setattr(_c, "dns_source", fake_dns)
    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "example.com",
        "sources": ["dns"]})
    assert r.status_code == 200, r.text
    assert [s["source_id"] for s in r.json()["sources"]] == ["dns"]

    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "example.com",
        "sources": ["nope_source"]})
    assert r.status_code == 400


# ------------------------------- entity merge -------------------------------

def test_entity_merge(client, user_a, workspace_a):
    from app.db import SessionLocal
    from app.models import Entity, Relationship

    ws = workspace_a["id"]
    db = SessionLocal()
    try:
        dom = Entity(workspace_id=ws, type="domain", normalized_value="example.com",
                     display_value="example.com", confidence=0.9, meta={})
        src_p = Entity(workspace_id=ws, type="person", normalized_value="janedoe",
                       display_value="janedoe", confidence=0.6,
                       meta={"handle": "janedoe", "source": "github"})
        tgt_p = Entity(workspace_id=ws, type="person", normalized_value="jane doe",
                       display_value="Jane Doe", confidence=0.9,
                       meta={"display": "Jane Doe"})
        ip_e = Entity(workspace_id=ws, type="ip", normalized_value="93.184.216.34",
                      display_value="93.184.216.34", confidence=0.9, meta={})
        db.add_all([dom, src_p, tgt_p, ip_e])
        db.flush()
        db.add_all([
            Relationship(workspace_id=ws, source_entity_id=src_p.id,
                         target_entity_id=dom.id, type="references",
                         confidence=0.7, evidence_ids=["ev-src"]),
            Relationship(workspace_id=ws, source_entity_id=tgt_p.id,
                         target_entity_id=dom.id, type="references",
                         confidence=0.8, evidence_ids=["ev-tgt"]),
            Relationship(workspace_id=ws, source_entity_id=src_p.id,
                         target_entity_id=ip_e.id, type="references",
                         confidence=0.6, evidence_ids=[]),
        ])
        db.commit()
        ids = (src_p.id, tgt_p.id, dom.id, ip_e.id)
    finally:
        db.close()
    src_id, tgt_id, dom_id, ip_id = ids

    r = client.post("/api/v1/entities/merge", headers=user_a["headers"], json={
        "workspace_id": ws, "source_id": src_id, "target_id": tgt_id})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["relationships_moved"] == 1 and body["relationships_deduped"] == 1

    db = SessionLocal()
    try:
        assert db.query(Entity).filter(Entity.id == src_id).first() is None
        tgt = db.query(Entity).filter(Entity.id == tgt_id).first()
        assert tgt.confidence == 0.9
        assert tgt.meta.get("handle") == "janedoe"  # src-only key merged in
        rels = {(x.source_entity_id, x.target_entity_id) for x in db.query(Relationship).all()}
        assert (tgt_id, dom_id) in rels and (tgt_id, ip_id) in rels
        dom_rel = db.query(Relationship).filter(
            Relationship.source_entity_id == tgt_id,
            Relationship.target_entity_id == dom_id).first()
        assert set(dom_rel.evidence_ids) == {"ev-src", "ev-tgt"}
    finally:
        db.close()

    # Cross-type merge is rejected.
    r = client.post("/api/v1/entities/merge", headers=user_a["headers"], json={
        "workspace_id": ws, "source_id": tgt_id, "target_id": dom_id})
    assert r.status_code == 400


# ------------------------------- watches: crypto + username -------------------------------

def test_crypto_watch_alerts_on_new_activity(client, user_a, workspace_a, monkeypatch):
    seq = iter([{"tx_count": 10, "balance_sat": 100}, {"tx_count": 11, "balance_sat": 100}])
    monkeypatch.setattr(_c, "_btc_lookup", lambda addr: (next(seq), "mempool.space"))
    ws = workspace_a["id"]
    r = client.post("/api/v1/monitoring/watches", headers=user_a["headers"], json={
        "workspace_id": ws, "target": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"})
    assert r.status_code in (200, 201), r.text
    r1 = client.post("/api/v1/monitoring/run", headers=user_a["headers"],
                     json={"workspace_id": ws})
    assert r1.status_code == 200, r1.text
    assert r1.json()["alerts_count"] == 0
    r2 = client.post("/api/v1/monitoring/run", headers=user_a["headers"],
                     json={"workspace_id": ws})
    assert r2.status_code == 200, r2.text
    alerts = r2.json()["alerts_created"]
    assert any(a["change_type"] == "crypto_activity" for a in alerts)


def test_username_watch_alerts_on_new_profile(client, user_a, workspace_a, monkeypatch):
    seq = iter([{"found_sites": ["GitHub"]},
                {"found_sites": ["GitHub", "GitLab"]}])
    monkeypatch.setattr(_c, "_username_snapshot", lambda normalized: next(seq))
    ws = workspace_a["id"]
    r = client.post("/api/v1/monitoring/watches", headers=user_a["headers"], json={
        "workspace_id": ws, "target": "@torvalds"})
    assert r.status_code in (200, 201), r.text
    client.post("/api/v1/monitoring/run", headers=user_a["headers"],
                json={"workspace_id": ws})
    r2 = client.post("/api/v1/monitoring/run", headers=user_a["headers"],
                     json={"workspace_id": ws})
    alerts = r2.json()["alerts_created"]
    assert any(a["change_type"] == "username_new_profile" and a["new_value"] == "GitLab"
               for a in alerts)


# ------------------------------- upload EXIF + ExifTool -------------------------------

def test_upload_extracts_exif_and_gps(client, user_a, workspace_a):
    import test_engines_upgrade as _e

    jpeg = _e._sample_jpeg()
    r = client.post("/api/v1/evidence/upload", headers=user_a["headers"],
                    data={"workspace_id": workspace_a["id"]},
                    files={"file": ("photo.jpg", jpeg, "image/jpeg")})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["media"] and body["media"]["gps_latitude"] == 51.5
    assert body["media"]["camera_make"] == "NIKON"

    from app.db import SessionLocal
    from app.models import Entity

    db = SessionLocal()
    try:
        locs = db.query(Entity).filter(Entity.type == "location").all()
        assert any(abs(locs[i].meta.get("latitude", 0) - 51.5) < 1e-9
                   for i in range(len(locs)))
    finally:
        db.close()


def test_exiftool_helper_maps_fields(monkeypatch):
    import shutil
    import subprocess

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/exiftool")

    class FakeProc:
        stdout = json.dumps([{"Make": "Canon", "Model": "EOS R5",
                              "GPSLatitude": 51.5, "GPSLongitude": -0.12,
                              "Duration": 12.5, "Junk": "x"}]).encode()
        returncode = 0
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: FakeProc())
    out = _c._exiftool_metadata(b"notreallyanimage", "clip.mp4")
    assert out["camera_make"] == "Canon" and out["camera_model"] == "EOS R5"
    assert out["gps_latitude"] == 51.5 and out["duration"] == 12.5
    assert "Junk" not in out and "junk" not in out
    assert out.get("exiftool") is True
