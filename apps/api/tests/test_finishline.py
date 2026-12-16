"""Finish-line features: password policy, session expiry, login throttle,
PDF export, egress probe shape, Tor-only darkweb collector, IP geo parsing,
proxy client factory. All offline/deterministic (fakes only for transport
failure injection, never presented as live success)."""
from datetime import datetime, timedelta

from app import collectors
from app.db import SessionLocal
from app.models import Session as SessionModel


# ----------------------------- auth hardening -----------------------------

def test_password_policy_rejects_short(client):
    r = client.post("/api/v1/auth/register",
                    json={"email": "short@example.com", "password": "abc123",
                          "display_name": "Short"})
    assert r.status_code == 422, r.text


def test_session_expiry(client, user_a):
    db = SessionLocal()
    try:
        row = db.query(SessionModel).filter(
            SessionModel.user_id == user_a["user"]["id"]).first()
        assert row is not None
        row.created_at = datetime.utcnow() - timedelta(hours=200)
        db.commit()
    finally:
        db.close()
    r = client.get("/api/v1/auth/me", headers=user_a["headers"])
    assert r.status_code == 401, r.text


def test_login_throttle_429(client, user_a):
    for _ in range(10):
        r = client.post("/api/v1/auth/login",
                        json={"email": "alice@example.com",
                              "password": "wrong-password"})
        assert r.status_code == 401, r.text
    r = client.post("/api/v1/auth/login",
                    json={"email": "alice@example.com",
                          "password": "wrong-password"})
    assert r.status_code == 429, r.text


# ----------------------------- PDF export -----------------------------

def test_pdf_export(client, user_a, workspace_a):
    inv = client.post("/api/v1/investigations", headers=user_a["headers"],
                      json={"workspace_id": workspace_a["id"],
                            "title": "PDF probe", "scope": "test"})
    assert inv.status_code == 201, inv.text
    r = client.get(f"/api/v1/reports/{inv.json()['id']}/export?format=pdf",
                   headers=user_a["headers"])
    assert r.status_code == 200, r.text[:200]
    assert "application/pdf" in r.headers["content-type"]
    assert r.content[:4] == b"%PDF"


# ----------------------------- egress probe -----------------------------

def test_egress_shape(client, user_a, monkeypatch):
    def fake_probe(url, proxy=None):
        if "torproject" in url:
            return {"IsTor": True, "IP": "198.51.100.7"}, None
        return {"ip": "203.0.113.9"}, None

    monkeypatch.setattr(collectors, "_probe_json", fake_probe)
    collectors._EGRESS_CACHE.update({"at": 0.0, "data": None})
    r = client.get("/api/v1/egress", headers=user_a["headers"])
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["clearnet"]["mode"] == "direct"
    assert data["clearnet"]["exit_ip"] == "203.0.113.9"
    assert data["proxy_configured"] is False
    assert data["tor"]["reachable"] is True
    assert data["tor"]["is_tor"] is True
    assert data["tor"]["exit_ip"] == "198.51.100.7"


def test_egress_requires_auth(client):
    assert client.get("/api/v1/egress").status_code == 401


# ----------------------------- dark web (Tor-only) -----------------------------

def test_onion_classify():
    ttype, ctx = collectors.classify_target(
        "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/")
    assert ttype == "onion"
    assert ctx["host"].endswith(".onion")
    assert collectors.plan_sources("onion") == ["darkweb_tor"]


def test_darkweb_tor_unreachable_no_direct_fallback(monkeypatch):
    # Nothing listens on port 1: Tor connection must fail and be reported as
    # tor_unreachable — the collector must never fall back to a direct fetch.
    monkeypatch.setenv("TRACE_TOR_SOCKS_URL", "socks5h://127.0.0.1:1")
    res = collectors.darkweb_tor_source(
        {"url": "http://exampleonionaddress.onion/", "host": "exampleonionaddress.onion"})
    assert res.status == "failed"
    assert res.error.startswith("tor_unreachable")


def test_darkweb_rejects_non_onion():
    res = collectors.darkweb_tor_source({"url": "https://example.com/"})
    assert res.status == "failed"
    assert "onion" in res.error


def test_darkweb_rejects_binary_content_type(monkeypatch):
    monkeypatch.setenv("TRACE_TOR_SOCKS_URL", "socks5h://127.0.0.1:9050")

    class _Resp:
        status_code = 200
        headers = {"content-type": "application/octet-stream"}

        def iter_bytes(self):
            yield b"MZ\x90\x00binary"

    class _StreamCtx:
        def __enter__(self):
            return _Resp()

        def __exit__(self, *a):
            return False

    class _FakeClient:
        def __init__(self, *a, **k):
            pass

        def stream(self, method, url):
            return _StreamCtx()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(collectors.httpx, "Client", _FakeClient)
    res = collectors.darkweb_tor_source(
        {"url": "http://exampleonionaddress.onion/file.exe"})
    assert res.status == "failed"
    assert "unsupported_content_type" in res.error


# ----------------------------- IP geo -----------------------------

def test_geo_parse_ipwho_shape():
    geo = collectors._parse_geo({
        "success": True, "latitude": 37.751, "longitude": -97.822,
        "country": "United States", "city": "Ashburn", "isp": "Example ISP",
        "connection": {"asn": "AS12345"},
    })
    assert geo is not None
    assert geo["lat"] == 37.751 and geo["lon"] == -97.822
    assert geo["country"] == "United States"


def test_geo_parse_rejects_garbage():
    assert collectors._parse_geo({"success": False}) is None
    assert collectors._parse_geo({"latitude": 999, "longitude": 0}) is None
    assert collectors._parse_geo(None) is None


def test_geo_for_private_ip_makes_no_network_call():
    # Blocked ranges return None immediately (no external lookup of LAN IPs).
    assert collectors._geo_for_ip("127.0.0.1") is None
    assert collectors._geo_for_ip("192.168.1.1") is None
    assert collectors._geo_for_ip("10.0.0.5") is None


# ----------------------------- derived domain geo -----------------------------

def test_domain_geo_derived_from_resolved_ip(client, user_a, workspace_a, monkeypatch):
    def fake_dns(ctx):
        return collectors.SourceResult(
            "dns", "success",
            records=[{"rdtype": "A", "value": "93.184.216.34"}])

    def unavailable(source_id):
        def _f(ctx):
            return collectors.SourceResult(source_id, "unavailable", error="stub")
        return _f

    monkeypatch.setattr(collectors, "dns_source", fake_dns)
    monkeypatch.setattr(collectors, "rdap_source", unavailable("rdap"))
    monkeypatch.setattr(collectors, "crtsh_source", unavailable("crtsh"))
    monkeypatch.setattr(collectors, "tls_source", unavailable("tls"))
    monkeypatch.setattr(
        collectors, "_geo_for_ip",
        lambda ip: {"lat": 37.751, "lon": -97.822, "country": "United States",
                    "city": "Ashburn", "isp": "Stub ISP", "as": 12345})
    r = client.post("/api/v1/collect", headers=user_a["headers"],
                    json={"workspace_id": workspace_a["id"], "target": "example.com"})
    assert r.status_code == 200, r.text
    ents = client.get(
        f"/api/v1/entities?workspace_id={workspace_a['id']}&type=domain",
        headers=user_a["headers"]).json()
    dom = next(e for e in ents if e["normalized_value"] == "example.com")
    geo = (dom.get("meta") or {}).get("geo") or {}
    assert geo.get("lat") == 37.751 and geo.get("lon") == -97.822
    assert (dom.get("meta") or {}).get("geo_source") == "derived_from_resolved_ip"


# ----------------------------- proxy factory -----------------------------

def test_proxy_client_factory(monkeypatch):
    monkeypatch.setenv("TRACE_PROXY_URL", "http://127.0.0.1:18080")
    assert collectors._proxy_url() == "http://127.0.0.1:18080"
    with collectors._http_client(timeout=5) as client:
        assert client is not None
    monkeypatch.delenv("TRACE_PROXY_URL")
    assert collectors._proxy_url() is None
