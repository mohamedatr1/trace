"""Upgraded engines (2026-12-16): username enumeration, subdomain enum,
host probing, InternetDB, phone, crypto, EXIF, favicon MMH3, content
extractors. All network seams are stubbed; phone/EXIF/MM3 run offline."""
import base64
import hashlib
import struct

from app import collectors as _c


# ------------------------------- classification -------------------------------

def test_classify_new_target_types():
    cases = {
        "@torvalds": ("username", "torvalds"),
        "username:JaneDoe": ("username", "janedoe"),
        "+14155552671": ("phone", "+14155552671"),
        "+1 415 555 2671": ("phone", "+14155552671"),
        "00442071838750": ("phone", "+442071838750"),
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4": ("crypto", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        "0x" + "ab" * 20: ("crypto", "0x" + "ab" * 20),
        # Pre-existing shapes must not regress:
        "example.com": ("domain", "example.com"),
        "Media Smart": ("query", "media smart"),
        "2024-01-01": ("query", "2024-01-01"),
        "CVE-2024-3094": ("vulnerability", "CVE-2024-3094"),
    }
    for raw, (ttype, normalized) in cases.items():
        got_type, ctx = _c.classify_target(raw)
        assert got_type == ttype, (raw, got_type)
        assert ctx["normalized"] == normalized, (raw, ctx)


def test_btc_checksum_validation():
    # BIP173 bech32 test vector + the genesis address (valid checksums)
    assert _c._btc_address_kind("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    assert _c._btc_address_kind("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    # Tampered checksum must fail
    assert _c._btc_address_kind("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5") is None
    assert _c._btc_address_kind("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb") is None


def test_registry_and_plans_include_new_engines():
    for sid in ("username_check", "subdomain_enum", "host_probe",
                "internetdb", "phone_info", "crypto_lookup", "media_metadata"):
        assert sid in _c.SOURCE_FUNCS
        assert any(r["source_id"] == sid for r in _c.SOURCE_REGISTRY)
    assert "subdomain_enum" in _c.plan_sources("domain")
    assert "host_probe" in _c.plan_sources("domain")
    assert "internetdb" in _c.plan_sources("ip")
    assert "username_check" in _c.plan_sources("query")
    assert _c.plan_sources("phone") == ["phone_info"]
    assert _c.plan_sources("crypto") == ["crypto_lookup"]


# ------------------------------- MMH3 / favicon -------------------------------

def test_mmh3_known_vectors():
    assert _c._mmh3_x86_32(b"") == 0
    assert _c._mmh3_x86_32(b"foo") == -156908512
    assert _c._mmh3_x86_32(b"hello") == 613153351


def test_favicon_hashes_use_base64_for_shodan():
    hashes = _c._favicon_hashes(b"hello")
    assert hashes["mmh3_shodan"] == _c._mmh3_x86_32(base64.b64encode(b"hello"))
    assert hashes["md5"] == hashlib.md5(b"hello").hexdigest()
    assert hashes["sha256_16"] == hashlib.sha256(b"hello").hexdigest()[:16]


# ------------------------------- username engine -------------------------------

def _stub_profiles(monkeypatch):
    def fake(url):
        if "github.com/torvalds" in url:
            return 200, "<html>profile page</html>"
        if "reddit.com" in url:
            return 403, "blocked"
        if "news.ycombinator.com" in url:
            return 200, "<html>No such user.</html>"
        if "mastodon.social" in url:
            return 404, ""
        return 404, ""
    monkeypatch.setattr(_c, "_fetch_profile", fake)


def test_username_source_grades_and_blocks(monkeypatch):
    _stub_profiles(monkeypatch)
    res = _c.username_check_source(
        {"_target_type": "username", "username": "torvalds", "normalized": "torvalds"})
    assert res.status == "success"
    assert [r["site"] for r in res.records] == ["GitHub"]
    assert res.records[0]["confidence"] == 0.95
    assert res.meta["unknown_blocked"] >= 1  # Reddit 403 counted unknown, not found
    assert res.meta["not_found"] >= 2


def test_username_candidates_person_vs_org():
    cands = _c._username_candidates({"_target_type": "query", "query": "Jane Doe"})
    assert "janedoe" in cands and "jane.doe" in cands
    assert _c._username_candidates({"_target_type": "query", "query": "Acme Industrial Group"}) == []
    assert _c._username_candidates({"_target_type": "query", "query": "Media Smart"}) == []
    assert _c._username_candidates({"_target_type": "query", "query": "singleword"}) == []


def test_username_collect_persists_person_and_profile(client, user_a, workspace_a, monkeypatch):
    _stub_profiles(monkeypatch)
    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "@torvalds"})
    assert r.status_code == 200, r.text
    persons = client.get(
        f"/api/v1/entities?workspace_id={workspace_a['id']}&type=person",
        headers=user_a["headers"]).json()
    assert any(p["normalized_value"] == "torvalds" for p in persons)
    urls = client.get(
        f"/api/v1/entities?workspace_id={workspace_a['id']}&type=url",
        headers=user_a["headers"]).json()
    assert any("github.com/torvalds" in p["normalized_value"] for p in urls)


# ------------------------------- subdomain enum -------------------------------

def test_subdomain_enum_wordlist_and_axfr(monkeypatch):
    # Active sources are denied unless TRACE_ACTIVE_SCOPE authorizes the target.
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "example.com")
    table = {
        "www.example.com": [{"rdtype": "A", "value": "93.184.216.34"}],
        "api.example.com": [{"rdtype": "CNAME", "value": "lb.example.net"}],
    }

    def fake_dns(name, rdtypes=("A", "AAAA", "CNAME", "MX", "NS", "TXT")):
        return table.get(name, [])  # wildcard probe + misses -> []
    monkeypatch.setattr(_c, "dns_records", fake_dns)
    monkeypatch.setattr(_c, "_try_axfr", lambda d: ["db.example.com", d])
    res = _c.subdomain_enum_source({"_target_type": "domain", "domain": "example.com"})
    assert res.status == "success"
    names = {r["name"] for r in res.records}
    assert names == {"www.example.com", "api.example.com", "db.example.com"}
    assert res.meta["wildcard_detected"] is False


def test_subdomain_collect_persists(client, user_a, workspace_a, monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "example.com,93.184.216.0/24")

    def fake_dns(name, rdtypes=("A", "AAAA", "CNAME", "MX", "NS", "TXT")):
        if name == "example.com":
            return [{"rdtype": "A", "value": "93.184.216.34"}]
        if name in ("www.example.com", "api.example.com"):
            return [{"rdtype": "A", "value": "93.184.216.34"}]
        return []
    monkeypatch.setattr(_c, "dns_records", fake_dns)
    monkeypatch.setattr(_c, "_try_axfr", lambda d: [])
    for sid in ("rdap", "crtsh", "tls", "mail_security", "tech_fingerprint",
                "wayback", "crawler", "host_probe", "internetdb"):
        monkeypatch.setattr(
            _c, f"{sid}_source",
            (lambda s: lambda ctx: _c.SourceResult(s, "unavailable", error="stub"))(sid))
    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "example.com"})
    assert r.status_code == 200, r.text
    doms = client.get(
        f"/api/v1/entities?workspace_id={workspace_a['id']}&type=domain&limit=100",
        headers=user_a["headers"]).json()
    values = {d["normalized_value"] for d in doms}
    assert "www.example.com" in values and "api.example.com" in values


# ------------------------------- host probe / internetdb -------------------------------

def test_host_probe_stubbed(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "example.com")
    monkeypatch.setattr(_c, "dns_records", lambda name, rdtypes=("A", "AAAA"):
                        [{"rdtype": "A", "value": "93.184.216.34"}])

    def fake_probe(ip, port, host="", proxy=None):
        if port == 22:
            return "SSH-2.0-OpenSSH_9.6"
        if port == 80:
            return "HTTP/1.1 200 OK | Server: nginx"
        return None
    monkeypatch.setattr(_c, "_tcp_probe", fake_probe)
    res = _c.host_probe_source({"_target_type": "domain", "domain": "example.com"})
    assert res.status == "success"
    by_port = {r["port"]: r for r in res.records}
    assert by_port[22]["service"] == "ssh" and "OpenSSH" in by_port[22]["banner"]
    assert by_port[80]["service"] == "http"
    assert res.meta["probed"] == 16 and res.meta["active_probe"] is True


def test_host_probe_fails_closed_when_tunnel_dead(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "93.184.216.0/24")

    def boom(*a, **k):
        raise OSError("proxy unreachable")
    monkeypatch.setattr(_c, "_tunneled_connect", boom)
    monkeypatch.setattr(_c, "_proxy_url", lambda: "socks5h://127.0.0.1:9050")
    res = _c.host_probe_source({"_target_type": "ip", "ip": "93.184.216.34"})
    assert res.status == "unavailable"
    assert "fail-closed" in (res.error or "")


def _fake_http_factory(payload_by_url, status=200):
    class FakeResp:
        def __init__(self, code, payload):
            self.status_code, self._p = code, payload

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

        def json(self):
            return self._p

    class FakeClient:
        def get(self, url, **kw):
            for frag, code, payload in payload_by_url:
                if frag in url:
                    return FakeResp(code, payload)
            return FakeResp(404, {})

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    return lambda **kw: FakeClient()


def test_internetdb_parses_snapshot(monkeypatch):
    monkeypatch.setattr(_c, "_http_client", _fake_http_factory([
        ("internetdb.shodan.io/93.184.216.34", 200, {
            "ports": [22, 443], "hostnames": ["example.com"],
            "cpes": ["cpe:/a:nginx:nginx"], "vulns": ["CVE-2021-44228"],
            "tags": ["web"]}),
    ]))
    res = _c.internetdb_source({"_target_type": "ip", "ip": "93.184.216.34"})
    assert res.status == "success"
    rec = res.records[0]
    assert rec["ports"] == [22, 443] and rec["vulns"] == ["CVE-2021-44228"]
    assert "weekly" in res.meta["snapshot"]


def test_internetdb_404_is_unavailable(monkeypatch):
    monkeypatch.setattr(_c, "_http_client", _fake_http_factory([]))
    res = _c.internetdb_source({"_target_type": "ip", "ip": "93.184.216.34"})
    assert res.status == "unavailable"


# ------------------------------- phone engine -------------------------------

def test_phone_info_offline():
    res = _c.phone_info_source({"_target_type": "phone", "phone": "+14155552671",
                                "normalized": "+14155552671"})
    assert res.status == "success", res.error
    rec = res.records[0]
    assert rec["e164"] == "+14155552671"
    assert rec["country_iso"] == "US"
    assert rec["is_possible"] is True

    res_gb = _c.phone_info_source({"_target_type": "phone", "phone": "00442071838750",
                                   "normalized": "+442071838750"})
    assert res_gb.status == "success" and res_gb.records[0]["country_iso"] == "GB"


def test_phone_collect_persists(client, user_a, workspace_a):
    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "+14155552671"})
    assert r.status_code == 200, r.text
    from app.db import SessionLocal
    from app.models import Entity

    db = SessionLocal()
    try:
        ent = db.query(Entity).filter(
            Entity.workspace_id == workspace_a["id"],
            Entity.type == "phone").first()
        assert ent is not None
        assert ent.normalized_value == "+14155552671"
        assert (ent.meta or {}).get("country_iso") == "US"
    finally:
        db.close()


# ------------------------------- crypto engine -------------------------------

def test_crypto_btc_stubbed(monkeypatch):
    monkeypatch.setattr(_c, "_btc_lookup", lambda addr: (
        {"balance_sat": 150000, "funded_sat": 200000, "spent_sat": 50000,
         "tx_count": 3}, "mempool.space"))
    addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    res = _c.crypto_lookup_source({"_target_type": "crypto", "network": "bitcoin",
                                   "address": addr, "normalized": addr})
    assert res.status == "success", res.error
    assert res.records[0]["balance_btc"] == 0.0015
    assert "bech32" in res.records[0]["address_type"]


def test_crypto_invalid_btc_and_eth_stubbed(monkeypatch):
    bad = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"
    res = _c.crypto_lookup_source({"_target_type": "crypto", "network": "bitcoin",
                                   "address": bad, "normalized": bad})
    assert res.status == "unavailable"

    def fake_rpc(method, addr):
        return 2 * 10**18 if method == "eth_getBalance" else 7
    monkeypatch.setattr(_c, "_eth_rpc", fake_rpc)
    addr = "0x" + "ab" * 20
    res = _c.crypto_lookup_source({"_target_type": "crypto", "network": "ethereum",
                                   "address": addr, "normalized": addr})
    assert res.status == "success"
    assert res.records[0]["balance_eth"] == 2.0 and res.records[0]["tx_count"] == 7


# ------------------------------- EXIF parser -------------------------------

def _sample_jpeg() -> bytes:
    """Hand-built minimal JPEG+EXIF (little-endian TIFF): Make=NIKON,
    Model=Z6 inline, DateTimeOriginal, GPS 51.5N / 0.116667W."""

    def entry(tag, typ, count, val4):
        return struct.pack("<HHI", tag, typ, count) + val4

    def ifd(entries):
        return struct.pack("<H", len(entries)) + b"".join(entries) + struct.pack("<I", 0)

    def off(v):
        return struct.pack("<I", v)

    # Layout: header 8 | IFD0 (4 entries -> 54) @8 | ExifIFD (2 -> 30) @62
    #         GPSIFD (4 -> 54) @92 | data @146
    make_off, dt_off, lat_off, lon_off = 146, 152, 172, 196
    ifd0 = ifd([
        entry(0x010F, 2, 6, off(make_off)),            # Make ASCII "NIKON\0"
        entry(0x0110, 2, 4, b"Z6\x00\x00"),             # Model inline
        entry(0x8769, 4, 1, off(62)),                   # ExifIFD ptr
        entry(0x8825, 4, 1, off(92)),                   # GPSIFD ptr
    ])
    exif = ifd([
        entry(0x9003, 2, 20, off(dt_off)),              # DateTimeOriginal
        entry(0xA002, 4, 1, off(4032)),                 # PixelXDimension
    ])
    gps = ifd([
        entry(1, 2, 2, b"N\x00\x00\x00"),               # GPSLatitudeRef
        entry(2, 5, 3, off(lat_off)),                   # GPSLatitude
        entry(3, 2, 2, b"W\x00\x00\x00"),               # GPSLongitudeRef
        entry(4, 5, 3, off(lon_off)),                   # GPSLongitude
    ])
    blob = (b"NIKON\x00" + b"2024:Excellent\x00".replace(b"Excellent", b"01:02 03:04:05")
            + struct.pack("<IIIIII", 51, 1, 30, 1, 0, 1)
            + struct.pack("<IIIIII", 0, 1, 7, 1, 0, 1))
    assert len(b"NIKON\x00") == 6 and 146 + 6 == dt_off
    assert dt_off + 20 == lat_off and lat_off + 24 == lon_off
    tiff = b"II\x2a\x00" + off(8) + ifd0 + exif + gps + blob
    app1 = b"Exif\x00\x00" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xd9"


def test_exif_jpeg_parser():
    parsed = _c._parse_jpeg_exif(_sample_jpeg())
    assert parsed["camera_make"] == "NIKON"
    assert parsed["camera_model"] == "Z6"
    assert parsed["datetime_original"] == "2024:01:02 03:04:05"
    assert parsed["gps_latitude"] == 51.5
    assert parsed["gps_longitude"] == -0.116667


def test_media_metadata_source_stubbed(monkeypatch):
    jpeg = _sample_jpeg()
    monkeypatch.setattr(_c.ssrf, "fetch_validated", lambda url, proxy=None: {
        "content": jpeg, "final_url": url, "headers": {}, "status_code": 200})
    res = _c.media_metadata_source({"_target_type": "url", "url": "https://example.com/p.jpg"})
    assert res.status == "success", res.error
    assert res.records[0]["gps_latitude"] == 51.5
    assert res.records[0]["sha256"] == hashlib.sha256(jpeg).hexdigest()


# ------------------------------- content extractors -------------------------------

def test_extractors_from_web_fetch(client, user_a, workspace_a, monkeypatch):
    def fake_wf(ctx):
        return _c.SourceResult("web_fetch", "success",
                               records=[{"url": "https://example.com/page", "title": "P"}],
                               raw_text=("Contact jane.doe@example.org or +1 415 555 2671. "
                                         "Analytics G-ABCDEFGHIJ. Wallet 0x" + "cd" * 20 + "."))
    monkeypatch.setattr(_c, "web_fetch_source", fake_wf)
    for sid in ("dns", "tech_fingerprint", "media_metadata"):
        monkeypatch.setattr(
            _c, f"{sid}_source",
            (lambda s: lambda ctx: _c.SourceResult(s, "unavailable", error="stub"))(sid))
    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "https://example.com/page"})
    assert r.status_code == 200, r.text
    from app.db import SessionLocal
    from app.models import Entity

    db = SessionLocal()
    try:
        ents = {(e.type, e.normalized_value) for e in db.query(Entity).filter(
            Entity.workspace_id == workspace_a["id"]).all()}
    finally:
        db.close()
    assert ("email", "jane.doe@example.org") in ents
    assert ("phone", "+14155552671") in ents
    assert ("crypto", "0x" + "cd" * 20) in ents
    assert ("identifier", "G-ABCDEFGHIJ") in ents
