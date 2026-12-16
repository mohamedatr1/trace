"""Collection dedup (stubbed source unit path), search ranking, normalization."""
import app.collectors as collectors


def stub_domain_sources(monkeypatch, extra_ip="93.184.216.34"):
    def fake_dns(ctx):
        return collectors.SourceResult(
            "dns", "success",
            records=[
                {"rdtype": "A", "value": extra_ip},
                {"rdtype": "MX", "value": "mail.example.com"},
            ])

    def fake_rdap(ctx):
        return collectors.SourceResult(
            "rdap", "success",
            records=[{"handle": "H1", "ldhName": ctx.get("domain")},
                     {"organizations": [{"name": "Example Registrar LLC",
                                         "roles": ["registrar"]}],
                      "networks": []}])

    def fake_crtsh(ctx):
        return collectors.SourceResult(
            "crtsh", "success",
            records=[{"name_value": "www.example.com"},
                     {"name_value": "api.example.com"}])

    def fake_tls(ctx):
        return collectors.SourceResult(
            "tls", "success",
            records=[{"fingerprint_sha256": "ab" * 32,
                      "san": ["example.com", "www.example.com"],
                      "subject": "CN=example.com", "issuer": "CN=Test CA",
                      "notAfter": "Jan 1 2030"}])

    monkeypatch.setattr(collectors, "dns_source", fake_dns)
    monkeypatch.setattr(collectors, "rdap_source", fake_rdap)
    monkeypatch.setattr(collectors, "crtsh_source", fake_crtsh)
    monkeypatch.setattr(collectors, "tls_source", fake_tls)

    def fake_crawler(ctx):
        return collectors.SourceResult("crawler", "success", records=[{
            "url": "https://example.com/", "final_url": "https://example.com/",
            "title": "Example Domain", "text_excerpt": "stub page",
            "links": [], "depth": 0, "seed_host": "example.com",
            "status_code": 200, "bytes": 10}])

    monkeypatch.setattr(collectors, "crawler_source", fake_crawler)

    def _unavailable(sid):
        return lambda ctx: collectors.SourceResult(sid, "unavailable", error="stubbed")

    monkeypatch.setattr(collectors, "mail_security_source", _unavailable("mail_security"))
    monkeypatch.setattr(collectors, "tech_fingerprint_source", _unavailable("tech_fingerprint"))
    monkeypatch.setattr(collectors, "wayback_source", _unavailable("wayback"))
    monkeypatch.setattr(collectors, "asn_info_source", _unavailable("asn_info"))
    monkeypatch.setattr(collectors, "subdomain_enum_source", _unavailable("subdomain_enum"))
    monkeypatch.setattr(collectors, "host_probe_source", _unavailable("host_probe"))
    monkeypatch.setattr(collectors, "internetdb_source", _unavailable("internetdb"))
    monkeypatch.setattr(collectors, "passive_dns_source", _unavailable("passive_dns"))
    monkeypatch.setattr(collectors, "virustotal_source", _unavailable("virustotal"))


def test_classify_and_normalize():
    t, ctx = collectors.classify_target("EXAMPLE.COM.")
    assert t == "domain" and ctx["normalized"] == "example.com"
    t, ctx = collectors.classify_target("https://Example.COM:443/a?b=1#frag")
    assert t == "url" and ctx["normalized"] == "https://example.com/a?b=1"
    t, ctx = collectors.classify_target("93.184.216.34")
    assert t == "ip"
    t, ctx = collectors.classify_target("cve-2021-44228")
    assert t == "vulnerability" and ctx["cve_id"] == "CVE-2021-44228"
    t, ctx = collectors.classify_target("Someone@Example.com")
    assert t == "email" and ctx["domain"] == "example.com"


def test_collect_creates_entities_graph_and_dedup(client, user_a, workspace_a, monkeypatch):
    stub_domain_sources(monkeypatch)
    h, ws = user_a["headers"], workspace_a["id"]

    r1 = client.post("/api/v1/collect", headers=h,
                     json={"workspace_id": ws, "target": "Example.COM."})
    assert r1.status_code == 200, r1.text
    body = r1.json()
    assert body["run_id"]
    assert {s["source_id"] for s in body["sources"]} == {
        "dns", "rdap", "crtsh", "passive_dns", "tls", "mail_security", "tech_fingerprint",
        "wayback", "subdomain_enum", "host_probe", "internetdb", "virustotal", "crawler"}
    _by_id = {s["source_id"]: s["status"] for s in body["sources"]}
    assert all(_by_id[k] == "success" for k in ("dns", "rdap", "crtsh", "tls", "crawler"))
    assert len(body["evidence_ids"]) == 5  # dns, rdap, crtsh, tls, crawler
    norms = {e["normalized_value"] for e in body["entities"]}
    assert "example.com" in norms
    assert "93.184.216.34" in norms
    assert "www.example.com" in norms and "api.example.com" in norms
    # no ownership edges from a shared IP/cert
    assert all(r_["type"] != "owns" for r_ in body["relationships"])
    rel_types = {r_["type"] for r_ in body["relationships"]}
    assert "resolves_to" in rel_types and "subdomain_of" in rel_types

    domain_ids_after_first = {
        e["id"] for e in body["entities"] if e["normalized_value"] == "example.com"}

    r2 = client.post("/api/v1/collect", headers=h,
                     json={"workspace_id": ws, "target": "example.com"})
    assert r2.status_code == 200
    domain_ids_after_second = {
        e["id"] for e in r2.json()["entities"] if e["normalized_value"] == "example.com"}
    assert domain_ids_after_first == domain_ids_after_second  # entity reused

    ents = client.get(f"/api/v1/entities?workspace_id={ws}&type=domain", headers=h).json()
    example_domains = [e for e in ents if e["normalized_value"] == "example.com"]
    assert len(example_domains) == 1  # deduped in DB

    ent_id = example_domains[0]["id"]
    detail = client.get(f"/api/v1/entities/{ent_id}", headers=h).json()
    assert detail["relationships"] and detail["evidence"]

    g = client.get(f"/api/v1/graph?workspace_id={ws}", headers=h).json()
    assert g["count"] >= 4 and len(g["edges"]) >= 3 and g["truncated"] is False
    assert all(e["evidence_ids"] for e in g["edges"])

    evs = client.get(f"/api/v1/evidence?workspace_id={ws}", headers=h).json()
    assert len(evs) == 10  # two runs x 5 sources
    assert all(len(ev["content_hash"]) == 64 for ev in evs)

    srcs = client.get("/api/v1/sources", headers=h).json()
    assert {s["source_id"] for s in srcs} == \
        {"dns", "rdap", "crtsh", "tls", "web_fetch", "cisa_kev",
         "ip_geo", "darkweb_tor", "web_search", "wikidata", "sec_edgar",
         "github_org", "domain_discovery", "crawler", "wikipedia", "commoncrawl",
         "mail_security", "tech_fingerprint", "asn_info", "wayback",
         "username_check", "subdomain_enum", "host_probe", "internetdb",
         "phone_info", "crypto_lookup", "media_metadata", "passive_dns",
         "hibp_breach", "virustotal"}
    dns_src = next(s for s in srcs if s["source_id"] == "dns")
    assert dns_src["status"] == "operational" and dns_src["last_success_at"]
    assert dns_src["evidence_count"] == 2


def test_failed_source_does_not_abort_others(client, user_a, workspace_a, monkeypatch):
    stub_domain_sources(monkeypatch)

    def boom(ctx):
        raise RuntimeError("crt.sh exploded")

    monkeypatch.setattr(collectors, "crtsh_source", boom)
    r = client.post("/api/v1/collect", headers=user_a["headers"],
                    json={"workspace_id": workspace_a["id"], "target": "example.com"})
    assert r.status_code == 200
    by_id = {s["source_id"]: s for s in r.json()["sources"]}
    assert by_id["crtsh"]["status"] == "failed"
    assert by_id["dns"]["status"] == "success"
    assert by_id["tls"]["status"] == "success"
    assert len(r.json()["evidence_ids"]) == 4  # dns, rdap, tls, crawler (crt.sh failed)


def test_search_exact_ranking_and_coverage_note(client, user_a, workspace_a, monkeypatch):
    stub_domain_sources(monkeypatch)
    h, ws = user_a["headers"], workspace_a["id"]
    client.post("/api/v1/collect", headers=h,
                json={"workspace_id": ws, "target": "example.com"})

    r = client.get(f"/api/v1/search?q=example.com&workspace_id={ws}", headers=h)
    assert r.status_code == 200
    data = r.json()
    assert "not whole-internet" in data["coverage_note"]
    assert data["results"], data
    top = data["results"][0]
    assert top["score"] >= 100  # exact match ranks first
    assert top["kind"] == "entity" and top["entity_type"] == "domain"

    r = client.get(f"/api/v1/search?q=93.184.216.34&workspace_id={ws}", headers=h).json()
    assert r["results"] and r["results"][0]["entity_type"] == "ip"

    r = client.get(f"/api/v1/search?q=zzzznothere&workspace_id={ws}", headers=h).json()
    assert r["results"] == []

    r = client.get(f"/api/v1/search?q=&workspace_id={ws}", headers=h).json()
    assert r["results"] == []
