"""Universal free-text research: query classification, candidate domains,
DuckDuckGo/Wikidata/SEC/GitHub parsers (transport-faked), end-to-end query
collection with stubbed sources, evidence upload/delete/retention, and
security headers. Live-network verification is done separately in smokes.
"""
from datetime import datetime, timedelta

from app import collectors
from app.db import SessionLocal
from app.models import Evidence


# ------------------------------- classification -------------------------------

def test_classify_company_and_phrases():
    assert collectors.classify_target("Media Smart")[0] == "query"
    assert collectors.classify_target("Acme Corporation")[0] == "query"
    assert collectors.classify_target("creditsuisse")[0] == "query"
    assert collectors.classify_target("example.com")[0] == "domain"
    assert collectors.classify_target("8.8.8.8")[0] == "ip"
    assert collectors.plan_sources("query") == [
        "web_search", "wikidata", "wikipedia", "sec_edgar", "github_org",
        "commoncrawl", "domain_discovery", "wayback", "username_check", "crawler"]


def test_candidate_domains_bounded_and_deduped():
    cands = collectors._candidate_domains("Media Smart Inc")
    assert "mediasmart.com" in cands
    assert "media-smart.com" in cands
    assert len(cands) == len(set(cands)) <= 24


# ------------------------------- parsers -------------------------------

DDG_LITE_HTML = """
<table>
<tr><td><a class='result-link' href='//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.mediasmart.example%2Fabout&rut=x'>Media Smart — About</a></td></tr>
<tr><td class='result-snippet'>Media Smart is a contextual advertising company.</td></tr>
<tr><td><a class='result-link' href='https://news.example/story'>Media Smart news</a></td></tr>
<tr><td class='result-snippet'>Second snippet here.</td></tr>
</table>
"""


def test_parse_ddg_lite():
    results = collectors._parse_ddg_results(DDG_LITE_HTML)
    assert len(results) == 2
    assert results[0]["url"] == "https://www.mediasmart.example/about"
    assert results[0]["domain"] == "www.mediasmart.example"
    assert "contextual advertising" in results[0]["snippet"]


def test_parse_bing_results():
    html = """<ol>
    <li class="b_algo"><h2><a href="https://www.mediasmart.example/about">Media Smart About</a></h2><p>Contextual advertising platform.</p></li>
    <li class="b_algo"><h2><a href="https://news.example/ms">Media Smart in the news</a></h2><p>Second snippet.</p></li>
    </ol>"""
    results = collectors._parse_bing_results(html)
    assert len(results) == 2
    assert results[0]["domain"] == "www.mediasmart.example"
    assert "Contextual" in results[0]["snippet"]


def test_parse_brave_results():
    html = """
    <a href="https://www.mediasmart.example/" class="svelte-x"><div class="title search-snippet-title line-clamp-1" title="Home - Media Smart">Home - Media Smart</div></a>
    <div class="generic-snippet svelte-y"><div class="content desktop-default-regular">Contextual advertising, made simple.</div></div>
    <a href="https://search.brave.com/search?q=skip">skip</a>
    """
    results = collectors._parse_brave_results(html)
    assert len(results) == 1
    assert results[0]["domain"] == "www.mediasmart.example"
    assert results[0]["title"] == "Home - Media Smart"
    assert "Contextual advertising" in results[0]["snippet"]


def test_sec_match():
    tickers = {
        "0": {"cik_str": 123, "ticker": "ACME", "title": "Acme Corporation"},
        "1": {"cik_str": 456, "ticker": "ZZZ", "title": "Zebra Holdings"},
    }
    m = collectors._sec_match(tickers, "Acme Corporation")
    assert m and m["cik_str"] == 123


class _FakeResp:
    def __init__(self, json_data=None, text="", status_code=200):
        self._json = json_data
        self.text = text
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._json


def _fake_client_factory(handler):
    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def get(self, url, params=None, **kw):
            return handler(url, params or {}, kw)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    return lambda **kw: FakeClient()


def test_web_search_source_parses(monkeypatch):
    def handler(url, params, kw):
        assert params.get("q") == "Media Smart"
        return _FakeResp(text=DDG_LITE_HTML)

    monkeypatch.setattr(collectors, "_http_client", _fake_client_factory(handler))
    res = collectors.web_search_source({"query": "Media Smart", "normalized": "media smart"})
    assert res.status == "success"
    assert res.records[0]["domain"] == "www.mediasmart.example"


def test_wikidata_source_parses_claims(monkeypatch):
    def handler(url, params, kw):
        action = params.get("action")
        if action == "wbsearchentities":
            return _FakeResp({"search": [{"id": "Q42", "label": "Media Smart"}]})
        if action == "wbgetentities" and params.get("ids") == "Q42":
            return _FakeResp({"entities": {"Q42": {
                "labels": {"en": {"value": "Media Smart"}},
                "descriptions": {"en": {"value": "advertising company"}},
                "claims": {
                    "P856": [{"mainsnak": {"datavalue": {"value": "https://www.mediasmart.example/"}}}],
                    "P112": [{"mainsnak": {"datavalue": {"value": {"id": "Q99"}}}}],
                    "P169": [{"mainsnak": {"datavalue": {"value": {"id": "Q98"}}}}],
                },
                "sitelinks": {},
            }}})
        if action == "wbgetentities":
            qid = params.get("ids")
            return _FakeResp({"entities": {qid: {"labels": {
                "en": {"value": {"Q99": "Jane Founder", "Q98": "John Chief"}[qid]}}}}})
        return _FakeResp({})

    monkeypatch.setattr(collectors, "_http_client", _fake_client_factory(handler))
    res = collectors.wikidata_source({"query": "Media Smart", "normalized": "media smart"})
    assert res.status == "success", res.error
    rec = res.records[0]
    assert rec["website"] == "https://www.mediasmart.example/"
    assert rec["founders"] == ["Jane Founder"]
    assert rec["leaders"] == ["John Chief"]


def test_domain_discovery_confirmed_only(monkeypatch):
    def fake_dns(name, rdtypes=("A", "AAAA", "MX")):
        if name == "mediasmart.com":
            return [{"rdtype": "A", "value": "93.184.216.34"}]
        return []

    monkeypatch.setattr(collectors, "dns_records", fake_dns)
    monkeypatch.setattr(collectors, "_geo_for_ip",
                        lambda ip: {"lat": 1.5, "lon": 2.5, "country": "X",
                                    "city": "Y", "isp": "Z", "as": 1})
    res = collectors.domain_discovery_source({"query": "Media Smart",
                                              "normalized": "media smart"})
    assert res.status == "success"
    assert [r["domain"] for r in res.records] == ["mediasmart.com"]
    assert res.records[0]["geo"]["lat"] == 1.5


# ------------------------------- end-to-end query collect -------------------------------

def test_query_collect_builds_org_graph_and_agents(client, user_a, workspace_a, monkeypatch):
    def fake_web(ctx):
        return collectors.SourceResult("web_search", "success", records=[
            {"title": "Media Smart about", "url": "https://www.mediasmart.example/about",
             "domain": "www.mediasmart.example", "snippet": "contextual ads"}],
            raw_text="Media Smart contextual advertising https://www.mediasmart.example/about")

    def fake_wd(ctx):
        return collectors.SourceResult("wikidata", "success", records=[{
            "qid": "Q42", "label": "Media Smart", "description": "advertising company",
            "website": "https://www.mediasmart.example/", "inception": "1999-01-01",
            "employees": None, "industry": ["Advertising"],
            "headquarters": ["Brussels"], "founders": ["Jane Founder"],
            "leaders": ["John Chief"], "owned_by": [], "wikipedia_title": None,
            "other_matches": []}])

    def fake_sec(ctx):
        return collectors.SourceResult("sec_edgar", "unavailable", error="no match")

    def fake_gh(ctx):
        return collectors.SourceResult("github_org", "success", records=[
            {"kind": "org", "login": "mediasmart", "html_url": "https://github.com/mediasmart",
             "public_repos": 12}])

    def fake_dd(ctx):
        return collectors.SourceResult("domain_discovery", "success", records=[
            {"domain": "mediasmart.com", "addresses": ["93.184.216.34"], "mx": [],
             "geo": {"lat": 50.8, "lon": 4.3, "country": "Belgium", "city": "Brussels",
                     "isp": "Stub", "as": 1}}])

    monkeypatch.setattr(collectors, "web_search_source", fake_web)
    monkeypatch.setattr(collectors, "wikidata_source", fake_wd)
    monkeypatch.setattr(collectors, "sec_edgar_source", fake_sec)
    monkeypatch.setattr(collectors, "wikipedia_source",
                        lambda ctx: collectors.SourceResult("wikipedia", "unavailable", error="stub"))
    monkeypatch.setattr(collectors, "commoncrawl_source",
                        lambda ctx: collectors.SourceResult("commoncrawl", "unavailable", error="stub"))
    monkeypatch.setattr(collectors, "wayback_source",
                        lambda ctx: collectors.SourceResult("wayback", "unavailable", error="stub"))
    monkeypatch.setattr(collectors, "github_org_source", fake_gh)
    monkeypatch.setattr(collectors, "domain_discovery_source", fake_dd)
    monkeypatch.setattr(collectors, "crawler_source",
                        lambda ctx: collectors.SourceResult(
                            "crawler", "unavailable", error="stubbed"))
    monkeypatch.setattr(collectors, "username_check_source",
                        lambda ctx: collectors.SourceResult(
                            "username_check", "unavailable", error="stubbed"))

    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "Media Smart"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert {s["source_id"] for s in body["sources"]} == {
        "web_search", "wikidata", "wikipedia", "sec_edgar", "github_org",
        "commoncrawl", "domain_discovery", "wayback", "username_check", "crawler"}
    by_id = {s["source_id"]: s["status"] for s in body["sources"]}
    assert by_id["web_search"] == "success"
    assert by_id["sec_edgar"] == "unavailable"
    assert len(body["evidence_ids"]) == 4  # sec unavailable stores none

    norms = {(e["type"], e["normalized_value"]) for e in body["entities"]}
    assert ("organization", "media smart") in norms
    assert ("domain", "mediasmart.com") in norms
    assert ("domain", "www.mediasmart.example") in norms
    assert ("person", "jane founder") in norms
    rel_types = {x["type"] for x in body["relationships"]}
    assert "founded" in rel_types and "leads" in rel_types

    runs = client.get(f"/api/v1/admin/agents/runs?workspace_id={workspace_a['id']}",
                      headers=user_a["headers"]).json()
    assert {x["agent_name"] for x in runs} == {
        "planner", "extractor", "verifier", "graph_analyst", "report_writer"}


# ------------------------------- upload / delete / retention -------------------------------

def test_upload_text_evidence_and_delete(client, user_a, workspace_a):
    r = client.post("/api/v1/evidence/upload", headers=user_a["headers"],
                    data={"workspace_id": workspace_a["id"]},
                    files={"file": ("note.txt", b"uploaded evidence body", "text/plain")})
    assert r.status_code == 201, r.text
    ev_id = r.json()["id"]
    got = client.get(f"/api/v1/evidence/{ev_id}", headers=user_a["headers"])
    assert got.status_code == 200 and got.json()["source_id"] == "upload"
    r = client.delete(f"/api/v1/evidence/{ev_id}", headers=user_a["headers"])
    assert r.status_code == 200 and r.json()["deleted"] is True
    assert client.get(f"/api/v1/evidence/{ev_id}", headers=user_a["headers"]).status_code == 404


def test_upload_rejects_executable(client, user_a, workspace_a):
    r = client.post("/api/v1/evidence/upload", headers=user_a["headers"],
                    data={"workspace_id": workspace_a["id"]},
                    files={"file": ("evil.txt", b"MZ\x90\x00not-a-doc", "text/plain")})
    assert r.status_code == 422, r.text


def test_retention_purges_old_evidence(client, user_a, workspace_a):
    db = SessionLocal()
    try:
        old = Evidence(workspace_id=workspace_a["id"], investigation_id=None,
                       collection_run_id=None, source_id="dns", title="old: x",
                       content_hash="a" * 64, raw_excerpt="stale",
                       meta={}, collected_at=datetime.utcnow() - timedelta(days=400))
        db.add(old)
        db.commit()
        old_id = old.id
    finally:
        db.close()
    r = client.post("/api/v1/admin/retention/run", headers=user_a["headers"],
                    json={"workspace_id": workspace_a["id"], "days": 30})
    assert r.status_code == 200, r.text
    assert r.json()["deleted_evidence"] >= 1
    assert client.get(f"/api/v1/evidence/{old_id}", headers=user_a["headers"]).status_code == 404


# ------------------------------- own crawler + BM25 index -------------------------------

def test_crawler_bfs_same_host_only(monkeypatch):
    pages_html = {
        "https://site.example/": ("<html><title>Home</title><body>alpha home "
                                  "<a href='/a'>A</a> <a href='https://other.example/x'>X</a></body></html>"),
        "https://site.example/a": ("<html><title>A</title><body>alpha bravo "
                                   "<a href='/b'>B</a></body></html>"),
        "https://site.example/b": "<html><title>B</title><body>bravo charlie</body></html>",
    }

    def fake_fetch(url, proxy=None, **kw):
        if url.endswith("/sitemap.xml"):
            return {"final_url": url, "status_code": 200,
                    "headers": {"content-type": "text/xml"},
                    "content": b"<urlset><url><loc>https://site.example/a</loc></url></urlset>"}
        body = pages_html[url].encode()
        return {"final_url": url, "status_code": 200,
                "headers": {"content-type": "text/html"}, "content": body}

    monkeypatch.setattr(collectors.ssrf, "fetch_validated", fake_fetch)
    monkeypatch.setattr(collectors, "_check_robots",
                        lambda url: (True, "allowed", "User-agent: *\nAllow: /", {}))
    monkeypatch.setattr(collectors.time, "sleep", lambda s: None)
    res = collectors.crawler_source({"domain": "site.example", "normalized": "site.example",
                                     "_target_type": "domain"})
    assert res.status == "success", res.error
    urls = {p["final_url"] for p in res.records}
    assert urls == {"https://site.example/", "https://site.example/a",
                    "https://site.example/b"}
    assert all("other.example" not in u for u in urls)


def test_crawler_via_api_creates_hosted_pages(client, user_a, workspace_a, monkeypatch):
    def fake_crawler(ctx):
        return collectors.SourceResult("crawler", "success", records=[{
            "url": "https://example.com/", "final_url": "https://example.com/",
            "title": "Example Domain", "text_excerpt": "Example domain for documentation.",
            "links": [], "depth": 0, "seed_host": "example.com",
            "status_code": 200, "bytes": 100}])

    def unavailable(sid):
        return lambda ctx: collectors.SourceResult(sid, "unavailable", error="stub")

    for sid in ("dns", "rdap", "crtsh", "tls"):
        monkeypatch.setattr(collectors, f"{sid}_source", unavailable(sid))
    monkeypatch.setattr(collectors, "crawler_source", fake_crawler)
    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "example.com"})
    assert r.status_code == 200, r.text
    types = {x["type"] for x in r.json()["relationships"]}
    assert "hosts" in types
    assert any(e["type"] == "url" for e in r.json()["entities"])


def test_bm25_search_ranks_by_term_frequency(client, user_a, workspace_a):
    def upload(name, text):
        r = client.post("/api/v1/evidence/upload", headers=user_a["headers"],
                        data={"workspace_id": workspace_a["id"]},
                        files={"file": (name, text.encode(), "text/plain")})
        assert r.status_code == 201, r.text
        return r.json()["id"]

    sparse = upload("sparse.txt", "quokka appears once in this short note about marsupials.")
    dense = upload("dense.txt", ("quokka quokka quokka quokka. " * 3) +
                   "quokka dense document about quokka facts and quokka habitat.")
    r = client.get(f"/api/v1/search?q=quokka&workspace_id={workspace_a['id']}",
                   headers=user_a["headers"])
    assert r.status_code == 200, r.text
    results = r.json()["results"]
    ev_results = [x for x in results if x["kind"] == "evidence"]
    assert ev_results and ev_results[0]["id"] == dense
    # `why` is the human-readable match reason surfaced in the UI; the
    # ranking itself is BM25 (asserted by dense appearing first).
    assert "full-text match" in ev_results[0]["why"]
    assert any(x["id"] == sparse for x in ev_results)


def test_wikipedia_source_parses(monkeypatch):
    def handler(url, params, kw):
        assert "en.wikipedia.org" in url
        return _FakeResp({"query": {"pages": [
            {"title": "Media Smart", "pageid": 12, "index": 1,
             "extract": "Media Smart is an advertising company."},
            {"title": "Media (disambiguation)", "pageid": 13, "index": 2,
             "extract": "Disambiguation page."},
        ]}})

    monkeypatch.setattr(collectors, "_http_client", _fake_client_factory(handler))
    res = collectors.wikipedia_source({"query": "Media Smart", "normalized": "media smart"})
    assert res.status == "success"
    assert res.records[0]["title"] == "Media Smart"
    assert "advertising company" in res.records[0]["extract"]


def test_commoncrawl_source_parses_index(monkeypatch):
    def handler(url, params, kw):
        if "collinfo" in url:
            return _FakeResp([{"id": "CC-MAIN-2025-30"}])
        _p = dict(params) if isinstance(params, (list, tuple)) else (params or {})
        assert str(_p.get("url", "")).startswith("mediasmart")
        text = ('{"url": "https://mediasmart.example/about", "timestamp": "20250101", '
                '"status": "200", "mime": "text/html"}\n'
                '{"url": "https://mediasmart.example/pricing", "timestamp": "20250102", '
                '"status": "200", "mime": "text/html"}\n')
        return _FakeResp(text=text)

    monkeypatch.setattr(collectors, "_http_client", _fake_client_factory(handler))
    res = collectors.commoncrawl_source({"query": "Media Smart", "normalized": "media smart"})
    assert res.status == "success", res.error
    assert res.meta["collection"] == "CC-MAIN-2025-30"
    assert res.records[0]["url"] == "https://mediasmart.example/about"


def test_graph_aggregates_leaf_urls(client, user_a, workspace_a):
    from app.models import Entity, Relationship

    db = SessionLocal()
    try:
        dom = Entity(workspace_id=workspace_a["id"], type="domain",
                     normalized_value="hub.example", display_value="hub.example",
                     confidence=0.9, verification="unverified", meta={})
        db.add(dom)
        db.flush()
        for i in range(3):
            u = Entity(workspace_id=workspace_a["id"], type="url",
                       normalized_value=f"https://hub.example/p{i}",
                       display_value=f"Leaf {i}", confidence=0.7,
                       verification="unverified", meta={})
            db.add(u)
            db.flush()
            db.add(Relationship(workspace_id=workspace_a["id"], investigation_id=None,
                                source_entity_id=dom.id, target_entity_id=u.id,
                                type="hosts", confidence=0.85, evidence_ids=[]))
        db.commit()
    finally:
        db.close()

    g = client.get(f"/api/v1/graph?workspace_id={workspace_a['id']}",
                   headers=user_a["headers"]).json()
    types = [n["type"] for n in g["nodes"]]
    assert "url" not in types  # leaves folded into the hub
    assert g["aggregated_leaves"] >= 3
    hub = next(n for n in g["nodes"] if n["label"] == "hub.example")
    assert hub["meta"]["aggregated_leaves"] >= 3
    assert hub["meta"]["aggregated_samples"]

    g2 = client.get(
        f"/api/v1/graph?workspace_id={workspace_a['id']}&aggregate_leaves=false",
        headers=user_a["headers"]).json()
    assert "url" in [n["type"] for n in g2["nodes"]]


def test_github_noise_filtered_to_matched_org(client, user_a, workspace_a, monkeypatch):
    def fake_gh(ctx):
        return collectors.SourceResult("github_org", "success", records=[
            {"kind": "org", "login": "unrelated-corp", "html_url": "https://github.com/unrelated-corp", "public_repos": 3},
            {"kind": "org", "login": "mediasmart", "html_url": "https://github.com/mediasmart", "public_repos": 9},
            {"kind": "repo", "full_name": "someone/random-widget", "html_url": "https://github.com/someone/random-widget", "stars": 1},
            {"kind": "repo", "full_name": "mediasmart/sdk", "html_url": "https://github.com/mediasmart/sdk", "stars": 42},
        ])

    def unavailable(sid):
        return lambda ctx: collectors.SourceResult(sid, "unavailable", error="stub")

    for sid in ("web_search", "wikidata", "wikipedia", "sec_edgar",
                "commoncrawl", "domain_discovery", "crawler"):
        monkeypatch.setattr(collectors, f"{sid}_source", unavailable(sid))
    monkeypatch.setattr(collectors, "github_org_source", fake_gh)
    r = client.post("/api/v1/collect", headers=user_a["headers"], json={
        "workspace_id": workspace_a["id"], "target": "Media Smart"})
    assert r.status_code == 200, r.text
    norms = {e["normalized_value"] for e in r.json()["entities"]}
    assert "mediasmart" in norms  # matched org entity
    assert "unrelated-corp" not in norms  # noise kept evidence-only
    assert not any("random-widget" in str(x) for x in norms)


def test_parse_mail_security():
    posture = collectors._parse_mail_security({
        "_root": [("TXT", "v=spf1 include:_spf.example.com -all"),
                  ("MX", "10 mail.example.com")],
        "_dmarc": [("TXT", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com")],
        "google._domainkey": [("TXT", "v=DKIM1; k=rsa; p=MIIB")],
    })
    assert posture["dmarc_policy"] == "reject"
    assert posture["dkim_present"] is True
    assert posture["posture"] == "strong"
    weak = collectors._parse_mail_security({"_root": []})
    assert weak["posture"] == "weak" and weak["spf"] is None


def test_parse_tech_fingerprint():
    html = ('<html><head><title>Shop</title>'
            '<meta name="generator" content="WordPress 6.5">'
            '<script src="https://cdn.example.net/app.js"></script>'
            '<script src="/wp-includes/js/jquery.js"></script></head><body>x</body></html>')
    fp = collectors._parse_tech_fingerprint(html, {"Server": "nginx/1.24"})
    assert fp["server"] == "nginx/1.24"
    assert fp["generator"] == "WordPress 6.5"
    assert "WordPress" in fp["frameworks"]
    assert "cdn.example.net" in fp["script_hosts"]


def test_parse_asn_and_wayback():
    asn = collectors._parse_asn(
        {"data": {"asns": ["AS13335"], "holder": "CLOUDFLARE", "country": "US"}},
        "93.184.216.34")
    assert asn["asn"] == "AS13335" and asn["holder"] == "CLOUDFLARE"
    rows = collectors._parse_cdx([
        ["timestamp", "original", "statuscode"],
        ["20240101000000", "https://example.com/old", "200"],
        ["bad-row"],
    ])
    assert rows == [{"timestamp": "20240101000000", "url": "https://example.com/old",
                     "status": "200"}]


def test_security_headers_present(client):
    r = client.get("/health")
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
