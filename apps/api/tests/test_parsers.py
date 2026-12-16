"""Regression tests for real-world parser data quality (found in live smoke):
null MX records, jCard metadata mistaken for org names, invalid CT names."""
import app.collectors as collectors


def test_rdap_org_extraction_skips_jcard_metadata():
    vcard = ["vcard", [
        ["version", {}, "text", "4.0"],
        ["fn", {}, "text", "Example Registrar"],
        ["org", {}, "text", "Example Registrar LLC"],
        ["kind", {}, "text", "org"],
    ]]
    assert collectors._vcard_org_names(vcard) == ["Example Registrar LLC"]
    # fn used as fallback when no org property is present
    fn_only = ["vcard", [["version", {}, "text", "4.0"],
                         ["fn", {}, "text", "Jane Doe"]]]
    assert collectors._vcard_org_names(fn_only) == ["Jane Doe"]
    # metadata-only vcard yields no organization names (never "4.0")
    meta_only = ["vcard", [["version", {}, "text", "4.0"]]]
    assert collectors._vcard_org_names(meta_only) == []
    assert collectors._vcard_org_names([]) == []


def test_crtsh_filters_invalid_names(monkeypatch):
    class _FakeResp:
        def __init__(self, data):
            self._data = data

        def raise_for_status(self):
            pass

        def json(self):
            return self._data

    class _FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *e):
            return False

        def get(self, url, params=None):
            return _FakeResp([
                {"name_value": "www.example.com\n*.example.com",
                 "common_name": "example.com"},
                {"name_value": "AS207960 Test Intermediate - example.com",
                 "common_name": "AS207960 Test Intermediate - example.com"},
                {"name_value": "api.example.com", "common_name": "api.example.com"},
            ])

    monkeypatch.setattr(collectors.httpx, "Client", _FakeClient)
    names = collectors.crtsh_names("example.com")
    assert names == ["api.example.com", "example.com", "www.example.com"]


def test_collect_skips_null_mx_invalid_ct_names_and_wildcard_sans(
        client, user_a, workspace_a, monkeypatch):
    def fake_dns(ctx):
        return collectors.SourceResult("dns", "success", records=[
            {"rdtype": "A", "value": "93.184.216.34"},
            {"rdtype": "MX", "value": ""},          # null MX (RFC 7505, "0 .")
            {"rdtype": "TXT", "value": "v=spf1 -all"},
        ])

    def fake_rdap(ctx):
        return collectors.SourceResult("rdap", "success", records=[
            {"organizations": [{"name": "Example Registrar LLC",
                                "roles": ["registrar"]}], "networks": []}])

    def fake_crtsh(ctx):
        return collectors.SourceResult("crtsh", "success", records=[
            {"name_value": "not a domain - example.com"},
            {"name_value": "www.example.com"},
        ])

    def fake_tls(ctx):
        return collectors.SourceResult("tls", "success", records=[
            {"fingerprint_sha256": "cd" * 32,
             "san": ["*.example.com", "www.example.com", "bad san name"],
             "subject": "CN=example.com", "issuer": "CN=Test CA"}])

    monkeypatch.setattr(collectors, "dns_source", fake_dns)
    monkeypatch.setattr(collectors, "rdap_source", fake_rdap)
    monkeypatch.setattr(collectors, "crtsh_source", fake_crtsh)
    monkeypatch.setattr(collectors, "tls_source", fake_tls)

    r = client.post("/api/v1/collect", headers=user_a["headers"],
                    json={"workspace_id": workspace_a["id"], "target": "example.com"})
    assert r.status_code == 200, r.text
    body = r.json()
    entities = body["entities"]

    # No empty-string entities, no spaces/wildcards masquerading as domains.
    assert all(e["normalized_value"].strip() for e in entities)
    for e in entities:
        if e["type"] == "domain":
            assert " " not in e["normalized_value"]
            assert not e["normalized_value"].startswith("*")
    domain_values = {e["normalized_value"] for e in entities if e["type"] == "domain"}
    assert "www.example.com" in domain_values
    assert "not a domain - example.com" not in domain_values
    # No bogus organization "4.0"; real registrar kept.
    org_values = {e["normalized_value"] for e in entities if e["type"] == "organization"}
    assert org_values == {"example registrar llc"}
    # Null MX created no mx_to relationship and no empty entity.
    rel_types = [x["type"] for x in body["relationships"]]
    assert "mx_to" not in rel_types
    assert "resolves_to" in rel_types
