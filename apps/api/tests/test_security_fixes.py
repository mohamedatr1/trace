"""Regression tests: TLS collector SSRF validation + robots.txt enforcement."""
import hashlib
import ssl

import httpx
import pytest

import app.collectors as collectors
import app.ssrf as ssrf_mod


@pytest.fixture(autouse=True)
def _public_dns_for_fake_hosts(monkeypatch):
    """Tests use documentation hostnames (site.example etc.) that do not
    resolve. Inject a public resolver result so SSRF validation passes and
    the mocked fetch layer is what gets exercised."""
    monkeypatch.setattr(ssrf_mod, "_default_resolver",
                        lambda host: ["93.184.216.34"])


# ----------------------------- TLS SSRF -----------------------------

@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "169.254.169.254",
                                  "::1", "metadata.google.internal", "10.0.0.5"])
def test_tls_refuses_private_targets_without_connecting(monkeypatch, host):
    connects = []

    def fake_connect(*args, **kwargs):
        connects.append((args, kwargs))
        raise AssertionError("tls_source must not open a socket for blocked targets")

    monkeypatch.setattr(collectors.socket, "create_connection", fake_connect)
    res = collectors.tls_source({"domain": host})
    assert res.status == "failed"
    assert "SSRF blocked" in (res.error or "")
    assert connects == []


def test_tls_refuses_hostname_resolving_to_private_via_injection(monkeypatch):
    """A public-looking hostname that resolves to a private IP is refused
    before any connection is attempted."""
    connects = []
    monkeypatch.setattr(collectors.socket, "create_connection",
                        lambda *a, **k: connects.append(a) or (_ for _ in ()).throw(
                            AssertionError("must not connect")))
    monkeypatch.setattr(ssrf_mod, "_default_resolver",
                        lambda host: ["93.184.216.34", "127.0.0.1"])
    res = collectors.tls_source({"domain": "rebind.example"})
    assert res.status == "failed"
    assert "SSRF blocked" in (res.error or "")
    assert "127.0.0.1" in (res.error or "")
    assert connects == []


def test_tls_connects_to_validated_ip_with_sni_and_verification(monkeypatch):
    connects, snis = [], []

    class FakeWrappedSock:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def getpeercert(self, binary_form=False):
            return b"fake-der-bytes"

    class FakeContext:
        check_hostname = True
        verify_mode = ssl.CERT_REQUIRED

        def wrap_socket(self, raw, server_hostname=None):
            snis.append(server_hostname)
            return FakeWrappedSock()

    monkeypatch.setattr(ssrf_mod, "resolve_public_ips",
                        lambda host, resolver=None: ["93.184.216.34"])
    monkeypatch.setattr(collectors.ssl, "create_default_context",
                        lambda *a, **k: FakeContext())

    def fake_connect(addr, timeout=None):
        connects.append(addr)
        return object()

    monkeypatch.setattr(collectors.socket, "create_connection", fake_connect)
    res = collectors.tls_source({"domain": "Example.COM"})
    assert res.status == "success", res.error
    # connected to the validated IP, not a fresh DNS lookup of the hostname
    assert connects == [("93.184.216.34", 443)]
    # SNI/certificate hostname verification uses the hostname
    assert snis == ["example.com"]
    assert res.records[0]["fingerprint_sha256"] == \
        hashlib.sha256(b"fake-der-bytes").hexdigest()


def test_tls_default_context_enforces_hostname_verification():
    ctx = ssl.create_default_context()
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_resolve_public_ips_helper():
    assert ssrf_mod.resolve_public_ips("example.com",
                                       resolver=lambda h: ["93.184.216.34"]) == \
        ["93.184.216.34"]
    for bad in ("127.0.0.1", "::1", "169.254.169.254", "localhost",
                "metadata.google.internal"):
        with pytest.raises(ssrf_mod.SSRFError):
            ssrf_mod.resolve_public_ips(bad)
    with pytest.raises(ssrf_mod.SSRFError):
        ssrf_mod.resolve_public_ips("x.example", resolver=lambda h: ["10.1.2.3"])


# ----------------------------- robots.txt -----------------------------

def test_robots_disallow_all():
    text = "User-agent: *\nDisallow: /\n"
    assert collectors.robots_allows(text, "/") is False
    assert collectors.robots_allows(text, "/anything/at/all") is False


def test_robots_disallow_private_allow_rest():
    text = "User-agent: *\nDisallow: /private\nAllow: /\n"
    assert collectors.robots_allows(text, "/") is True
    assert collectors.robots_allows(text, "/public/page") is True
    assert collectors.robots_allows(text, "/private") is False
    assert collectors.robots_allows(text, "/private/page") is False


def test_robots_specific_ua_group_overrides_wildcard():
    text = (
        "User-agent: *\n"
        "Disallow: /\n"
        "\n"
        "User-agent: Googlebot\n"
        "Disallow: /\n"
        "\n"
        "User-agent: TRACE\n"
        "Allow: /\n"
        "Disallow: /private\n"
    )
    assert collectors.robots_allows(text, "/") is True
    assert collectors.robots_allows(text, "/public/page") is True
    assert collectors.robots_allows(text, "/private/x") is False
    assert collectors.robots_allows(text, "/priv") is True


def test_robots_specific_group_with_empty_disallow_allows_everything():
    text = "User-agent: *\nDisallow: /\n\nUser-agent: TRACE\nDisallow:\n"
    assert collectors.robots_allows(text, "/anything") is True


def test_robots_other_agent_group_ignored_falls_back_to_wildcard():
    text = ("User-agent: googlebot\nDisallow: /\n\n"
            "User-agent: *\nAllow: /\nDisallow: /secret\n")
    assert collectors.robots_allows(text, "/page") is True
    assert collectors.robots_allows(text, "/secret/page") is False


def test_robots_no_matching_group_allows():
    text = "User-agent: googlebot\nDisallow: /\n"
    assert collectors.robots_allows(text, "/page") is True
    assert collectors.robots_allows("", "/page") is True


def test_robots_longest_match_wins_and_tie_allows():
    text = "User-agent: *\nDisallow: /private\nAllow: /private/public\n"
    assert collectors.robots_allows(text, "/private/public/page") is True
    assert collectors.robots_allows(text, "/private/other") is False
    tie = "User-agent: *\nDisallow: /x\nAllow: /x\n"
    assert collectors.robots_allows(tie, "/x/1") is True


def test_robots_wildcards_dollar_and_comments():
    text = ("# comment line\nUser-agent: *\n"
            "Disallow: /*.pdf$\nDisallow: /tmp/*/secret\n")
    assert collectors.robots_allows(text, "/docs/report.pdf") is False
    assert collectors.robots_allows(text, "/docs/report.pdf?download=1") is True
    assert collectors.robots_allows(text, "/docs/report.pdfx") is True
    assert collectors.robots_allows(text, "/tmp/a/b/secret") is False
    assert collectors.robots_allows(text, "/tmp/a/b/open") is True


def test_parse_robots_shared_user_agent_block():
    groups = collectors.parse_robots(
        "User-agent: a\nUser-agent: b\nDisallow: /x\n\nUser-agent: *\nDisallow: /\n")
    assert groups[0][0] == ["a", "b"]
    assert groups[0][1] == [(False, "/x")]
    assert groups[1][0] == ["*"]


def _fake_fetch_factory(handler_log, robots_status=200, robots_text="", body=b""):
    def fake_fetch(url, *args, **kwargs):
        handler_log.append(url)
        if url.endswith("/robots.txt"):
            return {
                "final_url": url,
                "status_code": robots_status,
                "headers": {"content-type": "text/plain"},
                "content": robots_text.encode("utf-8"),
            }
        return {
            "final_url": url,
            "status_code": 200,
            "headers": {"content-type": "text/html; charset=utf-8"},
            "content": body,
        }
    return fake_fetch


def test_web_fetch_robots_disallowed_blocks_body(monkeypatch):
    log = []
    fake = _fake_fetch_factory(
        log, robots_text="User-agent: *\nDisallow: /private\n",
        body=b"<html><title>SECRET</title>top secret body</html>")
    monkeypatch.setattr(collectors.ssrf, "fetch_validated", fake)
    res = collectors.web_fetch_source({"url": "https://site.example/private/page"})
    assert res.status == "blocked"
    assert res.error.startswith("robots_disallowed")
    assert res.records == []
    # only robots.txt was requested; the disallowed body was never fetched
    assert log == ["https://site.example/robots.txt"]


def test_web_fetch_robots_disallow_all_blocks_root(monkeypatch):
    log = []
    fake = _fake_fetch_factory(log, robots_text="User-agent: *\nDisallow: /\n",
                               body=b"nope")
    monkeypatch.setattr(collectors.ssrf, "fetch_validated", fake)
    res = collectors.web_fetch_source({"url": "https://site.example/"})
    assert res.status == "blocked" and res.error.startswith("robots_disallowed")
    assert log == ["https://site.example/robots.txt"]


def test_web_fetch_allowed_path_fetches_body(monkeypatch):
    log = []
    fake = _fake_fetch_factory(
        log, robots_text="User-agent: *\nDisallow: /private\n",
        body=b"<html><head><title>Open Page</title></head><body><p>Hello world.</p></body></html>")
    monkeypatch.setattr(collectors.ssrf, "fetch_validated", fake)
    res = collectors.web_fetch_source({"url": "https://site.example/public/page"})
    assert res.status == "success", res.error
    assert log == ["https://site.example/robots.txt",
                   "https://site.example/public/page"]
    assert res.records[0]["title"] == "Open Page"
    assert res.meta["robots"] == "allowed"


def test_web_fetch_robots_404_allows(monkeypatch):
    log = []
    fake = _fake_fetch_factory(log, robots_status=404, robots_text="not found",
                               body=b"<html><title>OK</title>fine</html>")
    monkeypatch.setattr(collectors.ssrf, "fetch_validated", fake)
    res = collectors.web_fetch_source({"url": "https://site.example/page"})
    assert res.status == "success", res.error
    assert res.meta["robots"] == "http_404_allow"
    assert len(log) == 2


def test_web_fetch_robots_5xx_conservative_block(monkeypatch):
    log = []
    fake = _fake_fetch_factory(log, robots_status=503, body=b"never")
    monkeypatch.setattr(collectors.ssrf, "fetch_validated", fake)
    res = collectors.web_fetch_source({"url": "https://site.example/page"})
    assert res.status == "blocked"
    assert res.error.startswith("robots_unreachable")
    assert log == ["https://site.example/robots.txt"]


def test_web_fetch_robots_unreachable_conservative_block(monkeypatch):
    log = []

    def fake_fetch(url, *a, **k):
        log.append(url)
        if url.endswith("/robots.txt"):
            raise httpx.ConnectError("network unreachable")
        return {"final_url": url, "status_code": 200, "headers": {}, "content": b"x"}

    monkeypatch.setattr(collectors.ssrf, "fetch_validated", fake_fetch)
    res = collectors.web_fetch_source({"url": "https://site.example/page"})
    assert res.status == "blocked"
    assert res.error.startswith("robots_unreachable")
    assert log == ["https://site.example/robots.txt"]


def test_web_fetch_ssrf_blocked_without_network(monkeypatch):
    def must_not_fetch(*a, **k):
        raise AssertionError("no network call allowed for blocked URL")

    monkeypatch.setattr(collectors.ssrf, "fetch_validated", must_not_fetch)
    for url in ("http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/",
                "http://localhost/admin"):
        res = collectors.web_fetch_source({"url": url})
        assert res.status == "failed" and "SSRF blocked" in res.error


def test_blocked_web_fetch_does_not_create_evidence(client, user_a, workspace_a,
                                                    monkeypatch):
    log = []
    fake = _fake_fetch_factory(log, robots_text="User-agent: *\nDisallow: /private\n")

    def fake_body(url, *a, **k):
        log.append(url)
        if url.endswith("/robots.txt"):
            return {"final_url": url, "status_code": 200,
                    "headers": {"content-type": "text/plain"},
                    "content": b"User-agent: *\nDisallow: /private\n"}
        raise AssertionError("body must not be fetched for disallowed path")

    def fake_dns(ctx):
        return collectors.SourceResult("dns", "success",
                                       records=[{"rdtype": "A", "value": "93.184.216.34"}])

    monkeypatch.setattr(collectors.ssrf, "fetch_validated", fake_body)
    monkeypatch.setattr(collectors, "dns_source", fake_dns)
    r = client.post("/api/v1/collect", headers=user_a["headers"],
                    json={"workspace_id": workspace_a["id"],
                          "target": "https://site.example/private/page"})
    assert r.status_code == 200, r.text
    by_id = {s["source_id"]: s for s in r.json()["sources"]}
    assert by_id["web_fetch"]["status"] == "blocked"
    assert by_id["web_fetch"]["error"].startswith("robots_disallowed")
    assert by_id["dns"]["status"] == "success"
    # evidence exists only for dns, not for the blocked web_fetch
    assert len(r.json()["evidence_ids"]) == 1
    assert all(u.endswith("/robots.txt") for u in log)
