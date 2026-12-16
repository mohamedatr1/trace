"""SSRF unit tests with resolver injection (no real network needed)."""
import httpx
import pytest

from app import ssrf


def _resolver(mapping):
    def resolve(host):
        return mapping[host]
    return resolve


PUBLIC = "93.184.216.34"


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/admin",
    "http://127.0.0.1:8000/",
    "http://[::1]/",
    "http://169.254.169.254/latest/meta-data/",
    "http://localhost/admin",
    "http://foo.localhost/admin",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://10.0.0.5/",
    "http://192.168.1.1/",
    "http://172.16.0.1/",
    "http://0.0.0.0/",
    "https://user:pass@example.com/",
    "ftp://example.com/file",
    "gopher://example.com/",
    "file:///etc/passwd",
])
def test_validate_blocks_dangerous(url):
    with pytest.raises(ssrf.SSRFError):
        ssrf.validate_url(url)


def test_resolver_injection_blocks_dns_rebinding():
    """A public-looking hostname resolving to private IPs must be blocked."""
    resolver = _resolver({"example.com": ["127.0.0.1"]})
    with pytest.raises(ssrf.SSRFError):
        ssrf.validate_url("http://example.com/", resolver=resolver)
    resolver = _resolver({"example.com": [PUBLIC, "169.254.169.254"]})
    with pytest.raises(ssrf.SSRFError):
        ssrf.validate_url("http://example.com/", resolver=resolver)
    resolver = _resolver({"example.com": ["::1"]})
    with pytest.raises(ssrf.SSRFError):
        ssrf.validate_url("http://example.com/", resolver=resolver)


def test_allows_public():
    resolver = _resolver({"example.com": [PUBLIC]})
    parsed = ssrf.validate_url("https://example.com/path", resolver=resolver)
    assert parsed.hostname == "example.com"


def test_redirect_to_private_blocked():
    def handler(request: httpx.Request) -> httpx.Response:
        if (request.headers.get("host") == "public.example"
                and request.url.path == "/start"):
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/secret"})
        return httpx.Response(200, text="should not reach")

    transport = httpx.MockTransport(handler)
    resolver = _resolver({"public.example": [PUBLIC]})
    with pytest.raises(ssrf.SSRFError):
        ssrf.fetch_validated("http://public.example/start",
                             resolver=resolver, transport=transport)


def test_redirect_count_and_public_fetch():
    def handler(request: httpx.Request) -> httpx.Response:
        if (request.headers.get("host") == "public.example"
                and request.url.path == "/start"):
            return httpx.Response(302, headers={"Location": "http://public.example/final"})
        return httpx.Response(200, text="<title>ok</title>hello")

    transport = httpx.MockTransport(handler)
    resolver = _resolver({"public.example": [PUBLIC]})
    out = ssrf.fetch_validated("http://public.example/start",
                               resolver=resolver, transport=transport)
    assert out["status_code"] == 200
    assert out["final_url"].endswith("/final")
    assert b"hello" in out["content"]


def test_size_cap():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * (ssrf.MAX_BODY_BYTES + 10))

    transport = httpx.MockTransport(handler)
    resolver = _resolver({"public.example": [PUBLIC]})
    with pytest.raises(ValueError):
        ssrf.fetch_validated("http://public.example/big",
                             resolver=resolver, transport=transport)


def test_is_blocked_ip_ranges():
    for ip in ["127.0.0.1", "10.1.2.3", "172.31.0.1", "192.168.0.1",
               "169.254.169.254", "::1", "fe80::1", "224.0.0.1", "0.0.0.0"]:
        assert ssrf.is_blocked_ip(ip), ip
    assert not ssrf.is_blocked_ip("93.184.216.34")
    assert not ssrf.is_blocked_ip("8.8.8.8")


# --------------------------- pinned-IP / DNS rebinding ---------------------------

PUBLIC_V6 = "2606:4700:4700::1111"


def test_dns_rebinding_cannot_redirect_connection_to_private_ip():
    calls = []

    def resolver(host):
        calls.append(host)
        # Public at validation time; hostile private answer on any later lookup.
        return [PUBLIC] if len(calls) == 1 else ["127.0.0.1"]

    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["host"] = request.headers.get("host")
        seen["ext"] = dict(request.extensions)
        return httpx.Response(200, text="ok")

    out = ssrf.fetch_validated(
        "http://rebind.example/data", resolver=resolver,
        transport=httpx.MockTransport(handler))
    assert out["status_code"] == 200
    assert out["final_url"] == "http://rebind.example/data"
    # Resolved exactly once for the single hop; request connected to the
    # validated IP literal, never to the hostname or the rebound private IP.
    assert calls == ["rebind.example"]
    assert seen["url"] == f"http://{PUBLIC}/data"
    assert seen["host"] == "rebind.example"
    assert seen["ext"].get("sni_hostname") == "rebind.example"
    assert "127.0.0.1" not in seen["url"]


def test_https_pins_ip_and_sets_sni_and_host_header():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["scheme"] = request.url.scheme
        seen["host"] = request.headers.get("host")
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, text="secure")

    resolver = _resolver({"secure.example": [PUBLIC]})
    out = ssrf.fetch_validated(
        "https://secure.example/path?a=1&b=2", resolver=resolver,
        transport=httpx.MockTransport(handler))
    assert out["final_url"] == "https://secure.example/path?a=1&b=2"
    assert seen["scheme"] == "https"
    assert seen["url"] == f"https://{PUBLIC}/path?a=1&b=2"
    assert seen["host"] == "secure.example"  # default 443 omitted
    assert seen["sni"] == "secure.example"


def test_ipv6_resolution_brackets_pinned_url_and_keeps_host_header():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["host"] = request.headers.get("host")
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, text="v6")

    resolver = _resolver({"v6.example": [PUBLIC_V6]})
    out = ssrf.fetch_validated(
        "http://v6.example/x", resolver=resolver,
        transport=httpx.MockTransport(handler))
    assert out["final_url"] == "http://v6.example/x"
    assert seen["url"] == f"http://[{PUBLIC_V6}]/x"
    assert seen["host"] == "v6.example"
    assert seen["sni"] == "v6.example"


def test_ipv6_literal_target_bracketed_and_no_resolver_call():
    seen = {}

    def resolver(host):
        raise AssertionError("IP literals must not trigger DNS resolution")

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["host"] = request.headers.get("host")
        return httpx.Response(200, text="v6lit")

    out = ssrf.fetch_validated(
        f"http://[{PUBLIC_V6}]/a?b=1", resolver=resolver,
        transport=httpx.MockTransport(handler))
    assert out["final_url"] == f"http://[{PUBLIC_V6}]/a?b=1"
    assert seen["url"] == f"http://[{PUBLIC_V6}]/a?b=1"
    assert seen["host"] == f"[{PUBLIC_V6}]"


def test_redirect_across_public_hosts_pins_each_hop_and_updates_host():
    OTHER = "8.8.8.8"
    calls = {"a.example": 0, "b.example": 0}

    def resolver(host):
        calls[host] = calls.get(host, 0) + 1
        return [PUBLIC] if host == "a.example" else [OTHER]

    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("host"),
                     request.extensions.get("sni_hostname")))
        if request.headers.get("host") == "a.example" and request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "http://b.example/next"})
        return httpx.Response(200, text="done")

    out = ssrf.fetch_validated(
        "http://a.example/start", resolver=resolver,
        transport=httpx.MockTransport(handler))
    assert out["status_code"] == 200
    assert out["final_url"] == "http://b.example/next"
    assert seen == [
        (f"http://{PUBLIC}/start", "a.example", "a.example"),
        (f"http://{OTHER}/next", "b.example", "b.example"),
    ]
    assert calls == {"a.example": 1, "b.example": 1}


def test_resolver_called_again_on_same_host_redirect():
    calls = []

    def resolver(host):
        calls.append(host)
        return [PUBLIC]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/one":
            return httpx.Response(302, headers={"Location": "/two"})
        return httpx.Response(200, text="two")

    out = ssrf.fetch_validated(
        "http://same.example/one", resolver=resolver,
        transport=httpx.MockTransport(handler))
    assert out["final_url"] == "http://same.example/two"
    assert calls == ["same.example", "same.example"]
