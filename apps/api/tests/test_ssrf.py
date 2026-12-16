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
        if str(request.url) == "http://public.example/start":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/secret"})
        return httpx.Response(200, text="should not reach")

    transport = httpx.MockTransport(handler)
    resolver = _resolver({"public.example": [PUBLIC]})
    with pytest.raises(ssrf.SSRFError):
        ssrf.fetch_validated("http://public.example/start",
                             resolver=resolver, transport=transport)


def test_redirect_count_and_public_fetch():
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "http://public.example/start":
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
