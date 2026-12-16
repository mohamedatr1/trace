"""Tests for outbound politeness limiter and active-probe scope allowlist."""
import pytest

from app import collectors, config, outbound


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture(autouse=True)
def _clean_outbound():
    outbound.reset()
    yield
    outbound.reset()


def _fake_clock(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(outbound, "_time_fn", clock.time)
    monkeypatch.setattr(outbound, "_sleep_fn", clock.sleep)
    return clock


# --------------------------------- limiter ---------------------------------

def test_token_bucket_burst_then_min_interval(monkeypatch):
    clock = _fake_clock(monkeypatch)
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "60")  # 1 token/sec
    monkeypatch.setenv("OUTBOUND_BURST", "3")
    assert outbound.wait_for_host("a.example") == 0.0
    assert outbound.wait_for_host("a.example") == 0.0
    assert outbound.wait_for_host("a.example") == 0.0
    assert clock.sleeps == []
    # Burst exhausted: next request waits one refill interval.
    assert outbound.wait_for_host("a.example") == pytest.approx(1.0)
    assert outbound.wait_for_host("a.example") == pytest.approx(1.0)
    assert clock.sleeps == [pytest.approx(1.0), pytest.approx(1.0)]
    assert clock.now == pytest.approx(2.0)


def test_limiter_disabled_when_per_min_zero(monkeypatch):
    clock = _fake_clock(monkeypatch)
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "0")
    monkeypatch.setenv("OUTBOUND_BURST", "1")
    for _ in range(5):
        assert outbound.wait_for_host("a.example") == 0.0
    assert clock.sleeps == []


def test_per_host_independence(monkeypatch):
    clock = _fake_clock(monkeypatch)
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "60")
    monkeypatch.setenv("OUTBOUND_BURST", "1")
    assert outbound.wait_for_host("a.example") == 0.0
    assert outbound.wait_for_host("b.example") == 0.0
    assert outbound.wait_for_host("a.example") == pytest.approx(1.0)
    assert outbound.wait_for_host("b.example") == 0.0
    assert clock.sleeps == [pytest.approx(1.0)]


def test_crawl_delay_override_and_clamp(monkeypatch):
    clock = _fake_clock(monkeypatch)
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "600")
    monkeypatch.setenv("OUTBOUND_BURST", "100")
    outbound.set_crawl_delay("slow.example", 5)
    assert outbound.wait_for_host("slow.example") == 0.0
    clock.now = 2.0
    assert outbound.wait_for_host("slow.example") == pytest.approx(3.0)
    assert clock.now == pytest.approx(5.0)
    assert outbound.get_crawl_delay("slow.example") == 5.0
    # Values above the cap are clamped; <=0 clears.
    outbound.set_crawl_delay("slow.example", 999)
    assert outbound.get_crawl_delay("slow.example") == outbound.MAX_CRAWL_DELAY_SECONDS
    outbound.set_crawl_delay("slow.example", 0)
    assert outbound.get_crawl_delay("slow.example") == 0.0


def test_crawl_delay_enforced_even_if_rate_bucket_disabled(monkeypatch):
    clock = _fake_clock(monkeypatch)
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "0")
    outbound.set_crawl_delay("d.example", 4)
    assert outbound.wait_for_host("d.example") == 0.0
    assert outbound.wait_for_host("d.example") == pytest.approx(4.0)
    assert clock.now == pytest.approx(4.0)


def test_single_wait_bounded_and_remainder_non_blocking(monkeypatch):
    clock = _fake_clock(monkeypatch)
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "0")
    outbound.set_crawl_delay("very-slow.example", 60)
    assert outbound.wait_for_host("very-slow.example") == 0.0
    # Default single-call cap is 30s; the remaining wait stays charged.
    assert outbound.wait_for_host("very-slow.example") == pytest.approx(30.0)
    assert outbound.wait_for_host("very-slow.example") == pytest.approx(30.0)
    # Explicit timeout further bounds a single call.
    outbound.set_crawl_delay("very-slow.example", 60)
    clock.now = 0.0
    # next allowed at 60 + last_request... clear state via reset for clarity
    outbound.reset()
    outbound.set_crawl_delay("very-slow.example", 60)
    assert outbound.wait_for_host("very-slow.example") == 0.0
    assert outbound.wait_for_host("very-slow.example", timeout=2) == pytest.approx(2.0)
    assert clock.sleeps[-1] == pytest.approx(2.0)


def test_reset_clears_state_and_delays(monkeypatch):
    _fake_clock(monkeypatch)
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "60")
    monkeypatch.setenv("OUTBOUND_BURST", "1")
    outbound.set_crawl_delay("r.example", 10)
    assert outbound.wait_for_host("r.example") == 0.0
    outbound.reset()
    assert outbound.get_crawl_delay("r.example") == 0.0
    assert outbound.wait_for_host("r.example") == 0.0


# --------------------------------- config ----------------------------------

def test_config_env_parsing_and_defaults(monkeypatch):
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "60")
    monkeypatch.setenv("OUTBOUND_BURST", "7")
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", " example.com, *.foo.org ,203.0.113.0/24 ")
    s = config.get_settings()
    assert s.outbound_per_host_per_min == 60
    assert s.outbound_burst == 7
    assert s.active_scope == "example.com, *.foo.org ,203.0.113.0/24"

    monkeypatch.delenv("OUTBOUND_PER_HOST_PER_MIN", raising=False)
    monkeypatch.delenv("OUTBOUND_BURST", raising=False)
    monkeypatch.delenv("TRACE_ACTIVE_SCOPE", raising=False)
    s = config.get_settings()
    assert s.outbound_per_host_per_min == 30
    assert s.outbound_burst == 5
    assert s.active_scope == ""


# ------------------------------- active scope -------------------------------

@pytest.mark.parametrize("target,scope,expected", [
    ("example.com", "example.com", True),
    ("www.example.com", "example.com", True),
    ("a.b.example.com", "example.com", True),
    ("notexample.com", "example.com", False),
    ("example.com.evil.net", "example.com", False),
    ("api.example.com", "*.example.com", True),
    ("deep.api.example.com", "*.example.com", True),
    ("example.com", "*.example.com", False),
    ("203.0.113.9", "203.0.113.0/24", True),
    ("203.0.114.9", "203.0.113.0/24", False),
    ("2606:4700::1111", "2606:4700::/32", True),
    ("2606:4701::1", "2606:4700::/32", False),
    ("www.example.com", "*.example.com,203.0.113.0/24", True),
    ("203.0.113.5", "*.example.com,203.0.113.0/24", True),
    ("198.51.100.5", "*.example.com,203.0.113.0/24", False),
    ("anything.example", "*", True),
    ("8.8.8.8", "*", True),
    ("example.com", "", False),
    ("8.8.8.8", "", False),
])
def test_active_scope_matching(target, scope, expected):
    assert config.active_scope_allows(target, scope=scope) is expected


def test_active_scope_helpers_and_url_targets():
    assert config.active_scope_configured("example.com") is True
    assert config.active_scope_configured("  , ") is False
    assert config.scope_allows_domain("example.com", "example.com") is True
    assert config.scope_allows_domain("www.example.com", "*.example.com") is True
    assert config.scope_allows_ip("203.0.113.7", "203.0.113.0/24") is True
    assert config.active_scope_allows("https://api.example.com/x", "example.com") is True
    assert config.active_scope_allows("api.example.com:8443", "example.com") is True
    assert config.active_scope_allows("[2606:4700::1111]", "2606:4700::/32") is True


def test_active_scope_reads_env(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "example.com")
    assert config.active_scope_allows("www.example.com") is True
    assert config.active_scope_allows("other.test") is False
    monkeypatch.delenv("TRACE_ACTIVE_SCOPE", raising=False)
    assert config.active_scope_configured() is False
    assert config.active_scope_allows("example.com") is False


# --------------------------- collectors integration ---------------------------

def test_host_probe_requires_configured_scope(monkeypatch):
    monkeypatch.delenv("TRACE_ACTIVE_SCOPE", raising=False)
    monkeypatch.setenv("TRACE_HOST_PROBE", "1")
    res = collectors.host_probe_source({"_target_type": "ip", "ip": "8.8.8.8"})
    assert res.status == "unavailable"
    assert "Active scope not configured" in (res.error or "")


def test_host_probe_denies_out_of_scope_target(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "example.com")
    monkeypatch.setenv("TRACE_HOST_PROBE", "1")
    called = []
    monkeypatch.setattr(collectors, "_tcp_probe",
                        lambda *a, **k: called.append(a) or None)
    res = collectors.host_probe_source({"_target_type": "domain", "domain": "other.test"})
    assert res.status == "unavailable"
    assert "not authorized" in (res.error or "").lower()
    assert called == []


def test_host_probe_authorized_domain_succeeds_without_network(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "example.com")
    monkeypatch.setenv("TRACE_HOST_PROBE", "1")
    monkeypatch.setattr(collectors, "_proxy_url", lambda: None)
    monkeypatch.setattr(collectors, "dns_records", lambda name, rdtypes=("A", "AAAA"):
                        [{"rdtype": "A", "value": "93.184.216.34"}])

    def fake_probe(ip, port, host="", proxy=None):
        return "SSH-2.0-OpenSSH_test" if port == 22 else None

    monkeypatch.setattr(collectors, "_tcp_probe", fake_probe)
    res = collectors.host_probe_source({"_target_type": "domain", "domain": "example.com"})
    assert res.status == "success"
    assert res.meta["probed"] == len(collectors.HOST_PROBE_PORTS)
    assert any(r["port"] == 22 and "OpenSSH" in r["banner"] for r in res.records)


def test_host_probe_authorized_ip_cidr_succeeds(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "93.184.216.0/24")
    monkeypatch.setenv("TRACE_HOST_PROBE", "1")
    monkeypatch.setattr(collectors, "_proxy_url", lambda: None)
    monkeypatch.setattr(collectors, "_tcp_probe",
                        lambda ip, port, host="", proxy=None:
                        "HTTP/1.1 200 OK" if port == 80 else None)
    res = collectors.host_probe_source({"_target_type": "ip", "ip": "93.184.216.34"})
    assert res.status == "success"
    assert res.records and res.records[0]["port"] == 80


def test_subdomain_enum_requires_configured_scope(monkeypatch):
    monkeypatch.delenv("TRACE_ACTIVE_SCOPE", raising=False)
    res = collectors.subdomain_enum_source({"_target_type": "domain", "domain": "example.com"})
    assert res.status == "unavailable"
    assert "Active scope not configured" in (res.error or "")


def test_subdomain_enum_denies_out_of_scope(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "example.com")
    called = []
    monkeypatch.setattr(collectors, "dns_records",
                        lambda *a, **k: called.append(a) or [])
    res = collectors.subdomain_enum_source({"_target_type": "domain", "domain": "other.test"})
    assert res.status == "unavailable"
    assert "not authorized" in (res.error or "").lower()
    assert called == []


def test_subdomain_enum_authorized_succeeds_with_stubbed_dns(monkeypatch):
    monkeypatch.setenv("TRACE_ACTIVE_SCOPE", "example.com")

    def fake_dns(name, rdtypes=("A", "AAAA", "CNAME", "MX", "NS", "TXT")):
        if name == "www.example.com":
            return [{"rdtype": "A", "value": "93.184.216.34"}]
        return []

    monkeypatch.setattr(collectors, "dns_records", fake_dns)
    monkeypatch.setattr(collectors, "_try_axfr", lambda d: ["db.example.com"])
    res = collectors.subdomain_enum_source({"_target_type": "domain", "domain": "example.com"})
    assert res.status == "success"
    names = {r["name"] for r in res.records}
    assert names == {"www.example.com", "db.example.com"}


def test_robots_crawl_delay_parser():
    text = "User-agent: *\nCrawl-delay: 5\n\nUser-agent: TRACE\nCrawl-delay: 2\n"
    assert collectors.robots_crawl_delay(text, collectors.TRACE_USER_AGENT) == 2.0
    assert collectors.robots_crawl_delay("User-agent: *\nCrawl-delay: 5\n", "OtherBot") == 5.0
    assert collectors.robots_crawl_delay("User-agent: *\nDisallow: /x\n",
                                         collectors.TRACE_USER_AGENT) is None


def test_check_robots_sets_outbound_crawl_delay(monkeypatch):
    monkeypatch.setenv("OUTBOUND_PER_HOST_PER_MIN", "600")
    monkeypatch.setattr(
        collectors.ssrf, "fetch_validated",
        lambda url, **kw: {"status_code": 200,
                           "content": b"User-agent: *\nCrawl-delay: 12\n",
                           "headers": {}})
    allowed, _reason, _excerpt, meta = collectors._check_robots("https://delay.example/page")
    assert allowed is True
    assert meta["robots"] == "allowed"
    assert outbound.get_crawl_delay("delay.example") == 12.0