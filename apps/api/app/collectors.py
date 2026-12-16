"""Real collectors + collection orchestration.

Registered sources (see SOURCE_REGISTRY): dns, rdap, crtsh, tls, web_fetch,
cisa_kev (+NVD when key set), ip_geo, darkweb_tor, web_search, wikidata,
sec_edgar, github_org, domain_discovery, crawler, wikipedia, commoncrawl,
mail_security, tech_fingerprint, asn_info, wayback, username_check,
subdomain_enum, host_probe, internetdb, phone_info, crypto_lookup,
media_metadata, passive_dns, hibp_breach (BYO key), virustotal (BYO key).

A failed source never aborts the others. Relationships are evidence-backed
observations (resolves_to, presents, references, hosts, ...); this code never
asserts confirmed ownership from a shared IP or certificate.
"""
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from . import outbound, ssrf
from .config import active_scope_allows, active_scope_configured, get_settings


def _proxy_url():
    """Configured clearnet egress proxy (TRACE_PROXY_URL) or None for direct."""
    try:
        return get_settings().trace_proxy_url or None
    except Exception:
        return None


def _http_client(**kwargs):
    """httpx.Client routed via TRACE_PROXY_URL when set (IP concealment)."""
    proxy = _proxy_url()
    if proxy:
        kwargs.setdefault("proxy", proxy)
    return httpx.Client(**kwargs)

EXCERPT_LIMIT = 4000

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,}$", re.IGNORECASE
)
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s\-().]{5,19}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")
ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
BTC_RE = re.compile(
    r"^(bc1[023456789acdefghjklmnpqrstuvwxyz]{11,71}"
    r"|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$"
)


def _now():
    return datetime.utcnow()


@dataclass
class SourceResult:
    source_id: str
    status: str  # success | failed | unavailable
    records: list = field(default_factory=list)
    error: str | None = None
    raw_text: str | None = None
    content_bytes: bytes | None = None
    meta: dict = field(default_factory=dict)

    def public(self):
        return {
            "source_id": self.source_id,
            "status": self.status,
            "error": self.error,
            "records": len(self.records),
            "meta": self.meta,
        }


# ----------------------------- normalization -----------------------------

def normalize_domain(value: str) -> str:
    v = value.strip().lower().rstrip(".")
    if "://" in v:
        v = urlparse(v).hostname or v
    v = v.split("/")[0].split(":")[0]
    return v


def normalize_url(value: str) -> str:
    v = value.strip()
    if "://" not in v:
        v = "https://" + v
    p = urlparse(v)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    port = p.port
    netloc = host
    if port and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{host}:{port}"
    path = p.path or "/"
    out = f"{scheme}://{netloc}{path}"
    if p.query:
        out += "?" + p.query
    return out


def classify_target(raw: str):
    """Return (target_type, ctx dict). Auto-detect by shape."""
    t = (raw or "").strip()
    if CVE_RE.match(t):
        cve = t.upper()
        return "vulnerability", {"cve_id": cve, "normalized": cve}
    _bare = t.split("://", 1)[1] if "://" in t else t
    _host = _bare.split("/")[0].split(":")[0].strip().lower().rstrip(".")
    if _host.endswith(".onion"):
        # Dark-web target: collected ONLY through Tor (see darkweb_tor_source).
        url = normalize_url(t if "://" in t else "http://" + t)
        return "onion", {"url": url, "host": _host, "normalized": url}
    if EMAIL_RE.match(t) and "://" not in t and "/" not in t:
        email = t.lower()
        domain = normalize_domain(email.rsplit("@", 1)[1])
        return "email", {"email": email, "domain": domain, "normalized": email}
    low = t.lower()
    if low.startswith("http://") or low.startswith("https://"):
        url = normalize_url(t)
        host = urlparse(url).hostname or ""
        return "url", {"url": url, "host": normalize_domain(host), "normalized": url}
    try:
        ip = ipaddress.ip_address(t)
        return "ip", {"ip": str(ip), "normalized": str(ip)}
    except ValueError:
        pass
    # Crypto wallets (before domain: bech32/base58 have no dot, 0x… is hex).
    if ETH_RE.match(t):
        return "crypto", {"address": t, "network": "ethereum",
                          "normalized": t.lower()}
    if BTC_RE.match(t):
        return "crypto", {"address": t, "network": "bitcoin", "normalized": t}
    # Phone (E.164-shaped). Require a +/00 prefix or >=10 digits so short
    # numeric IDs and dates stay free-text queries.
    _digits = re.sub(r"\D", "", t)
    if PHONE_RE.match(t) and 7 <= len(_digits) <= 15 and (
            t.startswith(("+", "00")) or len(_digits) >= 10):
        _norm = "+" + (_digits[2:] if t.startswith("00") else _digits)
        return "phone", {"phone": t, "normalized": _norm}
    # Explicit handles only: "@handle" or "username:handle" — bare words
    # stay queries so company names are never misread as usernames.
    _handle = ""
    if t.startswith("@"):
        _handle = t[1:].strip()
    elif t.lower().startswith(("username:", "user:", "handle:")):
        _handle = t.split(":", 1)[1].strip()
    if _handle and USERNAME_RE.match(_handle):
        return "username", {"username": _handle, "normalized": _handle.lower()}
    # host/path without scheme -> treat as URL if it contains a path
    if "/" in t and "." in t.split("/")[0]:
        url = normalize_url(t)
        host = urlparse(url).hostname or ""
        return "url", {"url": url, "host": normalize_domain(host), "normalized": url}
    domain = normalize_domain(t)
    if DOMAIN_RE.match(domain):
        return "domain", {"domain": domain, "normalized": domain}
    if t:
        # Free-text query (company name, phrase, keywords...): routed to the
        # universal research sources (web search, Wikidata, SEC, GitHub,
        # candidate-domain discovery) instead of a bare DNS lookup.
        return "query", {"query": t, "normalized": t.lower()}
    return "unknown", {"normalized": t.lower(), "raw": t}


# ----------------------------- DNS -----------------------------

def _doh_enabled() -> bool:
    """Use DNS-over-HTTPS when forced or whenever a proxy is configured."""
    try:
        s = get_settings()
        return bool(s.trace_use_doh or s.trace_proxy_url)
    except Exception:
        return False


def _doh_records(name: str, rdtypes=("A", "AAAA", "CNAME", "MX", "NS", "TXT")):
    """Cloudflare DoH lookup through the proxy-aware HTTP client.

    Same record shape as dns_records(). Used automatically when a proxy is
    configured so DNS queries don't leak to the local resolver/ISP.
    """
    type_codes = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16}
    out = []
    try:
        client_ctx = _http_client(timeout=10, headers={"accept": "application/dns-json"})
    except Exception:
        return out
    with client_ctx as client:
        for rdtype in rdtypes:
            try:
                resp = client.get(
                    "https://cloudflare-dns.com/dns-query",
                    params={"name": name, "type": rdtype})
                resp.raise_for_status()
                data = resp.json()
            except Exception:
                continue
            for ans in data.get("Answer", []) or []:
                if ans.get("type") != type_codes.get(rdtype):
                    continue
                val = str(ans.get("data") or "")
                if rdtype == "MX":
                    parts = val.split()
                    val = parts[-1] if parts else ""
                if rdtype in ("CNAME", "NS", "MX"):
                    val = val.rstrip(".")
                if rdtype == "TXT":
                    val = val.strip().strip('"')
                out.append({"rdtype": rdtype, "value": val})
    return out


def dns_records(name: str, rdtypes=("A", "AAAA", "CNAME", "MX", "NS", "TXT")):
    """Query DNS via dnspython; socket.gethostbyname fallback for A only."""
    if _doh_enabled():
        return _doh_records(name, rdtypes)
    records = []
    try:
        import dns.exception
        import dns.resolver
    except Exception:
        dns = None
    else:
        dns = True
    if dns:
        resolver = None
        for rdtype in rdtypes:
            try:
                import dns.resolver

                resolver = resolver or dns.resolver.Resolver()
                answers = resolver.resolve(name, rdtype, lifetime=5)
                for rdata in answers:
                    if rdtype == "MX":
                        value = str(rdata.exchange).rstrip(".")
                    elif rdtype in ("CNAME", "NS"):
                        value = str(rdata.target).rstrip(".")
                    elif rdtype == "TXT":
                        value = b"".join(rdata.strings).decode("utf-8", "ignore") \
                            if hasattr(rdata, "strings") else str(rdata)
                    else:
                        value = str(rdata.address) if hasattr(rdata, "address") else str(rdata)
                    records.append({"rdtype": rdtype, "value": value})
            except Exception:
                continue
        return records
    # Fallback (dnspython unavailable)
    if "A" in rdtypes:
        try:
            records.append({"rdtype": "A", "value": socket.gethostbyname(name)})
        except Exception:
            pass
    return records


def reverse_dns(ip: str):
    try:
        import dns.reversename
        import dns.resolver

        name = dns.reversename.from_address(ip)
        answers = dns.resolver.resolve(name, "PTR", lifetime=5)
        return [{"rdtype": "PTR", "value": str(rdata.target).rstrip(".")} for rdata in answers]
    except Exception:
        pass
    try:
        host, _aliases, _ips = socket.gethostbyaddr(ip)
        return [{"rdtype": "PTR", "value": host}] if host else []
    except Exception:
        return []


def dns_source(ctx) -> SourceResult:
    ttype = ctx.get("_target_type")
    try:
        if ttype == "ip":
            records = reverse_dns(ctx["ip"])
            hostname_note = "reverse DNS only"
        elif ttype == "email":
            records = dns_records(ctx["domain"], ("MX", "A", "AAAA", "TXT"))
        elif ttype == "url":
            records = dns_records(ctx["host"])
        else:
            records = dns_records(ctx.get("domain") or ctx["normalized"])
        transport = "doh" if _doh_enabled() else "direct"
        if records:
            return SourceResult("dns", "success", records=records,
                                meta={"query": ctx.get("normalized"),
                                      "dns_transport": transport})
        return SourceResult("dns", "unavailable", records=[],
                            error="No DNS records returned",
                            meta={"query": ctx.get("normalized"),
                                  "dns_transport": transport})
    except Exception as exc:
        return SourceResult("dns", "failed", records=[], error=str(exc)[:300])


# ----------------------------- RDAP -----------------------------

def _vcard_org_names(vcard_array):
    """Extract organization / formatted names from a jCard vcardArray.

    Only `org` and `fn` properties are considered (org preferred, fn as
    fallback) so metadata such as `version: 4.0` or `kind: individual` is
    never mistaken for an organization name.
    """
    orgs, fns = [], []
    try:
        entries = vcard_array[1]
    except Exception:
        return []
    if not isinstance(entries, (list, tuple)):
        return []
    for entry in entries:
        if not (isinstance(entry, (list, tuple)) and len(entry) >= 4):
            continue
        key = str(entry[0]).lower()
        if key not in ("org", "fn"):
            continue
        val = entry[3]
        if isinstance(val, list):
            val = " ".join(str(x) for x in val if x)
        val = str(val or "").strip()
        if not val:
            continue
        (orgs if key == "org" else fns).append(val)
    names = list(dict.fromkeys(orgs)) or list(dict.fromkeys(fns))
    return names


def rdap_source(ctx) -> SourceResult:
    ttype = ctx.get("_target_type")
    if ttype == "ip":
        url = f"https://rdap.org/ip/{ctx['ip']}"
    else:
        url = f"https://rdap.org/domain/{ctx['domain']}"
    try:
        with _http_client(timeout=15, follow_redirects=True,
                          headers={"Accept": "application/rdap+json"}) as client:
            resp = client.get(url)
        if resp.status_code == 404:
            return SourceResult("rdap", "unavailable", error="RDAP returned 404")
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        return SourceResult("rdap", "failed", error=str(exc)[:300])
    records = [{"handle": data.get("handle"), "ldhName": data.get("ldhName"),
                "status": data.get("status"), "events": data.get("events"),
                "type": data.get("objectClassName")}]
    orgs = []
    for ent in data.get("entities", []) or []:
        roles = ent.get("roles") or []
        names = _vcard_org_names(ent.get("vcardArray", []))
        for n in names:
            orgs.append({"name": n, "roles": roles})
    networks = []
    for net in data.get("networks", []) or []:
        networks.append({"handle": net.get("handle"), "cidr": net.get("cidr0_cidrs"),
                         "name": net.get("name")})
    records.append({"organizations": orgs, "networks": networks})
    # Note: no raw_text here; the JSON of the normalized records becomes the
    # evidence excerpt (the raw RDAP payload is far too large and would be
    # truncated mid-document).
    return SourceResult("rdap", "success", records=records,
                        meta={"rdap_url": url})


# ----------------------------- crt.sh -----------------------------

def crtsh_names(domain: str):
    """Return sorted unique names from crt.sh CT logs (may raise)."""
    with _http_client(timeout=20, follow_redirects=True) as client:
        resp = client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
        resp.raise_for_status()
        entries = resp.json()
    names = set()
    for e in entries or []:
        for fieldname in ("name_value", "common_name"):
            raw = e.get(fieldname) or ""
            for part in str(raw).splitlines():
                n = normalize_domain(part.strip().lstrip("*."))
                # CT logs contain non-DNS strings (e.g. certificate common
                # names like "Some Test Intermediate - example.com"); only
                # keep syntactically valid hostnames.
                if n and DOMAIN_RE.match(n):
                    names.add(n)
    return sorted(names)


def crtsh_source(ctx) -> SourceResult:
    domain = ctx["domain"]
    try:
        names = crtsh_names(domain)
    except Exception as exc:
        return SourceResult("crtsh", "failed", error=str(exc)[:300])
    records = [{"name_value": n} for n in names[:500]]
    return SourceResult("crtsh", "success", records=records,
                        meta={"subdomains_found": len(names)})


# ----------------------------- TLS -----------------------------

def _decode_der_cert(der: bytes) -> dict:
    try:
        import ssl as _ssl

        # stdlib helper requires a file; use a short-lived temp file.
        import os
        import tempfile

        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            os.write(fd, der)
            os.close(fd)
            return _ssl._ssl._test_decode_cert(path)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
    except Exception:
        return {}


def tls_source(ctx) -> SourceResult:
    """Inspect the live TLS certificate on host:443.

    SSRF-hardened: the host is validated through the SSRF module first (ALL
    resolved addresses must be public; localhost/metadata names and private
    IP literals are refused before any socket is opened). We then connect to
    a validated IP (not a fresh DNS lookup) with SNI = hostname and full
    certificate + hostname verification enabled. No unverified retry.
    """
    host = ctx.get("domain") or ctx.get("ip") or ctx.get("host")
    if not host:
        return SourceResult("tls", "unavailable", error="No host for TLS")
    host = host.strip().lower().rstrip(".")
    try:
        validated_ips = ssrf.resolve_public_ips(host)
    except ssrf.SSRFError as exc:
        return SourceResult("tls", "failed", error=f"SSRF blocked: {exc}")
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    der = None
    decoded = {}
    hexdigest = None
    last_exc = None
    for ip in validated_ips:
        raw_sock = None
        try:
            raw_sock = socket.create_connection((ip, 443), timeout=10)
            with context.wrap_socket(raw_sock, server_hostname=host) as sock:
                raw_sock = None  # owned by the wrapped socket now
                der = sock.getpeercert(binary_form=True)
            if der:
                hexdigest = hashlib.sha256(der).hexdigest()
                decoded = _decode_der_cert(der)
                break
        except Exception as exc:
            last_exc = exc
            der = None
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except Exception:
                    pass
            continue
    if not der:
        return SourceResult("tls", "failed",
                            error=str(last_exc)[:300] if last_exc else "No certificate received")
    sans = []
    for kind_val in decoded.get("subjectAltName", []) or []:
        if kind_val and kind_val[0] == "DNS":
            sans.append(normalize_domain(kind_val[1]))
    records = [{"fingerprint_sha256": hexdigest, "san": sorted(set(sans)),
                "subject": decoded.get("subject"), "issuer": decoded.get("issuer"),
                "notBefore": decoded.get("notBefore"), "notAfter": decoded.get("notAfter"),
                "serialNumber": decoded.get("serialNumber")}]
    return SourceResult("tls", "success", records=records,
                        meta={"host": host, "port": 443})


# ----------------------------- Web fetch -----------------------------

class _HTMLExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self._skip = 0
        self.text_parts = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self._in_title = True
        elif tag in ("script", "style", "noscript"):
            self._skip += 1
        if tag == "a":
            for k, v in attrs:
                if k == "href" and v:
                    self.links.append(v)

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in ("script", "style", "noscript") and self._skip > 0:
            self._skip -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            txt = data.strip()
            if txt:
                self.text_parts.append(txt)


TRACE_USER_AGENT = "TRACE/1.0 (OSINT evidence collector; respects robots.txt)"


def _robots_pattern_to_regex(pattern: str):
    """Convert a robots.txt path pattern (`*` wildcard, optional `$` anchor)."""
    anchored = pattern.endswith("$")
    pat = pattern[:-1] if anchored else pattern
    if not pat.startswith("/") and not pat.startswith("*"):
        pat = "/" + pat
    out = "".join(".*" if ch == "*" else re.escape(ch) for ch in pat)
    return re.compile("^" + out + ("$" if anchored else ""))


def parse_robots(text: str):
    """Parse robots.txt into [(agents, rules)] where rules=[(is_allow, pattern)].

    Consecutive User-agent lines share the rule block that follows them.
    Comments (#) and blank lines ignored. Empty Disallow/Allow values are
    no-ops (an empty `Disallow:` explicitly allows everything for that group).
    """
    groups = []
    agents, rules = [], []
    seen_rule = False
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip().lower()
        val = val.strip()
        if key == "user-agent":
            if seen_rule:
                groups.append((agents, rules))
                agents, rules, seen_rule = [], [], False
            if val:
                agents.append(val.lower())
        elif key in ("allow", "disallow"):
            if not agents:
                continue
            seen_rule = True
            if val == "":
                continue
            rules.append((key == "allow", val))
    if agents or rules:
        groups.append((agents, rules))
    return groups


def robots_allows(robots_text: str, path: str, user_agent: str = TRACE_USER_AGENT) -> bool:
    """RFC 9309-style evaluation for our user agent.

    - The most specific matching User-agent group wins (product-token substring
      match, case-insensitive; longer token wins); `*` is the fallback and is
      ignored when a specific group matches, even if that group has no rules.
    - Within the chosen rules, the longest matching Allow/Disallow pattern
      wins; on a tie Allow wins. No matching rule -> allowed.
    """
    groups = parse_robots(robots_text)
    ua = (user_agent or "").lower()
    wildcard = []
    specific_rules = None
    best_spec = -1
    for agents, rules in groups:
        for token in agents:
            if token == "*":
                wildcard.extend(rules)
            elif token and token in ua:
                if specific_rules is None or len(token) > best_spec:
                    best_spec = len(token)
                    specific_rules = list(rules)
                elif len(token) == best_spec:
                    specific_rules.extend(rules)
    rules = specific_rules if specific_rules is not None else wildcard
    if not rules:
        return True
    path = path or "/"
    best_len = -1
    allowed = True
    for allow, pattern in rules:
        try:
            rx = _robots_pattern_to_regex(pattern)
        except Exception:
            continue
        if rx.match(path):
            plen = len(pattern)
            if plen > best_len or (plen == best_len and allow):
                best_len = plen
                allowed = allow
    return allowed


def robots_crawl_delay(robots_text: str, user_agent: str = TRACE_USER_AGENT):
    """Parse non-standard ``Crawl-delay`` seconds for our user agent.

    Group selection mirrors robots_allows: the most specific matching
    User-agent group wins, with ``*`` as fallback. Returns float or None.
    """
    groups = []
    agents, delays, seen_directive = [], [], False
    for raw in (robots_text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip().lower()
        val = val.strip()
        if key == "user-agent":
            if seen_directive:
                groups.append((agents, delays))
                agents, delays, seen_directive = [], [], False
            if val:
                agents.append(val.lower())
        elif key in ("disallow", "allow", "crawl-delay"):
            if not agents:
                continue
            seen_directive = True
            if key == "crawl-delay":
                try:
                    d = float(val)
                except (TypeError, ValueError):
                    continue
                if d >= 0:
                    delays.append(d)
    if agents or delays:
        groups.append((agents, delays))
    ua = (user_agent or "").lower()
    wildcard, specific, best = [], None, -1
    for agent_tokens, group_delays in groups:
        for token in agent_tokens:
            if token == "*":
                wildcard.extend(group_delays)
            elif token and token in ua:
                if specific is None or len(token) > best:
                    best = len(token)
                    specific = list(group_delays)
                elif len(token) == best:
                    specific.extend(group_delays)
    chosen = specific if specific is not None else wildcard
    return max(chosen) if chosen else None


def _check_robots(url: str):
    """Fetch + evaluate robots.txt for `url` (SSRF-validated).

    Returns (allowed, reason, robots_excerpt, meta).
    Documented policy (RFC 9309-informed, conservative):
      - 2xx with parseable rules: enforced (incl. `Disallow: /` and named groups)
      - 4xx (e.g. 404/410): no robots.txt -> allowed
      - 5xx / network error / SSRF-blocked robots fetch: treated conservatively as
        NOT allowed (we cannot know the rules) and recorded in meta.
    """
    p = urlparse(url)
    robots_url = f"{p.scheme}://{p.netloc}/robots.txt"
    meta = {"robots_url": robots_url}
    try:
        r = ssrf.fetch_validated(robots_url, proxy=_proxy_url())
    except ssrf.SSRFError as exc:
        meta["robots"] = "blocked"
        return False, f"robots_unreachable: SSRF blocked fetching robots.txt: {exc}", "", meta
    except Exception as exc:
        meta["robots"] = "unreachable"
        return False, f"robots_unreachable: {str(exc)[:200]}", "", meta
    status = r["status_code"]
    excerpt = r["content"].decode("utf-8", "ignore")[:2000]
    if status >= 500:
        meta["robots"] = f"http_{status}"
        return False, f"robots_unreachable: robots.txt returned HTTP {status}", excerpt, meta
    if 400 <= status < 500:
        meta["robots"] = f"http_{status}_allow"
        return True, "robots_absent_allow", excerpt, meta
    # Honor robots.txt Crawl-delay per host (capped) via the outbound limiter;
    # every fetch_validated call then waits for that host before connecting.
    delay = robots_crawl_delay(excerpt, TRACE_USER_AGENT)
    if delay is not None and p.hostname:
        try:
            outbound.set_crawl_delay(p.hostname, min(delay, 60.0))
        except Exception:
            pass
    path = p.path or "/"
    if p.query:
        path = path + "?" + p.query
    allowed = robots_allows(excerpt, path, TRACE_USER_AGENT)
    meta["robots"] = "allowed" if allowed else "disallowed"
    if not allowed:
        return False, f"robots_disallowed: {path} disallowed by robots.txt for {TRACE_USER_AGENT}", excerpt, meta
    return True, "allowed", excerpt, meta


def web_fetch_source(ctx) -> SourceResult:
    url = ctx["url"]
    # 1) SSRF-validate the requested URL before any network activity.
    try:
        ssrf.validate_url(url)
    except ssrf.SSRFError as exc:
        return SourceResult("web_fetch", "failed", error=f"SSRF blocked: {exc}")
    # 2) robots.txt is fetched (SSRF-validated) and ENFORCED before the body:
    #    a disallowed path is never requested.
    allowed, reason, robots_excerpt, robots_meta = _check_robots(url)
    if not allowed:
        return SourceResult("web_fetch", "blocked", error=reason, meta=robots_meta)
    try:
        fetched = ssrf.fetch_validated(url, proxy=_proxy_url())
    except ssrf.SSRFError as exc:
        return SourceResult("web_fetch", "failed", error=f"SSRF blocked: {exc}")
    except Exception as exc:
        return SourceResult("web_fetch", "failed", error=str(exc)[:300])
    content = fetched["content"]
    content_hash = hashlib.sha256(content).hexdigest()
    ctype = (fetched["headers"].get("content-type") or "").lower()
    text = content.decode("utf-8", "ignore")
    title, text_excerpt, links = "", "", []
    if "html" in ctype or "<html" in text[:2000].lower():
        parser = _HTMLExtractor()
        try:
            parser.feed(text[:500_000])
        except Exception:
            pass
        title = " ".join(parser.title.split())[:500]
        text_excerpt = " ".join(parser.text_parts)[:8000]
        base_host = urlparse(fetched["final_url"]).hostname or ""
        for href in parser.links[:100]:
            abs_url = urljoin(fetched["final_url"], href)
            if urlparse(abs_url).hostname == base_host and \
                    urlparse(abs_url).scheme in ("http", "https"):
                links.append(normalize_url(abs_url))
        links = list(dict.fromkeys(links))[:20]
    records = [{
        "final_url": fetched["final_url"], "status_code": fetched["status_code"],
        "content_type": ctype, "content_hash": content_hash, "title": title,
        "text_excerpt": text_excerpt, "robots_excerpt": robots_excerpt,
        "links": links, "bytes": len(content),
    }]
    return SourceResult("web_fetch", "success", records=records,
                        content_bytes=content,
                        raw_text=text[:20000],
                        meta={"url": url, "content_hash": content_hash, **robots_meta})


# ----------------------------- IP geolocation -----------------------------

def _parse_geo(payload):
    """Normalize ipwho.is / ip-api payloads to {lat,lon,country,city,isp,as}."""
    if not isinstance(payload, dict):
        return None
    if payload.get("success") is False:
        return None
    try:
        lat = float(payload.get("lat", payload.get("latitude")))
        lon = float(payload.get("lon", payload.get("longitude")))
    except (TypeError, ValueError):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    conn = payload.get("connection") if isinstance(payload.get("connection"), dict) else {}
    return {
        "lat": lat, "lon": lon,
        "country": payload.get("country"),
        "city": payload.get("city"),
        "isp": payload.get("isp") or conn.get("isp") or conn.get("org"),
        "as": conn.get("asn") or payload.get("as"),
    }


def _geo_for_ip(ip: str):
    """Public-IP geolocation via ipwho.is (fallback ip-api). None on failure.

    Private/reserved addresses return None without any network call.
    """
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    if ssrf.is_blocked_ip(ip):
        return None
    for url in (f"https://ipwho.is/{ip}", f"http://ip-api.com/json/{ip}"):
        try:
            with _http_client(timeout=6) as client:
                resp = client.get(url)
                resp.raise_for_status()
                geo = _parse_geo(resp.json())
            if geo:
                return geo
        except Exception:
            continue
    return None


def ip_geo_source(ctx) -> SourceResult:
    ip = ctx.get("ip")
    if not ip:
        return SourceResult("ip_geo", "unavailable", error="No IP for geo lookup")
    geo = _geo_for_ip(ip)
    if not geo:
        return SourceResult("ip_geo", "unavailable",
                            error="Geolocation lookup returned no coordinates")
    return SourceResult("ip_geo", "success", records=[{"ip": ip, "geo": geo}],
                        meta={"ip": ip})


# ----------------------------- Dark web (Tor-only .onion) -----------------------------

_ONION_MENTION_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:onion|com|net|org|io|co|me|info|biz)\b", re.IGNORECASE)
_ONION_MENTION_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,255}\.[a-zA-Z]{2,}\b")
_ONION_ALLOWED_CTYPE_PREFIXES = ("text/", "application/json", "application/xhtml+xml")
_ONION_MAX_BYTES = 1024 * 1024


def darkweb_tor_source(ctx) -> SourceResult:
    """Collect a public .onion page through Tor SOCKS ONLY.

    Hard rules: no direct-connection fallback ever (that would leak the
    operator IP); text content types only (no binary/executable downloads);
    1MB cap; redirects only .onion->.onion. Stores sanitized metadata +
    text excerpt + mentions as evidence. Tor unreachable => failed result.
    """
    url = ctx.get("url") or ctx.get("normalized") or ""
    host = (urlparse(url).hostname or "").lower()
    if not host.endswith(".onion"):
        return SourceResult("darkweb_tor", "failed",
                            error="darkweb_tor requires a .onion URL")
    tor_proxy = ""
    try:
        tor_proxy = get_settings().trace_tor_socks_url or ""
    except Exception:
        tor_proxy = ""
    if not tor_proxy:
        return SourceResult("darkweb_tor", "failed", error="tor_unreachable: TRACE_TOR_SOCKS_URL not configured")
    current = url
    try:
        with httpx.Client(timeout=30, follow_redirects=False, proxy=tor_proxy,
                          headers={"User-Agent": TRACE_USER_AGENT}) as client:
            for hop in range(4):
                with client.stream("GET", current) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location") or ""
                        nxt = urljoin(current, loc)
                        if not (urlparse(nxt).hostname or "").lower().endswith(".onion"):
                            return SourceResult(
                                "darkweb_tor", "failed",
                                error="tor_unreachable: blocked redirect from .onion to non-onion host")
                        if hop >= 3:
                            return SourceResult("darkweb_tor", "failed",
                                                error="Too many redirects")
                        current = nxt
                        continue
                    ctype = (resp.headers.get("content-type") or "").lower()
                    if ctype and not ctype.startswith(_ONION_ALLOWED_CTYPE_PREFIXES):
                        return SourceResult(
                            "darkweb_tor", "failed",
                            error=f"unsupported_content_type: {ctype.split(';')[0]} (text only, no downloads)")
                    body = bytearray()
                    for chunk in resp.iter_bytes():
                        body.extend(chunk)
                        if len(body) > _ONION_MAX_BYTES:
                            break
                    content = bytes(body[:_ONION_MAX_BYTES])
                    break
            else:  # pragma: no cover
                return SourceResult("darkweb_tor", "failed", error="Too many redirects")
    except Exception as exc:
        # ConnectError and friends: Tor not running / circuit failed. NEVER
        # retry direct — that is the entire point of this collector.
        return SourceResult("darkweb_tor", "failed",
                            error=f"tor_unreachable: {str(exc)[:220]}")
    content_hash = hashlib.sha256(content).hexdigest()
    text = content.decode("utf-8", "ignore")
    title, text_excerpt = "", ""
    if "<html" in text[:4000].lower() or "html" in ctype:
        parser = _HTMLExtractor()
        try:
            parser.feed(text[:500_000])
        except Exception:
            pass
        title = " ".join(parser.title.split())[:500]
        text_excerpt = " ".join(parser.text_parts)[:8000]
    else:
        text_excerpt = " ".join(text.split())[:8000]
    mentions = {
        "domains": sorted(set(m.lower() for m in _ONION_MENTION_DOMAIN_RE.findall(text)))[:30],
        "emails": sorted(set(m.lower() for m in _ONION_MENTION_EMAIL_RE.findall(text)))[:20],
    }
    records = [{
        "final_url": current, "content_type": ctype, "content_hash": content_hash,
        "title": title, "text_excerpt": text_excerpt, "bytes": len(content),
        "onion": True, "mentions": mentions, "transport": "tor",
    }]
    return SourceResult("darkweb_tor", "success", records=records,
                        content_bytes=content, raw_text=text[:20000],
                        meta={"url": url, "final_url": current, "onion": True,
                              "transport": "tor", "mentions": mentions,
                              "content_hash": content_hash})


# ----------------------------- Egress / IP concealment probe -----------------------------

_EGRESS_CACHE = {"at": 0.0, "data": None}
_EGRESS_TTL_SECONDS = 60


def _probe_json(url: str, proxy=None):
    kw = dict(timeout=12, headers={"User-Agent": TRACE_USER_AGENT})
    if proxy:
        kw["proxy"] = proxy
    try:
        with httpx.Client(**kw) as client:
            resp = client.get(url)
            resp.raise_for_status()
            return resp.json(), None
    except Exception as exc:
        return None, str(exc)[:220]


def check_egress(force: bool = False) -> dict:
    """Report the operator's apparent exit IP direct / via proxy / via Tor.

    Proves (or honestly denies) IP concealment: clearnet exit IP via ipify
    direct and through TRACE_PROXY_URL, Tor exit via check.torproject.org.
    Cached 60s. Per-path failures are reported inline, never raised.
    """
    import time

    now = time.time()
    if not force and _EGRESS_CACHE["data"] and now - _EGRESS_CACHE["at"] < _EGRESS_TTL_SECONDS:
        return _EGRESS_CACHE["data"]
    settings = get_settings()
    proxy_url = settings.trace_proxy_url or None
    direct, direct_err = _probe_json("https://api.ipify.org/?format=json")
    proxied, proxy_err = (None, None)
    if proxy_url:
        proxied, proxy_err = _probe_json("https://api.ipify.org/?format=json", proxy=proxy_url)
    tor_data, tor_err = _probe_json(
        "https://check.torproject.org/api/ip", proxy=settings.trace_tor_socks_url or None)
    # check.torproject.org payload: {"IsTor": bool, "IP": "..."} (keys vary in case)
    tor_ip = None
    tor_is = False
    if isinstance(tor_data, dict):
        tor_ip = tor_data.get("IP") or tor_data.get("ip")
        tor_is = bool(tor_data.get("IsTor") or tor_data.get("is_tor"))
    result = {
        "clearnet": {
            "mode": "proxy" if proxy_url else "direct",
            "exit_ip": (proxied or {}).get("ip") if proxy_url else (direct or {}).get("ip"),
            "direct_exit_ip": (direct or {}).get("ip"),
            "error": (proxy_err if proxy_url else direct_err),
        },
        "tor": {
            "reachable": tor_data is not None,
            "exit_ip": tor_ip,
            "is_tor": tor_is,
            "error": tor_err,
        },
        "proxy_configured": bool(proxy_url),
        "checked_at": datetime.utcnow().isoformat() + "Z",
    }
    _EGRESS_CACHE["at"] = now
    _EGRESS_CACHE["data"] = result
    return result


# ----------------------------- Universal research (free-text queries) -----------------------------
#
# A free-text target (company name, phrase, keywords) is researched across
# five independent public sources. Each source is independently failable and
# stores its own evidence; nothing is asserted beyond what the source said.

_QUERY_STOPWORDS = {
    "the", "a", "an", "inc", "incorporated", "corp", "corporation", "company",
    "co", "ltd", "llc", "llp", "plc", "gmbh", "sarl", "sa", "holdings",
    "group", "international", "global", "industries", "solutions", "services",
}


def _query_words(query: str):
    return [w for w in re.findall(r"[a-z0-9]+", (query or "").lower())
            if w not in _QUERY_STOPWORDS]


def _candidate_domains(query: str):
    """Plausible domain candidates for a name query (bounded, deduped)."""
    words = _query_words(query)
    if not words:
        return []
    bases = []
    compact = "".join(words)
    hyphen = "-".join(words)
    if compact:
        bases.append(compact)
    if hyphen != compact:
        bases.append(hyphen)
    if len(words) > 1:
        bases.append(words[0])
    tlds = [".com", ".net", ".org", ".io", ".co", ".ai", ".dev", ".app"]
    out, seen = [], set()
    for base in bases:
        for tld in tlds:
            cand = f"{base}{tld}"
            if cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out[:24]


def _ddg_clean_url(href: str) -> str:
    from urllib.parse import parse_qs, unquote

    href = (href or "").strip()
    if "uddg=" in href:
        qs = parse_qs(urlparse("http://x" + href if href.startswith("//") else href).query)
        vals = qs.get("uddg")
        if vals:
            return unquote(vals[0])
    if href.startswith("//"):
        href = "https:" + href
    return href


def _parse_ddg_results(html_text: str):
    """Parse DuckDuckGo lite/html result pages into [{title,url,snippet,domain}]."""
    results = []
    anchor_re = re.compile(
        r"<a[^>]*class=['\"][^'\"]*result-(?:link|__a)[^'\"]*['\"][^>]*href=['\"]([^'\"]+)['\"][^>]*>(.*?)</a>",
        re.IGNORECASE | re.DOTALL)
    snippet_re = re.compile(
        r"class=['\"][^'\"]*(?:result-snippet|result__snippet)[^'\"]*['\"][^>]*>(.*?)</td>",
        re.IGNORECASE | re.DOTALL)
    snippet_alt_re = re.compile(
        r"class=['\"][^'\"]*(?:result-snippet|result__snippet)[^'\"]*['\"][^>]*>(.*?)</a>",
        re.IGNORECASE | re.DOTALL)
    snippets = [re.sub(r"<[^>]+>", "", s).strip()
                for s in snippet_re.findall(html_text or "")]
    if not snippets:
        snippets = [re.sub(r"<[^>]+>", "", s).strip()
                    for s in snippet_alt_re.findall(html_text or "")]
    for i, m in enumerate(anchor_re.finditer(html_text or "")):
        url = _ddg_clean_url(m.group(1))
        title = re.sub(r"<[^>]+>", "", m.group(2)).strip()
        if not url or not title:
            continue
        host = (urlparse(url).hostname or "").lower()
        if "duckduckgo.com" in host:
            continue
        results.append({
            "title": title[:500], "url": url, "domain": host,
            "snippet": (snippets[i][:600] if i < len(snippets) else ""),
        })
        if len(results) >= 10:
            break
    return results


def _parse_bing_results(html_text: str):
    results = []
    blocks = re.findall(r'<li class="b_algo".*?</li>', html_text or "",
                        re.IGNORECASE | re.DOTALL)
    for block in blocks[:10]:
        m = re.search(r'<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
                      block, re.IGNORECASE | re.DOTALL)
        if not m:
            continue
        url = m.group(1)
        title = re.sub(r"<[^>]+>", "", m.group(2)).strip()
        snip = re.search(r"<p[^>]*>(.*?)</p>", block, re.IGNORECASE | re.DOTALL)
        snippet = re.sub(r"<[^>]+>", "", snip.group(1)).strip() if snip else ""
        host = (urlparse(url).hostname or "").lower()
        if not url or not title or "bing.com" in host or "microsoft.com" in host:
            continue
        results.append({"title": title[:500], "url": url, "domain": host,
                        "snippet": snippet[:600]})
    return results


_BRAVE_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")


def _parse_brave_results(html_text: str):
    results = []
    pat = re.compile(
        r'<a[^>]*href="(https?://[^"]+)"[^>]*>(?:(?!</a>).)*?'
        r'search-snippet-title[^>]*?(?:title="([^"]+)">([^<]*)|>([^<]+)<)',
        re.IGNORECASE | re.DOTALL)
    snip_re = re.compile(
        r'generic-snippet[^>]*>.*?<div class="content[^"]*">(.*?)</div>',
        re.IGNORECASE | re.DOTALL)
    seen = set()
    for m in pat.finditer(html_text or ""):
        url = m.group(1)
        title = (m.group(2) or m.group(3) or m.group(4) or "").strip()
        host = (urlparse(url).hostname or "").lower()
        if not url or not title or url in seen or "brave.com" in host:
            continue
        seen.add(url)
        tail = (html_text or "")[m.end():m.end() + 900]
        sm = snip_re.search(tail)
        snippet = re.sub(r"<[^>]+>", "", sm.group(1)).strip() if sm else ""
        results.append({"title": title[:500], "url": url, "domain": host,
                        "snippet": snippet[:600]})
        if len(results) >= 10:
            break
    return results


def web_search_source(ctx) -> SourceResult:
    query = ctx.get("query") or ctx.get("normalized") or ""
    last_err = None
    endpoints = [
        ("https://search.brave.com/search", _parse_brave_results, {}, _BRAVE_UA),
        ("https://lite.duckduckgo.com/lite/", _parse_ddg_results, {}, TRACE_USER_AGENT),
        ("https://html.duckduckgo.com/html/", _parse_ddg_results, {}, TRACE_USER_AGENT),
        # setlang=en/cc=US: without it Bing serves a locale interstitial with
        # no result blocks (observed live: 0 b_algo in ~95KB).
        ("https://www.bing.com/search", _parse_bing_results,
         {"setlang": "en", "cc": "us"}, TRACE_USER_AGENT),
    ]
    for url, parser, extra, ua in endpoints:
        try:
            with _http_client(timeout=25, follow_redirects=True,
                              headers={"User-Agent": ua}) as client:
                resp = client.get(url, params={"q": query, **extra})
                resp.raise_for_status()
                results = parser(resp.text)
            if results:
                return SourceResult("web_search", "success", records=results,
                                    meta={"query": query, "endpoint": url,
                                          "results": len(results)})
            last_err = "no parseable results (upstream layout change or block)"
        except Exception as exc:
            last_err = str(exc)[:240]
    return SourceResult("web_search", "failed", error=last_err or "web search failed",
                        meta={"query": query})


_WIKIMEDIA_UA = "TRACE-OSINT/1.0 (OSINT research workstation; contact@trace.local)"


def _wd_get(params):
    # Wikimedia robot policy requires a descriptive UA with contact info;
    # generic crawler UAs are 403'd.
    with _http_client(timeout=20, headers={"User-Agent": _WIKIMEDIA_UA,
                                           "Accept": "application/json"}) as client:
        resp = client.get("https://www.wikidata.org/w/api.php", params=params)
        resp.raise_for_status()
        return resp.json()


def _wd_claim_label(claims, prop, cache):
    vals = claims.get(prop) or []
    labels = []
    for claim in vals:
        try:
            v = claim["mainsnak"]["datavalue"]["value"]
        except Exception:
            continue
        if isinstance(v, dict) and v.get("id"):
            qid = v["id"]
            if qid not in cache:
                try:
                    data = _wd_get({"action": "wbgetentities", "ids": qid,
                                    "format": "json", "props": "labels"})
                    cache[qid] = (data.get("entities", {}).get(qid, {})
                                  .get("labels", {}).get("en", {}).get("value") or qid)
                except Exception:
                    cache[qid] = qid
            labels.append(cache[qid])
        elif isinstance(v, str):
            labels.append(v[:80])
    return labels


def _wd_claim_string(claims, prop):
    vals = claims.get(prop) or []
    for claim in vals:
        try:
            v = claim["mainsnak"]["datavalue"]["value"]
            return str(v)
        except Exception:
            continue
    return None


def wikidata_source(ctx) -> SourceResult:
    query = ctx.get("query") or ctx.get("normalized") or ""
    try:
        found = _wd_get({"action": "wbsearchentities", "search": query,
                         "language": "en", "format": "json", "limit": 5})
        hits = found.get("search") or []
        if not hits:
            return SourceResult("wikidata", "unavailable",
                                error="No Wikidata entity matched the query",
                                meta={"query": query})
        qid = hits[0]["id"]
        data = _wd_get({"action": "wbgetentities", "ids": qid, "format": "json",
                        "props": "claims|labels|descriptions|sitelinks"})
        ent = data.get("entities", {}).get(qid, {})
        claims = ent.get("claims", {})
        cache: dict = {}
        label = (ent.get("labels", {}).get("en", {}) or {}).get("value") or hits[0].get("label")
        desc = (ent.get("descriptions", {}).get("en", {}) or {}).get("value")
        _instance_labels = _wd_claim_label(claims, "P31", cache)
        _is_human = any("human" in str(x).lower() for x in _instance_labels)
        record = {
            "qid": qid, "label": label, "description": desc,
            "website": _wd_claim_string(claims, "P856"),
            "inception": _wd_claim_string(claims, "P571"),
            "employees": _wd_claim_string(claims, "P1128"),
            "industry": _wd_claim_label(claims, "P452", cache),
            "headquarters": _wd_claim_label(claims, "P159", cache) or _wd_claim_label(claims, "P131", cache),
            "founders": _wd_claim_label(claims, "P112", cache),
            "leaders": _wd_claim_label(claims, "P169", cache),
            "owned_by": _wd_claim_label(claims, "P127", cache),
            "wikipedia_title": (ent.get("sitelinks", {}).get("enwiki", {}) or {}).get("title"),
            "other_matches": [h.get("label") for h in hits[1:4]],
            # Person (human) depth — public-figure claims only.
            "is_human": _is_human,
            "birth_date": _wd_claim_string(claims, "P569"),
            "birth_place": _wd_claim_label(claims, "P19", cache),
            "citizenship": _wd_claim_label(claims, "P27", cache),
            "occupations": _wd_claim_label(claims, "P106", cache),
            "party": _wd_claim_label(claims, "P102", cache),
            "social": {"twitter": _wd_claim_string(claims, "P2002"),
                       "facebook": _wd_claim_string(claims, "P2013")},
        }
        return SourceResult("wikidata", "success", records=[record],
                            meta={"query": query, "qid": qid})
    except Exception as exc:
        return SourceResult("wikidata", "failed", error=str(exc)[:300],
                            meta={"query": query})


_SEC_TICKERS_CACHE = {"at": 0.0, "data": None}


def _sec_norm(name: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (name or "").upper())


def _sec_match(tickers, query):
    q = _sec_norm(query)
    if not q or not isinstance(tickers, dict):
        return None
    best = None
    for row in tickers.values():
        if not isinstance(row, dict):
            continue
        title = _sec_norm(str(row.get("title") or ""))
        if not title:
            continue
        if title == q:
            return row
        if q in title or title in q:
            if best is None or len(title) < len(_sec_norm(str(best.get("title") or ""))):
                best = row
    return best


def sec_edgar_source(ctx) -> SourceResult:
    query = ctx.get("query") or ctx.get("normalized") or ""
    import time as _time

    ua = os.getenv("SEC_USER_AGENT", "TRACE OSINT research contact@trace.local")
    headers = {"User-Agent": ua, "Accept-Encoding": "gzip, deflate",
               "Host": "www.sec.gov"}
    try:
        if _SEC_TICKERS_CACHE["data"] is None or _time.time() - _SEC_TICKERS_CACHE["at"] > 3600:
            with _http_client(timeout=30, headers=headers) as client:
                resp = client.get("https://www.sec.gov/files/company_tickers.json")
                resp.raise_for_status()
                _SEC_TICKERS_CACHE["data"] = resp.json()
                _SEC_TICKERS_CACHE["at"] = _time.time()
        match = _sec_match(_SEC_TICKERS_CACHE["data"], query)
        if not match:
            return SourceResult("sec_edgar", "unavailable",
                                error="No SEC company-tickers match for the query",
                                meta={"query": query})
        cik = int(match["cik_str"])
        sub_headers = {"User-Agent": ua, "Accept-Encoding": "gzip, deflate",
                       "Host": "data.sec.gov"}
        with _http_client(timeout=20, headers=sub_headers) as client:
            resp = client.get(f"https://data.sec.gov/submissions/CIK{cik:010d}.json")
            resp.raise_for_status()
            sub = resp.json()
        record = {
            "cik": cik, "name": sub.get("name") or match.get("title"),
            "ticker": match.get("ticker"), "exchange": match.get("exchange"),
            "sic_description": sub.get("sicDescription"),
            "tickers": (sub.get("tickers") or [])[:5],
            "exchanges": (sub.get("exchanges") or [])[:5],
            "website": sub.get("website"),
            "former_names": (sub.get("formerNames") or [])[:5],
            "filings_recent_count": len((sub.get("filings", {}).get("recent", {})
                                         .get("accessionNumber") or [])),
        }
        return SourceResult("sec_edgar", "success", records=[record],
                            meta={"query": query, "cik": cik})
    except Exception as exc:
        return SourceResult("sec_edgar", "failed", error=str(exc)[:300],
                            meta={"query": query})


def github_org_source(ctx) -> SourceResult:
    query = ctx.get("query") or ctx.get("normalized") or ""
    headers = {"User-Agent": TRACE_USER_AGENT, "Accept": "application/vnd.github+json"}
    records = []
    try:
        with _http_client(timeout=20, headers=headers) as client:
            r1 = client.get("https://api.github.com/search/users",
                            params={"q": f"{query} type:org", "per_page": 5})
            if r1.status_code == 403:
                return SourceResult("github_org", "failed",
                                    error="GitHub search rate-limited (403); retry later without a token forbids bulk use",
                                    meta={"query": query})
            r1.raise_for_status()
            for it in (r1.json().get("items") or [])[:5]:
                records.append({"kind": "org", "login": it.get("login"),
                                "html_url": it.get("html_url"),
                                "avatar_url": it.get("avatar_url"),
                                "public_repos": it.get("public_repos")})
            # People search (public GitHub users matching the name)
            r0 = client.get("https://api.github.com/search/users",
                            params={"q": query, "per_page": 5})
            if r0.status_code == 200:
                for it in (r0.json().get("items") or [])[:5]:
                    records.append({"kind": "user", "login": it.get("login"),
                                    "html_url": it.get("html_url"),
                                    "avatar_url": it.get("avatar_url"),
                                    "public_repos": it.get("public_repos")})
            r2 = client.get("https://api.github.com/search/repositories",
                            params={"q": query, "per_page": 5, "sort": "stars"})
            if r2.status_code == 200:
                for it in (r2.json().get("items") or [])[:5]:
                    records.append({"kind": "repo", "full_name": it.get("full_name"),
                                    "html_url": it.get("html_url"),
                                    "description": (it.get("description") or "")[:300],
                                    "stars": it.get("stargazers_count")})
    except Exception as exc:
        return SourceResult("github_org", "failed", error=str(exc)[:300],
                            meta={"query": query})
    if not records:
        return SourceResult("github_org", "unavailable",
                            error="GitHub search returned no org/repo matches",
                            meta={"query": query})
    return SourceResult("github_org", "success", records=records,
                        meta={"query": query, "records": len(records)})


def domain_discovery_source(ctx) -> SourceResult:
    query = ctx.get("query") or ctx.get("normalized") or ""
    confirmed = []
    for cand in _candidate_domains(query):
        try:
            recs = dns_records(cand, ("A", "AAAA", "MX"))
        except Exception:
            recs = []
        addrs = [r["value"] for r in recs if r.get("rdtype") in ("A", "AAAA")]
        mxs = [r["value"] for r in recs if r.get("rdtype") == "MX"]
        if not addrs and not mxs:
            continue
        geo = _geo_for_ip(addrs[0]) if addrs else None
        confirmed.append({"domain": cand, "addresses": addrs[:4], "mx": mxs[:2],
                          "geo": geo})
        if len(confirmed) >= 6:
            break
    if not confirmed:
        return SourceResult("domain_discovery", "unavailable",
                            error="No candidate domain resolved (A/AAAA/MX)",
                            meta={"query": query})
    return SourceResult("domain_discovery", "success", records=confirmed,
                        meta={"query": query, "candidates_checked": len(_candidate_domains(query))})


# ----------------------------- Own crawler (first-party index) -----------------------------
#
# TRACE's own discovery crawler: no third-party search API in the loop.
# Seeds come from the target itself (domain/URL) or, for free-text queries,
# from domains discovered by the other first-party sources in the same run
# (candidate domains, Wikidata official website, web-search hits). Crawling
# is polite and bounded: same-host only, depth <= 2, per-host delay,
# robots.txt enforced (cached per host), SSRF-validated fetches only.
# Crawler outbound politeness is governed by robots.txt Crawl-delay + the
# outbound limiter + SSRF pinning (not the active-scope allowlist, which
# applies to host_probe/subdomain_enum active probing).
# Pages land in the local evidence store and are ranked by the local BM25
# search index (see routes.search) — coverage is exactly what was crawled.

def _crawl_max_pages() -> int:
    try:
        return max(1, min(60, int(os.getenv("TRACE_CRAWL_MAX_PAGES", "12"))))
    except ValueError:
        return 12


def _seed_urls(ctx):
    seeds = ctx.get("_seeds") or []
    urls = []
    for s in seeds:
        s = str(s or "").strip()
        if not s:
            continue
        urls.append(normalize_url(s if "://" in s else f"https://{s}/"))
    if not urls:
        if ctx.get("url"):
            urls.append(ctx["url"])
        elif ctx.get("domain"):
            urls.append(f"https://{ctx['domain']}/")
        elif ctx.get("host"):
            urls.append(f"https://{ctx['host']}/")
        elif ctx.get("query"):
            for cand in _candidate_domains(ctx["query"])[:8]:
                try:
                    recs = dns_records(cand, ("A", "AAAA", "MX"))
                except Exception:
                    recs = []
                if recs:
                    urls.append(f"https://{cand}/")
                    if len(urls) >= 3:
                        break
    # bound: at most 3 seed hosts
    hosts, out = set(), []
    for u in urls:
        h = (urlparse(u).hostname or "").lower()
        if h and h not in hosts:
            hosts.add(h)
            out.append(u)
        if len(hosts) >= 3 and out and h not in hosts:
            continue
    return out[:3]


def crawler_source(ctx) -> SourceResult:
    seeds = _seed_urls(ctx)
    if not seeds:
        return SourceResult("crawler", "unavailable",
                            error="No crawlable seed URLs (no confirmed domains)",
                            meta={"query": ctx.get("query") or ctx.get("normalized")})
    max_pages = _crawl_max_pages()
    pages: list[dict] = []
    visited: set[str] = set()
    robots_cache: dict[str, tuple] = {}

    def _robots_ok(url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        if host not in robots_cache:
            allowed, reason, excerpt, _meta = _check_robots(url)
            robots_cache[host] = (allowed, reason, excerpt)
            return allowed
        allowed, _reason, excerpt = robots_cache[host]
        if not allowed:
            return False
        if excerpt:
            p = urlparse(url)
            path = (p.path or "/") + (f"?{p.query}" if p.query else "")
            return robots_allows(excerpt, path, TRACE_USER_AGENT)
        return allowed

    for seed_url in seeds:
        if len(pages) >= max_pages:
            break
        seed_host = (urlparse(seed_url).hostname or "").lower()
        if not seed_host:
            continue
        queue: list[tuple[str, int]] = [(seed_url, 0)]
        # Sitemap seeds first (same-host <loc> entries, bounded).
        try:
            sm_url = f"https://{seed_host}/sitemap.xml"
            if _robots_ok(sm_url):
                sm = ssrf.fetch_validated(sm_url, proxy=_proxy_url())
                if sm["status_code"] == 200:
                    locs = re.findall(r"<loc>\s*([^<]+?)\s*</loc>",
                                      sm["content"].decode("utf-8", "ignore"))
                    for loc in locs[:10]:
                        loc_norm = normalize_url(loc)
                        if (urlparse(loc_norm).hostname or "").lower() == seed_host:
                            queue.append((loc_norm, 0))
        except Exception:
            pass
        last_fetch = 0.0
        while queue and len(pages) < max_pages:
            url, depth = queue.pop(0)
            norm = normalize_url(url)
            if norm in visited:
                continue
            visited.add(norm)
            if (urlparse(norm).hostname or "").lower() != seed_host:
                continue
            if not _robots_ok(norm):
                continue
            wait = 0.3 - (time.time() - last_fetch)
            if wait > 0:
                time.sleep(wait)
            try:
                fetched = ssrf.fetch_validated(norm, proxy=_proxy_url())
            except Exception:
                last_fetch = time.time()
                continue
            last_fetch = time.time()
            content = fetched["content"]
            ctype = (fetched["headers"].get("content-type") or "").lower()
            text = content.decode("utf-8", "ignore")
            if "html" not in ctype and "<html" not in text[:2000].lower() \
                    and "text/plain" not in ctype:
                continue
            title, text_excerpt, links = "", "", []
            if "<html" in text[:4000].lower() or "html" in ctype:
                parser = _HTMLExtractor()
                try:
                    parser.feed(text[:500_000])
                except Exception:
                    pass
                title = " ".join(parser.title.split())[:500]
                text_excerpt = " ".join(parser.text_parts)[:8000]
                for href in parser.links[:100]:
                    abs_url = urljoin(fetched["final_url"], href)
                    if (urlparse(abs_url).hostname or "").lower() == seed_host \
                            and urlparse(abs_url).scheme in ("http", "https"):
                        links.append(normalize_url(abs_url))
                links = list(dict.fromkeys(links))[:20]
            else:
                text_excerpt = " ".join(text.split())[:8000]
            pages.append({
                "url": norm, "final_url": fetched["final_url"],
                "title": title, "text_excerpt": text_excerpt,
                "links": links, "depth": depth, "seed_host": seed_host,
                "status_code": fetched["status_code"], "bytes": len(content),
            })
            if depth < 2:
                for link in links:
                    if link not in visited:
                        queue.append((link, depth + 1))
    if not pages:
        return SourceResult("crawler", "unavailable",
                            error="Crawl fetched no pages (robots/blocked/unreachable seeds)",
                            meta={"seeds": seeds})
    raw_text = "\n".join(f"{p['title']}\n{p['text_excerpt']}" for p in pages)[:20000]
    return SourceResult(
        "crawler", "success", records=pages, raw_text=raw_text,
        meta={"seeds": seeds, "pages_crawled": len(pages),
              "pages": [{"url": p["final_url"], "title": p["title"],
                         "excerpt": p["text_excerpt"][:1500]} for p in pages]})


# ----------------------------- Wikipedia + Common Crawl -----------------------------

def wikipedia_source(ctx) -> SourceResult:
    query = ctx.get("query") or ctx.get("normalized") or ""
    try:
        with _http_client(timeout=20, headers={"User-Agent": _WIKIMEDIA_UA,
                                               "Accept": "application/json"}) as client:
            resp = client.get("https://en.wikipedia.org/w/api.php", params={
                "action": "query", "generator": "search", "gsrsearch": query,
                "gsrlimit": 5, "prop": "extracts", "exintro": 1,
                "explaintext": 1, "format": "json", "formatversion": 2})
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        return SourceResult("wikipedia", "failed", error=str(exc)[:300],
                            meta={"query": query})
    pages = ((data.get("query") or {}).get("pages") or [])
    pages = sorted(pages, key=lambda p: p.get("index", 99))
    records = []
    for pg in pages[:5]:
        title = pg.get("title") or ""
        if not title:
            continue
        records.append({
            "title": title,
            "url": "https://en.wikipedia.org/wiki/" + title.replace(" ", "_"),
            "extract": (pg.get("extract") or "")[:700],
            "pageid": pg.get("pageid"),
        })
    if not records:
        return SourceResult("wikipedia", "unavailable",
                            error="Wikipedia search returned no pages",
                            meta={"query": query})
    return SourceResult("wikipedia", "success", records=records,
                        meta={"query": query, "results": len(records)})


def _parse_cc_index(text: str):
    records = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        url = obj.get("url") or ""
        if url:
            records.append({"url": url, "timestamp": obj.get("timestamp"),
                            "status": obj.get("status"),
                            "mime": obj.get("mime")})
    return records


def commoncrawl_source(ctx) -> SourceResult:
    """Query the Common Crawl index (free, no key) for pages on candidate
    domains derived from the query — first-party URL discovery at web scale."""
    query = ctx.get("query") or ctx.get("normalized") or ""
    candidates = []
    if ctx.get("domain"):
        candidates = [ctx["domain"]]
    elif ctx.get("query"):
        candidates = _candidate_domains(query)[:3]
    if not candidates:
        return SourceResult("commoncrawl", "unavailable",
                            error="No candidate domains to look up",
                            meta={"query": query})
    try:
        with _http_client(timeout=30, headers={"User-Agent": TRACE_USER_AGENT}) as client:
            coll = client.get("https://index.commoncrawl.org/collinfo.json")
            coll.raise_for_status()
            collections = coll.json()
            coll_id = collections[0]["id"] if collections else None
            if not coll_id:
                return SourceResult("commoncrawl", "unavailable",
                                    error="Common Crawl collinfo empty", meta={"query": query})
            records = []
            for dom in candidates:
                r = client.get(
                    f"https://index.commoncrawl.org/{coll_id}-index",
                    params=[("url", f"{dom}/*"), ("output", "json"),
                            ("limit", "20"), ("filter", "statuscode:200"),
                            ("filter", "mime:text/html")])
                if r.status_code != 200:
                    continue
                for rec in _parse_cc_index(r.text)[:8]:
                    rec["source_domain"] = dom
                    records.append(rec)
                if len(records) >= 15:
                    break
    except Exception as exc:
        return SourceResult("commoncrawl", "failed", error=str(exc)[:300],
                            meta={"query": query})
    if not records:
        return SourceResult("commoncrawl", "unavailable",
                            error="No indexed pages found for candidate domains",
                            meta={"query": query, "collection": coll_id})
    return SourceResult("commoncrawl", "success", records=records[:15],
                        meta={"query": query, "collection": coll_id,
                              "candidates": candidates})


# ----------------------------- Mail security, tech fingerprint, ASN, Wayback -----------------------------

def _parse_mail_security(dns_by_name: dict) -> dict:
    """dns_by_name: {query_name: [(rdtype, value), ...]} -> posture summary."""
    def _txts(name):
        return [v for (rt, v) in dns_by_name.get(name, []) if rt == "TXT"]

    spf = next((v for v in _txts("_root") if v.startswith("v=spf1")), None)
    dmarc_raw = next((v for v in _txts("_dmarc") if "v=DMARC1" in v), None)
    dmarc_policy = None
    if dmarc_raw:
        m = re.search(r"p=([a-z]+)", dmarc_raw)
        dmarc_policy = m.group(1) if m else None
    dkim = bool(_txts("google._domainkey") or _txts("default._domainkey")
                or _txts("selector1._domainkey"))
    mx = [v for (rt, v) in dns_by_name.get("_root", []) if rt == "MX"]
    return {
        "spf": spf, "dmarc": dmarc_raw, "dmarc_policy": dmarc_policy,
        "dkim_present": dkim, "mx": mx[:5],
        "posture": ("strong" if dmarc_policy in ("reject", "quarantine") and spf and dkim
                    else "partial" if (spf or dmarc_raw) else "weak"),
    }


def mail_security_source(ctx) -> SourceResult:
    domain = ctx.get("domain") or ctx.get("host") or ""
    if not domain and ctx.get("query"):
        cands = [c for c in _candidate_domains(ctx["query"])[:3]
                 if dns_records(c, ("A", "MX"))]
        domain = cands[0] if cands else ""
    if not domain:
        return SourceResult("mail_security", "unavailable", error="No domain to analyze")
    by_name = {}
    for label, name in (("_root", domain), ("_dmarc", f"_dmarc.{domain}"),
                        ("google._domainkey", f"google._domainkey.{domain}"),
                        ("default._domainkey", f"default._domainkey.{domain}"),
                        ("selector1._domainkey", f"selector1._domainkey.{domain}")):
        try:
            by_name[label] = [(r["rdtype"], r["value"]) for r in dns_records(name, ("TXT", "MX"))]
        except Exception:
            by_name[label] = []
    posture = _parse_mail_security(by_name)
    return SourceResult("mail_security", "success",
                        records=[{"domain": domain, **posture}],
                        meta={"domain": domain})


def _parse_tech_fingerprint(html_text: str, headers: dict) -> dict:
    low = (html_text or "")[:200_000]
    scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)', low, re.I)
    script_hosts = sorted({(urlparse(u).hostname or "") for u in scripts if urlparse(u).hostname})[:8]
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]*content=["\']([^"\']+)', low, re.I)
    frameworks = []
    for sig, label in (("wp-content", "WordPress"), ("wp-includes", "WordPress"),
                       ("__next", "Next.js"), ("react", "React"),
                       ("angular", "Angular"), ("vue", "Vue"),
                       ("shopify", "Shopify"), ("wix", "Wix")):
        if sig in low.lower() and label not in frameworks:
            frameworks.append(label)
    return {
        "server": (headers.get("server") or headers.get("Server") or "")[:120],
        "powered_by": (headers.get("x-powered-by") or headers.get("X-Powered-By") or "")[:120],
        "generator": gen.group(1)[:120] if gen else None,
        "script_hosts": script_hosts,
        "frameworks": frameworks,
    }


def _mmh3_x86_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32 (signed), pure stdlib. Shodan's favicon hash is
    this over the BASE64-encoded favicon bytes — the classic bug is
    hashing the raw file instead."""
    mask = 0xFFFFFFFF
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & mask
    length = len(data)
    blocks = length // 4

    def _rotl(x, r):
        return ((x << r) | (x >> (32 - r))) & mask

    for i in range(blocks):
        k = int.from_bytes(data[i * 4:i * 4 + 4], "little")
        k = (k * c1) & mask
        k = _rotl(k, 15)
        k = (k * c2) & mask
        h ^= k
        h = _rotl(h, 13)
        h = (h * 5 + 0xE6546B64) & mask
    tail = data[blocks * 4:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & mask
        k = _rotl(k, 15)
        k = (k * c2) & mask
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & mask
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & mask
    h ^= h >> 16
    return h - 0x100000000 if h >= 0x80000000 else h


def _favicon_hashes(content: bytes) -> dict:
    import base64

    return {
        "mmh3_shodan": _mmh3_x86_32(base64.b64encode(content)),
        "md5": hashlib.md5(content, usedforsecurity=False).hexdigest(),
        "sha256_16": hashlib.sha256(content).hexdigest()[:16],
    }


def tech_fingerprint_source(ctx) -> SourceResult:
    seed = ctx.get("url") or ""
    domain = ctx.get("domain") or ctx.get("host") or ""
    if not seed and ctx.get("query"):
        cands = [c for c in _candidate_domains(ctx["query"])[:3]
                 if dns_records(c, ("A", "MX"))]
        domain = cands[0] if cands else ""
    if not seed:
        if not domain:
            return SourceResult("tech_fingerprint", "unavailable", error="No host to fingerprint")
        seed = f"https://{domain}/"
    try:
        ssrf.validate_url(seed)
    except Exception as exc:
        return SourceResult("tech_fingerprint", "failed", error=str(exc)[:300])
    # Robots enforcement before any body fetch (same policy as web_fetch).
    _allowed, _reason, _excerpt, _meta = _check_robots(seed)
    if not _allowed:
        return SourceResult("tech_fingerprint", "blocked", error=_reason,
                            meta={"url": seed})
    try:
        fetched = ssrf.fetch_validated(seed, proxy=_proxy_url())
    except Exception as exc:
        return SourceResult("tech_fingerprint", "failed", error=str(exc)[:300])
    text = fetched["content"].decode("utf-8", "ignore")
    fp = _parse_tech_fingerprint(text, fetched["headers"])
    fav_hashes: dict = {}
    try:
        fav_url = f"https://{domain or (urlparse(seed).hostname or '')}/favicon.ico"
        _fav_allowed, _r1, _e1, _m1 = _check_robots(fav_url)
        if _fav_allowed:
            fav = ssrf.fetch_validated(fav_url, proxy=_proxy_url())
            if fav["status_code"] == 200 and fav["content"]:
                fav_hashes = _favicon_hashes(fav["content"])
    except Exception:
        pass
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", text[:5000], re.I | re.S)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:300]
    record = {"url": seed, "final_url": fetched["final_url"], "title": title,
              "favicon_sha256_16": fav_hashes.get("sha256_16"),
              "favicon_mmh3_shodan": fav_hashes.get("mmh3_shodan"),
              "favicon_md5": fav_hashes.get("md5"), **fp}
    return SourceResult("tech_fingerprint", "success", records=[record],
                        meta={"url": seed})


def _parse_asn(payload: dict, ip: str):
    if not isinstance(payload, dict):
        return None
    data = payload.get("data") or {}
    asn = data.get("asns") or data.get("asn")
    if isinstance(asn, list):
        asn = asn[0] if asn else None
    holder = data.get("holder") or data.get("as_holder")
    if not asn and not holder:
        return None
    return {"ip": ip, "asn": asn, "holder": holder,
            "country": data.get("country") or data.get("country_code"),
            "prefix": (data.get("prefixes") or [None])[0] if isinstance(data.get("prefixes"), list) else None}


def asn_info_source(ctx) -> SourceResult:
    ips = []
    if ctx.get("ip"):
        ips = [ctx["ip"]]
    else:
        host = ctx.get("domain") or ctx.get("host") or ""
        if host:
            try:
                ips = [r["value"] for r in dns_records(host, ("A", "AAAA"))]
            except Exception:
                ips = []
    ips = [i for i in dict.fromkeys(ips) if not ssrf.is_blocked_ip(i)][:2]
    if not ips:
        return SourceResult("asn_info", "unavailable", error="No public IP to look up")
    records = []
    last_err = None
    for ip in ips:
        try:
            with _http_client(timeout=15, headers={"User-Agent": TRACE_USER_AGENT}) as client:
                r = client.get(f"https://stat.ripe.net/data/as-overview/data.json",
                               params={"resource": ip})
                r.raise_for_status()
                parsed = _parse_asn(r.json(), ip)
            if parsed:
                records.append(parsed)
        except Exception as exc:
            last_err = str(exc)[:200]
    if not records:
        return SourceResult("asn_info", "failed", error=last_err or "RIPEstat returned no ASN data")
    return SourceResult("asn_info", "success", records=records, meta={"ips": ips})


def _parse_cdx(rows) -> list:
    out = []
    for row in rows or []:
        if not isinstance(row, (list, tuple)) or len(row) < 3:
            continue
        if row[0] == "timestamp" and row[1] == "original":
            continue  # CDX header row
        # CDX json rows: [timestamp, original, statuscode, ...] with header row skipped by caller
        out.append({"timestamp": row[0], "url": row[1],
                    "status": row[2] if len(row) > 2 else None})
    return out


def wayback_source(ctx) -> SourceResult:
    domain = ctx.get("domain") or ctx.get("host") or ""
    if not domain and ctx.get("query"):
        cands = [c for c in _candidate_domains(ctx["query"])[:3]
                 if dns_records(c, ("A", "MX"))]
        domain = cands[0] if cands else ""
    if not domain:
        return SourceResult("wayback", "unavailable", error="No domain/Wayback target")
    try:
        with _http_client(timeout=30, headers={"User-Agent": TRACE_USER_AGENT}) as client:
            r = client.get("https://web.archive.org/cdx/search/cdx", params={
                "url": f"{domain}/*", "output": "json", "limit": "30",
                "collapse": "urlkey", "filter": "statuscode:200",
                "fl": "timestamp,original,statuscode,mimetype"})
            r.raise_for_status()
            rows = r.json()
    except Exception as exc:
        return SourceResult("wayback", "failed", error=str(exc)[:300], meta={"domain": domain})
    if rows and isinstance(rows[0], list) and rows[0] and rows[0][0] == "timestamp":
        rows = rows[1:]
    records = _parse_cdx(rows)[:15]
    if not records:
        return SourceResult("wayback", "unavailable",
                            error="No archived pages found for this domain",
                            meta={"domain": domain})
    return SourceResult("wayback", "success", records=records,
                        meta={"domain": domain, "archived_pages": len(records)})


# ----------------------------- CISA KEV / NVD -----------------------------

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _kev_search(cve_id: str):
    with _http_client(timeout=30, follow_redirects=True) as client:
        resp = client.get(KEV_URL)
        resp.raise_for_status()
        data = resp.json()
    for vuln in data.get("vulnerabilities", []):
        if (vuln.get("cveID") or "").upper() == cve_id.upper():
            return vuln
    return None


def _nvd_lookup(cve_id: str, api_key: str):
    headers = {"apiKey": api_key} if api_key else {}
    with _http_client(timeout=20, follow_redirects=True, headers=headers) as client:
        resp = client.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                          params={"cveId": cve_id})
        resp.raise_for_status()
        return resp.json()


def cisa_kev_source(ctx) -> SourceResult:
    from .config import get_settings

    cve = ctx["cve_id"]
    records, meta, errors = [], {}, []
    kev_found = False
    try:
        vuln = _kev_search(cve)
        if vuln:
            kev_found = True
            records.append({"feed": "cisa_kev", "cveID": vuln.get("cveID"),
                            "vendorProject": vuln.get("vendorProject"),
                            "product": vuln.get("product"),
                            "vulnerabilityName": vuln.get("vulnerabilityName"),
                            "shortDescription": vuln.get("shortDescription"),
                            "dateAdded": vuln.get("dateAdded"),
                            "dueDate": vuln.get("dueDate"),
                            "knownRansomwareCampaignUse": vuln.get("knownRansomwareCampaignUse"),
                            "requiredAction": vuln.get("requiredAction")})
        else:
            meta["kev"] = "not listed in CISA KEV feed"
    except Exception as exc:
        errors.append(f"CISA KEV: {exc}")
    settings = get_settings()
    if settings.nvd_api_key:
        try:
            nvd = _nvd_lookup(cve, settings.nvd_api_key)
            vulns = nvd.get("vulnerabilities") or []
            if vulns:
                c = vulns[0].get("cve", {})
                descs = [d.get("value") for d in c.get("descriptions", [])
                         if d.get("lang") == "en"]
                records.append({"feed": "nvd", "id": c.get("id"),
                                "published": c.get("published"),
                                "vulnStatus": c.get("vulnStatus"),
                                "description": descs[0] if descs else ""})
                meta["nvd"] = "queried"
            else:
                meta["nvd"] = "no result"
        except Exception as exc:
            errors.append(f"NVD: {exc}")
            meta["nvd"] = "query failed"
    else:
        meta["nvd"] = "unavailable: NVD_API_KEY not configured"
    if records:
        return SourceResult("cisa_kev", "success", records=records, meta=meta,
                            error="; ".join(errors)[:300] if errors else None)
    if errors and not kev_found:
        return SourceResult("cisa_kev", "failed", records=[], meta=meta,
                            error="; ".join(errors)[:300])
    return SourceResult("cisa_kev", "success", records=[], meta=meta)


# ----------------------------- username enumeration -----------------------------
# Sherlock/Maigret pattern, TRACE-sized: per-site detection mode
# (status_code | message | presence), confidence graded per site, blocked
# responses (401/403/429/999) always "unknown" — never reported found.
# All checks go through _http_client (clearnet proxy / Tor SOCKS when the
# operator configures TRACE_PROXY_URL accordingly).

USERNAME_SITES = [
    # (site, url_template, mode, absence_markers, presence_markers, confidence)
    ("GitHub", "https://github.com/{u}", "status", (), (), 0.95),
    ("GitLab", "https://gitlab.com/{u}", "status", (), (), 0.95),
    ("Wikipedia user", "https://en.wikipedia.org/wiki/User:{u}", "status", (), (), 0.95),
    ("Bitbucket", "https://bitbucket.org/{u}", "status", (), (), 0.9),
    ("Keybase", "https://keybase.io/{u}", "status", (), (), 0.9),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}", "message",
     ("no such user",), (), 0.85),
    ("dev.to", "https://dev.to/{u}", "status", (), (), 0.85),
    ("Mastodon", "https://mastodon.social/@{u}", "status", (), (), 0.85),
    ("Vimeo", "https://vimeo.com/{u}", "status", (), (), 0.85),
    ("SoundCloud", "https://soundcloud.com/{u}", "status", (), (), 0.8),
    ("CodePen", "https://codepen.io/{u}", "status", (), (), 0.8),
    ("Dribbble", "https://dribbble.com/{u}", "status", (), (), 0.8),
    ("about.me", "https://about.me/{u}", "status", (), (), 0.8),
    ("Linktree", "https://linktr.ee/{u}", "status", (), (), 0.8),
    ("Slashdot", "https://slashdot.org/~{u}", "status", (), (), 0.8),
    ("Reddit", "https://www.reddit.com/user/{u}", "status", (), (), 0.75),
    ("X (Twitter)", "https://x.com/{u}", "message",
     ("account doesn’t exist", "account doesn't exist", "account suspended"), (), 0.75),
    ("Instagram", "https://www.instagram.com/{u}", "message",
     ("sorry, this page isn't available", "page not found"), (), 0.75),
    ("Patreon", "https://www.patreon.com/{u}", "status", (), (), 0.75),
    ("YouTube", "https://www.youtube.com/@{u}", "message",
     ("this page isn't available", "404 not found"), (), 0.75),
    ("Twitch", "https://www.twitch.tv/{u}", "message",
     ("page not found", "couldn't find"), (), 0.75),
    ("Bluesky", "https://bsky.app/profile/{u}.bsky.social", "status", (), (), 0.7),
    ("Pinterest", "https://www.pinterest.com/{u}", "status", (), (), 0.7),
    ("Snapchat", "https://www.snapchat.com/add/{u}", "status", (), (), 0.7),
    ("Quora", "https://www.quora.com/profile/{u}", "status", (), (), 0.7),
    ("Facebook", "https://www.facebook.com/{u}", "message",
     ("this content isn't available", "this page isn't available", "page not found"), (), 0.65),
    ("TikTok", "https://www.tiktok.com/@{u}", "message",
     ("couldn't find this account", "could not find", "page not found"), (), 0.65),
    ("Medium", "https://medium.com/@{u}", "status", (), (), 0.7),
    ("Spotify", "https://open.spotify.com/user/{u}", "message",
     ("page not found",), (), 0.7),
    ("DeviantArt", "https://www.deviantart.com/{u}", "status", (), (), 0.7),
    ("Behance", "https://www.behance.net/{u}", "status", (), (), 0.7),
    ("AngelList", "https://angel.co/{u}", "status", (), (), 0.7),
    ("Product Hunt", "https://www.producthunt.com/@{u}", "message",
     ("not found",), (), 0.7),
    ("Venmo", "https://venmo.com/{u}", "status", (), (), 0.65),
    ("Cash App", "https://cash.app/${u}", "status", (), (), 0.65),
    ("Telegram", "https://t.me/{u}", "presence", (), ("tgme_page_title",), 0.8),
    ("Threads", "https://www.threads.net/@{u}", "message",
     ("page not found", "sorry, this page isn't available"), (), 0.6),
    ("Tumblr", "https://{u}.tumblr.com/", "status", (), (), 0.7),
    ("WordPress", "https://{u}.wordpress.com/", "status", (), (), 0.7),
    ("Blogger", "https://{u}.blogspot.com/", "status", (), (), 0.6),
    ("Codeforces", "https://codeforces.com/profile/{u}", "message",
     ("not found", "no such user"), (), 0.8),
    ("CodeChef", "https://www.codechef.com/users/{u}", "status", (), (), 0.8),
    ("LeetCode", "https://leetcode.com/{u}", "message",
     ("user not found", "no such user"), (), 0.6),
    ("Kaggle", "https://www.kaggle.com/{u}", "status", (), (), 0.85),
    ("Steam", "https://steamcommunity.com/id/{u}", "status", (), (), 0.85),
    ("Lichess", "https://lichess.org/@/{u}", "status", (), (), 0.9),
    ("Chess.com", "https://www.chess.com/member/{u}", "status", (), (), 0.85),
    ("Last.fm", "https://www.last.fm/user/{u}", "status", (), (), 0.8),
    ("Letterboxd", "https://letterboxd.com/{u}", "status", (), (), 0.85),
    ("Trakt", "https://trakt.tv/users/{u}", "status", (), (), 0.8),
    ("Speedrun.com", "https://www.speedrun.com/user/{u}", "status", (), (), 0.8),
    ("Scratch", "https://scratch.mit.edu/users/{u}", "status", (), (), 0.85),
    ("Imgur", "https://imgur.com/user/{u}", "status", (), (), 0.8),
    ("Replit", "https://replit.com/@{u}", "status", (), (), 0.8),
    ("Hashnode", "https://hashnode.com/@{u}", "status", (), (), 0.8),
    ("ArtStation", "https://www.artstation.com/{u}", "status", (), (), 0.8),
    ("Fandom", "https://www.fandom.com/wiki/User:{u}", "status", (), (), 0.8),
    ("Gitee", "https://gitee.com/{u}", "status", (), (), 0.8),
    ("VK", "https://vk.com/{u}", "message",
     ("page not found", "deleted profile"), (), 0.6),
    ("Fiverr", "https://www.fiverr.com/{u}", "status", (), (), 0.7),
    ("Topcoder", "https://www.topcoder.com/members/{u}", "status", (), (), 0.8),
    ("HackerEarth", "https://www.hackerearth.com/@{u}", "status", (), (), 0.7),
    ("Substack", "https://{u}.substack.com/", "status", (), (), 0.8),
    ("itch.io", "https://{u}.itch.io/", "status", (), (), 0.8),
    ("Newgrounds", "https://{u}.newgrounds.com/", "status", (), (), 0.8),
    ("GitBook", "https://{u}.gitbook.io/", "status", (), (), 0.7),
    ("Ko-fi", "https://ko-fi.com/{u}", "status", (), (), 0.8),
    ("Buy Me a Coffee", "https://www.buymeacoffee.com/{u}", "status", (), (), 0.8),
    ("Canva", "https://www.canva.com/{u}", "status", (), (), 0.6),
    ("Cal.com", "https://cal.com/{u}", "status", (), (), 0.75),
    ("Dailymotion", "https://www.dailymotion.com/{u}", "message",
     ("page not found", "not available"), (), 0.7),
    ("Issuu", "https://issuu.com/{u}", "status", (), (), 0.75),
    ("Mixcloud", "https://www.mixcloud.com/{u}", "status", (), (), 0.8),
    ("VSCO", "https://vsco.co/{u}", "status", (), (), 0.7),
    ("Pexels", "https://www.pexels.com/@{u}", "status", (), (), 0.7),
    ("eBay", "https://www.ebay.com/usr/{u}", "status", (), (), 0.65),
    ("Depop", "https://depop.com/{u}", "status", (), (), 0.7),
    ("Poshmark", "https://poshmark.com/closet/{u}", "status", (), (), 0.6),
    ("Printables", "https://www.printables.com/@{u}", "status", (), (), 0.75),
    ("Khan Academy", "https://www.khanacademy.org/profile/{u}", "status", (), (), 0.65),
    ("Duolingo", "https://www.duolingo.com/profile/{u}", "message",
     ("not found", "page not found"), (), 0.7),
    ("Redbubble", "https://www.redbubble.com/people/{u}", "status", (), (), 0.75),
    ("Society6", "https://society6.com/{u}", "status", (), (), 0.7),
    ("500px", "https://500px.com/{u}", "status", (), (), 0.7),
    ("LiveJournal", "https://{u}.livejournal.com/", "status", (), (), 0.7),
    ("MySpace", "https://myspace.com/{u}", "status", (), (), 0.7),
    ("Gumroad", "https://{u}.gumroad.com/", "status", (), (), 0.6),
]

_USERNAME_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)


def _fetch_profile(url: str):
    """GET a profile URL; return (status_code, body_text_snippet). Status 0 = transport error."""
    try:
        with _http_client(timeout=8, follow_redirects=True,
                          headers={"User-Agent": _USERNAME_BROWSER_UA}) as client:
            resp = client.get(url)
            body = resp.content[:12000].decode("utf-8", "ignore")
            return resp.status_code, body
    except Exception:
        return 0, ""


def _username_probe(site, handle: str):
    """Probe one site for one handle. Returns a check dict or None to skip."""
    if len(site) == 5:  # tolerate legacy tuples without the presence field
        site = (*site[:4], (), site[4])
    name, template, mode, absence, presence, conf = site
    if template.startswith("https://{u}.") and (
            "_" in handle or "." in handle):
        return None  # subdomain services don't allow _/. in the label
    if "{u}.bsky.social" in template and "." in handle:
        return None
    url = template.format(u=handle)
    code, body = _fetch_profile(url)
    low = body.lower()
    base = {"site": name, "handle": handle, "url": url, "http_status": code}
    if code in (401, 403, 429, 999, 0):
        return {**base, "state": "unknown", "confidence": 0.0,
                "note": "blocked or unreachable — not counted either way"}
    if code in (404, 410):
        return {**base, "state": "not_found", "confidence": 0.0}
    if code != 200:
        return {**base, "state": "unknown", "confidence": 0.0,
                "note": f"unexpected HTTP {code}"}
    if mode == "message" and any(m in low for m in absence):
        return {**base, "state": "not_found", "confidence": 0.0}
    if mode == "presence" and not any(m in low for m in presence):
        return {**base, "state": "not_found", "confidence": 0.0}
    found = {**base, "state": "found", "confidence": conf,
             "note": "profile page exists for this handle (identity not proven)"}
    # Light profile extraction (Maigret socid-style, deliberately small):
    # OpenGraph/title signals + outbound profile links for one recursion round.
    _og = re.search(r'property=["\']og:title["\'][^>]*content=["\']([^"\']+)["\']', body, re.I)
    if not _og:
        _og = re.search(r'content=["\']([^"\']+)["\'][^>]*property=["\']og:title["\']', body, re.I)
    _title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    _t = (_og.group(1) if _og else (_title.group(1) if _title else "")).strip()
    _t = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", _t)).strip()[:200]
    if _t:
        found["title"] = _t
    _od = re.search(r'property=["\']og:description["\'][^>]*content=["\']([^"\']+)["\']', body, re.I)
    if _od and _od.group(1).strip():
        found["description"] = re.sub(r"\s+", " ", _od.group(1)).strip()[:300]
    found["_links"] = re.findall(r'href=["\'](https?://[^"\']+)["\']', body)[:30]
    return found


_ORG_WORDS = {
    "inc", "llc", "ltd", "gmbh", "sarl", "corp", "corporation", "company",
    "group", "holdings", "technologies", "technology", "tech", "systems",
    "solutions", "labs", "studio", "agency", "consulting", "services",
    "media", "industries", "international", "global", "enterprises",
    "associates", "partners", "foundation", "university", "institute",
}


def _username_candidates(ctx) -> list:
    """Handles to check: the explicit handle, or name-derived candidates
    for person-like free-text queries (2-4 alphabetic words, no org words)."""
    ttype = ctx.get("_target_type") or ""
    if ttype == "username":
        return [ctx["username"]]
    if ttype != "query":
        return []
    words = (ctx.get("query") or "").split()
    if not (2 <= len(words) <= 4):
        return []
    if any(not w.isalpha() or len(w) < 2 for w in words):
        return []
    if any(w.lower() in _ORG_WORDS for w in words):
        return []
    first, last = words[0].lower(), words[-1].lower()
    raw = [f"{first}{last}", f"{first}.{last}", f"{first}_{last}",
           f"{first[0]}{last}", f"{last}{first}"]
    out = []
    for c in raw:
        if USERNAME_RE.match(c) and c not in out:
            out.append(c)
    return out[:5]


_LINKED_HANDLE_RE = re.compile(
    r"^https?://(?:www\.)?(?:github\.com|gitlab\.com|x\.com|twitter\.com|"
    r"instagram\.com|mastodon\.social|mastodon\.online|twitch\.tv|t\.me|"
    r"keybase\.io|vimeo\.com|soundcloud\.com|youtube\.com)/@?"
    r"([A-Za-z0-9_.\-]{2,32})", re.I)
_FP_HANDLE = "zzqxnonexist9x7q42"


def username_check_source(ctx) -> SourceResult:
    handles = _username_candidates(ctx)
    if not handles:
        return SourceResult("username_check", "unavailable",
                            error="No username candidates (not a handle or a person-like name)")
    single = len(handles) == 1
    budget = 180
    tasks = [(site, h) for h in handles for site in USERNAME_SITES][:budget]
    from concurrent.futures import ThreadPoolExecutor

    checks = []

    def _run(task_list):
        out = []
        with ThreadPoolExecutor(max_workers=12) as pool:
            for res in pool.map(lambda t: _username_probe(t[0], t[1]), task_list):
                if res is not None:
                    out.append(res)
        return out

    checks.extend(_run(tasks))

    # Soft-404 self-check (Maigret pattern): probe an impossible handle
    # against EVERY site; any site "finding" it returns 200 for everyone
    # (status-mode soft-404s and message-mode pages without absence
    # markers alike) and its hits are downgraded to unknown for this run.
    soft404_sites = []
    if single:
        fp_tasks = [(s, _FP_HANDLE) for s in USERNAME_SITES]
        for res in _run(fp_tasks):
            if res["state"] == "found":
                soft404_sites.append(res["site"])
        if soft404_sites:
            bad = set(soft404_sites)
            for c in checks:
                if c["state"] == "found" and c["site"] in bad:
                    c["state"] = "unknown"
                    c["note"] = ("site returns 200 for an impossible handle "
                                 "(soft-404) — hit downgraded to unknown")

    # One bounded recursion round: handles linked from found profiles.
    linked_handles, recursion_handles = [], []
    if single:
        seen = {handles[0].lower()}
        for c in checks:
            # Links are harvested from any real 200 profile page, including
            # soft-404-downgraded ones: the downgrade doubts the *existence*
            # claim on that site, not the outbound links on the page itself.
            for link in c.pop("_links", []) or []:
                m = _LINKED_HANDLE_RE.match(link or "")
                if not m:
                    continue
                cand = m.group(1).lower()
                if cand in seen or "/" in cand or not USERNAME_RE.match(cand):
                    continue
                seen.add(cand)
                linked_handles.append(cand)
                if len(linked_handles) >= 2:
                    break
            if len(linked_handles) >= 2:
                break
        if linked_handles:
            gap = budget - len(tasks)
            rec_tasks = [(s, h) for h in linked_handles
                         for s in USERNAME_SITES[:24]][:max(0, gap)]
            if rec_tasks:
                recursion_handles = linked_handles
                checks.extend(_run(rec_tasks))
    for c in checks:
        c.pop("_links", None)

    found = sorted((c for c in checks if c["state"] == "found"),
                   key=lambda c: -c["confidence"])
    records = []
    for c in found:
        rec = {"site": c["site"], "handle": c["handle"], "url": c["url"],
               "http_status": c["http_status"], "confidence": c["confidence"]}
        if c.get("title"):
            rec["title"] = c["title"]
        if c.get("description"):
            rec["description"] = c["description"]
        records.append(rec)
    meta = {
        "candidates": handles,
        "checks_run": len(checks),
        "found": len(found),
        "not_found": sum(1 for c in checks if c["state"] == "not_found"),
        "unknown_blocked": sum(1 for c in checks if c["state"] == "unknown"),
        "truncated": len(handles) * len(USERNAME_SITES) > len(tasks),
        "sites_total": len(USERNAME_SITES),
        "fp_probe_handle": _FP_HANDLE if single else None,
        "soft404_sites_downgraded": sorted(soft404_sites),
        "linked_handles": linked_handles,
        "recursion_handles": recursion_handles,
        "note": ("A found profile proves only that the handle is registered "
                 "on that site — namesakes exist. Blocked checks stay unknown, "
                 "never found. Verify identity per profile before acting."),
    }
    if not checks:
        return SourceResult("username_check", "failed", records=[], meta=meta,
                            error="All profile checks were skipped/failed")
    return SourceResult("username_check", "success", records=records, meta=meta)


# ----------------------------- subdomain enumeration -----------------------------
# Active DNS (P1): wordlist brute-force with wildcard detection + one
# zone-transfer attempt. Only confirmed-resolving names become evidence;
# wildcard answers are filtered against a random-label probe.

SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "api", "dev", "staging", "test", "admin", "portal",
    "blog", "shop", "support", "help", "docs", "status", "dashboard", "app",
    "webmail", "smtp", "pop", "imap", "vpn", "remote", "git", "svn", "cdn",
    "static", "assets", "media", "images", "img", "video", "news", "forum",
    "community", "old", "new", "beta", "alpha", "prod", "production", "server",
    "ns1", "ns2", "ns3", "ns4", "mx", "gateway", "proxy", "auth", "sso",
    "login", "account", "my", "secure", "cloud", "storage", "db", "database",
    "internal", "intranet", "jira", "confluence", "wiki", "exchange", "owa",
    "autodiscover", "sip", "meet", "teams", "go", "link", "short", "m",
    "mobile", "wap", "mail2", "cpanel", "whm", "webdisk", "calendar",
    "office", "mail1", "mx1", "mx2", "mailhost", "smtp1", "pop3", "imap2",
    "remote2", "access", "connect", "direct", "sftp", "files", "file",
    "upload", "download", "downloads", "mirror", "origin", "edge", "live",
    "stream", "radio", "tv", "crm", "erp", "hr", "careers", "jobs", "press",
    "investors", "legal", "privacy", "terms", "about", "contact", "info",
    "services", "service", "products", "product", "data", "analytics",
    "metrics", "monitor", "monitoring", "grafana", "kibana", "jenkins",
    "ci", "build", "deploy", "docker", "k8s", "kubernetes", "rancher",
    "vault", "secrets", "keys", "id", "identity", "oauth", "openid",
    "pay", "payment", "checkout", "billing", "invoice", "accounting",
    "booking", "reserve", "ticket", "tickets", "events", "event",
    "school", "learn", "training", "course", "courses", "class",
    "en", "de", "fr", "es", "it", "pt", "nl", "uk", "us", "eu", "global",
    "intl", "regional", "local", "site", "web", "online", "cloud2",
]


def _try_axfr(domain: str) -> list:
    """One bounded zone-transfer attempt against the first NS. Usually
    refused (that is the finding); returns sorted absolute names or []."""
    try:
        import dns.query
        import dns.rdatatype

        ns_values = [r["value"] for r in dns_records(domain, ("NS",)) if r.get("value")]
        if not ns_values:
            return []
        names = set()
        xfr = dns.query.xfr(ns_values[0], domain, timeout=4, lifetime=8,
                            relativize=False)
        for i, rrset in enumerate(xfr):
            if i >= 400:
                break
            try:
                nm = str(rrset.name).rstrip(".").lower()
            except Exception:
                continue
            if nm and (nm == domain or nm.endswith("." + domain)):
                names.add(nm)
        return sorted(names)
    except Exception:
        return []


def subdomain_enum_source(ctx) -> SourceResult:
    domain = ctx.get("domain") or ctx.get("host") or ""
    if not domain:
        return SourceResult("subdomain_enum", "unavailable", error="No domain target")
    if not active_scope_configured():
        return SourceResult("subdomain_enum", "unavailable",
                            error="Active scope not configured (set TRACE_ACTIVE_SCOPE=...)")
    if not active_scope_allows(domain):
        return SourceResult("subdomain_enum", "unavailable",
                            error=("Target not authorized by active scope "
                                   f"(TRACE_ACTIVE_SCOPE): {str(domain)[:200]}"),
                            meta={"active_scope": True})
    from concurrent.futures import ThreadPoolExecutor
    import uuid as _uuid

    # Wildcard detection: a random label that resolves means *.domain
    # answers everything — only names resolving DIFFERENTLY count.
    probe = f"trace-wildcard-{_uuid.uuid4().hex[:12]}.{domain}"
    wildcard_ips = {r["value"] for r in dns_records(probe, ("A", "AAAA"))
                    if r.get("value")}

    def _check(word):
        name = f"{word}.{domain}"
        recs = dns_records(name, ("A", "AAAA", "CNAME"))
        if not recs:
            return None
        ips = sorted({r["value"] for r in recs if r["rdtype"] in ("A", "AAAA")})
        cnames = sorted({r["value"] for r in recs if r["rdtype"] == "CNAME"})
        if wildcard_ips and not cnames and set(ips) == wildcard_ips:
            return None
        return {"name": name, "discovery": "dns_wordlist",
                "addresses": ips, "cnames": cnames}

    records = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        for hit in pool.map(_check, SUBDOMAIN_WORDLIST):
            if hit:
                records.append(hit)
    axfr_names = _try_axfr(domain)
    known = {r["name"] for r in records}
    for nm in axfr_names:
        if nm not in known and nm != domain:
            records.append({"name": nm, "discovery": "axfr",
                            "addresses": [], "cnames": []})
    meta = {"wordlist_size": len(SUBDOMAIN_WORDLIST),
            "wildcard_detected": bool(wildcard_ips),
            "axfr_names": len(axfr_names),
            "confirmed": len(records)}
    return SourceResult("subdomain_enum", "success",
                        records=records[:250], meta=meta)


# ----------------------------- host probing (active, bounded) -----------------------------
# TCP connect probe of a small fixed port set on PUBLIC IPs only, through
# ssrf.is_blocked_ip filtering. Fail-closed policies: disabled entirely
# when TRACE_HOST_PROBE=0; when a concealment proxy is configured every
# probe is tunnelled through it (SOCKS5/HTTP CONNECT) and the source
# fails closed if the tunnel is unreachable — never a direct socket.

HOST_PROBE_PORTS = {
    21: "ftp", 22: "ssh", 25: "smtp", 80: "http", 110: "pop3", 143: "imap",
    443: "https", 587: "smtp-submission", 993: "imaps", 995: "pop3s",
    3306: "mysql", 5432: "postgresql", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 9200: "elasticsearch",
}
_BANNER_FIRST_PORTS = {21, 22, 25, 110, 143, 587, 3306}
_HTTP_PROBE_PORTS = {80, 8080, 9200}
_TLS_PORTS = {443, 8443, 993, 995}


def _host_probe_enabled() -> bool:
    try:
        return bool(get_settings().host_probe_enabled)
    except Exception:
        return os.getenv("TRACE_HOST_PROBE", "1").strip().lower() not in (
            "0", "false", "no", "off")


def _recv_exact(sock, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise OSError("connection closed during tunnel handshake")
        data += chunk
    return data


def _tunneled_connect(proxy_url: str, dest_ip: str, dest_port: int,
                      timeout: float = 2.5):
    """Open a TCP connection to dest_ip:dest_port through the configured
    concealment proxy (SOCKS5 incl. user/pass, or HTTP CONNECT). This is
    what lets host probing honour IP concealment instead of refusing to
    run or leaking the operator IP over a raw socket."""
    raw_proxy = proxy_url if "://" in proxy_url else "socks5h://" + proxy_url
    p = urlparse(raw_proxy)
    scheme = (p.scheme or "socks5h").lower()
    phost = p.hostname or ""
    if not phost:
        raise OSError("proxy URL has no host")
    pport = p.port or (443 if scheme == "https" else 1080 if scheme.startswith("socks") else 8080)
    sock = socket.create_connection((phost, pport), timeout=timeout)
    sock.settimeout(timeout)
    try:
        if scheme.startswith("socks"):
            methods = [0] + ([2] if p.username else [])
            sock.sendall(bytes([5, len(methods), *methods]))
            ver, method = _recv_exact(sock, 2)
            if ver != 5:
                raise OSError("bad SOCKS version")
            if method == 2:
                user = (p.username or "").encode()
                passwd = (p.password or "").encode()
                sock.sendall(bytes([1, len(user)]) + user + bytes([len(passwd)]) + passwd)
                aver, astatus = _recv_exact(sock, 2)
                if aver != 1 or astatus != 0:
                    raise OSError("SOCKS proxy authentication failed")
            elif method != 0:
                raise OSError("SOCKS proxy offers no acceptable auth method")
            ip = ipaddress.ip_address(dest_ip)
            atyp = 1 if ip.version == 4 else 4
            req = bytes([5, 1, 0, atyp]) + ip.packed + int(dest_port).to_bytes(2, "big")
            sock.sendall(req)
            rver, rep, _rsv, ratyp = _recv_exact(sock, 4)
            if rver != 5:
                raise OSError("bad SOCKS reply version")
            if ratyp == 1:
                _recv_exact(sock, 4)
            elif ratyp == 4:
                _recv_exact(sock, 16)
            elif ratyp == 3:
                _ln = _recv_exact(sock, 1)[0]
                _recv_exact(sock, _ln)
            _recv_exact(sock, 2)
            if rep != 0:
                raise OSError(f"SOCKS proxy connect failed (reply {rep})")
            return sock
        if scheme in ("http", "https"):
            lines = [f"CONNECT {dest_ip}:{dest_port} HTTP/1.1", f"Host: {dest_ip}:{dest_port}"]
            if p.username:
                import base64 as _b64
                creds = _b64.b64encode(
                    f"{p.username}:{p.password or ''}".encode()).decode()
                lines.append(f"Proxy-Authorization: Basic {creds}")
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                chunk = sock.recv(1)  # byte-wise: never over-read tunneled bytes
                if not chunk:
                    break
                buf += chunk
            head = buf.split(b"\r\n", 1)[0].decode("utf-8", "ignore")
            if " 200" not in head:
                raise OSError(f"HTTP CONNECT refused: {head[:120]}")
            if scheme == "https":
                ctx_ssl = ssl.create_default_context()
                sock = ctx_ssl.wrap_socket(sock, server_hostname=phost)
            return sock
        raise OSError(f"unsupported proxy scheme for tunneling: {scheme}")
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _tcp_probe(ip: str, port: int, host: str = "", proxy=None):
    """Probe one TCP port. Returns banner str ('' = open but silent) or
    None when closed/filtered/unreachable. With `proxy`, the connection
    is tunnelled (SOCKS5/HTTP CONNECT) so the operator IP stays hidden."""
    try:
        if proxy:
            # Tor stream establishment varies widely (0.2s–30s); the banner
            # read timeout is tightened to 1.5s after connect below.
            sock = _tunneled_connect(proxy, ip, port, timeout=20)
        else:
            sock = socket.create_connection((ip, port), timeout=2.5)
    except Exception:
        return None
    try:
        sock.settimeout(1.5)
        if port in _HTTP_PROBE_PORTS:
            req = (f"HEAD / HTTP/1.0\r\nHost: {host or ip}\r\n"
                   f"User-Agent: {TRACE_USER_AGENT}\r\n\r\n")
            sock.sendall(req.encode("utf-8", "ignore"))
            data = sock.recv(1024)
        elif port == 6379:
            sock.sendall(b"PING\r\n")
            data = sock.recv(256)
        elif port in _TLS_PORTS:
            return "tls"
        elif port in _BANNER_FIRST_PORTS:
            data = sock.recv(512)
        else:
            return ""
        text = data.decode("utf-8", "ignore") if data else ""
        lines = [ln.strip() for ln in text.replace("\r\n", "\n").split("\n") if ln.strip()]
        return " | ".join(lines[:3])[:200]
    except Exception:
        return ""
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _resolve_public_ips_for_host(host: str, cap: int = 4):
    ips, skipped = [], 0
    for r in dns_records(host, ("A", "AAAA")):
        v = (r.get("value") or "").strip()
        if not v:
            continue
        try:
            ipaddress.ip_address(v)
        except ValueError:
            continue
        if ssrf.is_blocked_ip(v):
            skipped += 1
            continue
        if v not in ips:
            ips.append(v)
    return ips[:cap], skipped


def host_probe_source(ctx) -> SourceResult:
    if not _host_probe_enabled():
        return SourceResult("host_probe", "unavailable",
                            error="Host probing disabled (TRACE_HOST_PROBE=0)")
    scope_target = ctx.get("ip") or ctx.get("domain") or ctx.get("host") or ""
    if not active_scope_configured():
        return SourceResult("host_probe", "unavailable",
                            error="Active scope not configured (set TRACE_ACTIVE_SCOPE=...)")
    if not scope_target or not active_scope_allows(scope_target):
        return SourceResult("host_probe", "unavailable",
                            error=("Target not authorized by active scope "
                                   f"(TRACE_ACTIVE_SCOPE): {str(scope_target or 'unknown')[:200]}"),
                            meta={"active_scope": True})
    _proxy = _proxy_url()  # when set, probes tunnel through it (concealment)
    host = ctx.get("domain") or ctx.get("host") or ""
    skipped_private = 0
    if ctx.get("ip"):
        if ssrf.is_blocked_ip(ctx["ip"]):
            return SourceResult("host_probe", "unavailable",
                                error="Refusing to probe a non-public IP")
        ips = [ctx["ip"]]
    elif host:
        ips, skipped_private = _resolve_public_ips_for_host(host)
    else:
        ips = []
    if not ips:
        return SourceResult("host_probe", "unavailable",
                            error="No public IP address to probe",
                            meta={"private_skipped": skipped_private})
    if _proxy:
        # Fail fast (and closed) if the concealment tunnel is unreachable:
        # never fall back to a direct socket that would leak the operator IP.
        try:
            _probe_sock = _tunneled_connect(_proxy, ips[0], 443, timeout=5)
            _probe_sock.close()
        except Exception as exc:
            return SourceResult("host_probe", "unavailable",
                                error=f"Concealment proxy/tunnel unreachable ({exc}); "
                                      "refusing direct probing (fail-closed)",
                                meta={"proxied": True,
                                      "private_skipped": skipped_private})
    from concurrent.futures import ThreadPoolExecutor

    pairs = [(ip, port) for ip in ips for port in sorted(HOST_PROBE_PORTS)]
    opens = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = pool.map(lambda t: (t, _tcp_probe(t[0], t[1], host, _proxy)), pairs)
        for (ip, port), banner in results:
            if banner is not None:
                opens.append({"ip": ip, "port": port,
                              "service": HOST_PROBE_PORTS[port],
                              "banner": banner})
    opens.sort(key=lambda r: (r["ip"], r["port"]))
    return SourceResult("host_probe", "success", records=opens, meta={
        "probed": len(pairs), "open": len(opens), "ips": ips,
        "private_skipped": skipped_private, "active_probe": True,
        "proxied": bool(_proxy),
        "note": "Bounded TCP connect probe (16 common ports, public IPs only)"
                + (" tunnelled via the configured concealment proxy." if _proxy else ". ")
                + "An open port proves reachability, not exploitability."})


# ----------------------------- Shodan InternetDB (passive) -----------------------------

def internetdb_source(ctx) -> SourceResult:
    """Per-IP ports/hostnames/CPEs/vulns from Shodan InternetDB — a free,
    no-key, WEEKLY snapshot corpus. Passive (never touches the target)."""
    ips, skipped = [], 0
    if ctx.get("ip"):
        if not ssrf.is_blocked_ip(ctx["ip"]):
            ips = [ctx["ip"]]
    else:
        host = ctx.get("domain") or ctx.get("host") or ""
        if host:
            ips, skipped = _resolve_public_ips_for_host(host, cap=2)
    if not ips:
        return SourceResult("internetdb", "unavailable",
                            error="No public IP for InternetDB lookup",
                            meta={"private_skipped": skipped})
    records, errors = [], []
    for ip in ips:
        try:
            with _http_client(timeout=15) as client:
                resp = client.get(f"https://internetdb.shodan.io/{ip}")
            if resp.status_code == 404:
                continue
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            errors.append(f"{ip}: {exc}")
            continue
        records.append({
            "ip": ip,
            "ports": data.get("ports") or [],
            "hostnames": data.get("hostnames") or [],
            "cpes": (data.get("cpes") or [])[:10],
            "vulns": (data.get("vulns") or [])[:20],
            "tags": data.get("tags") or [],
            "source": "shodan_internetdb",
        })
    meta = {"ips": ips, "snapshot": "weekly (Shodan InternetDB)",
            "private_skipped": skipped}
    if not records:
        return SourceResult("internetdb", "unavailable", records=[],
                            error="; ".join(errors)[:300] or
                            "InternetDB has no snapshot for these IPs",
                            meta=meta)
    return SourceResult("internetdb", "success", records=records, meta=meta)


# ----------------------------- phone intelligence (offline) -----------------------------

_PHONE_TYPES = {
    0: "FIXED_LINE", 1: "MOBILE", 2: "FIXED_LINE_OR_MOBILE", 3: "TOLL_FREE",
    4: "PREMIUM_RATE", 5: "SHARED_COST", 6: "VOIP", 7: "PERSONAL_NUMBER",
    8: "PAGER", 9: "UAN", 10: "VOICEMAIL", 11: "UNKNOWN",
}


def phone_info_source(ctx) -> SourceResult:
    """Offline libphonenumber analysis: E.164, validity, line type,
    region and the ORIGINALLY ALLOCATED carrier. Proves nothing about
    current ownership or subscriber identity."""
    try:
        import phonenumbers
        from phonenumbers import carrier as _carrier
        from phonenumbers import geocoder as _geocoder
        from phonenumbers import timezone as _tz
    except Exception:
        return SourceResult("phone_info", "unavailable",
                            error="phonenumbers library not installed")
    raw = (ctx.get("phone") or ctx.get("normalized") or "").strip()
    digits = re.sub(r"\D", "", raw)
    candidates = []
    for cand in (raw,
                 "+" + digits,
                 "+" + digits[2:] if raw.startswith("00") else ""):
        if cand and cand not in candidates:
            candidates.append(cand)
    num, last_err = None, None
    for cand in candidates:
        try:
            num = phonenumbers.parse(cand, None)
            break
        except Exception as exc:  # NumberParseException etc.
            last_err = exc
    if num is None:
        return SourceResult("phone_info", "unavailable",
                            error=f"Could not parse as an international number: {last_err}")
    try:
        ntype = phonenumbers.number_type(num)
    except Exception:
        ntype = 11
    record = {
        "e164": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(
            num, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(
            num, phonenumbers.PhoneNumberFormat.NATIONAL),
        "country_code": num.country_code,
        "country_iso": phonenumbers.region_code_for_number(num),
        "region": _geocoder.description_for_number(num, "en") or "",
        "number_type": _PHONE_TYPES.get(ntype, str(ntype)),
        "is_valid": bool(phonenumbers.is_valid_number(num)),
        "is_possible": bool(phonenumbers.is_possible_number(num)),
        "carrier_allocated": _carrier.name_for_number(num, "en") or "",
        "timezones": list(_tz.time_zones_for_number(num)),
    }
    return SourceResult("phone_info", "success", records=[record], meta={
        "offline": True,
        "note": ("Carrier shown is the originally allocated carrier (numbers "
                 "port between carriers). Validity is format/plan-level only — "
                 "subscriber existence and ownership are NOT verified."),
    })


# ----------------------------- crypto wallet lookup -----------------------------

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check_decode(addr: str):
    """Decode a Base58Check address; return payload bytes or None if the
    checksum fails."""
    num = 0
    for ch in addr:
        idx = _B58_ALPHABET.find(ch)
        if idx < 0:
            return None
        num = num * 58 + idx
    pad = len(addr) - len(addr.lstrip("1"))
    body = (b"\x00" * pad) + (num.to_bytes((num.bit_length() + 7) // 8, "big")
                              if num else b"")
    if len(body) != 25:
        return None
    payload, checksum = body[:-4], body[-4:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    return payload if digest[:4] == checksum else None


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    chk = 1
    gens = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gens[i] if (top >> i) & 1 else 0
    return chk


def _bech32_decode(addr: str):
    """Validate a bech32/segwit address; return (hrp, witness_program_len)
    or None."""
    a = addr.lower()
    if a.count("1") < 1:
        return None
    pos = a.rfind("1")
    hrp, data_part = a[:pos], a[pos + 1:]
    if hrp not in ("bc", "tb") or len(data_part) < 6:
        return None
    try:
        data = [_BECH32_CHARSET.index(c) for c in data_part]
    except ValueError:
        return None
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(hrp_exp + data) != 1:
        return None
    witver, payload = data[0], data[1:-6]
    # convertbits 5->8 without padding (segwit program)
    acc, bits, out = 0, 0, []
    for v in payload:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if witver > 16 or bits >= 5 or (acc << (8 - bits)) & 0xFF:
        return None
    if not (2 <= len(out) <= 40):
        return None
    return hrp, len(out)


def _btc_address_kind(addr: str):
    if addr.lower().startswith("bc1"):
        dec = _bech32_decode(addr)
        if dec:
            return f"segwit-bech32 ({dec[1]}-byte program)"
        return None
    payload = _b58check_decode(addr)
    if payload is None:
        return None
    versions = {0x00: "P2PKH legacy", 0x05: "P2SH legacy",
                0x6F: "P2PKH testnet", 0xC4: "P2SH testnet"}
    return versions.get(payload[0], "base58check")


def _btc_lookup(addr: str):
    """Address summary from mempool.space, falling back to Blockstream
    Esplora. Returns (record, provider_name) or raises."""
    last_err = None
    for base, provider in (("https://mempool.space/api", "mempool.space"),
                           ("https://blockstream.info/api", "blockstream-esplora")):
        try:
            with _http_client(timeout=20) as client:
                resp = client.get(f"{base}/address/{addr}")
                resp.raise_for_status()
                data = resp.json()
            chain = data.get("chain_stats") or {}
            pool = data.get("mempool_stats") or {}
            funded = (chain.get("funded_txo_sum") or 0) + (pool.get("funded_txo_sum") or 0)
            spent = (chain.get("spent_txo_sum") or 0) + (pool.get("spent_txo_sum") or 0)
            txs = (chain.get("tx_count") or 0) + (pool.get("tx_count") or 0)
            return {"balance_sat": funded - spent, "funded_sat": funded,
                    "spent_sat": spent, "tx_count": txs}, provider
        except Exception as exc:
            last_err = exc
    raise last_err or RuntimeError("no provider responded")


def _eth_rpc(method: str, addr: str):
    with _http_client(timeout=20) as client:
        resp = client.post("https://eth.llamarpc.com", json={
            "jsonrpc": "2.0", "method": method, "params": [addr, "latest"]
            if method == "eth_getBalance" else [addr, "latest"], "id": 1})
        resp.raise_for_status()
        payload = resp.json()
    if "error" in payload:
        raise RuntimeError(str(payload["error"])[:200])
    return int(payload.get("result") or "0x0", 16)


def crypto_lookup_source(ctx) -> SourceResult:
    addr = ctx.get("address") or ctx.get("normalized") or ""
    network = ctx.get("network") or ""
    try:
        if network == "bitcoin":
            kind = _btc_address_kind(addr)
            if not kind:
                return SourceResult("crypto_lookup", "unavailable",
                                    error="Bitcoin address fails checksum/format validation")
            stats, provider = _btc_lookup(addr)
            record = {"network": "bitcoin", "address": addr, "address_type": kind,
                      "balance_btc": round(stats["balance_sat"] / 1e8, 8),
                      "balance_sat": stats["balance_sat"],
                      "funded_sat": stats["funded_sat"],
                      "spent_sat": stats["spent_sat"],
                      "tx_count": stats["tx_count"], "provider": provider}
        elif network == "ethereum":
            balance_wei = _eth_rpc("eth_getBalance", addr)
            tx_count = _eth_rpc("eth_getTransactionCount", addr)
            record = {"network": "ethereum", "address": addr.lower(),
                      "address_type": "externally-owned or contract (indistinguishable)",
                      "balance_eth": round(balance_wei / 1e18, 8),
                      "balance_wei": str(balance_wei), "tx_count": tx_count,
                      "provider": "eth.llamarpc.com JSON-RPC"}
        else:
            return SourceResult("crypto_lookup", "unavailable",
                                error=f"Unsupported network: {network or '?'}")
    except Exception as exc:
        return SourceResult("crypto_lookup", "failed", error=str(exc)[:300],
                            meta={"network": network})
    return SourceResult("crypto_lookup", "success", records=[record], meta={
        "network": network,
        "note": ("Public ledger facts only. An address balance proves nothing "
                 "about who controls the wallet or any real-world identity."),
    })


# ----------------------------- media metadata (EXIF) -----------------------------

_TIFF_TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8, 11: 4, 12: 8}


def _tiff_value(raw: bytes, endian: str, typ: int, count: int, val_bytes: bytes):
    size = _TIFF_TYPES.get(typ, 1) * count
    if size <= 4:
        data = val_bytes[:size]
    else:
        try:
            off = int.from_bytes(val_bytes, byteorder=endian)
            data = raw[off:off + size]
        except Exception:
            return None
    try:
        if typ == 2:  # ASCII
            return data.split(b"\x00")[0].decode("utf-8", "ignore").strip()
        if typ == 3:
            return [int.from_bytes(data[i:i + 2], byteorder=endian) for i in range(0, len(data) - 1, 2)]
        if typ in (4, 9):
            return [int.from_bytes(data[i:i + 4], byteorder=endian, signed=(typ == 9))
                    for i in range(0, len(data) - 3, 4)]
        if typ == 5:  # RATIONAL
            return [(int.from_bytes(data[i:i + 4], byteorder=endian),
                     int.from_bytes(data[i + 4:i + 8], byteorder=endian))
                    for i in range(0, len(data) - 7, 8)]
        return data.hex()
    except Exception:
        return None


def _read_ifd(raw: bytes, endian: str, offset: int):
    if offset < 0 or offset + 2 > len(raw):
        return {}
    n = int.from_bytes(raw[offset:offset + 2], byteorder=endian)
    out = {}
    for i in range(n):
        pos = offset + 2 + i * 12
        entry = raw[pos:pos + 12]
        if len(entry) < 12:
            break
        tag = int.from_bytes(entry[0:2], byteorder=endian)
        typ = entry[2]
        count = int.from_bytes(entry[4:8], byteorder=endian)
        out[tag] = _tiff_value(raw, endian, typ, count, entry[8:12])
    return out


def _dms_to_decimal(dms, ref) -> float | None:
    try:
        if not dms or len(dms) < 3:
            return None
        deg = dms[0][0] / dms[0][1] if dms[0][1] else 0
        minute = dms[1][0] / dms[1][1] if dms[1][1] else 0
        sec = dms[2][0] / dms[2][1] if dms[2][1] else 0
        val = deg + minute / 60 + sec / 3600
        if str(ref or "").upper().startswith(("S", "W")):
            val = -val
        return round(val, 6)
    except Exception:
        return None


def _parse_tiff(raw: bytes) -> dict:
    """Minimal standard-library EXIF reader (IFD0 + ExifIFD + GPSIFD)."""
    if len(raw) < 8:
        return {}
    endian = "little" if raw[:2] == b"II" else "big"
    if raw[:2] not in (b"II", b"MM"):
        return {}
    try:
        ifd0_off = int.from_bytes(raw[4:8], byteorder=endian)
    except Exception:
        return {}
    ifd0 = _read_ifd(raw, endian, ifd0_off)
    out = {}
    for tag, key in ((0x010F, "camera_make"), (0x0110, "camera_model"),
                     (0x0112, "orientation"), (0x0132, "datetime"),
                     (0x010E, "image_description"), (0x010B, "artist"),
                     (0x8298, "copyright")):
        if ifd0.get(tag):
            out[key] = ifd0[tag]
    exif_off = ifd0.get(0x8769)
    if isinstance(exif_off, list) and exif_off:
        exif_off = exif_off[0]
    if isinstance(exif_off, int) and exif_off:
        exif = _read_ifd(raw, endian, exif_off)
        for tag, key in ((0x9003, "datetime_original"),
                         (0x9004, "datetime_digitized"),
                         (0xA002, "pixel_x"), (0xA003, "pixel_y")):
            if exif.get(tag):
                v = exif[tag]
                out[key] = v[0] if isinstance(v, list) and len(v) == 1 else v
    gps_off = ifd0.get(0x8825)
    if isinstance(gps_off, list) and gps_off:
        gps_off = gps_off[0]
    if isinstance(gps_off, int) and gps_off:
        gps = _read_ifd(raw, endian, gps_off)
        lat = _dms_to_decimal(gps.get(2), gps.get(1))
        lon = _dms_to_decimal(gps.get(4), gps.get(3))
        if lat is not None:
            out["gps_latitude"] = lat
        if lon is not None:
            out["gps_longitude"] = lon
    return out


def _parse_jpeg_exif(data: bytes) -> dict:
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return {}
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        seglen = int.from_bytes(data[pos + 2:pos + 4], "big")
        if seglen < 2:
            break
        seg = data[pos + 4:pos + 2 + seglen]
        if marker == 0xE1 and seg[:6] == b"Exif\x00\x00":
            return _parse_tiff(seg[6:])
        if marker in (0xDA, 0xD9):  # SOS / EOI
            break
        pos += 2 + seglen
    return {}


def _parse_png_metadata(data: bytes) -> dict:
    if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return {}
    out, pos = {}, 8
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        if ctype == b"IHDR" and len(chunk) >= 8:
            out["width"] = int.from_bytes(chunk[0:4], "big")
            out["height"] = int.from_bytes(chunk[4:8], "big")
        elif ctype == b"eXIf":
            out.update(_parse_tiff(chunk))
        elif ctype in (b"tEXt", b"zTXt"):
            try:
                if ctype == b"zTXt":
                    import zlib
                    nul = chunk.index(b"\x00")
                    text = zlib.decompress(chunk[nul + 2:]).decode("utf-8", "ignore")
                    key = chunk[:nul].decode("utf-8", "ignore")
                else:
                    key, _, text = chunk.partition(b"\x00")
                    key, text = key.decode("utf-8", "ignore"), text.decode("utf-8", "ignore")
                if key and text:
                    out[key.strip().lower().replace(" ", "_")] = text.strip()[:200]
            except Exception:
                pass
        pos += 12 + length
        if ctype == b"IEND":
            break
    return out


def _exiftool_metadata(data: bytes, filename: str = "") -> dict:
    """Optional ExifTool-backed metadata (video/audio/XMP/C2PA breadth the
    stdlib parser doesn't cover). Returns {} when exiftool isn't
    installed — detection via shutil.which, never a hard dependency."""
    import shutil
    import subprocess
    import tempfile

    exe = shutil.which("exiftool")
    if not exe:
        return {}
    _m = re.search(r"(\.[a-z0-9]{1,5})$", (filename or "").lower())
    suffix = _m.group(1) if _m else ".bin"
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as fh:
            fh.write(data)
            tmp = fh.name
        proc = subprocess.run([exe, "-json", "-n", tmp], capture_output=True,
                              timeout=20, check=False)
        entries = json.loads((proc.stdout or b"").decode("utf-8", "ignore"))
        if not entries or not isinstance(entries, list):
            return {}
        raw = entries[0] if isinstance(entries[0], dict) else {}
    except Exception:
        return {}
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except Exception:
                pass
    _map = {"Make": "camera_make", "Model": "camera_model",
            "Software": "software", "CreateDate": "create_date",
            "DateTimeOriginal": "datetime_original", "GPSLatitude": "gps_latitude",
            "GPSLongitude": "gps_longitude", "ImageWidth": "width",
            "ImageHeight": "height", "Duration": "duration",
            "Title": "title", "Artist": "artist", "Copyright": "copyright",
            "GPSPosition": "gps_position"}
    out = {}
    for src_key, dst_key in _map.items():
        v = raw.get(src_key)
        if v not in (None, ""):
            out[dst_key] = v
    if out:
        out["exiftool"] = True
    return out


def media_metadata_source(ctx) -> SourceResult:
    """EXIF/PNG metadata of a JPEG/PNG URL: camera, timestamps and GPS
    where the file itself carries them. Fetched SSRF-safely (2MB cap)."""
    url = ctx.get("url") or ""
    if not url:
        return SourceResult("media_metadata", "unavailable", error="No URL target")
    # Same robots policy as web_fetch/tech_fingerprint: never fetch a
    # disallowed path just to read its metadata.
    _allowed, _reason, _excerpt, _m = _check_robots(url)
    if not _allowed:
        return SourceResult("media_metadata", "blocked", error=_reason,
                            meta={"url": url})
    try:
        fetched = ssrf.fetch_validated(url, proxy=_proxy_url())
    except Exception as exc:
        return SourceResult("media_metadata", "failed", error=str(exc)[:300])
    data = fetched.get("content") or b""
    meta_dict = {}
    fmt = ""
    if data[:2] == b"\xff\xd8":
        fmt, meta_dict = "jpeg", _parse_jpeg_exif(data)
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        fmt, meta_dict = "png", _parse_png_metadata(data)
    else:
        return SourceResult("media_metadata", "unavailable",
                            error="Target is not a JPEG/PNG image",
                            meta={"content_type": fetched.get("headers", {}).get("content-type", "")[:80]})
    _xt = _exiftool_metadata(data, url)
    for _k, _v in _xt.items():
        meta_dict.setdefault(_k, _v)
    if not meta_dict:
        return SourceResult("media_metadata", "unavailable",
                            error=f"{fmt} carried no readable metadata",
                            meta={"format": fmt, "bytes": len(data)})
    record = {"url": fetched.get("final_url") or url, "format": fmt,
              "bytes": len(data),
              "sha256": hashlib.sha256(data).hexdigest(), **meta_dict}
    return SourceResult("media_metadata", "success", records=[record],
                        meta={"format": fmt})


# ----------------------------- passive DNS aggregation (P0, multi-feed) -----------------------------
# crt.sh + CertSpotter + Wayback CDX + Common Crawl index, deduped with
# per-feed attribution. A name seen in >=2 independent feeds is presented
# as corroborated; single-feed names stay labelled as such. No feed is
# trusted alone (crt.sh alone times out under load in practice).

def _pdns_valid(names, domain: str) -> set:
    out = set()
    for n in names or []:
        v = normalize_domain(str(n or ""))
        if v and DOMAIN_RE.match(v) and (v == domain or v.endswith("." + domain)):
            out.add(v)
    return out


def _pdns_certspotter(domain: str) -> set:
    with _http_client(timeout=25, follow_redirects=True) as client:
        resp = client.get("https://api.certspotter.com/v1/issuances", params={
            "domain": domain, "include_subdomains": "true", "expand": "dns_names"})
        resp.raise_for_status()
        entries = resp.json()
    names = set()
    for e in entries or []:
        for n in e.get("dns_names") or []:
            names.add(n)
    return names


def _pdns_wayback(domain: str) -> set:
    with _http_client(timeout=30, follow_redirects=True) as client:
        resp = client.get("https://web.archive.org/cdx/search/cdx", params={
            "url": f"*.{domain}/*", "output": "json", "fl": "original",
            "collapse": "urlkey", "limit": "300"})
        resp.raise_for_status()
        rows = resp.json()
    names = set()
    for row in rows or []:
        if not row:
            continue
        original = row[0] if isinstance(row, (list, tuple)) else str(row)
        host = urlparse(original).hostname or ""
        if host:
            names.add(host)
    return names


def _pdns_commoncrawl(domain: str) -> set:
    with _http_client(timeout=30, follow_redirects=True) as client:
        resp = client.get("https://index.commoncrawl.org/collinfo.json")
        resp.raise_for_status()
        colls = resp.json()
        if not colls:
            return set()
        index_id = colls[0].get("id") or ""
        if not index_id:
            return set()
        resp2 = client.get(f"https://index.commoncrawl.org/{index_id}-index", params={
            "url": f"{domain}/*", "output": "json", "limit": "300"})
        resp2.raise_for_status()
        text = resp2.text or ""
    names = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        host = urlparse(row.get("url") or "").hostname or ""
        if host:
            names.add(host)
    return names


def passive_dns_source(ctx) -> SourceResult:
    domain = ctx.get("domain") or ctx.get("host") or ""
    if not domain:
        return SourceResult("passive_dns", "unavailable", error="No domain target")
    feeds_def = [
        ("crtsh", lambda: crtsh_names(domain)),
        ("certspotter", lambda: _pdns_certspotter(domain)),
        ("wayback_cdx", lambda: _pdns_wayback(domain)),
        ("commoncrawl", lambda: _pdns_commoncrawl(domain)),
    ]
    agg: dict = {}
    feed_meta: dict = {}
    errors = []
    ok_feeds = 0
    for feed_name, fn in feeds_def:
        try:
            names = _pdns_valid(fn(), domain)
            ok_feeds += 1
            feed_meta[feed_name] = {"status": "success", "names": len(names)}
            for n in names:
                agg.setdefault(n, set()).add(feed_name)
        except Exception as exc:
            feed_meta[feed_name] = {"status": "failed", "error": str(exc)[:160]}
            errors.append(f"{feed_name}: {exc}")
    records = [{"name": n, "feeds": sorted(feeds),
                "corroboration": len(feeds)}
               for n, feeds in sorted(agg.items(), key=lambda kv: (-len(kv[1]), kv[0]))]
    meta = {"feeds": feed_meta, "total_names": len(records),
            "corroborated_ge2": sum(1 for r in records if r["corroboration"] >= 2)}
    if ok_feeds == 0:
        return SourceResult("passive_dns", "failed", records=[], meta=meta,
                            error="; ".join(errors)[:300])
    return SourceResult("passive_dns", "success", records=records[:500], meta=meta)


# ----------------------------- BYO-key adapters: HIBP / VirusTotal -----------------------------
# Optional operator-key sources. Without a configured key they report
# "unavailable" immediately — the platform never depends on them.

def hibp_breach_source(ctx) -> SourceResult:
    try:
        key = (get_settings().hibp_api_key or "").strip()
    except Exception:
        key = ""
    if not key:
        return SourceResult("hibp_breach", "unavailable",
                            error="HIBP_API_KEY not configured (optional BYO-key adapter)")
    email = ctx.get("email") or ctx.get("normalized") or ""
    if not email or "@" not in email:
        return SourceResult("hibp_breach", "unavailable", error="No email target")
    from urllib.parse import quote as _q
    try:
        with _http_client(timeout=20, headers={
                "hibp-api-key": key, "User-Agent": TRACE_USER_AGENT}) as client:
            resp = client.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{_q(email, safe='')}")
        if resp.status_code == 404:
            return SourceResult("hibp_breach", "success", records=[], meta={
                "breaches": 0, "note": "No breaches found for this address"})
        resp.raise_for_status()
        entries = resp.json()
    except Exception as exc:
        return SourceResult("hibp_breach", "failed", error=str(exc)[:300])
    records = []
    for e in entries or []:
        desc = re.sub(r"<[^>]+>", "", str(e.get("Description") or ""))
        records.append({
            "name": e.get("Name"), "domain": e.get("Domain"),
            "breach_date": e.get("BreachDate"), "pwn_count": e.get("PwnCount"),
            "data_classes": e.get("DataClasses") or [],
            "is_verified": e.get("IsVerified"),
            "description": re.sub(r"\s+", " ", desc).strip()[:300],
        })
    return SourceResult("hibp_breach", "success", records=records,
                        meta={"breaches": len(records)})


def virustotal_source(ctx) -> SourceResult:
    try:
        key = (get_settings().vt_api_key or "").strip()
    except Exception:
        key = ""
    if not key:
        return SourceResult("virustotal", "unavailable",
                            error="VT_API_KEY not configured (optional BYO-key adapter)")
    ttype = ctx.get("_target_type") or ""
    if ttype == "ip":
        endpoint = f"ip-addresses/{ctx.get('ip') or ctx.get('normalized')}"
    elif ttype == "url":
        import base64 as _b64
        raw_url = ctx.get("url") or ctx.get("normalized") or ""
        uid = _b64.urlsafe_b64encode(raw_url.encode()).decode().rstrip("=")
        endpoint = f"urls/{uid}"
    else:
        endpoint = f"domains/{ctx.get('domain') or ctx.get('host') or ctx.get('normalized')}"
    try:
        with _http_client(timeout=25, headers={"x-apikey": key}) as client:
            resp = client.get(f"https://www.virustotal.com/api/v3/{endpoint}")
        if resp.status_code == 404:
            return SourceResult("virustotal", "unavailable",
                                error="VirusTotal has no report for this object")
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:
        return SourceResult("virustotal", "failed", error=str(exc)[:300])
    data = payload.get("data") or {}
    attrs = data.get("attributes") or {}
    _cats = attrs.get("categories") or {}
    record = {
        "object_id": data.get("id"), "kind": data.get("type"),
        "reputation": attrs.get("reputation"),
        "tags": (attrs.get("tags") or [])[:10],
        "categories": {k: _cats[k] for k in
                       ("Forcepoint ThreatSeeker", "Sophos", "BitDefender")
                       if k in _cats} if isinstance(_cats, dict) else {},
        "stats": attrs.get("last_analysis_stats") or {},
        "asn": attrs.get("as_owner") or attrs.get("asn"),
        "country": attrs.get("country"),
        "registrar": attrs.get("registrar"),
        "last_update": attrs.get("last_update"),
        "hits": attrs.get("total_votes") or None,
    }
    return SourceResult("virustotal", "success", records=[record],
                        meta={"object_id": record["object_id"],
                              "note": "Operator-key VirusTotal report summary; "
                                      "verify against first-party evidence."})


SOURCE_FUNCS = {
    "dns": dns_source,
    "rdap": rdap_source,
    "crtsh": crtsh_source,
    "tls": tls_source,
    "web_fetch": web_fetch_source,
    "cisa_kev": cisa_kev_source,
    "ip_geo": ip_geo_source,
    "darkweb_tor": darkweb_tor_source,
    "web_search": web_search_source,
    "wikidata": wikidata_source,
    "sec_edgar": sec_edgar_source,
    "github_org": github_org_source,
    "domain_discovery": domain_discovery_source,
    "crawler": crawler_source,
    "wikipedia": wikipedia_source,
    "commoncrawl": commoncrawl_source,
    "mail_security": mail_security_source,
    "tech_fingerprint": tech_fingerprint_source,
    "asn_info": asn_info_source,
    "wayback": wayback_source,
    "username_check": username_check_source,
    "subdomain_enum": subdomain_enum_source,
    "host_probe": host_probe_source,
    "internetdb": internetdb_source,
    "phone_info": phone_info_source,
    "crypto_lookup": crypto_lookup_source,
    "media_metadata": media_metadata_source,
    "passive_dns": passive_dns_source,
    "hibp_breach": hibp_breach_source,
    "virustotal": virustotal_source,
}

SOURCE_REGISTRY = [
    {"source_id": "dns", "name": "DNS resolver (dnspython)",
     "description": "A/AAAA/CNAME/MX/NS/TXT lookups and reverse DNS (PTR)."},
    {"source_id": "rdap", "name": "RDAP (rdap.org)",
     "description": "Domain/IP registration data via RDAP."},
    {"source_id": "crtsh", "name": "Certificate Transparency (crt.sh)",
     "description": "Subdomain names observed in public CT logs."},
    {"source_id": "tls", "name": "TLS certificate inspection",
     "description": "Live TLS handshake on port 443; certificate fingerprint and SANs."},
    {"source_id": "web_fetch", "name": "SSRF-validated web fetch",
     "description": "Public HTTP(S) fetch with SSRF/redirect/size guards, robots.txt, title/text."},
    {"source_id": "cisa_kev", "name": "CISA KEV (+ NVD when configured)",
     "description": "Known Exploited Vulnerabilities feed; NVD enrichment if NVD_API_KEY set."},
    {"source_id": "ip_geo", "name": "IP geolocation (ipwho.is)",
     "description": "Lat/lon/country/city/ISP enrichment attached to IP entities as meta.geo."},
    {"source_id": "darkweb_tor", "name": "Dark web monitor (Tor-only .onion)",
     "description": "Public .onion pages via Tor SOCKS only; sanitized text/metadata + mentions. No direct fallback, no downloads, no marketplaces."},
    {"source_id": "web_search", "name": "Web search (DuckDuckGo)",
     "description": "Free-text web search results (title/url/snippet) for company/person/keyword queries."},
    {"source_id": "wikidata", "name": "Wikidata knowledge base",
     "description": "Entity descriptions, official website, HQ, industry, founders/leaders for named entities."},
    {"source_id": "sec_edgar", "name": "SEC EDGAR company data",
     "description": "US public-company tickers/CIK/submissions matching the query name."},
    {"source_id": "github_org", "name": "GitHub organizations & repos",
     "description": "Public GitHub org profiles and repositories matching the query."},
    {"source_id": "domain_discovery", "name": "Candidate-domain discovery",
     "description": "Name-derived domain candidates verified by live DNS (A/AAAA/MX) — existence only, never ownership proof."},
    {"source_id": "crawler", "name": "TRACE own crawler + local index",
     "description": "First-party polite crawler (robots-enforced, sitemaps, same-host BFS depth<=2) over discovered/seed domains; pages index locally for BM25 search. No third-party search API."},
    {"source_id": "wikipedia", "name": "Wikipedia (MediaWiki API)",
     "description": "Top matching articles with intro extracts for named entities/queries."},
    {"source_id": "commoncrawl", "name": "Common Crawl index",
     "description": "Web-archive URL discovery for candidate domains (free public index, no key); pages found, then crawled first-hand."},
    {"source_id": "mail_security", "name": "Mail security posture (SPF/DMARC/DKIM)",
     "description": "First-party DNS analysis of SPF, DMARC policy and DKIM presence for a domain."},
    {"source_id": "tech_fingerprint", "name": "Technology fingerprinting",
     "description": "Server/generator/script-host/framework signals + favicon fingerprint from the live site (SSRF-safe fetch)."},
    {"source_id": "asn_info", "name": "ASN / registry (RIPEstat)",
     "description": "ASN, holder and country for resolved IPs via RIPEstat public data."},
    {"source_id": "wayback", "name": "Wayback Machine (historical pages)",
     "description": "Archived snapshots of a domain from web.archive.org CDX — what the site used to publish."},
    {"source_id": "username_check", "name": "Username enumeration (87 sites)",
     "description": "Checks a handle (or person-name candidates) across 87 public sites with per-site detection, soft-404 self-check, linked-handle recursion and confidence grading. Blocked checks stay 'unknown'; a hit proves a handle is registered, not that it is your person."},
    {"source_id": "subdomain_enum", "name": "Subdomain enumeration (active DNS)",
     "description": "Wordlist DNS brute-force (150+ labels) with wildcard detection plus one bounded zone-transfer attempt. Only confirmed-resolving names are recorded."},
    {"source_id": "host_probe", "name": "Host probing (bounded TCP connect)",
     "description": "Active TCP probe of 16 common ports on public IPs with service/banner reads, tunnelled through the configured concealment proxy when set. Disable with TRACE_HOST_PROBE=0."},
    {"source_id": "internetdb", "name": "Shodan InternetDB (passive IP intel)",
     "description": "Free no-key weekly InternetDB snapshot per IP: observed ports, hostnames, CPEs, known vulns and tags. Passive — never touches the target; stamp is 'weekly snapshot'."},
    {"source_id": "phone_info", "name": "Phone number intelligence (offline)",
     "description": "libphonenumber analysis: E.164 formatting, validity, line type, region, allocated carrier and timezones. Fully offline; ownership is never asserted."},
    {"source_id": "crypto_lookup", "name": "Crypto wallet lookup (BTC/ETH)",
     "description": "Public ledger facts for Bitcoin (mempool.space/Blockstream, checksum-validated) and Ethereum (JSON-RPC balance/tx count) addresses."},
    {"source_id": "media_metadata", "name": "Media metadata (EXIF/PNG)",
     "description": "Standard-library EXIF reader for JPEG/PNG URLs: camera, timestamps, dimensions and GPS where the file carries them. Originals are hashed, never stored."},
    {"source_id": "passive_dns", "name": "Passive DNS aggregation (multi-feed)",
     "description": "crt.sh + CertSpotter + Wayback CDX + Common Crawl hostnames, deduped with per-feed attribution and corroboration counts. No single feed is trusted alone."},
    {"source_id": "hibp_breach", "name": "HIBP breaches (BYO key, optional)",
     "description": "Have I Been Pwned breach summary for an email address. Optional operator-key adapter — reports unavailable until HIBP_API_KEY is configured in the dashboard."},
    {"source_id": "virustotal", "name": "VirusTotal report (BYO key, optional)",
     "description": "VirusTotal object summary (reputation, tags, detection stats) for IPs/domains/URLs. Optional operator-key adapter — reports unavailable until VT_API_KEY is configured."},
]


def plan_sources(target_type: str):
    return {
        "domain": ["dns", "rdap", "crtsh", "passive_dns", "tls", "mail_security",
                   "tech_fingerprint", "wayback", "subdomain_enum",
                   "host_probe", "internetdb", "virustotal", "crawler"],
        "ip": ["dns", "rdap", "ip_geo", "asn_info", "host_probe", "internetdb",
               "virustotal"],
        "url": ["web_fetch", "dns", "tech_fingerprint", "media_metadata",
                "virustotal"],
        "vulnerability": ["cisa_kev"],
        "email": ["dns", "mail_security", "hibp_breach"],
        "onion": ["darkweb_tor"],
        "username": ["username_check"],
        "phone": ["phone_info"],
        "crypto": ["crypto_lookup"],
        "query": ["web_search", "wikidata", "wikipedia", "sec_edgar",
                  "github_org", "commoncrawl", "domain_discovery", "wayback",
                  "username_check", "crawler"],
        "unknown": ["web_search", "wikidata", "domain_discovery", "crawler"],
    }.get(target_type, ["dns"])


# ----------------------------- persistence -----------------------------

def _get_or_create_entity(db, workspace_id, etype, normalized, display=None,
                          confidence=0.8, meta=None):
    from .models import Entity

    ent = (
        db.query(Entity)
        .filter(Entity.workspace_id == workspace_id, Entity.type == etype,
                Entity.normalized_value == normalized)
        .first()
    )
    if ent:
        ent.last_seen = _now()
        if confidence > (ent.confidence or 0):
            ent.confidence = confidence
        merged = dict(ent.meta or {})
        merged.update(meta or {})
        ent.meta = merged
        if display:
            ent.display_value = display
        db.flush()
        return ent, False
    ent = Entity(workspace_id=workspace_id, type=etype, normalized_value=normalized,
                 display_value=display or normalized, confidence=confidence,
                 verification="unverified", meta=meta or {})
    db.add(ent)
    db.flush()
    return ent, True


def _get_or_create_relationship(db, workspace_id, investigation_id, src, tgt, rtype,
                                confidence, evidence_id):
    from .models import Relationship

    rel = (
        db.query(Relationship)
        .filter(Relationship.workspace_id == workspace_id,
                Relationship.source_entity_id == src.id,
                Relationship.target_entity_id == tgt.id,
                Relationship.type == rtype)
        .first()
    )
    if rel:
        ids = list(rel.evidence_ids or [])
        if evidence_id and evidence_id not in ids:
            ids.append(evidence_id)
        rel.evidence_ids = ids
        rel.last_seen = _now()
        if confidence > (rel.confidence or 0):
            rel.confidence = confidence
        db.flush()
        return rel
    rel = Relationship(workspace_id=workspace_id, investigation_id=investigation_id,
                       source_entity_id=src.id, target_entity_id=tgt.id, type=rtype,
                       confidence=confidence, evidence_ids=[evidence_id] if evidence_id else [])
    db.add(rel)
    db.flush()
    return rel


def _add_public_person(db, workspace_id, investigation_id, org_ent, name, role,
                       evidence_id, note_entity, note_rel):
    """Record a public figure (founder/leader) sourced from Wikidata claims.

    Only organisation-role public figures are recorded — never private
    individuals — and the relationship is typed by the role.
    """
    name = " ".join(str(name or "").split())[:200]
    if not name or len(name) < 2:
        return
    person, _ = _get_or_create_entity(
        db, workspace_id, "person", name.lower(), display=name, confidence=0.65,
        meta={"role": role, "source": "wikidata", "privacy": "public_figure"})
    note_entity(person)
    rtype = "founded" if role == "founder" else "leads"
    note_rel(_get_or_create_relationship(
        db, workspace_id, investigation_id, person, org_ent, rtype, 0.65, evidence_id))


def _index_tokens(text: str):
    return [t for t in re.findall(r"[a-z0-9][a-z0-9_\-\.]*", (text or "").lower())
            if len(t) >= 2]


def index_evidence(db, ev) -> int:
    """(Re)build inverted-index rows for one evidence document."""
    from .models import SearchTerm

    db.query(SearchTerm).filter(SearchTerm.evidence_id == ev.id).delete(
        synchronize_session=False)
    parts = [ev.title or "", ev.raw_excerpt or ""]
    for page in ((ev.meta or {}).get("pages") or []):
        if isinstance(page, dict):
            parts.append(f"{page.get('title') or ''} {page.get('excerpt') or ''}")
    tf: dict[str, int] = {}
    for tok in _index_tokens(" ".join(parts)):
        tf[tok] = tf.get(tok, 0) + 1
    for term, count in tf.items():
        db.add(SearchTerm(workspace_id=ev.workspace_id, term=term[:128],
                          evidence_id=ev.id, tf=int(count)))
    db.flush()
    return len(tf)


def _entity_dict(e):
    return {"id": e.id, "type": e.type, "normalized_value": e.normalized_value,
            "display_value": e.display_value, "confidence": e.confidence,
            "verification": e.verification, "meta": e.meta or {}}


def _rel_dict(r):
    return {"id": r.id, "source_entity_id": r.source_entity_id,
            "target_entity_id": r.target_entity_id, "type": r.type,
            "confidence": r.confidence, "evidence_ids": r.evidence_ids or []}


def process_collection(db, workspace_id, investigation_id, user_id, target_raw,
                       sources=None, job_id=None):
    """Run planned sources, persist run/evidence/entities/relationships.

    Returns dict(run_id, sources, evidence_ids, entities, relationships).
    When invoked from a queued Job, `job_id` links the CollectionRun to it so
    a retried job can clean up partial evidence from prior attempts (the
    worker deletes prior runs/evidence/search terms before re-running; remote
    network sources are simply re-fetched).
    """
    from .models import CollectionRun, Evidence

    target_type, ctx = classify_target(target_raw)
    ctx["_target_type"] = target_type
    run = CollectionRun(workspace_id=workspace_id, investigation_id=investigation_id,
                        job_id=job_id,
                        user_id=user_id, target_raw=target_raw,
                        target_type=target_type, status="completed", sources=[])
    db.add(run)
    db.flush()

    # Primary entity for the target itself.
    primary = None
    primary_type = {"domain": "domain", "ip": "ip", "url": "url", "onion": "url",
                    "vulnerability": "vulnerability", "email": "document",
                    "query": "organization", "unknown": "document",
                    "username": "person", "phone": "phone",
                    "crypto": "crypto"}[target_type]
    primary, _ = _get_or_create_entity(
        db, workspace_id, primary_type, ctx["normalized"], confidence=0.9,
        meta={"target_type": target_type})
    # Release the SQLite write lock before the network-bound source loop:
    # sources take seconds-to-minutes, and holding one transaction across
    # them makes concurrent collects fail with "database is locked" once
    # they outwait busy_timeout (observed live). Each source's persistence
    # is committed at the end of its loop iteration below, so the lock is
    # held only for short writes, never during fetches.
    db.commit()

    evidence_ids, entities_seen, rels_seen = [], {}, {}
    _geo_cache = {}
    results = []

    _planned = plan_sources(target_type)
    if sources:
        _want = {s for s in sources if s in SOURCE_FUNCS}
        _planned = [s for s in _planned if s in _want]
    for source_id in _planned:
        func = SOURCE_FUNCS.get(source_id)
        # Allow test monkeypatching of module-level functions.
        func = globals().get(f"{source_id}_source", func) or func
        run_ctx = ctx
        if source_id == "crawler":
            # Seed the own-crawler from everything discovered so far in this
            # run (candidate domains, Wikidata official website, web hits).
            seeds: list[str] = []
            for prior in results:
                if prior.status != "success" or not prior.records:
                    continue
                if prior.source_id == "domain_discovery":
                    seeds += [str(r.get("domain") or "") for r in prior.records]
                elif prior.source_id == "wikidata":
                    for r in prior.records:
                        if r.get("website"):
                            seeds.append(str(r["website"]))
                elif prior.source_id == "web_search":
                    seeds += [str(r.get("url") or "") for r in prior.records[:3]]
                elif prior.source_id == "commoncrawl":
                    seeds += [str(r.get("url") or "") for r in prior.records[:2]]
                elif prior.source_id == "wikipedia":
                    if prior.records and prior.records[0].get("url"):
                        seeds.append(str(prior.records[0]["url"]))
            seeds = [s for s in seeds if s]
            if seeds:
                run_ctx = {**ctx, "_seeds": seeds}
        try:
            result = func(run_ctx)
        except Exception as exc:  # a broken source must not abort others
            result = SourceResult(source_id, "failed", error=str(exc)[:300])
        if result.source_id != source_id:
            result.source_id = source_id
        results.append(result)

        if result.status != "success" or not result.records:
            continue

        # Evidence
        payload = result.content_bytes if result.content_bytes else \
            json.dumps(result.records, sort_keys=True, default=str).encode("utf-8")
        content_hash = hashlib.sha256(payload).hexdigest()
        excerpt_src = result.raw_text or json.dumps(result.records, indent=1, default=str)
        notes = ""
        if target_type == "email" and source_id == "dns":
            notes = ("[Limited email check: syntax + domain DNS only; "
                     "mailbox existence/ownership NOT verified]\n")
        elif target_type == "ip":
            notes = ("[Note: shared IPs host many unrelated names; no ownership "
                     "is inferred from this evidence]\n")
        excerpt = (notes + excerpt_src)[:EXCERPT_LIMIT]
        title = f"{source_id}: {ctx['normalized']}"[:500]
        ev = Evidence(workspace_id=workspace_id, investigation_id=investigation_id,
                      collection_run_id=run.id, source_id=source_id, title=title,
                      content_hash=content_hash, raw_excerpt=excerpt,
                      meta={"target": target_raw, "target_type": target_type,
                            "records_count": len(result.records), **result.meta},
                      collected_at=_now())
        db.add(ev)
        db.flush()
        evidence_ids.append(ev.id)
        linked_entity_ids = [primary.id]

        def note_entity(ent):
            entities_seen[ent.id] = ent
            if ent.id not in linked_entity_ids:
                linked_entity_ids.append(ent.id)

        def note_rel(rel):
            rels_seen[rel.id] = rel

        if source_id == "dns" and target_type in ("domain", "url"):
            host_ent = primary
            if target_type == "url":
                host_ent, _ = _get_or_create_entity(
                    db, workspace_id, "domain", ctx["host"], confidence=0.9)
                note_entity(host_ent)
                _get_or_create_relationship(
                    db, workspace_id, investigation_id, host_ent, primary,
                    "hosts", 0.9, ev.id)
            for rec in result.records:
                rdtype, value = rec.get("rdtype"), (rec.get("value") or "")
                if rdtype in ("A", "AAAA"):
                    try:
                        ipaddress.ip_address(value)
                    except ValueError:
                        continue
                    if value not in _geo_cache and len(_geo_cache) < 10:
                        _geo_cache[value] = _geo_for_ip(value)
                    _geo = _geo_cache.get(value)
                    ip_ent, _ = _get_or_create_entity(
                        db, workspace_id, "ip", value, confidence=0.95,
                        meta={"geo": _geo} if _geo else None)
                    # Derived geo for the host/domain: location of its resolved
                    # IPs (labelled derived — never presented as the domain's
                    # own observed location). Enables the world-map view.
                    if _geo and not (host_ent.meta or {}).get("geo"):
                        _merged = dict(host_ent.meta or {})
                        _merged["geo"] = _geo
                        _merged["geo_source"] = "derived_from_resolved_ip"
                        host_ent.meta = _merged
                        db.flush()
                    note_entity(ip_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, host_ent, ip_ent,
                        "resolves_to", 0.95, ev.id))
                elif rdtype in ("CNAME", "MX", "NS"):
                    target = normalize_domain(value)
                    # Null MX (RFC 7505, "0 .") has an empty target: record the
                    # raw value in evidence only; never create an empty entity.
                    if not target or not DOMAIN_RE.match(target):
                        continue
                    conf = 0.95 if rdtype == "CNAME" else 0.9
                    d_ent, _ = _get_or_create_entity(
                        db, workspace_id, "domain", target, confidence=conf)
                    note_entity(d_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, host_ent, d_ent,
                        {"CNAME": "cname_to", "MX": "mx_to", "NS": "ns_to"}[rdtype],
                        conf, ev.id))
        elif source_id == "dns" and target_type == "ip":
            for rec in result.records:
                ptr = normalize_domain(rec.get("value") or "")
                if rec.get("rdtype") == "PTR" and ptr and DOMAIN_RE.match(ptr):
                    d_ent, _ = _get_or_create_entity(
                        db, workspace_id, "domain", ptr, confidence=0.8)
                    note_entity(d_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, d_ent,
                        "reverse_dns", 0.8, ev.id))
        elif source_id == "dns" and target_type == "email":
            d_ent, _ = _get_or_create_entity(db, workspace_id, "domain",
                                             ctx["domain"], confidence=0.9)
            note_entity(d_ent)
            note_rel(_get_or_create_relationship(
                db, workspace_id, investigation_id, primary, d_ent,
                "references", 0.9, ev.id))
            for rec in result.records:
                mx = normalize_domain(rec.get("value") or "")
                if rec.get("rdtype") == "MX" and mx and DOMAIN_RE.match(mx):
                    mx_ent, _ = _get_or_create_entity(
                        db, workspace_id, "domain", mx, confidence=0.85)
                    note_entity(mx_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, d_ent, mx_ent,
                        "mx_to", 0.85, ev.id))
        elif source_id == "rdap":
            for rec in result.records:
                for org in rec.get("organizations", []) or []:
                    name = (org.get("name") or "").strip()
                    if not name:
                        continue
                    org_ent, _ = _get_or_create_entity(
                        db, workspace_id, "organization", name.lower(),
                        display=name, confidence=0.6,
                        meta={"rdap_roles": org.get("roles") or []})
                    note_entity(org_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, org_ent,
                        "references", 0.6, ev.id))
                for net in rec.get("networks", []) or []:
                    if net.get("name"):
                        org_ent, _ = _get_or_create_entity(
                            db, workspace_id, "organization",
                            str(net["name"]).lower(), display=str(net["name"]),
                            confidence=0.6, meta={"cidr": net.get("cidr")})
                        note_entity(org_ent)
                        note_rel(_get_or_create_relationship(
                            db, workspace_id, investigation_id, primary, org_ent,
                            "references", 0.6, ev.id))
        elif source_id == "crtsh":
            for rec in result.records[:100]:
                sub = normalize_domain(rec.get("name_value") or "")
                if not sub or sub == ctx["domain"] or not DOMAIN_RE.match(sub):
                    continue
                sub_ent, _ = _get_or_create_entity(db, workspace_id, "domain", sub,
                                                   confidence=0.9)
                note_entity(sub_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, sub_ent, primary,
                    "subdomain_of", 0.9, ev.id))
        elif source_id == "tls":
            for rec in result.records:
                fp = rec.get("fingerprint_sha256")
                if not fp:
                    continue
                cert_ent, _ = _get_or_create_entity(
                    db, workspace_id, "certificate", fp,
                    display=f"cert {fp[:16]}…", confidence=0.95,
                    meta={"subject": str(rec.get("subject")),
                          "issuer": str(rec.get("issuer")),
                          "not_after": rec.get("notAfter")})
                note_entity(cert_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, cert_ent,
                    "presents", 0.95, ev.id))
                for san in rec.get("san") or []:
                    san_norm = normalize_domain(san)
                    # wildcard SANs (*.example.com) and non-DNS strings are
                    # kept in evidence only, not as domain entities.
                    if not san_norm or not DOMAIN_RE.match(san_norm):
                        continue
                    san_ent, _ = _get_or_create_entity(db, workspace_id, "domain",
                                                       san_norm, confidence=0.95)
                    note_entity(san_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, cert_ent, san_ent,
                        "issued_for", 0.95, ev.id))
        elif source_id == "web_fetch":
            host_ent, _ = _get_or_create_entity(db, workspace_id, "domain",
                                                ctx["host"], confidence=0.9)
            note_entity(host_ent)
            note_rel(_get_or_create_relationship(
                db, workspace_id, investigation_id, host_ent, primary,
                "hosts", 0.95, ev.id))
            for rec in result.records:
                for link in (rec.get("links") or [])[:20]:
                    link_ent, _ = _get_or_create_entity(db, workspace_id, "url",
                                                        link, confidence=0.7)
                    note_entity(link_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, link_ent,
                        "references", 0.7, ev.id))
        elif source_id == "ip_geo":
            for rec in result.records:
                geo = rec.get("geo") if isinstance(rec, dict) else None
                if geo and target_type == "ip":
                    merged = dict(primary.meta or {})
                    merged["geo"] = geo
                    primary.meta = merged
                    db.flush()
                    note_entity(primary)
        elif source_id == "darkweb_tor":
            for rec in result.records:
                mentions = (rec.get("mentions") or {}) if isinstance(rec, dict) else {}
                for dom in (mentions.get("domains") or [])[:20]:
                    dom_norm = normalize_domain(dom)
                    if not dom_norm or dom_norm == ctx.get("host") or not DOMAIN_RE.match(dom_norm):
                        continue
                    dom_ent, _ = _get_or_create_entity(db, workspace_id, "domain",
                                                       dom_norm, confidence=0.6)
                    note_entity(dom_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, dom_ent,
                        "references", 0.6, ev.id))
        elif source_id == "web_search":
            _q = (ctx.get("query") or ctx.get("normalized") or "").lower()
            _words = [w for w in _query_words(_q) if len(w) >= 3]
            _slug = "".join(_words)
            _made = 0
            for rec in result.records:
                url = rec.get("url") or ""
                if not url or _made >= 5:
                    continue
                hay = f"{rec.get('title') or ''} {rec.get('domain') or ''} {rec.get('snippet') or ''}".lower()
                if _words and not (any(w in hay for w in _words) or (_slug and _slug in hay)):
                    continue  # evidence-only: not relevant enough to graph
                _made += 1
                doc_ent, _ = _get_or_create_entity(
                    db, workspace_id, "url", url,
                    display=(rec.get("title") or url)[:300], confidence=0.7,
                    meta={"snippet": (rec.get("snippet") or "")[:400]})
                note_entity(doc_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, doc_ent,
                    "references", 0.7, ev.id))
                host = normalize_domain(rec.get("domain") or "")
                if host and DOMAIN_RE.match(host) and host != primary.normalized_value:
                    dom_ent, _ = _get_or_create_entity(
                        db, workspace_id, "domain", host, confidence=0.6)
                    note_entity(dom_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, dom_ent,
                        "references", 0.6, ev.id))
        elif source_id == "wikidata":
            for rec in result.records:
                merged = dict(primary.meta or {})
                for k in ("qid", "description", "website", "inception",
                          "employees", "industry", "headquarters", "owned_by"):
                    if rec.get(k) not in (None, "", []):
                        merged[k] = rec.get(k)
                if rec.get("is_human"):
                    # The query target is a person (Wikidata P31=human):
                    # retype the placeholder organization entity as a person
                    # and carry the public-figure claims as metadata.
                    primary.type = "person"
                    for k in ("birth_date", "birth_place", "citizenship",
                              "occupations", "party", "social"):
                        if rec.get(k) not in (None, "", [], {}):
                            merged[k] = rec.get(k)
                    merged["entity_kind"] = "human"
                primary.meta = merged
                db.flush()
                note_entity(primary)
                website = normalize_domain(rec.get("website") or "")
                if website and DOMAIN_RE.match(website):
                    dom_ent, _ = _get_or_create_entity(
                        db, workspace_id, "domain", website, confidence=0.85)
                    note_entity(dom_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, dom_ent,
                        "operates", 0.85, ev.id))
                # Public figures only (founders/leaders from Wikidata claims),
                # recorded with their role — never private individuals.
                for person_name in (rec.get("founders") or []):
                    _add_public_person(db, workspace_id, investigation_id, primary,
                                       person_name, "founder", ev.id, note_entity, note_rel)
                for person_name in (rec.get("leaders") or []):
                    _add_public_person(db, workspace_id, investigation_id, primary,
                                       person_name, "leader", ev.id, note_entity, note_rel)
        elif source_id == "sec_edgar":
            for rec in result.records:
                merged = dict(primary.meta or {})
                for k in ("cik", "ticker", "exchange", "sic_description", "tickers"):
                    if rec.get(k) not in (None, "", []):
                        merged[k] = rec.get(k)
                primary.meta = merged
                db.flush()
                note_entity(primary)
                website = normalize_domain(rec.get("website") or "")
                if website and DOMAIN_RE.match(website):
                    dom_ent, _ = _get_or_create_entity(
                        db, workspace_id, "domain", website, confidence=0.8)
                    note_entity(dom_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, dom_ent,
                        "references", 0.8, ev.id))
        elif source_id == "github_org":
            _qwords = _query_words(ctx.get("query") or ctx.get("normalized") or "")
            _slug = "".join(_qwords)

            def _gh_match(text):
                low = re.sub(r"[^a-z0-9]", "", str(text or "").lower())
                return bool(_slug and _slug in low) or any(
                    len(w) >= 4 and w in low for w in _qwords)

            _matched_logins = set()
            for rec in result.records:
                if rec.get("kind") != "org":
                    continue
                login = str(rec.get("login") or "")
                if not login or not (_gh_match(login) or _gh_match(rec.get("name") or "")):
                    continue
                if len(_matched_logins) >= 2:
                    continue
                _matched_logins.add(login.lower())
                org_ent, _ = _get_or_create_entity(
                    db, workspace_id, "organization", login.lower(),
                    display=login, confidence=0.75,
                    meta={"github_login": login,
                          "public_repos": rec.get("public_repos")})
                note_entity(org_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, org_ent,
                    "references", 0.75, ev.id))
                url = rec.get("html_url") or ""
                if url:
                    doc_ent, _ = _get_or_create_entity(
                        db, workspace_id, "url", url, display=login[:300],
                        confidence=0.7, meta={"kind": "org"})
                    note_entity(doc_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, org_ent, doc_ent,
                        "references", 0.7, ev.id))
            _users_made = 0
            for rec in result.records:
                if rec.get("kind") != "user" or _users_made >= 2:
                    continue
                login = str(rec.get("login") or "")
                if not login or not _gh_match(login):
                    continue
                _users_made += 1
                person_ent, _ = _get_or_create_entity(
                    db, workspace_id, "person", login.lower(), display=login,
                    confidence=0.65,
                    meta={"github_login": login, "source": "github"})
                note_entity(person_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, person_ent,
                    "references", 0.65, ev.id))
                url = rec.get("html_url") or ""
                if url:
                    doc_ent, _ = _get_or_create_entity(
                        db, workspace_id, "url", url, display=login[:300],
                        confidence=0.7, meta={"kind": "user"})
                    note_entity(doc_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, person_ent, doc_ent,
                        "references", 0.7, ev.id))
            _repos_made = 0
            for rec in result.records:
                if rec.get("kind") != "repo" or _repos_made >= 3:
                    continue
                full = str(rec.get("full_name") or "")
                owner = full.split("/")[0].lower() if "/" in full else ""
                if owner not in _matched_logins and not _gh_match(full):
                    continue
                url = rec.get("html_url") or ""
                if not url:
                    continue
                _repos_made += 1
                doc_ent, _ = _get_or_create_entity(
                    db, workspace_id, "url", url, display=full[:300],
                    confidence=0.65,
                    meta={"kind": "repo", "stars": rec.get("stars")})
                note_entity(doc_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, doc_ent,
                    "references", 0.65, ev.id))
        elif source_id == "wikipedia":
            for i, rec in enumerate(result.records):
                if i == 0:
                    merged = dict(primary.meta or {})
                    if rec.get("extract"):
                        merged["wikipedia_extract"] = rec["extract"][:500]
                    if rec.get("title"):
                        merged["wikipedia_title"] = rec["title"]
                    primary.meta = merged
                    db.flush()
                    note_entity(primary)
                if i >= 1:
                    continue  # further hits stay evidence-only
                url = rec.get("url") or ""
                if not url:
                    continue
                doc_ent, _ = _get_or_create_entity(
                    db, workspace_id, "url", url,
                    display=(rec.get("title") or url)[:300], confidence=0.8,
                    meta={"snippet": (rec.get("extract") or "")[:400]})
                note_entity(doc_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, doc_ent,
                    "references", 0.8, ev.id))
        elif source_id == "commoncrawl":
            _cc_made = 0
            for rec in result.records:
                url = rec.get("url") or ""
                if not url or _cc_made >= 5:
                    continue
                _cc_made += 1
                doc_ent, _ = _get_or_create_entity(
                    db, workspace_id, "url", normalize_url(url),
                    display=url[:300], confidence=0.55,
                    meta={"commoncrawl_timestamp": rec.get("timestamp"),
                          "source_domain": rec.get("source_domain")})
                note_entity(doc_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, doc_ent,
                    "references", 0.55, ev.id))
                host = normalize_domain(rec.get("source_domain") or "")
                if host and DOMAIN_RE.match(host):
                    dom_ent, _ = _get_or_create_entity(
                        db, workspace_id, "domain", host, confidence=0.7)
                    note_entity(dom_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, dom_ent,
                        "references", 0.7, ev.id))
        elif source_id == "domain_discovery":
            for rec in result.records:
                dom = normalize_domain(rec.get("domain") or "")
                if not dom or not DOMAIN_RE.match(dom):
                    continue
                meta = {}
                if rec.get("geo"):
                    meta["geo"] = rec["geo"]
                    meta["geo_source"] = "derived_from_resolved_ip"
                dom_ent, _ = _get_or_create_entity(
                    db, workspace_id, "domain", dom, confidence=0.75, meta=meta or None)
                note_entity(dom_ent)
                # DNS-confirmed candidate for this name — an association
                # observation, never confirmed ownership.
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, dom_ent,
                    "references", 0.7, ev.id))
        elif source_id == "mail_security":
            for rec in result.records:
                dom = normalize_domain(rec.get("domain") or ctx.get("domain") or "")
                if not dom or not DOMAIN_RE.match(dom):
                    continue
                dom_ent, _ = _get_or_create_entity(
                    db, workspace_id, "domain", dom, confidence=0.9,
                    meta={"mail_security": {
                        "spf": bool(rec.get("spf")),
                        "dmarc_policy": rec.get("dmarc_policy"),
                        "dkim_present": bool(rec.get("dkim_present")),
                        "posture": rec.get("posture"),
                        "mx": rec.get("mx") or [],
                    }})
                note_entity(dom_ent)
                if target_type == "query":
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, dom_ent,
                        "references", 0.7, ev.id))
        elif source_id == "tech_fingerprint":
            for rec in result.records:
                host = normalize_domain(
                    (urlparse(rec.get("final_url") or rec.get("url") or "").hostname or ""))
                if not host or not DOMAIN_RE.match(host):
                    continue
                dom_ent, _ = _get_or_create_entity(
                    db, workspace_id, "domain", host, confidence=0.85,
                    meta={"technologies": {
                        "server": rec.get("server"), "powered_by": rec.get("powered_by"),
                        "generator": rec.get("generator"),
                        "frameworks": rec.get("frameworks") or [],
                        "script_hosts": rec.get("script_hosts") or [],
                        "favicon_sha256_16": rec.get("favicon_sha256_16"),
                    }, "site_title": rec.get("title")})
                note_entity(dom_ent)
                if target_type == "query":
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, dom_ent,
                        "references", 0.7, ev.id))
        elif source_id == "asn_info":
            for rec in result.records:
                ip = str(rec.get("ip") or "")
                if not ip:
                    continue
                ip_ent, _ = _get_or_create_entity(
                    db, workspace_id, "ip", ip, confidence=0.9,
                    meta={"asn": rec.get("asn"), "asn_holder": rec.get("holder"),
                          "asn_country": rec.get("country")})
                note_entity(ip_ent)
        elif source_id == "wayback":
            _wb_made = 0
            for rec in result.records:
                url = rec.get("url") or ""
                if not url or _wb_made >= 5:
                    continue
                _wb_made += 1
                doc_ent, _ = _get_or_create_entity(
                    db, workspace_id, "url", normalize_url(url),
                    display=url[:300], confidence=0.55,
                    meta={"archived_at": rec.get("timestamp"), "source": "wayback"})
                note_entity(doc_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, doc_ent,
                    "references", 0.55, ev.id))
        elif source_id == "crawler":
            for rec in result.records:
                final_url = rec.get("final_url") or rec.get("url") or ""
                if not final_url:
                    continue
                host = normalize_domain(rec.get("seed_host") or "")

                def _host_entity(h=host):
                    if h and DOMAIN_RE.match(h):
                        e, _ = _get_or_create_entity(
                            db, workspace_id, "domain", h, confidence=0.85)
                        note_entity(e)
                        return e
                    return None

                url_ent, _ = _get_or_create_entity(
                    db, workspace_id, "url", normalize_url(final_url),
                    display=(rec.get("title") or final_url)[:300], confidence=0.8,
                    meta={"snippet": (rec.get("text_excerpt") or "")[:400],
                          "depth": rec.get("depth")})
                note_entity(url_ent)
                host_ent = _host_entity()
                if host_ent:
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, host_ent, url_ent,
                        "hosts", 0.85, ev.id))
                if target_type == "query":
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, url_ent,
                        "references", 0.7, ev.id))
                for link in (rec.get("links") or [])[:3]:
                    link_ent, _ = _get_or_create_entity(
                        db, workspace_id, "url", link, confidence=0.6)
                    note_entity(link_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, url_ent, link_ent,
                        "references", 0.6, ev.id))
        elif source_id == "username_check":
            for rec in result.records[:60]:
                url = rec.get("url") or ""
                if not url:
                    continue
                conf = float(rec.get("confidence") or 0.7)
                prof_ent, _ = _get_or_create_entity(
                    db, workspace_id, "url", normalize_url(url),
                    display=f"{rec.get('site')}: @{rec.get('handle')}"[:300],
                    confidence=max(0.5, conf),
                    meta={"site": rec.get("site"), "handle": rec.get("handle"),
                          "kind": "profile", "confidence": conf,
                          **({"title": rec["title"]} if rec.get("title") else {}),
                          **({"description": rec["description"]}
                            if rec.get("description") else {})})
                note_entity(prof_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, prof_ent,
                    "references", max(0.5, conf), ev.id))
        elif source_id == "subdomain_enum":
            for rec in result.records[:100]:
                sub = normalize_domain(rec.get("name") or "")
                if not sub or sub == ctx.get("domain") or not DOMAIN_RE.match(sub):
                    continue
                conf = 0.9 if rec.get("discovery") == "dns_wordlist" else 0.95
                sub_ent, _ = _get_or_create_entity(
                    db, workspace_id, "domain", sub, confidence=conf,
                    meta={"discovery": rec.get("discovery"),
                          "addresses": rec.get("addresses") or []})
                note_entity(sub_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, sub_ent, primary,
                    "subdomain_of", conf, ev.id))
                for ip_val in (rec.get("addresses") or [])[:3]:
                    try:
                        ipaddress.ip_address(ip_val)
                    except ValueError:
                        continue
                    ip_ent, _ = _get_or_create_entity(
                        db, workspace_id, "ip", ip_val, confidence=0.9)
                    note_entity(ip_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, sub_ent, ip_ent,
                        "resolves_to", 0.9, ev.id))
        elif source_id == "host_probe":
            for rec in result.records[:40]:
                ip_val = str(rec.get("ip") or "")
                port = rec.get("port")
                if not ip_val or not port:
                    continue
                ip_ent, _ = _get_or_create_entity(
                    db, workspace_id, "ip", ip_val, confidence=0.9)
                note_entity(ip_ent)
                if ip_ent.id != primary.id:
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, ip_ent,
                        "resolves_to", 0.9, ev.id))
                svc_ent, _ = _get_or_create_entity(
                    db, workspace_id, "service", f"{ip_val}:{port}",
                    display=f"{port} {rec.get('service') or ''}".strip()[:200],
                    confidence=0.9,
                    meta={"ip": ip_val, "port": port,
                          "service": rec.get("service"),
                          "banner": rec.get("banner")})
                note_entity(svc_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, ip_ent, svc_ent,
                    "exposes_service", 0.9, ev.id))
        elif source_id == "internetdb":
            for rec in result.records:
                ip_val = str(rec.get("ip") or "")
                if not ip_val:
                    continue
                ip_ent, _ = _get_or_create_entity(
                    db, workspace_id, "ip", ip_val, confidence=0.7,
                    meta={"internetdb": {
                        "ports": rec.get("ports") or [],
                        "hostnames": rec.get("hostnames") or [],
                        "cpes": rec.get("cpes") or [],
                        "vulns": rec.get("vulns") or [],
                        "tags": rec.get("tags") or [],
                        "snapshot": "weekly"}})
                note_entity(ip_ent)
                for hn in (rec.get("hostnames") or [])[:5]:
                    hn_norm = normalize_domain(hn)
                    if not hn_norm or not DOMAIN_RE.match(hn_norm):
                        continue
                    hn_ent, _ = _get_or_create_entity(
                        db, workspace_id, "domain", hn_norm, confidence=0.6)
                    note_entity(hn_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, hn_ent, ip_ent,
                        "resolves_to", 0.6, ev.id))
                for port in (rec.get("ports") or [])[:15]:
                    svc_ent, _ = _get_or_create_entity(
                        db, workspace_id, "service", f"{ip_val}:{port}",
                        display=f"{port} {HOST_PROBE_PORTS.get(port, '')}".strip()[:200],
                        confidence=0.6,
                        meta={"ip": ip_val, "port": port,
                              "service": HOST_PROBE_PORTS.get(port, "unknown"),
                              "source": "internetdb_weekly",
                              "cpes": rec.get("cpes") or []})
                    note_entity(svc_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, ip_ent, svc_ent,
                        "exposes_service", 0.6, ev.id))
        elif source_id == "phone_info":
            for rec in result.records:
                merged = dict(primary.meta or {})
                for k in ("e164", "international", "national", "country_code",
                          "country_iso", "region", "number_type", "is_valid",
                          "is_possible", "carrier_allocated", "timezones"):
                    if rec.get(k) not in (None, ""):
                        merged[k] = rec.get(k)
                primary.meta = merged
                db.flush()
                note_entity(primary)
        elif source_id == "crypto_lookup":
            for rec in result.records:
                merged = dict(primary.meta or {})
                for k in ("network", "address_type", "balance_btc",
                          "balance_sat", "balance_eth", "balance_wei",
                          "funded_sat", "spent_sat", "tx_count", "provider"):
                    if rec.get(k) not in (None, ""):
                        merged[k] = rec.get(k)
                primary.meta = merged
                db.flush()
                note_entity(primary)
        elif source_id == "media_metadata":
            for rec in result.records:
                merged = dict(primary.meta or {})
                merged["media"] = {k: v for k, v in rec.items()
                                   if k not in ("url", "sha256")}
                primary.meta = merged
                db.flush()
                note_entity(primary)
                lat, lon = rec.get("gps_latitude"), rec.get("gps_longitude")
                if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
                    loc_ent, _ = _get_or_create_entity(
                        db, workspace_id, "location", f"{lat},{lon}",
                        display=f"{lat},{lon}", confidence=0.8,
                        meta={"source": "media_gps",
                              "latitude": lat, "longitude": lon})
                    note_entity(loc_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, loc_ent,
                        "located_at", 0.8, ev.id))
        elif source_id == "passive_dns":
            for rec in result.records[:150]:
                sub = normalize_domain(rec.get("name") or "")
                if not sub or sub == ctx.get("domain") or not DOMAIN_RE.match(sub):
                    continue
                corr = int(rec.get("corroboration") or 1)
                conf = 0.9 if corr >= 2 else 0.75
                sub_ent, _ = _get_or_create_entity(
                    db, workspace_id, "domain", sub, confidence=conf,
                    meta={"discovery": "passive_dns",
                          "feeds": rec.get("feeds") or [],
                          "corroboration": corr})
                note_entity(sub_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, sub_ent, primary,
                    "subdomain_of", conf, ev.id))
        elif source_id == "hibp_breach":
            _breach_names = []
            for rec in result.records[:25]:
                bname = str(rec.get("name") or "").strip()
                if not bname:
                    continue
                _breach_names.append(bname)
                doc_ent, _ = _get_or_create_entity(
                    db, workspace_id, "document", f"breach:{bname.lower()}",
                    display=bname[:300], confidence=0.85,
                    meta={"breach": bname, "domain": rec.get("domain"),
                          "breach_date": rec.get("breach_date"),
                          "pwn_count": rec.get("pwn_count"),
                          "data_classes": rec.get("data_classes") or []})
                note_entity(doc_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, doc_ent,
                    "references", 0.85, ev.id))
            merged = dict(primary.meta or {})
            merged["breach_count"] = len(result.records)
            merged["breaches"] = _breach_names
            primary.meta = merged
            db.flush()
            note_entity(primary)
        elif source_id == "virustotal":
            for rec in result.records:
                merged = dict(primary.meta or {})
                merged["virustotal"] = {
                    k: rec.get(k) for k in
                    ("object_id", "reputation", "tags", "categories", "stats",
                     "asn", "country", "registrar") if rec.get(k) not in (None, "", {}, [])}
                primary.meta = merged
                db.flush()
                note_entity(primary)
        elif source_id == "cisa_kev":
            for rec in result.records:
                adv_url = rec.get("url") or KEV_URL
                doc_ent, _ = _get_or_create_entity(
                    db, workspace_id, "document", f"cisa-kev:{ctx['cve_id']}",
                    display=f"CISA KEV entry {ctx['cve_id']}", confidence=0.95,
                    meta={"feed": rec.get("feed"), "product": rec.get("product"),
                          "vendor_project": rec.get("vendorProject")})
                note_entity(doc_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, doc_ent,
                    "references", 0.95, ev.id))

        # SpiderFoot-style content extraction over prose evidence: emails,
        # phones, crypto addresses and tracking IDs found in fetched text
        # become first-class entities linked to the primary. Runs only on
        # text-bearing sources; capped per item. (Excerpt is truncated at
        # EXCERPT_LIMIT, so extraction covers the stored excerpt.)
        if source_id in ("web_fetch", "crawler", "darkweb_tor", "wikipedia",
                         "web_search"):
            _text = ev.raw_excerpt or ""
            _extracted = 0
            for _em in list(dict.fromkeys(re.findall(
                    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", _text)))[:10]:
                if _extracted >= 20:
                    break
                _em_norm = _em.lower().strip(".")
                if not DOMAIN_RE.match(normalize_domain(_em_norm.rsplit("@", 1)[-1])):
                    continue
                _em_ent, _ = _get_or_create_entity(
                    db, workspace_id, "email", _em_norm, confidence=0.7)
                if _em_ent.id == primary.id:
                    continue
                note_entity(_em_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, _em_ent,
                    "references", 0.7, ev.id))
                _extracted += 1
            _ph_lib = None
            try:
                import phonenumbers as _ph_lib_mod
                _ph_lib = _ph_lib_mod
            except Exception:
                _ph_lib = None
            if _ph_lib is not None:
                for _ph in list(dict.fromkeys(re.findall(
                        r"\+\d{1,3}[\s\-().]?\d{3,4}[\s\-().]?\d{3,4}"
                        r"(?:[\s\-().]?\d{1,6})?", _text)))[:5]:
                    if _extracted >= 20:
                        break
                    try:
                        _num = _ph_lib.parse(_ph, None)
                        if not _ph_lib.is_possible_number(_num):
                            continue
                        _e164 = _ph_lib.format_number(
                            _num, _ph_lib.PhoneNumberFormat.E164)
                    except Exception:
                        continue
                    _ph_ent, _ = _get_or_create_entity(
                        db, workspace_id, "phone", _e164, confidence=0.65)
                    if _ph_ent.id == primary.id:
                        continue
                    note_entity(_ph_ent)
                    note_rel(_get_or_create_relationship(
                        db, workspace_id, investigation_id, primary, _ph_ent,
                        "references", 0.65, ev.id))
                    _extracted += 1
            for _eth in list(dict.fromkeys(re.findall(
                    r"0x[0-9a-fA-F]{40}", _text)))[:5]:
                if _extracted >= 20:
                    break
                _cr_ent, _ = _get_or_create_entity(
                    db, workspace_id, "crypto", _eth.lower(), confidence=0.75,
                    meta={"network": "ethereum"})
                if _cr_ent.id == primary.id:
                    continue
                note_entity(_cr_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, _cr_ent,
                    "references", 0.75, ev.id))
                _extracted += 1
            for _btc in list(dict.fromkeys(re.findall(
                    r"(?:bc1[023456789acdefghjklmnpqrstuvwxyz]{11,71}"
                    r"|[13][a-km-zA-HJ-NP-Z1-9]{25,34})", _text)))[:5]:
                if _extracted >= 20:
                    break
                if not _btc_address_kind(_btc):
                    continue
                _cr_ent, _ = _get_or_create_entity(
                    db, workspace_id, "crypto", _btc, confidence=0.75,
                    meta={"network": "bitcoin"})
                if _cr_ent.id == primary.id:
                    continue
                note_entity(_cr_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, _cr_ent,
                    "references", 0.75, ev.id))
                _extracted += 1
            for _tid in list(dict.fromkeys(re.findall(
                    r"\b(?:UA-\d+-\d+|G-[A-Z0-9]{10}|GTM-[A-Z0-9]+"
                    r"|ca-pub-\d{10,})\b", _text)))[:5]:
                if _extracted >= 20:
                    break
                _tid_ent, _ = _get_or_create_entity(
                    db, workspace_id, "identifier", _tid, confidence=0.8,
                    meta={"kind": "tracking_id"})
                if _tid_ent.id == primary.id:
                    continue
                note_entity(_tid_ent)
                note_rel(_get_or_create_relationship(
                    db, workspace_id, investigation_id, primary, _tid_ent,
                    "tracked_by", 0.8, ev.id))
                _extracted += 1

        meta = dict(ev.meta or {})
        meta["entity_ids"] = linked_entity_ids
        ev.meta = meta
        db.flush()
        index_evidence(db, ev)
        # Persist this source and release the write lock before fetching
        # the next one (see the commit after primary-entity creation).
        db.commit()

    if target_type == "query":
        try:
            from .agents import run_agents

            run_agents(db, workspace_id, user_id, target_raw,
                       [r for r in results], list(entities_seen.values()), list(rels_seen.values()))
        except Exception:
            pass  # agents are additive; never fail a collection over them

    run.sources = [r.public() for r in results]
    db.flush()
    entities_seen.setdefault(primary.id, primary)
    return {
        "run_id": run.id,
        "target_type": target_type,
        "sources": [r.public() for r in results],
        "evidence_ids": evidence_ids,
        "entities": [_entity_dict(e) for e in entities_seen.values()],
        "relationships": [_rel_dict(r) for r in rels_seen.values()],
    }


# ----------------------------- monitoring helpers -----------------------------

def dns_snapshot(target_type: str, normalized: str):
    """Current DNS value set for a domain-like target. [] on failure."""
    if target_type == "domain":
        recs = dns_records(normalized)
    elif target_type == "url":
        recs = dns_records(urlparse(normalized).hostname or normalized)
    elif target_type == "ip":
        recs = reverse_dns(normalized)
    else:
        recs = dns_records(normalized)
    return sorted({f"{r['rdtype']}:{r['value']}" for r in recs})


def crt_lite_snapshot(domain: str):
    """Certificate-transparency names for a domain (lightweight monitoring)."""
    try:
        return crtsh_names(domain)
    except Exception:
        return []


def _alert_dedupe_hash(workspace_id, target, change_type, new_value):
    raw = f"{workspace_id}|{target}|{change_type}|{new_value}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _crypto_snapshot(normalized: str) -> dict:
    try:
        _tt, ctx = classify_target(normalized)
        addr = ctx.get("address") or normalized
        if ctx.get("network") == "bitcoin":
            stats, _provider = _btc_lookup(addr)
            return {"tx_count": stats.get("tx_count"),
                    "balance_sat": stats.get("balance_sat")}
        if ctx.get("network") == "ethereum":
            return {"tx_count": _eth_rpc("eth_getTransactionCount", addr),
                    "balance_wei": str(_eth_rpc("eth_getBalance", addr))}
    except Exception:
        return {}
    return {}


def _username_snapshot(normalized: str) -> dict:
    """Found-site list for a handle over the priority subset (first 20
    sites) — cheap enough for hourly watch re-runs."""
    from concurrent.futures import ThreadPoolExecutor

    handle = (normalized or "").lstrip("@").lower()
    if not handle:
        return {"found_sites": []}
    sites = USERNAME_SITES[:20]
    found = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        for res in pool.map(lambda s: _username_probe(s, handle), sites):
            if res and res["state"] == "found":
                found.append(res["site"])
    return {"found_sites": sorted(found)}


def _watch_snapshot(target_type: str, normalized: str) -> dict:
    if target_type == "crypto":
        return {"crypto": _crypto_snapshot(normalized)}
    if target_type == "username":
        return {"username": _username_snapshot(normalized)}
    return {}


def run_monitoring_for_workspace(db, workspace_id):
    """Run one monitoring pass for a workspace. Caller commits.

    Shared by POST /monitoring/run and the background scheduler. Returns
    {checks, alerts_created, alerts_count} in the route's response shape.
    """
    from urllib.parse import urlparse as _up

    from .models import Alert, Observation, Watch

    watches = db.query(Watch).filter(Watch.workspace_id == workspace_id).all()
    checks, alerts_created = [], []
    for watch in watches:
        domain = None
        if watch.target_type == "domain":
            domain = watch.normalized_target
        elif watch.target_type == "url":
            domain = _up(watch.normalized_target).hostname
        if watch.target_type in ("crypto", "username"):
            snapshot = _watch_snapshot(watch.target_type, watch.normalized_target)
            dns_now, ct_now = [], []
            obs_source = watch.target_type
        else:
            dns_now = dns_snapshot(watch.target_type, watch.normalized_target)
            ct_now = crt_lite_snapshot(domain) if domain else []
            snapshot = {"dns": dns_now, "ct_names": ct_now}
            obs_source = "dns"
        prev = (
            db.query(Observation)
            .filter(Observation.watch_id == watch.id)
            .order_by(Observation.collected_at.desc())
            .first()
        )
        changes = []
        if prev is not None:
            prev_snap = prev.meta or {}
            prev_dns = set(prev_snap.get("dns", []))
            prev_ct = set(prev_snap.get("ct_names", []))
            for val in sorted(set(dns_now) - prev_dns):
                changes.append(("dns_record_added", None, val))
            for val in sorted(prev_dns - set(dns_now)):
                changes.append(("dns_record_removed", val, ""))
            for name in sorted(set(ct_now) - prev_ct):
                changes.append(("subdomain_added", None, name))
            for name in sorted(prev_ct - set(ct_now)):
                changes.append(("subdomain_removed", name, ""))
            _prev_crypto = prev_snap.get("crypto") or {}
            _now_crypto = snapshot.get("crypto") or {}
            if _prev_crypto and _now_crypto:
                _ptx, _ntx = _prev_crypto.get("tx_count"), _now_crypto.get("tx_count")
                if isinstance(_ntx, int) and isinstance(_ptx, int) and _ntx != _ptx:
                    _bal = ""
                    if _now_crypto.get("balance_sat") is not None:
                        _bal = f" · {_now_crypto['balance_sat'] / 1e8:g} BTC"
                    elif _now_crypto.get("balance_wei") is not None:
                        _bal = f" · {int(_now_crypto['balance_wei']) / 1e18:g} ETH"
                    changes.append(("crypto_activity", f"tx_count={_ptx}",
                                    f"tx_count={_ntx}{_bal}"))
            _prev_sites = set((prev_snap.get("username") or {}).get("found_sites") or [])
            _now_sites = set((snapshot.get("username") or {}).get("found_sites") or [])
            for site in sorted(_now_sites - _prev_sites):
                changes.append(("username_new_profile", None, site))
            for site in sorted(_prev_sites - _now_sites):
                changes.append(("username_profile_gone", site, ""))
        value_hash = hashlib.sha256(
            json.dumps(snapshot, sort_keys=True).encode("utf-8")).hexdigest()
        obs = Observation(workspace_id=workspace_id, watch_id=watch.id,
                          target=watch.normalized_target, source_id=obs_source,
                          value_hash=value_hash, meta=snapshot)
        db.add(obs)
        db.flush()
        for change_type, old_value, new_value in changes:
            dedupe = _alert_dedupe_hash(workspace_id, watch.normalized_target,
                                        change_type, new_value)
            existing = db.query(Alert).filter(
                Alert.workspace_id == workspace_id,
                Alert.dedupe_hash == dedupe).first()
            if existing:
                continue
            alert = Alert(workspace_id=workspace_id, watch_id=watch.id,
                          target=watch.normalized_target, change_type=change_type,
                          old_value=old_value, new_value=new_value,
                          dedupe_hash=dedupe)
            db.add(alert)
            db.flush()
            alerts_created.append({
                "id": alert.id, "watch_id": watch.id, "target": alert.target,
                "change_type": change_type, "old_value": old_value,
                "new_value": new_value,
                "created_at": alert.created_at.isoformat() if alert.created_at else None,
            })
        checks.append({"watch_id": watch.id, "target": watch.normalized_target,
                       "status": "ok", "changes": len(changes),
                       "dns_records": len(dns_now), "ct_names": len(ct_now)})
    return {"checks": checks, "alerts_created": alerts_created,
            "alerts_count": len(alerts_created)}
