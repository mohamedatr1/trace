"""SSRF protection: validate every URL and every redirect hop.

Rules: only http/https, no userinfo, host must resolve (all A/AAAA) to public
addresses only. Blocks private/loopback/link-local (incl. cloud metadata
169.254.169.254)/reserved/multicast/unspecified, localhost and metadata
hostnames. Redirects followed manually (max 3), revalidating each hop.
Timeout 10s, body cap 2MB.
"""
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import httpx

from . import outbound

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 3
TIMEOUT_SECONDS = 10.0

_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

# Explicit networks (ipaddress.is_private semantics vary slightly by version).
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


class SSRFError(ValueError):
    pass


def _default_resolver(host: str):
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    ips = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable resolution result: fail closed
    # IPv4-mapped IPv6 (::ffff:127.0.0.1) must not bypass checks.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        # is_private is True for some documentation ranges too; explicit list
        # below is authoritative. Keep property check except allow globally
        # routable that python 3.10 may misclassify? Python's is_private for
        # 3.10 follows iana special registries and is conservative - fine to
        # rely on combined result: blocked if either says blocked. But
        # 100.64/10 is_private True in 3.10+? Either way blocked.
        pass
    for net in _BLOCKED_NETWORKS:
        if ip.version == net.version and ip in net:
            return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_public_ips(host: str, resolver=None):
    """Resolve a bare hostname (or IP literal) and require EVERY address public.

    Returns the list of validated IP strings (order preserved). Raises SSRFError
    if the hostname is blocked, resolution fails/returns nothing, or any
    resolved address is non-public. Used by validate_url and by non-HTTP
    connectors (e.g. the TLS collector) before opening a socket.
    """
    if not host or not isinstance(host, str):
        raise SSRFError("Host is required")
    host_l = host.strip().lower().rstrip(".")
    if host_l.startswith("[") and host_l.endswith("]"):
        host_l = host_l[1:-1]
    if not host_l:
        raise SSRFError("Host is required")
    if host_l in _BLOCKED_HOSTNAMES or host_l.endswith(".localhost"):
        raise SSRFError("Blocked hostname")
    # IP-literal hosts skip DNS resolution entirely.
    try:
        ip_literal = ipaddress.ip_address(host_l)
        ips = [str(ip_literal)]
    except ValueError:
        resolve = resolver or _default_resolver
        try:
            ips = resolve(host_l)
        except Exception as exc:  # DNS failure
            raise SSRFError(f"DNS resolution failed for host: {exc}")
    if not ips:
        raise SSRFError("DNS resolution returned no addresses")
    cleaned = []
    for ip in ips:
        if is_blocked_ip(str(ip)):
            raise SSRFError(f"Blocked non-public address for host {host_l}: {ip}")
        cleaned.append(str(ip))
    return cleaned


def _parse_validated_url(url: str, resolver=None):
    """Parse url and resolve/validate its host once; returns (parsed, ips)."""
    if not url or not isinstance(url, str):
        raise SSRFError("URL is required")
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SSRFError("Only http(s) URLs are allowed")
    if parsed.username or parsed.password:
        raise SSRFError("URLs with userinfo/credentials are not allowed")
    host = parsed.hostname
    if not host:
        raise SSRFError("URL must have a host")
    try:
        _ = parsed.port
    except ValueError:
        raise SSRFError("Invalid port in URL")
    ips = resolve_public_ips(host, resolver=resolver)
    return parsed, ips


def validate_url(url: str, resolver=None):
    """Validate url; return parsed result. Raises SSRFError on any block.

    resolver: optional callable host -> list[str] of IPs (test injection).
    """
    parsed, _ips = _parse_validated_url(url, resolver=resolver)
    return parsed


def _host_header(parsed) -> str:
    """Original Host header value (hostname + non-default explicit port)."""
    host = parsed.hostname or ""
    display = f"[{host}]" if ":" in host else host
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None and not (
        (parsed.scheme == "http" and port == 80)
        or (parsed.scheme == "https" and port == 443)
    ):
        display = f"{display}:{port}"
    return display


def _pinned_url(parsed, ip: str) -> str:
    """Rewrite URL to connect to the validated IP literal instead of the
    hostname (IPv6 bracketed), preserving scheme, port, path, params, query."""
    ip_host = f"[{ip}]" if ":" in ip else ip
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{ip_host}:{port}" if port is not None else ip_host
    path = parsed.path or "/"
    if getattr(parsed, "params", ""):
        path = f"{path};{parsed.params}"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme}://{netloc}{path}{query}"


_REDIRECT_CODES = (301, 302, 303, 307, 308)


def _read_hop(resp, current: str, hop: int):
    """Return final result dict, or the next URL string for a redirect hop."""
    if resp.status_code in _REDIRECT_CODES:
        location = resp.headers.get("location")
        if not location:
            return {
                "final_url": current,
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "content": b"",
            }
        if hop >= MAX_REDIRECTS:
            raise SSRFError("Too many redirects")
        return urljoin(current, location)
    body = bytearray()
    for chunk in resp.iter_bytes():
        body.extend(chunk)
        if len(body) > MAX_BODY_BYTES:
            raise ValueError("Response exceeds 2MB size cap")
    return {
        "final_url": current,
        "status_code": resp.status_code,
        "headers": dict(resp.headers),
        "content": bytes(body),
    }


def fetch_validated(url: str, resolver=None, transport=None, timeout=TIMEOUT_SECONDS,
                    proxy=None):
    """GET url with manual redirect handling, revalidating every hop.

    Returns dict: final_url, status_code, headers, content (bytes, <=2MB).
    Raises SSRFError on blocked URL/redirect hop, ValueError on too-large,
    httpx errors propagate for caller to record as failed source.

    DNS-rebinding protection (direct mode): each hop is resolved and validated
    once, then the outgoing request connects to the *validated IP literal*
    while sending the original hostname in the Host header and in the TLS
    `sni_hostname` extension (httpx/httpcore pass it to ssl as
    server_hostname, so SNI and certificate hostname verification both use the
    original hostname). The TCP/TLS connection therefore cannot be rebound to
    a different address by a second DNS lookup. `final_url` stays the original
    hostname URL. A fresh client is used per hop so pooled connections cannot
    be reused across hostnames/SNI values.

    `transport` (tests, e.g. httpx.MockTransport): the request URL is still
    rewritten to the validated IP with Host/SNI set, and the transport is
    passed through; the outbound rate limiter is skipped for injected
    transports so unit tests stay fast.

    `proxy` (TRACE_PROXY_URL): the connection is tunnelled through the
    concealment proxy and cannot be pinned to a local IP because a generic
    HTTP CONNECT/SOCKS proxy resolves the target hostname remotely itself.
    DNS validation still happens locally (all A/AAAA must be public) before
    each hop is handed to the proxy; the proxy must therefore be operator-
    trusted to connect to the validated hostname. The outbound limiter is
    still applied before each hop.
    """
    proxy_tunnel = bool(proxy) and transport is None
    proxy_client = None
    if proxy_tunnel:
        proxy_client = httpx.Client(timeout=timeout, follow_redirects=False,
                                    proxy=proxy)
    try:
        current = url
        for hop in range(MAX_REDIRECTS + 1):
            parsed, ips = _parse_validated_url(current, resolver=resolver)
            hostname = parsed.hostname or ""
            # Politeness limiter: before the actual request of every hop.
            # Skipped only for injected (test) transports.
            if transport is None:
                outbound.wait_for_host(hostname)
            if proxy_tunnel:
                with proxy_client.stream("GET", current) as resp:
                    outcome = _read_hop(resp, current, hop)
            else:
                pinned_url = _pinned_url(parsed, ips[0])
                headers = {"Host": _host_header(parsed)}
                # httpcore uses extensions["sni_hostname"] as ssl
                # server_hostname: sets SNI and verifies the certificate
                # against the original hostname, not the pinned IP.
                extensions = {"sni_hostname": hostname}
                client_kwargs = {"timeout": timeout, "follow_redirects": False}
                if transport is not None:
                    client_kwargs["transport"] = transport
                with httpx.Client(**client_kwargs) as client:
                    with client.stream("GET", pinned_url, headers=headers,
                                       extensions=extensions) as resp:
                        outcome = _read_hop(resp, current, hop)
            if isinstance(outcome, dict):
                return outcome
            current = outcome
        raise SSRFError("Too many redirects")  # pragma: no cover
    finally:
        if proxy_client is not None:
            proxy_client.close()
