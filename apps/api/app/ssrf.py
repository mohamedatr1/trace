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


def validate_url(url: str, resolver=None):
    """Validate url; return parsed result. Raises SSRFError on any block.

    resolver: optional callable host -> list[str] of IPs (test injection).
    """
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
    resolve_public_ips(host, resolver=resolver)
    return parsed


def fetch_validated(url: str, resolver=None, transport=None, timeout=TIMEOUT_SECONDS,
                    proxy=None):
    """GET url with manual redirect handling, revalidating every hop.

    Returns dict: final_url, status_code, headers, content (bytes, <=2MB).
    Raises SSRFError on blocked URL/redirect hop, ValueError on too-large,
    httpx errors propagate for caller to record as failed source.
    `proxy` (TRACE_PROXY_URL) routes the egress connection through the proxy
    so the operator IP is hidden from the target; DNS validation above still
    happens locally (the proxy resolves the validated hostname remotely).
    """
    current = url
    client_kwargs = dict(timeout=timeout, follow_redirects=False)
    if transport is not None:
        client_kwargs["transport"] = transport
    if proxy:
        client_kwargs["proxy"] = proxy
    with httpx.Client(**client_kwargs) as client:
        for hop in range(MAX_REDIRECTS + 1):
            validate_url(current, resolver=resolver)
            with client.stream("GET", current) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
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
                    current = urljoin(current, location)
                    continue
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
    raise SSRFError("Too many redirects")  # pragma: no cover
