# TRACE Source Collection Policy

**Last updated:** 2026-12-16
**Status:** Policy + accurate description of the 30 registered collectors in `apps/api/app/collectors.py` (`SOURCE_REGISTRY`). Where enforcement is manual or absent, it is stated explicitly.

## Principles

1. **Public sources only.** TRACE collects only information that is publicly accessible without authentication, payment, or circumvention of access controls. It never logs into targets, bypasses paywalls, or purchases breached data.
2. **Evidence over assertion.** Findings carry `source_id`, `content_hash`, `collected_at`, excerpts, and source-specific metadata. Absence of a record means "not observed/collected", not "does not exist". Shared IPs, certificates, or handles never prove ownership or identity.
3. **Honest coverage.** TRACE indexes only what has been collected into the requesting workspace (plus pages fetched by its own crawler). It does not maintain a global pre-built index and cannot see uncollected data.
4. **Operator responsibility.** The operator/analyst must have a lawful basis and respect applicable laws, third-party terms, and privacy rights when choosing targets. Policies for data subject requests, retention, and takedown are described in [`PRIVACY_AND_DATA_GOVERNANCE.md`](PRIVACY_AND_DATA_GOVERNANCE.md).
5. **Least intrusiveness.** Passive/public-record sources are preferred; active sources (`host_probe`, `subdomain_enum`) are **denied by default** and only run when `TRACE_ACTIVE_SCOPE` authorizes the target. They are bounded, kill-switchable, public-IP-only, and tunnelled through the operator's proxy when configured. TRACE is not a comprehensive penetration-testing tool. `.onion` access is Tor-only and limited to public text pages.

## Registered Sources (30, implemented)

| # | Source ID | What it does | Access model | Notes / guardrails |
|---|---|---|---|---|
| 1 | `dns` | A/AAAA/CNAME/MX/NS/TXT and reverse DNS (PTR) via dnspython | Public DNS; optional Cloudflare DoH when `TRACE_USE_DOH` | DNS-over-HTTPS routes through the proxy-aware client to reduce resolver leakage |
| 2 | `rdap` | Domain/IP registration data via rdap.org | Public HTTP | Routes via `TRACE_PROXY_URL` when set |
| 3 | `crtsh` | Subdomain names in public Certificate Transparency logs (crt.sh) | Public HTTP | Upstream 5xx/timeouts reported as `failed` for this source only |
| 4 | `tls` | Live TLS handshake on port 443; certificate fingerprint, issuer, SANs | Public TLS; SSRF-validated | Connects to a validated public IP with SNI + certificate/hostname verification; does not traverse an HTTP proxy |
| 5 | `web_fetch` | Public HTTP(S) fetch with SSRF/redirect/size guards, robots.txt, title/text | Public web | Robots enforced before fetch; status `blocked` on disallow or conservative robots block; no body fetched/stored when blocked |
| 6 | `cisa_kev` | CISA Known Exploited Vulnerabilities feed; NVD enrichment when `NVD_API_KEY` set | Public feed; optional BYO NVD key | NVD reports unavailable without a key |
| 7 | `ip_geo` | IP geolocation (lat/lon/country/city/ISP) attached to IP entities as `meta.geo` | Public HTTP (ipwho.is) | Domain geo is derived from resolved IPs (`geo_source=derived_from_resolved_ip`) |
| 8 | `darkweb_tor` | Public `.onion` pages via Tor SOCKS only; sanitized text/metadata + mentions | Tor-only (`TRACE_TOR_SOCKS_URL`) | No direct fallback; text content types only; 1 MB cap; `.onion`→`.onion` redirects; no marketplace search, downloads, credentials, or auth bypass |
| 9 | `web_search` | Free-text web search results (title/url/snippet) for company/person/keyword queries | Public search engines (Brave/DDG/Bing fallback) | DDG may block datacenter/operator IPs; Bing fallback used with `setlang=en` |
| 10 | `wikidata` | Entity descriptions, official website, HQ, industry, founders/leaders | Public knowledge base API | Free-text named-entity enrichment |
| 11 | `sec_edgar` | US public-company tickers/CIK/submissions matching the query name | Public SEC API | Honestly unavailable for non-listed names |
| 12 | `github_org` | Public GitHub org profiles and repositories matching the query | Public GitHub API | Unauthenticated rate limits apply |
| 13 | `domain_discovery` | Name-derived candidate domains verified by live DNS (A/AAAA/MX) | Public DNS | Existence only — never ownership proof; candidates flagged as derived |
| 14 | `crawler` | First-party polite crawler (robots-enforced incl. Crawl-delay, per-host outbound limiter, sitemaps, same-host BFS depth ≤ 2) over discovered/seed domains; pages indexed for local BM25 search | Public web | No third-party search API; pages stored as hashed evidence/excerpts; crawler is not gated by `TRACE_ACTIVE_SCOPE` (governed by robots/limiter/SSRF pinning) |
| 15 | `wikipedia` | Top matching articles with intro extracts | Public MediaWiki API | Named entities/queries |
| 16 | `commoncrawl` | Web-archive URL discovery for candidate domains (Common Crawl index) | Public free index | Pages found are then crawled first-hand |
| 17 | `mail_security` | First-party DNS analysis of SPF, DMARC policy, and DKIM presence | Public DNS | Domain posture only |
| 18 | `tech_fingerprint` | Server/generator/script-host/framework signals + favicon fingerprint (MMH3 base64, MD5, SHA256) | SSRF-safe live fetch | Passive identification from public response |
| 19 | `asn_info` | ASN, holder, country for resolved IPs via RIPEstat | Public data | Applies to resolved IPs |
| 20 | `wayback` | Archived snapshots of a domain from the Wayback CDX API | Public archive | Historical URLs |
| 21 | `username_check` | Checks a handle (or person-name candidates) across **87 public sites** with per-site detection, soft-404 self-check, linked-handle recursion, and confidence grading | Public HTTP sites | Blocked checks stay `unknown`; a hit proves a handle is registered, not that it belongs to the person |
| 22 | `subdomain_enum` | Wordlist DNS brute-force (150+ labels) with wildcard detection plus one bounded zone-transfer (AXFR) attempt | Public/active DNS | **Denied unless `TRACE_ACTIVE_SCOPE` authorizes the target**; only confirmed-resolving names recorded |
| 23 | `host_probe` | Active TCP connect probe of 16 common ports on public IPs with service/banner reads | Active probing; public IPs only | **Denied unless `TRACE_ACTIVE_SCOPE` authorizes the target**; kill switch `TRACE_HOST_PROBE=0` / dashboard toggle; when `TRACE_PROXY_URL` is set probes tunnel via SOCKS5/HTTP CONNECT and fail closed if unreachable; never direct when proxy is configured |
| 24 | `internetdb` | Shodan InternetDB weekly snapshot per IP: ports, hostnames, CPEs, known vulns, tags | Public passive API | Passive — never touches the target; records "weekly snapshot" stamp |
| 25 | `phone_info` | Offline libphonenumber analysis: E.164 formatting, validity, line type, region, allocated carrier, timezones | Fully offline | Never asserts ownership |
| 26 | `crypto_lookup` | Public ledger facts for Bitcoin (mempool.space/Blockstream, checksum-validated) and Ethereum (JSON-RPC balance/tx count) addresses | Public blockchain APIs | Read-only address lookup |
| 27 | `media_metadata` | Stdlib EXIF reader for JPEG/PNG URLs: camera, timestamps, dimensions, GPS where present | Public media fetch (SSRF-validated) | Originals hashed, never stored; also used by uploads with optional ExifTool |
| 28 | `passive_dns` | Hostname aggregation from crt.sh + CertSpotter + Wayback CDX + Common Crawl, deduped with per-feed attribution and corroboration counts | Public passive sources | No single feed trusted alone |
| 29 | `hibp_breach` | Have I Been Pwned breach summary for an email address | Optional BYO key (`HIBP_API_KEY`) | Reports `unavailable: not configured` without key; no password check API used |
| 30 | `virustotal` | VirusTotal object summary (reputation, tags, detection stats) for IPs/domains/URLs | Optional BYO key (`VT_API_KEY`) | Reports `unavailable: not configured` without key |

## Enforcement Details

- **SSRF:** all outbound HTTP targets pass `ssrf.py` validation (http/https, no userinfo, invalid ports rejected, every resolved address public, metadata/loopback/private blocked) and manual redirect validation (max 3 hops, revalidated each hop); 10 s timeout and 2 MB body caps. In direct mode each hop is **pinned to the validated IP** with the original `Host` header and TLS SNI/certificate hostname verification (DNS-rebinding fix); with `TRACE_PROXY_URL` the trusted proxy resolves the hostname remotely after local validation. `host_probe`, `tls`, `darkweb_tor`, and the crawler each apply their own network guardrails described above.
- **robots.txt:** enforced for `web_fetch` and the crawler. 2xx rules enforced (incl. `Disallow: /`, named groups, `*`/`$`); parsed `Crawl-delay` is applied per host (capped 60 s); 4xx allows; 5xx/network error/blocked robots fetch conservatively blocks. Blocked fetches store no evidence.
- **Rate limiting:** a per-host outbound token bucket (`OUTBOUND_PER_HOST_PER_MIN` default 30, `OUTBOUND_BURST` default 5, `0` disables) and robots `Crawl-delay` are applied to HTTP fetches through `ssrf.fetch_validated` (in-process only; not applied to TLS/DNS/third-party API calls). The API has a per-IP rate limit (`RATE_LIMIT_PER_MIN`) and login throttling. The crawler is additionally bounded by depth/page limits. Operators running large campaigns should still pace collections and use PostgreSQL for heavy concurrency.
- **Active-scan scope:** `host_probe` and `subdomain_enum` check `TRACE_ACTIVE_SCOPE` (comma-separated domains — apex + subdomains, `*.example.com` subdomains only, CIDRs/single IPs, or `*` explicit opt-in). Empty/unset denies both sources with an `unavailable` result. This is a technical guardrail, not legal authorization.
- **Egress:** clearnet collectors run directly unless `TRACE_PROXY_URL` is set; enabling a proxy routes HTTP collectors through it and optionally DNS over DoH. The TLS collector and DNS (unless DoH) remain direct and the `/egress` endpoint reports this honestly. `.onion` collection never falls back to direct; "Tor unreachable" is reported as a failed source (`tor_unreachable`).
- **Content limits:** excerpts are bounded; binaries/executables are not downloaded by `darkweb_tor`; uploads are capped at 10 MB with signature checks and executable rejection.
- **Secrets and keys:** optional keys (`NVD_API_KEY`, `HIBP_API_KEY`, `VT_API_KEY`) are server-side only and can be stored encrypted from the Control Center.

## Legal, Retention, Takedown, and Operator Duties

- Operators must confirm a lawful basis before collecting on a target; TRACE does not provide legal advice.
- Authors and site owners may request removal of collected content from a workspace: workspace owners can delete individual evidence (`DELETE /api/v1/evidence/{id}`) and purge by age (`/api/v1/admin/retention/run`); workspace export supports data-access requests.
- Runbooks for privacy requests, retention windows, and incident handling are in [`PRIVACY_AND_DATA_GOVERNANCE.md`](PRIVACY_AND_DATA_GOVERNANCE.md) and [`OPERATIONS_RUNBOOK.md`](OPERATIONS_RUNBOOK.md).
- Never use TRACE to harass, stalk, dox, or access systems without authorization. Active probing (`host_probe`, `subdomain_enum`) is denied by default; only configure `TRACE_ACTIVE_SCOPE` for targets you are legally authorized to probe, and set `TRACE_HOST_PROBE=0` where active probing is not permitted. TRACE is not a comprehensive penetration-testing or exploitation tool; it performs bounded public-source collection and reachability checks only.

## Implemented Dark-Web Scope (replaces earlier "not implemented" note)

`darkweb_tor` is implemented and live-verified (a public DuckDuckGo onion page was collected through Tor with `transport: tor`). Scope is deliberately narrow: user-supplied public `.onion` pages, text-only, Tor-only, no direct fallback, no marketplaces, no credential/breach data, no automated onion crawling. The Threat Intel view offers an Ahmia link-out for manual search in Tor Browser. No other dark-web automation exists.
