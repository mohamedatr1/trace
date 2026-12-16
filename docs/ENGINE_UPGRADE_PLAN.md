# TRACE Engine Upgrade Plan — toward an agency-grade OSINT platform

**Status:** Phases A, B and C implemented and verified 2026-12-16 (see
implementation notes per phase below; two items are TRACE-native equivalents
rather than literal ports, flagged honestly where they occur).
**Constraint set (unchanged):** self-hosted native processes only,
no paid API keys required for core operation, operator-IP concealment via
proxy/Tor is a hard requirement, no sole dependence on rate-limited
third-party search APIs.

## 1. What the reference platforms teach

| Platform | Pattern worth copying | Source |
|---|---|---|
| Maltego | Entity-centric graph; right-click **transforms** filtered by entity type; Domain→DNS→IP pivots; document/EXIF meta transforms | docs.maltego.com — Run Transforms Menu; Standard Transforms intro (Jan 2026) |
| SpiderFoot | One seed → 200+ fan-out modules, most key-free; internal *extractors* over fetched content (emails, phones, crypto, tracking IDs); DNS brute-forcer, zone transfer, port scanner, account finder | github.com/smicallef/spiderfoot |
| Sherlock / Maigret | Username enumeration over 400–10,000 sites; per-site `status_code` vs `message` detection; Maigret adds presence/absence markers, **high/medium/low confidence grading**, impossible-username self-check, recursive extraction | github.com/sherlock-project/sherlock · github.com/soxoj/maigret |
| Shodan / Censys | Passive scanner corpora: banner graph, favicon pivots. Shodan favicon hash = **MurmurHash3 of base64(favicon bytes)** (signed); Censys uses MD5 of raw bytes | blog.shodan.io — Deep Dive http.favicon · censys.com blog |
| theHarvester | Sources tiered **P0 passive → P1 DNS → P2 contact target**, escalated only when selected; proxy mode fails closed | github.com/laramies/theHarvester |
| Fivecast / Cobwebs (Penlink) | Entity watchlists, continuous targeted collection, alert-on-new-entity, full source provenance/audit, identity resolution across sources | fivecast.com · penlink.com |

## 2. TRACE baseline (2026-12-16 inventory)

20 registered sources before this upgrade: dns, rdap, crtsh, tls,
web_fetch, cisa_kev, ip_geo, darkweb_tor, web_search, wikidata, sec_edgar,
github_org, domain_discovery, crawler, wikipedia, commoncrawl,
mail_security, tech_fingerprint, asn_info, wayback. Target types:
domain, ip, url, email, vulnerability, onion, query, unknown.
Missing: username/phone/crypto targets, subdomain brute-force, active
host probing, username enumeration, media metadata, content extractors.

## 3. Non-negotiable engineering principles

1. **P0/P1/P2 honesty.** Every source is labelled by interaction class:
   P0 = asks a third party about the target (providers still learn the
   query string); P1 = DNS about the target; P2 = touches the target
   (fetch/TLS/probe). UI copy says which class ran.
2. **Fail-closed egress.** HTTP collectors ride `TRACE_PROXY_URL`/Tor.
   Raw-TCP probing *refuses to run* while a concealment proxy is set —
   it never silently leaks the operator IP over sockets.
3. **Provenance + confidence on every edge.** Evidence-backed
   relationships only; confidence is stored per record (e.g. username
   sites graded 0.6–0.95 by detection reliability).
4. **Blocked ≠ found, empty ≠ failed.** 401/403/429 profile checks are
   `unknown`; per-source outcomes (success/unavailable/failed/blocked)
   are reported in the collect response and Sources view.
5. **No-key core.** Anything needing a paid key (HIBP email search,
   VirusTotal, SecurityTrails, Shodan/Censys global search) may only
   exist as an optional operator-key adapter using the same schema —
   never as a core dependency (HIBP confirmed key-required for
   email/domain search in 2026: haveibeenpwned.com/API/V3).
6. **Bounded active work.** Fixed port lists, wordlist caps, timeouts,
   concurrency caps, public-IP-only guards (`ssrf.is_blocked_ip`),
   kill switches via dashboard settings (`TRACE_HOST_PROBE`).

## 4. Phase A — implemented 2026-12-16 (verified)

Seven new registered sources (27 total) plus classification and
extraction upgrades. Tests: `tests/test_engines_upgrade.py` (21 tests);
live collects verified against the real internet (see STATUS.md).

| Source | Class | What it does |
|---|---|---|
| `username_check` | P2 | Handle (or person-name candidates) across 87 sites; Sherlock/Maigret modes (`status`/`message`/`presence`), per-site confidence, blocked→unknown. Triggers: `@handle`, `username:handle`, person-like name queries. |
| `subdomain_enum` | P1 | 150+ word DNS brute-force with random-label **wildcard detection** + one bounded AXFR attempt (usually refused — that refusal is metadata). |
| `host_probe` | P2 | TCP connect to 16 common ports on public IPs only; SSH/SMTP/FTP/MySQL banners, HTTP HEAD server lines, TLS presence. Default on, dashboard kill switch, **refuses under concealment proxy**. |
| `internetdb` | P0 | Shodan InternetDB no-key weekly snapshot per IP: ports, hostnames, CPEs, vulns, tags (staleness labelled everywhere). |
| `phone_info` | offline | libphonenumber (`phonenumbers` 9.x): E.164, validity, line type, region, allocated carrier, timezones. New `phone` target type. |
| `crypto_lookup` | P0 | BTC: Base58Check + bech32 checksum validation, mempool.space with Blockstream fallback. ETH: JSON-RPC balance/tx-count. New `crypto` target type. |
| `media_metadata` | P2 fetch | Stdlib JPEG-EXIF (IFD0/Exif/GPS) + PNG chunk reader for image URLs; file SHA-256 recorded, originals not stored. GPS → `location` entity. |

Plus: **content extractors** over prose evidence (web_fetch, crawler,
darkweb_tor, wikipedia, web_search) — emails, validated phones, ETH/BTC
(checksum-validated) and tracking IDs (GA/GTM/ca-pub) become graph
entities (SpiderFoot extractor pattern); **favicon upgrade** in
`tech_fingerprint` (Shodan MMH3-of-base64 — verified against known
MMH3 test vectors — plus MD5 and SHA-256-prefix); **transform routing**
in the entity panel (services pivot on IP, person-handles get the `@`
username trigger); dashboard **Active host probing** toggle.

## 5. Phase B — implemented 2026-12-16 (in priority order)

Implementation notes: (1) SOCKS5 (no-auth + user/pass) and HTTP CONNECT
tunnelling — live-verified through a real Tor circuit (banner read via exit
node). (2) Username depth in TRACE-native form: 87 curated sites (not a
literal 500-site Maigret DB import — feed maintenance for that remains a
future data task), all-mode impossible-handle soft-404 self-check per run,
title/description extraction, one bounded recursion round (≤2 linked
handles × top-24 sites). (3) `passive_dns` four-feed aggregator with
corroboration counts. (4) Explicit per-type transform menu in the entity
panel backed by a collect `sources` filter (route → async job → engine).
(5) Crypto/username snapshot watches on the existing scheduler + alerts.
(6) Upload EXIF/GPS → location entity; optional operator-installed
ExifTool breadth fallback in both paths.

1. **Maigret-grade username depth.** Embed Maigret's MIT site DB
   (top-500 traffic-ranked by default, daily auto-update with offline
   fallback), impossible-username **self-check** that auto-disables
   broken sites, socid-style profile extraction (display name, avatar,
   linked accounts → recursive pivot), `--permute`-style handle
   variants for person targets. TRACE keeps its audited 40-site core as
   the always-on subset; the big DB runs as the `username_check` deep
   mode. Confidence grading stays high/med/low mapped to 0.9/0.6/0.3.
2. **Multi-feed passive DNS/CT aggregator.** crt.sh + CertSpotter +
   Common Crawl index + Wayback CDX + (optional) Shodan CT, deduped
   with per-source attribution and fetched-at stamps; ≥3-feed quorum
   before a subdomain is presented as corroborated. Cache CT results
   (crt.sh is slow/flaky under load).
3. **SOCKS-tunneled host probing.** Implement a minimal SOCKS5 client
   handshake (no-auth + user/pass) so `host_probe` can run *through*
   the configured Tor/proxy instead of refusing — removing today's
   fail-closed gap without weakening it.
4. **Media depth.** ExifTool-binary detection (operator-installed,
   version recorded) for video/audio/IPTC/XMP/C2PA; EXIF extraction
   over *uploaded* evidence files, not only URLs.
5. **Explicit transform menu.** Per-entity-type transform list in the
   entity panel (Domain→subdomains/zone-transfer/hosts; Person→
   username sweep; Email→domain/mail-security) instead of today's
   single shape-routed collect — same backend, clearer UX.
6. **Watchlist cheap re-runs.** Saved entities re-checked on the
   existing scheduler with P0-only transforms (CT diff, InternetDB,
   BTC tx-count, top username sites); alert only on *new* edges,
   theHarvester comparable-run diff model.

## 6. Phase C — implemented 2026-12-16 (scoped as noted)

- BYO-key adapters: `hibp_breach` + `virustotal` sources, dashboard
  encrypted key fields, unavailable-without-key semantics (never core).
- Identity resolution: analyst-driven entity **merge endpoint + UI**
  (re-point/dedupe relationships, merge meta, rewrite provenance, audit).
  Automated identity *scoring* is not implemented — merging stays a
  human decision, deliberately.
- Graph analytics: client-side **community detection** toggle (label
  propagation over the visible graph) and **GraphML export** (importable
  into Neo4j/Gephi; no native Neo4j dependency).
- .onion search: Ahmia link-out from Threat Intel (no Tor search scraping).
- Headless rendering/screenshots: still deferred (documented out of scope;
  static fetch remains the fetch engine).

- Optional operator-key adapters (HIBP, VirusTotal, SecurityTrails,
  Shodan/Censys global, Bing API) behind the same provenance schema;
  platform fully functional without them.
- Identity resolution: merge candidate person entities with scored
  attribute overlap (handle reuse + name + links), analyst-confirmed.
- Graph analytics: shortest-path (exists), community detection,
  GraphML/Neo4j export for external link analysis.
- Headless rendering/screenshots and .onion *search* (Ahmia query
  links first; heavy crawlers stay out of scope).

## 7. Risks & guardrails

- **Active probing legality varies by jurisdiction** (authorization, not
  intent, is the usual test). TRACE bounds itself to public IPs, common
  ports, connect-only (no exploit payloads), full audit trail, and a
  dashboard kill switch. Operators must only probe targets they are
  entitled to examine.
- **Username false positives are the product risk.** A registered
  handle ≠ your person (namesakes). Confidence labels and per-profile
  verification links are mandatory UI, not decoration.
- **Rate limits/ToS:** large sweeps invite 403/429/CAPTCHA; TRACE
  reports censorship incidence (unknown share) instead of hammering
  retries or bypassing challenges.
- **Free-tier fragility:** crt.sh timeouts, mempool 429s, weekly-stale
  InternetDB, scraped search layouts — every source degrades to a
  labelled partial outcome; evidence already collected is retained.

## 8. Verification gates for every phase

Unit tests with stubbed network seams (existing pattern) → targeted
pytest files → full suite → frontend typecheck → live collect of each
new source against a benign real target → browser probe → STATUS.md
evidence rows with exact commands and counts. No source ships on
"looks right" alone.
