# Changelog

All notable changes to TRACE are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning has not started (no releases yet).

## [Unreleased]

### Final product state — engine upgrade, enterprise hardening, docs reconciliation (2026-12-16)

- **Collection engines (30 sources):** added `internetdb`, `media_metadata`, `passive_dns`, `hibp_breach` (BYO key), `virustotal` (BYO key); `username_check` expanded to 87 sites with soft-404 self-check and linked-handle recursion; `host_probe` tunnels through the configured concealment proxy (SOCKS5 / HTTP CONNECT, fail-closed); `subdomain_enum` wildcard-aware with one bounded AXFR attempt; `crypto_lookup` BTC checksum-validated; `phone_info` offline libphonenumber; `tech_fingerprint` favicon MMH3(base64)/MD5/SHA256; SpiderFoot-style content extractors (email/phone/crypto/tracking IDs) over prose evidence; `crawler` + `search_terms` local BM25 index.
- **Graph & evidence:** entity merge (`POST /entities/merge`); graph API relevance ranking with leaf aggregation; frontend geospatial world-map layout (arcs, pulses, minimap, derived-location rings, unlocated list), community detection, GraphML export, focus filters, path finding, timeline; evidence upload with signature checks, media metadata (EXIF/PNG + optional ExifTool) and GPS → location entity.
- **AI:** copilot auto-research (targeted collection + re-ask when evidence is insufficient), `model_usage` accounting, fallback provider, `opencode-go` preset live-verified, deterministic agents (planner, extractor, verifier, graph analyst, report writer) persisted as `agent_runs`; eval harness (5 cases) and dashboard benchmarks.
- **Operations:** durable DB-backed `jobs` queue with atomic claim, async collect, SSE progress and cancel; worker scheduler auto-starts with the API; runtime settings from the Control Center (secrets Fernet-encrypted `enc:v1:`); Tor status/start/stop; Alembic status/run with startup auto-upgrade; preflight, generated systemd/NSSM/Caddy/nginx configs, install drill, backup and retention runs, usage summary; concurrent-collect lock fix (per-source commits).
- **Auth & governance:** cookie sessions (HttpOnly) with bearer fallback, session list/revoke, password reset, email verification, TOTP MFA + recovery codes, OIDC SSO, SCIM-lite; owner-only workspace deletion; workspace JSON export; audited evidence deletion and retention purge; persisted versioned reports with JSON/PDF export.
- **Frontend:** 13 views in grouped navigation, Simple/Expert modes, MFA step and SSO button, report authoring, upload UI, Dark Web monitor with Ahmia link-out, egress panel, admin-only Control Center.
- **Docs & CI:** all root and `docs/` files rewritten to match the final code; `.env.example` aligned with `apps/api/app/config.py`; `.github/workflows/ci.yml` uses native jobs only (`changes`, `backend` Python 3.12, `frontend` Node 22, `security` gitleaks + pip-audit, `docs` YAML + internal link check).
- **Fixed:** `run_backup()` guarantees a unique target filename (`_unique_backup_path` adds a numeric suffix on same-second collisions), so back-to-back backups and the deployment drill no longer fail with SQLite `output file already exists` (observed in CI run 49811087977, fixed in `59851d0`).
- **Evidence:** backend **168 passed, 0 failed** on Python 3.12 locally and **167 passed, 1 skipped** in CI (Tor bundle test skips when the local bundle is absent); `pip_audit` clean; frontend `npm run typecheck` + `npm run build` exit 0; browser QA passes (all views, Control Center, 0 page errors); live collection/Tor/LLM checks recorded in [`STATUS.md`](STATUS.md). **GitHub Actions green:** run [49819020953](https://github.com/mohamedatr1/trace/actions/runs/49819020953) on `59851d0` — `changes`, `backend`, `security`, `docs` success; `frontend` was skipped there because only `apps/api` changed and was green in run [49811087977](https://github.com/mohamedatr1/trace/actions/runs/49811087977).

### Added — Enterprise hardening tier (2026-12-15)

- Account recovery (single-use password reset tokens, email verification, hashed single-use MFA recovery codes).
- Cookie sessions (HttpOnly `trace_token` on login/register/MFA/SSO; Bearer accepted for API clients), session list/revoke, legacy token removed from browser storage.
- Secrets at rest: dashboard-managed secrets Fernet-encrypted in the DB (`enc:v1:`), key from `TRACE_SECRET_KEY` or gitignored `.secret_key`.
- Durable job queue (`jobs` table, atomic claims), async collect (`POST /collect/async`), SSE progress, scheduled backups + retention from the worker.
- Persisted BM25 inverted index (`search_terms`) maintained on evidence writes and rebuildable from the dashboard.
- API per-IP rate limiting, security headers, PDF uploads parsed in a timeout-bounded subprocess.
- LLM token usage + estimated-cost records (`model_usage`), fallback-provider retry.
- Deployment drill, backup endpoints, Python 3.12 venv, SCIM-lite provisioning, workspace deletion, graph-analyst + report-writer draft agents.

### Added — Universal research engine (2026-12-15)

- Free-text research across web search (Brave/DDG/Bing), Wikidata, Wikipedia, SEC EDGAR, GitHub orgs/repos, Common Crawl, DNS-verified candidate-domain discovery, first-party crawler, mail security, technology fingerprinting, ASN, Wayback.
- Deterministic planner/extractor/verifier agents persisted as `AgentRun` rows.
- Signature-checked evidence upload, audited evidence deletion, retention purge, workspace JSON export.
- SQLite WAL + busy-timeout startup resilience; backup drill script executed.

### Added — Control Center, worker, MFA/SSO, reports (2026-12-15)

- Control Center: worker start/stop/interval/run-now, Tor start/stop, runtime proxy/LLM/auth settings, MFA enroll (QR), OIDC SSO sign-in, Alembic status/run, eval harness, benchmarks, deployment preflight + generated configs.
- In-process background scheduler; Alembic initial migration with existing-DB auto-upgrade.
- TOTP MFA and generic OIDC Authorization Code SSO.
- Persisted reports with version history and JSON/PDF export.
- AI eval harness (5 cases); benchmark runner with persisted latency distributions.

### Added — IP concealment, dark web, geo map, live LLM (2026-12-15)

- `TRACE_PROXY_URL` egress proxy for HTTP collectors, DNS-over-HTTPS support, `GET /api/v1/egress` (direct/proxy/Tor exit IPs) and dashboard egress panel.
- Tor-only `darkweb_tor` collector for public `.onion` pages (bundled Tor expert bundle fetched on demand to gitignored `tools/tor/`), live onion collection verified; Dark Web monitor UI.
- Session expiry, login throttling, min-10-char password policy.
- OpenCode Go LLM preset (`muse-ember-1.1-free`) live-verified with extractive fallback.
- IP geolocation (`meta.geo`), derived domain geo, geospatial world-map layout with arcs and request pulses.
- Real PDF export via reportlab; native-process launcher `scripts/run-dev.ps1` and native-only deployment documentation.

### Added — Initial platform build (2026-12-15)

- FastAPI backend: auth/RBAC/workspaces, investigations, initial public-source collectors (`dns`, `rdap`, `crtsh`, `tls`, `web_fetch`, `cisa_kev`, `ip_geo`, `darkweb_tor`), evidence/entities/relationships, search, graph, monitoring, audit hash chain, grounded copilot with extractive fallback, JSON/CSV/HTML export.
- Next.js intelligence workstation wired to the real API (no mock data): graph/timeline/entity-edge panels and all initial views.
- Module status registry (`STATUS.md`), documentation set, ADRs, `.env.example`, `.gitignore`, and CI workflow.

### Changed

- Deployment is native processes only: all non-native deployment files and instructions were removed from the repository; `scripts/run-dev.ps1` runs the stack locally and the deployment guide documents native services.
- All documentation rewritten 2026-12-16 to remove stale build-time claims and match the final verified product state (30 sources, 24 tables, Alembic migrations, worker/jobs, auth hardening, performance measurements, benchmarks/evals).

## Release History

- No tagged releases yet. Repository initialized on `main` and published at <https://github.com/mohamedatr1/trace>.
