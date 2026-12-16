# Changelog

All notable changes to TRACE are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning has not started (no releases yet).

## [Unreleased]

### Security & reliability hardening (2026-12-16)

- **Background jobs:** worker-owned renewable leases (`worker_id`, `heartbeat_at`, `lease_expires_at`, `attempts`, `max_attempts`) with heartbeat thread; stale jobs from crashed/killed workers are reclaimed and requeued up to `max_attempts` then failed; lease re-checked inside the conditional reclaim UPDATE to prevent double execution; collect retries clean prior partial local evidence/search terms/runs linked by `collection_runs.job_id` (migration `0003_job_leases`).
- **Audit chain concurrency:** `record_audit` serialized with a process lock + PostgreSQL transaction advisory lock per chain scope; SQLite acquires the DB write lock before reading the tail; monotonic per-chain timestamps keep insertion order aligned with verification; concurrent-writer tests added.
- **SSRF DNS rebinding:** direct `web_fetch` connections are pinned to the validated public IP literal while preserving the original `Host` header and TLS SNI/certificate hostname verification (`sni_hostname`); fresh client per hop; proxy mode documented residual (trusted proxy resolves remotely).
- **Outbound policy:** per-host token bucket (`OUTBOUND_PER_HOST_PER_MIN`/`OUTBOUND_BURST`) + robots.txt `Crawl-delay` (capped 60s) in `outbound.py`; **active sources (`host_probe`, `subdomain_enum`) denied by default** unless `TRACE_ACTIVE_SCOPE` authorizes the target (domains, wildcards, CIDRs, IPs, `*` opt-in).
- **PostgreSQL Row-Level Security:** migration `0004_rls` enables + forces RLS on 19 tenant tables with transaction-local `trace.workspace_ids` scope; request sessions default deny-all and auth narrows to memberships; verified on PostgreSQL 16 with a non-superuser `NOBYPASSRLS` role. SQLite relies on application filters.
- **Security fixes from internal adversarial review:** password-reset/verification links no longer returned to loopback by default (only `testclient` or explicit `TRACE_DEV_AUTH_LINKS=1`); cross-workspace `investigation_id` write IDOR and rogue-row read leaks in graph/entity/export fixed; workspace deletion now cascades `collection_runs`, `model_usage` and workspace audit rows (recording a global `workspace.delete` event); first-user owner bootstrap serialized with process + PostgreSQL advisory lock; 429 responses include security headers and rate-limit buckets are bounded; `RATE_LIMIT_PER_MIN=0` now actually disables the limiter.
- **CSP & proxy configs:** Next.js `next.config.mjs` sets CSP + security headers for all routes (dev-only relaxations); generated Caddy/nginx templates include CSP/security headers and nginx `X-Forwarded-*`; generated systemd/NSSM commands pass `--proxy-headers --forwarded-allow-ips=127.0.0.1`.
- **CSV export safety:** formula-injection neutralization (prefix `'` for cells starting with `= + - @`, tab or CR, including after leading ASCII whitespace) across all CSV export cells.
- **Workspace export & privacy:** workspace export now covers all workspace-scoped types (workspace metadata/members, investigations, collection runs, watches/observations/alerts, reports + versions, jobs, agent/eval/benchmark runs, model usage, audit events, search terms); privacy/governance docs explicitly state external LLM evidence+query transmission, public-source target transmission, retention disabled by default (evidence-only purge), and complete export scope.
- **Frontend tests & SAST/DAST:** Vitest + jsdom + React Testing Library setup with 77 tests across `lib/utils`, `lib/api`, `components/ui`; Bandit SAST (`requirements-dev.txt`) with 0 Medium/High findings; `scripts/dast_smoke.py` automated DAST smoke (43/43 local checks); CI adds Bandit, `npm test`, and a `dast` job.
- **Operations evidence:** PostgreSQL 16 `pg_dump -Fc`/`pg_restore` restore drill executed (`scripts/pg_restore_drill.py`, exit 0, row counts/RLS/audit chains/app boot verified); 3-minute sustained-load soak against PostgreSQL 16 (5,719 requests, 100% 2xx, 31.74 rps, p95 611.6 ms, working set +3.9 MB); clean-host-style fresh-directory production install drill (see `STATUS.md`).
- **CI:** hardening commit `010a209` is green on GitHub Actions — run [49863082326](https://github.com/mohamedatr1/trace/actions/runs/49863082326): `changes`, `backend` (Bandit SAST + pytest), `frontend` (typecheck + Vitest + build), `dast` (API smoke), `security` (gitleaks + pip-audit), `docs` all success.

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
