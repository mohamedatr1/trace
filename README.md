# TRACE

**TRACE is a self-hosted, AI-native OSINT platform** for evidence-backed investigations. It collects public-source intelligence through first-party engines, stores every finding as hashed evidence, links findings into an evidence-backed entity/relationship graph, lets analysts query a grounded copilot over workspace evidence, monitors targets for changes, and produces versioned reports (JSON, CSV, HTML, PDF).

TRACE runs as **native processes** — Python 3.12 API (FastAPI + uvicorn), Next.js 15 web workstation (Node 22), native PostgreSQL or local SQLite, and an optional local Tor sidecar.

**Status honesty:** this repository documents the final verified product state. The module-by-module registry with exact commands, dates, and pass/fail counts is [`STATUS.md`](STATUS.md); where a capability is only partially verified or has a known limit, that is stated explicitly there and in the relevant doc. On 2026-12-16 a fresh-directory production install drill, a 3-minute PostgreSQL sustained-load soak, a PostgreSQL backup/restore drill, Bandit SAST, a DAST smoke run and an internal adversarial review were executed; **no separate-machine service-manager/TLS-proxy install, multi-hour soak, or independent external penetration test** has been done; see [Known limits](#known-limits).

## Capabilities

- **Collection engine — 30 registered sources** (`apps/api/app/collectors.py`):
  - Core: `dns` (dnspython, optional DoH), `rdap`, `crtsh`, `tls`, `web_fetch` (SSRF-validated, robots.txt enforced), `cisa_kev` (+NVD with key), `ip_geo`, `darkweb_tor` (Tor-only `.onion`).
  - Universal research: `web_search` (Brave/DDG/Bing fallback), `wikidata`, `wikipedia`, `sec_edgar`, `github_org`, `commoncrawl`, `domain_discovery`, `mail_security` (SPF/DMARC/DKIM), `tech_fingerprint` (incl. favicon hashes), `asn_info`, `wayback`.
  - Identity & infrastructure: `username_check` (87 sites, confidence-graded, soft-404 self-check + linked-handle recursion), `subdomain_enum` (wordlist DNS + bounded AXFR attempt, wildcard-aware), `host_probe` (bounded TCP, public IPs, tunnelled when a proxy is set), `internetdb` (Shodan InternetDB weekly snapshot), `phone_info` (offline libphonenumber), `crypto_lookup` (BTC/ETH), `media_metadata` (EXIF/PNG + optional ExifTool), `passive_dns` (multi-feed corroborated), `hibp_breach` and `virustotal` (BYO-key optional adapters).
  - Per-source partial failure isolation; extractors pull emails, phones, crypto addresses and tracking IDs out of prose evidence; relationships are evidence-backed observations, never ownership proof.
- **Evidence & provenance:** SHA-256-hashed evidence with source id, excerpt, metadata, timestamps; persistence of raw page bodies is limited to short hashed excerpts. Document upload (`POST /api/v1/evidence/upload`, 10 MB cap, extension + signature validation, PDF text via pypdf, png/jpeg magic checks, GPS → location entity).
- **Search:** local BM25 ranking over a persisted `search_terms` inverted index (maintained on collect/upload/crawl, rebuildable from the dashboard) plus entity matching and a coverage note.
- **Graph:** workspace-scoped entities and evidence-backed relationships, relevance-ranked truncation with leaf aggregation (`limit` 1–1000, default 300). The custom SVG / d3-force frontend offers Standard, Hierarchical, Grouping and Geospatial world-map layouts (arcs, request pulses, minimap, derived-location dashed rings, unlocated list), community detection, GraphML export, focus filters, path finding, timeline and CSV/HTML/JSON export.
- **Grounded AI:** server-side LLM gateway (`POST /api/v1/copilot/ask`) with provider presets (`openai`, `anthropic`, `openrouter`, `ollama`, `opencode-go`, custom), optional fallback provider, untrusted-content delimiters, citation validation, and a transparent extractive fallback when no provider is configured. Copilot auto-research runs a targeted collection when evidence is insufficient. Deterministic agents (planner, extractor, verifier, graph analyst, report writer) persist `agent_runs`; autonomous multi-step agents remain planned.
- **Monitoring & background work:** watches, observations, deduplicated alerts; a durable DB-backed `jobs` queue with atomic claims, async collect (`POST /api/v1/collect/async`), SSE progress (`GET /api/v1/jobs/{id}/stream`), and an in-process scheduler (auto-starts with the API, `WORKER_INTERVAL_MINUTES=60` default) that runs queued jobs plus scheduled monitoring, retention and backups.
- **Reports:** persisted reports with version history and JSON/PDF export; investigation export in JSON, CSV, HTML and PDF (reportlab); report authoring in the web UI.
- **Accounts & access:** PBKDF2-HMAC-SHA256 passwords, HttpOnly cookie sessions (bearer accepted for API clients), session expiry/list/revoke, login throttling, password reset and email verification, TOTP MFA with single-use recovery codes, OIDC SSO, SCIM-lite user provisioning, workspace RBAC (`viewer < analyst < admin < owner`).
- **Control Center (owner/admin):** runtime settings with encrypted secret storage (`enc:v1:`), worker start/stop/run-now, Tor status/start/stop, Alembic migrate status/run, preflight checks, generated deployment configs (systemd/NSSM/Caddy/nginx), install drill, backup run, usage summary, search-index rebuild, eval harness runs, benchmark runs, agent runs.
- **Governance:** audit hash chain with verification, evidence deletion, retention purge, full workspace JSON export, SQLite backup drill, scheduled backups.
- **Frontend workstation** (`apps/web`): 13 views (Overview, Search, Investigations, Graph, Entities, Threat Intel incl. Dark Web monitor, Monitoring, Evidence, AI Analyst, Control Center, Reports, Sources, Audit), Simple/Expert modes, multi-step auth (MFA, SSO), egress/IP-concealment panel, upload UI.

## Quickstart (local development)

Prerequisites: **Python 3.12** and **Node.js 22** on Windows, macOS or Linux. PowerShell 5.1+ is needed for the convenience launcher `scripts/run-dev.ps1`; the individual commands work in any shell.

```powershell
# From the repository root (Windows launcher)
./scripts/run-dev.ps1                      # API http://127.0.0.1:8000 + web http://localhost:3000
./scripts/run-dev.ps1 -BackendPort 8011 -WebPort 3101
```

The launcher creates `apps/api/.venv` if needed, installs backend requirements, loads `.env.local` (root and/or `apps/api/.env.local`, git-ignored), starts uvicorn, waits for `/health`, and starts the Next.js dev server.

Manual equivalent:

```powershell
# Backend
cd apps/api
python -m venv .venv
.venv\Scripts\activate                 # POSIX: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Web (second terminal)
cd apps/web
npm install
npm run dev                            # http://localhost:3000
```

No environment variables are required to start: SQLite (`sqlite:///./trace.db`), direct egress, and extractive copilot mode are the defaults. Copy `.env.example` to `.env.local` (git-ignored) to configure PostgreSQL, a proxy/Tor, DNS-over-HTTPS, an LLM provider, or optional source keys. `apps/api/.env.local` is loaded by the backend at startup without overriding real environment variables; dashboard runtime settings override env values for the keys listed in `apps/api/app/config.py`.

### Fictional demo dataset

`apps/api/scripts/seed_demo.py` seeds a clearly fictional demo workspace (“Operation Northwind”) with sample entities, evidence, relationships, investigations, alerts, watches, persisted reports and agent runs; `--fresh` reseeds. Demo credentials are `demo@trace.local` / `demo-password-123`. Everything seeded by that script is fictional demonstration data, never real intelligence.

## Configuration and egress honesty

- **IP concealment:** clearnet collectors connect **directly** (operator IP visible to targets) unless `TRACE_PROXY_URL` is set. `GET /api/v1/egress` and the dashboard egress panel report the apparent direct, proxy and Tor exit IPs honestly. Set `TRACE_USE_DOH=1` (recommended with a proxy) to resolve DNS over HTTPS through the proxy-aware client.
- **Tor:** `.onion` collection uses `darkweb_tor` through `TRACE_TOR_SOCKS_URL` only, with no direct fallback and no marketplaces/downloads/credentials. `TOR_AUTOSTART=true` starts the bundled sidecar (`apps/api/tools/tor/tor.exe`, gitignored, fetched by `scripts/download_tor.py`) with the API, or use the dashboard Tor controls.
- **Host probing:** `host_probe` is active (bounded 16 common ports, public IPs only), disabled with `TRACE_HOST_PROBE=0` or the dashboard toggle, and tunnelled through the concealment proxy when one is configured (fail-closed if the tunnel is unreachable).
- **Secrets:** LLM, source, OIDC, SCIM and SMTP secrets are server-side only. The dashboard encrypts secrets at rest with Fernet (`enc:v1:`), keyed by `TRACE_SECRET_KEY` or a gitignored `apps/api/.secret_key`. Never commit `.env.local`, databases, backups, or `.secret_key`.
- **Docs endpoint:** `/docs`, `/redoc` and `/openapi.json` are public by default for local development; set `TRACE_DISABLE_DOCS=1` in production.

Full option list: [`.env.example`](.env.example) and [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

## Verification

| Check | Command | Latest observed result |
|---|---|---|
| Backend suite | `cd apps/api && .venv\Scripts\python -m pytest tests -q` | 226 passed, 1 skipped (Python 3.12; optional PG RLS test runs when a PG test DB is provided; see [`STATUS.md`](STATUS.md) evidence log) |
| Frontend unit/component tests | `cd apps/web && npm test` | 77 passed in 3 files (Vitest + jsdom + React Testing Library) |
| Frontend typecheck | `cd apps/web && npm run typecheck` | exit 0 |
| Frontend build | `cd apps/web && npm run build` | exit 0 (Next 15.5.29) |
| SAST / dependency / secret scans | `bandit -q -r app -x __pycache__ -ll`, `pip_audit -r requirements.txt`, `gitleaks` | Bandit exit 0 (0 Medium/High); pip-audit no known vulnerabilities; gitleaks clean |
| DAST smoke | `scripts/dast_smoke.py --api-url ... --web-url ...` | 43/43 passed against local API + Next production build (exit 0) |
| CI | `.github/workflows/ci.yml` (GitHub Actions) | jobs: `changes`, `backend` (Python 3.12 + Bandit + pytest), `frontend` (Node 22 + typecheck + Vitest + build), `dast` (API DAST smoke), `security` (gitleaks + pip-audit), `docs` (YAML + internal links) |
| Browser QA | `apps/api/scripts/probe_visual.py`, `probe_admin.py` (Playwright, QA-only dependency) | all views verified, 0 page errors |
| Benchmarks | Dashboard Control Center -> Benchmarks (`POST /api/v1/admin/benchmark/run`) | measured in-browser: health p95 2.82 ms, search p95 8.58 ms, graph p95 11.6 ms, concurrent-8 search p95 75.78 ms -> see [`docs/PERFORMANCE_REPORT.md`](docs/PERFORMANCE_REPORT.md) |
| Sustained-load soak (PostgreSQL 16) | `scripts/soak_test.py --duration 180 --concurrency 8` | 5,719 requests, 100% 2xx, 0 errors, 31.74 rps, p95 611.6 ms, working set +3.9 MB |
| PostgreSQL restore drill | `apps/api/scripts/pg_restore_drill.py` | exit 0 - row counts, 19 RLS policies, audit chains, app boot verified (~101 s) |
| Clean-host-style install drill | fresh directory + fresh venv + `npm ci`/build + production API/web | exit 0 - API + web HTTP/CSP/header/export/audit checks passed (same host, SQLite, no service manager/TLS proxy binary) |
| AI evals | Dashboard -> Evals (`POST /api/v1/admin/eval/run`) | 5/5 deterministic cases pass (extractive and live LLM) |

CI runs automatically on push and pull request (backend Python 3.12 only; `fastapi==0.168.1` requires Python ≥ 3.11).

## Known limits

- Separate-machine clean-host install with a registered service manager (systemd/NSSM) and live TLS reverse-proxy binary (Caddy/nginx) has not been executed; the fresh-directory production install drill used SQLite and app-layer HTTP checks on the same host. PostgreSQL 16 RLS/migrations/restore drill were verified separately on this host.
- Sustained-load soak was a 3-minute single-process PostgreSQL run; multi-hour soak, multi-process load, and reverse-proxy end-to-end latency are unmeasured. Benchmark numbers are in-process latency on the demo dataset.
- SQLite has no Row-Level Security (PostgreSQL RLS `0004_rls` covers 19 tenant tables); RLS system-scope sessions (worker/scripts) default to `*`.
- SSRF DNS pinning applies to direct HTTP fetches; with `TRACE_PROXY_URL` the trusted proxy resolves hostnames remotely. The outbound limiter (`outbound.py`) is in-process and HTTP-only; active sources (`host_probe`, `subdomain_enum`) are denied unless `TRACE_ACTIVE_SCOPE` authorizes the target; TRACE is not a comprehensive penetration-testing tool.
- CSP (Next.js + generated proxy templates) uses `'unsafe-inline'` for Next.js compatibility. Raw reset/verification links require `TRACE_DEV_AUTH_LINKS=1` on loopback (never in production).
- No independent external penetration test, external security certification, or bug bounty has been performed; an internal adversarial review + Bandit SAST + DAST smoke + gitleaks/pip-audit are baseline checks. See [`SECURITY.md`](SECURITY.md).
- Autonomous multi-step agents (free-acting graph analyst / report writer) are planned; the current agents are deterministic.
- See [`STATUS.md`](STATUS.md) for the full list of deviations and honest scope notes.

## Repository map and documentation

- [`STATUS.md`](STATUS.md) — single source of truth for what is real, with evidence log.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — system design.
- [`SECURITY.md`](SECURITY.md) · [`docs/SECURITY.md`](docs/SECURITY.md) · [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — security baseline and STRIDE analysis.
- [`DEPLOYMENT.md`](DEPLOYMENT.md) · [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — native deployment guide.
- [`docs/BACKUP_AND_RECOVERY.md`](docs/BACKUP_AND_RECOVERY.md) · [`docs/OPERATIONS_RUNBOOK.md`](docs/OPERATIONS_RUNBOOK.md) — backups, restore, day-2 operations.
- [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) · [`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) — endpoints, auth and schema.
- [`docs/SOURCE_COLLECTION_POLICY.md`](docs/SOURCE_COLLECTION_POLICY.md) — all 30 sources, policy and guardrails.
- [`docs/GRAPH_ENGINE_DESIGN.md`](docs/GRAPH_ENGINE_DESIGN.md) · [`docs/AI_SYSTEM_DESIGN.md`](docs/AI_SYSTEM_DESIGN.md) — graph and AI subsystems.
- [`docs/TESTING_STRATEGY.md`](docs/TESTING_STRATEGY.md) · [`docs/PERFORMANCE_REPORT.md`](docs/PERFORMANCE_REPORT.md) — verification and measurements.
- [`docs/PRIVACY_AND_DATA_GOVERNANCE.md`](docs/PRIVACY_AND_DATA_GOVERNANCE.md) — data handling, retention, export.
- [`docs/adr/0001-modular-monolith.md`](docs/adr/0001-modular-monolith.md) · [`docs/adr/0002-graph-rendering.md`](docs/adr/0002-graph-rendering.md) — architecture decisions.
- [`CHANGELOG.md`](CHANGELOG.md) — change history. [`apps/api/README.md`](apps/api/README.md) · [`apps/web/README.md`](apps/web/README.md) — app-level notes.

## Reporting a vulnerability

No dedicated security email or bug bounty exists yet. Report suspected vulnerabilities privately to the project maintainer with affected endpoint/file, reproduction steps, and impact. Do not open a public issue containing exploit details, and do not test against systems or data you do not own or have permission to assess. See [`SECURITY.md`](SECURITY.md).
