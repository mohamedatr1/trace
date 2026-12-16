# TRACE API (backend)

Modular monolith FastAPI service. Base path `/api/v1`, default port **8000**. Runs natively as a Python process (Python 3.12 tested; requires ≥ 3.11 because `fastapi==0.168.1`). Default database SQLite (`sqlite:///./trace.db`); set `DATABASE_URL` to a PostgreSQL URL for production (portable SQLAlchemy types only).

## Run (alone)

```bash
cd apps/api
python -m venv .venv
# Windows: .venv\Scripts\activate   |  POSIX: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then: `GET http://localhost:8000/health`, `GET http://localhost:8000/api/v1/health`, interactive docs at `/docs` (disable with `TRACE_DISABLE_DOCS=1`).

`apps/api/.env.local` (git-ignored) is loaded automatically at startup without overriding real environment variables. Never commit it. On startup the API creates missing tables, upgrades existing databases to the latest Alembic revision, loads dashboard runtime settings, and starts the in-process worker scheduler when `WORKER_INTERVAL_MINUTES > 0` (default 60).

## Environment

Full template: [`../../.env.example`](../../.env.example); source of truth: `app/config.py`.

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./trace.db` | SQLAlchemy URL (SQLite or PostgreSQL) |
| `CORS_ORIGINS` | localhost/127.0.0.1 ports 3000, 3001, 3100, 3101 | Credentialed CORS allowlist |
| `TRACE_SECRET_KEY` | unset → `apps/api/.secret_key` (gitignored) | Fernet key for encrypted dashboard secrets (`enc:v1:`) |
| `TRACE_DISABLE_DOCS` | unset | `1` disables `/docs`, `/redoc`, `/openapi.json` |
| `SESSION_TTL_HOURS` / `LOGIN_MAX_FAILED` / `LOGIN_WINDOW_MINUTES` | `168` / `10` / `15` | Session expiry + login throttling |
| `RATE_LIMIT_PER_MIN` | `600` | Per-IP fixed-window API rate limit (0 disables) |
| `WORKER_INTERVAL_MINUTES` | `60` | Scheduler interval (queued jobs + scheduled monitoring/retention/backups); `0` disables scheduler |
| `RETENTION_DAYS` / `BACKUP_ENABLED` | `0` / `false` | Scheduled retention purge / backups |
| `TRACE_PROXY_URL` | unset = direct | Clearnet egress proxy; unset exposes operator IP (reported honestly by `/api/v1/egress`) |
| `TRACE_USE_DOH` | off (recommended with proxy) | DNS-over-HTTPS (Cloudflare) via the proxy-aware client |
| `TRACE_TOR_SOCKS_URL` / `TOR_AUTOSTART` | `socks5h://127.0.0.1:9050` / `false` | Tor SOCKS endpoint for `.onion` collection / auto-start bundled Tor |
| `TRACE_HOST_PROBE` | `1` | Active bounded TCP probing toggle (`host_probe` source) |
| `LLM_PROVIDER` / `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL` / `LLM_MODEL_FAST` / `LLM_MODEL_SMART` / `LLM_FALLBACK_PROVIDER` | unset | LLM gateway; presets `openai`, `anthropic`, `openrouter`, `ollama`, `opencode-go`; empty = extractive copilot |
| `NVD_API_KEY`, `HIBP_API_KEY`, `VT_API_KEY` | unset | Optional source keys (or encrypted runtime settings) |
| `SMTP_*` | unset | Password reset / email verification delivery |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `FRONTEND_ORIGIN` | unset / `http://localhost:3000` | OIDC SSO |
| `SCIM_TOKEN`, `SCIM_DEFAULT_WORKSPACE_ID` | unset | SCIM-lite provisioning |

Most of these keys can also be changed live from the dashboard Control Center (`app_settings` overrides env; see `OVERRIDABLE` in `config.py`).

**OpenCode Go preset** (`LLM_PROVIDER=opencode-go`): base URL `https://opencode.ai/zen/go/v1`, default model `muse-ember-1.1-free`; the gateway adds the required `x-opencode-session` header. Without an LLM key/provider the copilot runs in transparent extractive mode citing only workspace evidence.

## Architecture (see `app/`)

- `main.py` — app factory, security headers, rate limiting, structured errors, lifespan.
- `routes.py` — core `/api/v1` workspace endpoints (auth, workspaces, investigations, collect, sources, egress, search, entities/merge, graph, evidence, copilot, monitoring, investigation report export, audit).
- `control.py` — Control Center/admin endpoints, MFA, OIDC, persisted reports, evidence upload/delete, jobs + SSE, sessions, password reset, email verification, SCIM-lite, workspace deletion, index rebuild, cookie exchange.
- `collectors.py` — 30-source registry (`SOURCE_REGISTRY`), extractors, robots.txt, SSRF-aware/proxied HTTP, Tor-only `.onion`, host probing, monitoring core, egress probe.
- `security.py`, `ssrf.py`, `outbound.py`, `rls.py`, `llm.py`, `agents.py`, `evals.py`, `bench.py`, `worker.py`, `adminops.py`, `models.py`, `db.py`, `config.py`, `schemas.py`.
- `alembic/` — migration environment and revisions `0001_initial`, `0002_enterprise`, `0003_job_leases`, `0004_rls`.

## IP concealment & egress

`GET /api/v1/egress` (auth required, `?refresh=true` busts the short cache) reports direct, proxy and Tor exit IPs. All HTTP collectors route via `TRACE_PROXY_URL` when set; enabling DoH routes DNS through the proxy-aware client. The TLS collector connects directly to a validated public IP with SNI/verification; `.onion` collection is Tor-only with no direct fallback; `host_probe` tunnels through the proxy when configured (fail-closed).

## Dark web monitor (Tor-only `.onion`)

Target a public `.onion` URL in collect. `darkweb_tor` fetches through `TRACE_TOR_SOCKS_URL` only: text content types (no binary/executable downloads), 1 MB cap, `.onion`→`.onion` redirects only, sanitized text excerpt + mentions stored as evidence. Tor unreachable ⇒ source `failed` (`tor_unreachable`). No marketplaces, downloads, credential data, or auth bypass.

Bundled Tor sidecar (official expert bundle, fetched to gitignored `tools/tor/`):

```powershell
cd apps/api
.venv\Scripts\python.exe scripts\download_tor.py
./scripts/tor_start.ps1     # SOCKS on 127.0.0.1:9050
./scripts/tor_stop.ps1
```

Also controllable from Control Center (Tor start/stop) or `TOR_AUTOSTART=true`. Verified live: Tor exit IP differs from direct exit IP; a public `.onion` page collected through the API with `transport: tor`.

## Tests

```powershell
cd apps/api
.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider
# single file (fast): pytest tests/test_control.py -q
```

Latest full run: **226 passed, 1 skipped** (Python 3.12, throwaway SQLite DB; ~10 minutes due to PBKDF2 cost; the skipped test is the optional PostgreSQL RLS test when no PG test DB is provided — PostgreSQL RLS was verified separately on PostgreSQL 16 via `scripts/pg_rls_verify.py`). Tests use a throwaway SQLite DB; collectors are stubbed only for offline unit paths; SSRF/TLS/robots tests inject resolvers or httpx transports; OIDC uses mocked IdP transport. No mocked result is presented as a live result. Bandit SAST (`requirements-dev.txt`, `python -m bandit -q -r app -x __pycache__ -ll`) exits 0 with 0 Medium/High findings.

Real-network smoke (starts own uvicorn on a free port with a temp DB; prints JSON; exits non-zero on failure):

```powershell
.venv\Scripts\python.exe scripts\smoke_collect.py example.com
```

Other QA scripts (not part of the app): `scripts/seed_demo.py` (fictional demo dataset), `probe_visual.py`, `probe_admin.py`, `probe_universal.py`, `probe_geo_api.py`, `probe_tor_circuit.py`, `probe_onion_api.py`, `backup_drill.py`, `download_tor.py`. Playwright is installed only for QA, not listed in `requirements.txt`.

## Security notes

- **SSRF** (`ssrf.py`): http(s) only; no userinfo; invalid ports rejected; host resolved and every A/AAAA must be public (private/loopback/link-local/reserved/multicast/unspecified, `0.0.0.0`, cloud metadata `169.254.169.254`, `metadata.google.internal`, `*.localhost` blocked); manual redirects (max 3) re-validated per hop; 10s timeout; 2MB body cap. Direct connections are **pinned to the validated IP literal** with the original `Host` header and TLS SNI/certificate hostname verification (`sni_hostname`), closing the DNS-rebinding TOCTOU; fresh client per hop. With `TRACE_PROXY_URL`, the trusted proxy resolves the hostname remotely after local validation (proxy must be operator-trusted).
- **Outbound limiter / active scope:** `outbound.py` applies a per-host token bucket (`OUTBOUND_PER_HOST_PER_MIN` default 30, `OUTBOUND_BURST` default 5) plus robots `Crawl-delay` (cap 60s) to HTTP fetches. `host_probe` and `subdomain_enum` are **denied by default** unless `TRACE_ACTIVE_SCOPE` authorizes the target (domains, `*.domain`, CIDRs, IPs, or `*` opt-in).
- **TLS collector:** validates host via SSRF resolver (all addresses public) before connecting to a validated IP with SNI = hostname and full certificate/hostname verification; no unverified retry.
- **robots.txt:** fetched (SSRF-validated) and enforced before page fetch (2xx rules incl. `Disallow: /`, named groups, `*`/`$`; 4xx allowed; 5xx/network/blocked robots → conservative block; status `blocked`, no body fetched/stored).
- **Auth/RBAC/tenancy:** PBKDF2-HMAC-SHA256 (260k iterations, min 10-char password on register/reset); opaque tokens stored SHA-256-hashed with `SESSION_TTL_HOURS` expiry; HttpOnly `trace_token` cookie (`SameSite=lax`, `Secure` on HTTPS) with bearer fallback; login throttling; TOTP MFA + single-use recovery codes; OIDC SSO; SCIM-lite behind `SCIM_TOKEN`; workspace membership checks (non-member 404, insufficient role 403); roles viewer/analyst/admin/owner; platform admin = user role owner/admin; security headers; per-IP rate limit (`0` disables); `/docs` disable switch; raw reset/verify links only `testclient` or loopback with `TRACE_DEV_AUTH_LINKS=1`; serialized tamper-evident audit chain (`GET /api/v1/audit` reports `chain_valid`); PostgreSQL RLS (`0004_rls`) on 19 tenant tables (request sessions deny-all until auth narrows to memberships; SQLite application-enforced only); first-user owner bootstrap serialized; workspace export/erasure complete; CSV formula neutralization.
- **Secrets:** dashboard secrets encrypted with Fernet (`enc:v1:`); settings API masks them (`*_CONFIGURED`).
- **Uploads:** 10MB cap, extension allowlist + signature sniffing, PDF parsed via pypdf in a timeout-bounded subprocess, MZ/ELF rejected, stored as hashed evidence.
- **Reports:** investigation export `GET /api/v1/reports/{id}/export?format=json|csv|html|pdf` (reportlab PDF); persisted reports `/api/v1/reports` (`json|pdf` export).

## Known limitations

- **Proxy-mode SSRF residual:** direct `web_fetch` is IP-pinned, but with `TRACE_PROXY_URL` the trusted proxy resolves hostnames remotely (local validation still runs per hop).
- Outbound limiter is in-process and HTTP-only (not TLS/DNS/third-party APIs); SQLite has no RLS; CSP uses `'unsafe-inline'` for Next.js; see `../../docs/SECURITY.md` for all residual risks.
- Shared IPs/certificates never imply ownership; relationships are evidence-backed observations.
- Email targets: syntax + domain DNS only; mailbox existence is not verified.
- CVE targets: CISA KEV always; NVD only when `NVD_API_KEY` is set, otherwise reported unavailable.
- crt.sh can transiently fail; reported as `failed` for that source only.
- Search covers only collected workspace data.
- Monitoring: first run establishes baseline; alerts deduped by `sha256(workspace|target|change_type|new_value)`.
- `hibp_breach` / `virustotal` require BYO keys; otherwise report unavailable. `host_probe` is active and denied unless `TRACE_ACTIVE_SCOPE` authorizes the target; also disable with `TRACE_HOST_PROBE=0` if out of scope.
- No autonomous multi-step agents; deterministic agents only.

See [`../../docs/API_REFERENCE.md`](../../docs/API_REFERENCE.md), [`../../docs/SOURCE_COLLECTION_POLICY.md`](../../docs/SOURCE_COLLECTION_POLICY.md), [`../../docs/AI_SYSTEM_DESIGN.md`](../../docs/AI_SYSTEM_DESIGN.md), and [`../../STATUS.md`](../../STATUS.md).
