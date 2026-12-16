# TRACE Deployment Guide (native processes)

**Last updated:** 2026-12-16
**Verified?** **Substantially verified on this host, with explicit scope limits.** The stack runs natively (uvicorn API + Next.js production/dev web + live collection smokes + Tor sidecar + Control Center preflight/install drill/TLS handshake). On 2026-12-16 a **fresh-directory production install drill** was executed: 115 source files copied to a clean directory, fresh Python 3.12 venv + `pip install -r requirements.txt` (exit 0), `npm ci` (exit 0), `npm run build` (exit 0), fresh `.env.local` + fresh SQLite DB, API started on `127.0.0.1:8811` and Next production server on `127.0.0.1:3811`; all API checks passed (health, `/docs` 404, register/login, workspace, investigation, upload, search, report/CSV/JSON exports, audit chain valid, settings, generated deployment configs) and web checks passed (HTTP 200, CSP + security headers, static assets load). **Scope limits:** same Windows host (copy/venv/node_modules relocated to F: due C: disk pressure), SQLite was used for the clean-host runtime, no Windows service manager (NSSM) or TLS proxy binaries (Caddy/nginx) were installed/executed, and checks were HTTP-level only (no browser automation). PostgreSQL 16 RLS, migrations `0001`–`0004`, and a full `pg_dump -Fc`/`pg_restore` restore drill were verified separately on this host (`scripts/pg_restore_drill.py`, exit 0). A separate-machine clean-host install with service manager + TLS proxy remains an operator acceptance step. Native processes only.

## 1. Prerequisites

- **Python 3.12** (backend requires ≥ 3.11 because `fastapi==0.168.1`; CI tests 3.12).
- **Node.js 22** and npm.
- **PostgreSQL 16** for production (omit for local SQLite development).
- Outbound internet for collectors (public sources listed in [`SOURCE_COLLECTION_POLICY.md`](SOURCE_COLLECTION_POLICY.md)); optional local Tor sidecar for `.onion` collection.
- Ports: API `127.0.0.1:8000`, web `127.0.0.1:3000`, PostgreSQL `127.0.0.1:5432` (loopback defaults; expose only through a TLS reverse proxy).

## 2. Configuration

Copy [`.env.example`](../.env.example) to `.env.local` (git-ignored) locally, or to a service-manager environment file in production. `apps/api/.env.local` is loaded automatically by the backend at startup without overriding real environment variables; `scripts/run-dev.ps1` also exports root and app `.env.local` values before launching uvicorn.

Key settings (full list in `.env.example` and `apps/api/app/config.py`):

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./trace.db` | SQLAlchemy URL (SQLite or PostgreSQL) |
| `CORS_ORIGINS` | localhost/127.0.0.1 ports 3000, 3001, 3100, 3101 | Browser origins allowed with credentials |
| `TRACE_SECRET_KEY` | unset → gitignored `apps/api/.secret_key` | Fernet key for encrypted settings (`enc:v1:`) |
| `TRACE_DISABLE_DOCS` | unset | Set `1` to disable `/docs`, `/redoc`, `/openapi.json` |
| `SESSION_TTL_HOURS` | `168` | Session lifetime |
| `LOGIN_MAX_FAILED` / `LOGIN_WINDOW_MINUTES` | `10` / `15` | Login throttling |
| `RATE_LIMIT_PER_MIN` | `600` | Per-IP API rate limit (0 disables) |
| `WORKER_INTERVAL_MINUTES` | `60` | Scheduler interval; `0` disables the scheduler |
| `JOB_LEASE_SECONDS` / `JOB_HEARTBEAT_SECONDS` / `JOB_MAX_ATTEMPTS` | `120` / lease÷3 / `3` | Job lease, heartbeat renewal and max attempts before a stale job is failed |
| `RETENTION_DAYS` / `BACKUP_ENABLED` | `0` / `false` | Scheduled retention purge (disabled by default; evidence-only) / scheduled backups |
| `TRACE_PROXY_URL` / `TRACE_USE_DOH` | unset | Egress proxy and DNS-over-HTTPS for HTTP collectors; proxy mode resolves hostnames at the trusted proxy |
| `TRACE_TOR_SOCKS_URL` / `TOR_AUTOSTART` | `socks5h://127.0.0.1:9050` / `false` | Tor endpoint / auto-start bundled Tor |
| `TRACE_HOST_PROBE` | `1` | Active bounded TCP probing toggle (still requires scope) |
| `TRACE_ACTIVE_SCOPE` | empty (deny active sources) | Authorized active-scan targets: `example.com`, `*.example.com`, CIDRs, IPs, or `*` explicit opt-in |
| `OUTBOUND_PER_HOST_PER_MIN` / `OUTBOUND_BURST` | `30` / `5` | Per-host outbound HTTP token bucket (0 disables bucket); robots `Crawl-delay` honored (cap 60 s) |
| `TRACE_DEV_AUTH_LINKS` | unset | Local single-operator dev only: return reset/verify links on loopback without SMTP; never enable in production |
| `HIBP_API_KEY`, `VT_API_KEY`, `NVD_API_KEY` | unset | Optional source keys (or set encrypted in Control Center) |
| `LLM_*` (`PROVIDER`, `BASE_URL`, `API_KEY`, `MODEL`, `MODEL_FAST`, `MODEL_SMART`, `FALLBACK_PROVIDER`) | unset | LLM gateway; `opencode-go` preset available; empty = extractive copilot |
| `SMTP_*` | unset | Password reset / email verification delivery |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `FRONTEND_ORIGIN` | unset / `http://localhost:3000` | OIDC SSO |
| `SCIM_TOKEN`, `SCIM_DEFAULT_WORKSPACE_ID` | unset | SCIM-lite provisioning token / default workspace |
| `NEXT_PUBLIC_API_URL` | `http://localhost:8000` | Browser-facing API origin (build-time for web) |

Many keys are also `OVERRIDABLE` at runtime from Control Center → Settings (stored in `app_settings`, DB overrides win over env).

## 3. Local development

```powershell
# From the repository root (Windows PowerShell launcher)
./scripts/run-dev.ps1
./scripts/run-dev.ps1 -BackendPort 8011 -WebPort 3101
./scripts/run-dev.ps1 -NoFrontend -SkipHealthWait
```

The launcher creates `apps/api/.venv` if missing, installs requirements, loads `.env.local` files, starts uvicorn, waits for `/health`, then starts the Next.js dev server.

Manual:

```powershell
cd apps/api
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```powershell
cd apps/web
npm install
npm run dev
```

Defaults: SQLite `apps/api/trace.db`, direct egress, no LLM key (extractive copilot), worker scheduler enabled at 60 minutes, Tor auto-start off. Register the first account (becomes platform owner), then configure settings from Control Center.

To seed the fictional demo dataset: `cd apps/api && .venv\Scripts\python scripts\seed_demo.py` (use `--fresh` to reseed). Demo login: `demo@trace.local` / `demo-password-123` — fictional data only.

## 4. Database setup and migrations

- **SQLite (dev):** created automatically; SQLite WAL + 30 s busy timeout enabled.
- **PostgreSQL (production):** create a role/database and set `DATABASE_URL=postgresql://trace:...@127.0.0.1:5432/trace`. Install `psycopg2-binary` (pinned in `requirements.txt`). PostgreSQL gets Row-Level Security (`0004_rls`) enforced on 19 tenant tables; run production on PostgreSQL for DB-level tenant isolation.
- The API creates missing tables and upgrades existing databases to the latest Alembic head at startup (`0001_initial`, `0002_enterprise`, `0003_job_leases`, `0004_rls`). Control Center → Database shows Alembic status and a **Run migrations** button (`GET /api/v1/admin/migrate/status`, `POST /api/v1/admin/migrate/run`). Manual: `cd apps/api && .venv\Scripts\alembic -c alembic.ini upgrade head`.
- Verified on PostgreSQL 16: fresh migrations `0001`→`0004_rls` (25 tables, 19 RLS policies enabled+forced), RLS enforcement with a non-superuser `NOBYPASSRLS` role (`scripts/pg_rls_verify.py`), and a full `pg_dump -Fc`/`pg_restore` restore drill (`scripts/pg_restore_drill.py`). A pre-upgrade SQLite database was also upgraded in place with account data preserved.

## 5. Production build and run

### Web

```bash
cd apps/web
npm ci
NEXT_PUBLIC_API_URL=https://trace.example.com npm run build
# standalone output:
cp -r .next/static .next/standalone/.next/static
cp -r public .next/standalone/public
PORT=3000 HOSTNAME=127.0.0.1 node .next/standalone/server.js
```

`NEXT_PUBLIC_API_URL` is embedded at build time; rebuild when it changes. `npm run build` was verified (Next 15.5.29; routes `/`, `/_not-found`, `/icon.svg`).

### API

Run under a service manager (systemd on Linux or NSSM on Windows). The Control Center generates templates: `GET /api/v1/admin/deployment/configs?backend_port=8000&web_port=3000&host=...` (systemd, NSSM, Caddy, nginx). Example systemd unit:

```ini
[Unit]
Description=TRACE API
After=network.target postgresql.service

[Service]
User=trace
WorkingDirectory=/opt/trace/apps/api
EnvironmentFile=/etc/trace/trace.env
ExecStart=/opt/trace/apps/api/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips=127.0.0.1
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Run the API from `apps/api` (or set `DATABASE_URL` to an absolute SQLite path) so relative SQLite files resolve predictably. The in-process scheduler starts automatically when `WORKER_INTERVAL_MINUTES > 0`; run a single API process per database if you rely on the scheduler (job claims are atomic, but monitoring/backup scheduling is in-process).

### TLS reverse proxy

Terminate TLS with Caddy or nginx (templates generated in Control Center), forward `/api/*` to `127.0.0.1:8000` and everything else to `127.0.0.1:3000`. The generated templates include a Content-Security-Policy and security headers (`X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy`) and nginx `X-Forwarded-*` headers; the Next.js app also sets CSP/security headers itself (`next.config.mjs`). Run uvicorn with `--proxy-headers --forwarded-allow-ips=127.0.0.1` (included in generated systemd/NSSM configs) so rate limiting/cookie `Secure` see real client information. Keep API, web and database ports bound to loopback. `TRACE_DISABLE_DOCS=1` in production.

### Preflight and install drill

After login as a platform admin (owner/admin), open **Control Center**:

- **Preflight** (`GET /api/v1/admin/preflight`): checks backend/web ports, Python/Node, DB, tools.
- **Install drill** (`POST /api/v1/admin/deployment/drill`): runs preflight, a real backup, and a live self-signed TLS handshake check. Verified in browser admin QA.
- **Backup** (`POST /api/v1/admin/backup/run`) and **Tor start/stop** are also available there.

## 6. Egress, Tor, and background worker

- **Proxy/DoH:** set `TRACE_PROXY_URL` and `TRACE_USE_DOH=1` in Settings or env; verify via `GET /api/v1/egress` and the UI egress panel. Without a proxy, clearnet collectors run direct and the operator IP is visible.
- **Tor:** `cd apps/api && .venv\Scripts\python scripts\download_tor.py` fetches the Tor expert bundle into gitignored `tools/tor/`; start/stop with `scripts/tor_start.ps1` / `scripts/tor_stop.ps1`, the Control Center, or `TOR_AUTOSTART=true`. Tor is required only for `.onion` collection and Tor egress checks.
- **Worker:** Control Center shows worker status and allows start/stop/run-now; interval can be changed in Settings (`WORKER_INTERVAL_MINUTES`). Set `0` to disable scheduled work (manual collection and job runs still work). Running jobs carry worker leases renewed by a heartbeat thread; after a crash/kill the expired lease is reclaimed and the job is requeued up to `JOB_MAX_ATTEMPTS` (then failed), with prior partial collect evidence/search terms/runs cleaned by `job_id`. Run a single scheduler/API process per database unless you intentionally rely on atomic job claims across processes.

## 7. Upgrades and rollback

1. Back up the database first (see [`BACKUP_AND_RECOVERY.md`](BACKUP_AND_RECOVERY.md)).
2. Pull the new code, update Python dependencies (`pip install -r requirements.txt`), rebuild the web app (`npm ci && npm run build`).
3. Restart the API; startup auto-upgrades the schema to Alembic head. For controlled upgrades run `alembic upgrade head` manually first.
4. Restart the web process. Verify `/health`, login, collect a known domain, and open Control Center → preflight.
5. Rollback requires restoring the previous code **and** the pre-upgrade database backup; Alembic downgrade paths are not authored for production use.

## 8. Verified vs Unverified

**Verified natively (2026-12-16):** dev launcher, production web build (CSP/security headers verified over HTTP), API + lease-based worker scheduler, runtime settings, Alembic upgrades (`0001`–`0004_rls` on both SQLite-old-DB and PostgreSQL 16 fresh DB), PostgreSQL RLS enforcement with a non-superuser `NOBYPASSRLS` role, Tor circuit/onion collection, dashboard preflight/config generation/install drill/backup, SQLite backup drill, **PostgreSQL 16 backup/restore drill** (`scripts/pg_restore_drill.py`, exit 0), **fresh-directory clean-host-style production install drill** (fresh venv + `npm ci` + build + API/web HTTP checks, exit 0), **3-minute PostgreSQL sustained-load soak** (5,719 requests, 100% 2xx, 0 errors), Bandit SAST, DAST smoke (43/43), gitleaks/pip-audit and 226 backend + 77 frontend tests.

**Not verified end to end:** separate-machine clean-host install with a registered service manager (systemd/NSSM) and a live TLS reverse proxy (Caddy/nginx binaries were not executed; generated configs are validated textually and app-layer CSP/headers were verified via Next/uvicorn HTTP); multi-hour soak; independent external penetration test. Treat those as operator acceptance steps.
