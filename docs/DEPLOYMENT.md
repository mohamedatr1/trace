# TRACE Deployment Guide (native processes)

**Last updated:** 2026-12-16
**Verified?** Partially. The stack was verified running natively on the dev machine (uvicorn API + Next.js production/dev web + live collection smokes + Tor sidecar + Control Center preflight/install drill/TLS handshake). A **clean-host production install** (fresh machine, service manager, TLS proxy, native PostgreSQL, restore drill) has **not** been re-verified end to end; follow this guide and verify each step. Native processes only.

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
| `RETENTION_DAYS` / `BACKUP_ENABLED` | `0` / `false` | Scheduled retention purge / backups |
| `TRACE_PROXY_URL` / `TRACE_USE_DOH` | unset | Egress proxy and DNS-over-HTTPS for HTTP collectors |
| `TRACE_TOR_SOCKS_URL` / `TOR_AUTOSTART` | `socks5h://127.0.0.1:9050` / `false` | Tor endpoint / auto-start bundled Tor |
| `TRACE_HOST_PROBE` | `1` | Active bounded TCP probing toggle |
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
- **PostgreSQL (production):** create a role/database and set `DATABASE_URL=postgresql://trace:...@127.0.0.1:5432/trace`.
- The API creates missing tables and upgrades existing databases to the latest Alembic head at startup (`0001_initial`, `0002_enterprise`). Control Center → Database shows Alembic status and a **Run migrations** button (`GET /api/v1/admin/migrate/status`, `POST /api/v1/admin/migrate/run`). Manual: `cd apps/api && .venv\Scripts\alembic -c alembic.ini upgrade head`.
- A real pre-upgrade SQLite database was upgraded in place with account preserved and `alembic_version=0002_enterprise`; Postgres upgrade/restore has not been drilled on this dev host.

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
ExecStart=/opt/trace/apps/api/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Run the API from `apps/api` (or set `DATABASE_URL` to an absolute SQLite path) so relative SQLite files resolve predictably. The in-process scheduler starts automatically when `WORKER_INTERVAL_MINUTES > 0`; run a single API process per database if you rely on the scheduler (job claims are atomic, but monitoring/backup scheduling is in-process).

### TLS reverse proxy

Terminate TLS with Caddy or nginx (templates generated in Control Center), forward `/api/*` to `127.0.0.1:8000` and everything else to `127.0.0.1:3000`. Add a Content-Security-Policy at the proxy. Keep API, web and database ports bound to loopback. `TRACE_DISABLE_DOCS=1` in production.

### Preflight and install drill

After login as a platform admin (owner/admin), open **Control Center**:

- **Preflight** (`GET /api/v1/admin/preflight`): checks backend/web ports, Python/Node, DB, tools.
- **Install drill** (`POST /api/v1/admin/deployment/drill`): runs preflight, a real backup, and a live self-signed TLS handshake check. Verified in browser admin QA.
- **Backup** (`POST /api/v1/admin/backup/run`) and **Tor start/stop** are also available there.

## 6. Egress, Tor, and background worker

- **Proxy/DoH:** set `TRACE_PROXY_URL` and `TRACE_USE_DOH=1` in Settings or env; verify via `GET /api/v1/egress` and the UI egress panel. Without a proxy, clearnet collectors run direct and the operator IP is visible.
- **Tor:** `cd apps/api && .venv\Scripts\python scripts\download_tor.py` fetches the Tor expert bundle into gitignored `tools/tor/`; start/stop with `scripts/tor_start.ps1` / `scripts/tor_stop.ps1`, the Control Center, or `TOR_AUTOSTART=true`. Tor is required only for `.onion` collection and Tor egress checks.
- **Worker:** Control Center shows worker status and allows start/stop/run-now; interval can be changed in Settings (`WORKER_INTERVAL_MINUTES`). Set `0` to disable scheduled work (manual collection and job runs still work).

## 7. Upgrades and rollback

1. Back up the database first (see [`BACKUP_AND_RECOVERY.md`](BACKUP_AND_RECOVERY.md)).
2. Pull the new code, update Python dependencies (`pip install -r requirements.txt`), rebuild the web app (`npm ci && npm run build`).
3. Restart the API; startup auto-upgrades the schema to Alembic head. For controlled upgrades run `alembic upgrade head` manually first.
4. Restart the web process. Verify `/health`, login, collect a known domain, and open Control Center → preflight.
5. Rollback requires restoring the previous code **and** the pre-upgrade database backup; Alembic downgrade paths are not authored for production use.

## 8. Verified vs Unverified

**Verified natively:** dev launcher, production web build, API + worker scheduler, runtime settings, Alembic upgrade from a real pre-upgrade DB, Tor circuit/onion collection, dashboard preflight/config generation/install drill/backup, SQLite backup drill.

**Not verified end to end:** clean-host install with service manager + native PostgreSQL + TLS proxy, PostgreSQL restore, sustained load/soak, and CSP at the proxy. Treat those as operator acceptance steps.
