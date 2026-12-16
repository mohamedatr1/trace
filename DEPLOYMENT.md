# TRACE Deployment (Overview)

**Last updated:** 2026-12-16
Full guide: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) · Backup/restore: [`docs/BACKUP_AND_RECOVERY.md`](docs/BACKUP_AND_RECOVERY.md) · Incident triage: [`docs/OPERATIONS_RUNBOOK.md`](docs/OPERATIONS_RUNBOOK.md)

TRACE runs as **native processes**: a Python 3.12 virtualenv + uvicorn for the API, Node 22 for the Next.js web workstation, native PostgreSQL (or local SQLite for development), and an optional local Tor sidecar.

## Topology (native processes)

| Component | Source | Port (default) | Notes |
|---|---|---|---|
| `api` | `apps/api` (venv, uvicorn) | `127.0.0.1:8000` | `/health` + `/api/v1/*`; loads `apps/api/.env.local` if present (real env vars win); auto-upgrades the DB to Alembic head and auto-starts the in-process worker scheduler (`WORKER_INTERVAL_MINUTES=60`, 0 disables) |
| `web` | `apps/web` (Next.js standalone or dev server) | `127.0.0.1:3000` | `NEXT_PUBLIC_API_URL` is baked into the client bundle at build time |
| `db` | native PostgreSQL 16 (production) or SQLite file (dev) | `127.0.0.1:5432` / — | `DATABASE_URL` selects; schema via Alembic (`alembic upgrade head`, also exposed in Control Center) |
| `tor` (optional) | `apps/api/tools/tor/tor.exe` (gitignored, fetched by `scripts/download_tor.py`) | SOCKS `127.0.0.1:9050` | Needed only for `.onion` collection and Tor egress checks; controlled from the dashboard or `TOR_AUTOSTART`, or `scripts/tor_start.ps1` / `tor_stop.ps1` |

Background work runs inside the API process: the durable `jobs` queue plus scheduled monitoring, retention and backups share one scheduler loop. No Redis, message broker, or separate worker service is required.

## Quick local start

```powershell
./scripts/run-dev.ps1                      # API :8000 + web :3000
./scripts/run-dev.ps1 -BackendPort 8011 -WebPort 3101
```

Requirements: Python 3.12 (backend requires ≥ 3.11 for `fastapi==0.168.1`; CI tests 3.12), Node.js 22. SQLite is the local default, so no database server is needed for development. `.env.local` is optional and git-ignored.

## Production outline

1. Provision a host with Python 3.12, Node 22, and native PostgreSQL 16; create a dedicated `trace` OS user and database.
2. Copy `.env.example` to a service-manager environment file, set `DATABASE_URL`, exact `CORS_ORIGINS` and `FRONTEND_ORIGIN`, `TRACE_SECRET_KEY` (or let the API create gitignored `apps/api/.secret_key` and back that key up), `TRACE_DISABLE_DOCS=1`, egress settings (`TRACE_PROXY_URL`, `TRACE_USE_DOH`, `TRACE_TOR_SOCKS_URL`), active-scan scope (`TRACE_ACTIVE_SCOPE`, empty = active sources denied), outbound/job tuning (`OUTBOUND_PER_HOST_PER_MIN`, `OUTBOUND_BURST`, `JOB_LEASE_SECONDS`, `JOB_HEARTBEAT_SECONDS`, `JOB_MAX_ATTEMPTS`), and optional LLM/source keys. Never enable `TRACE_DEV_AUTH_LINKS=1` in production.
3. Install and build the web app (`npm ci && NEXT_PUBLIC_API_URL=... npm run build`), run `node .next/standalone/server.js` behind a TLS reverse proxy (Caddy/nginx configs generated in the Control Center include CSP/security headers and nginx forwarding headers; the Next app also sets CSP/security headers).
4. Run the API under a service manager (systemd/NSSM templates generated from the Control Center include `--proxy-headers --forwarded-allow-ips=127.0.0.1`) bound to loopback; verify `GET /health`, run the Control Center preflight and install drill; confirm `alembic_version = 0004_rls` so PostgreSQL RLS is active.
5. Enable backups (`BACKUP_ENABLED=true`) and verify a restore drill with [`docs/BACKUP_AND_RECOVERY.md`](docs/BACKUP_AND_RECOVERY.md) (`scripts/pg_restore_drill.py` was executed on PostgreSQL 16 on the dev host).

A fresh-directory production install drill (fresh copy/venv/npm ci/build/production servers, SQLite runtime) passed on this host on 2026-12-16; a separate-machine install with a registered service manager, live TLS proxy, and production PostgreSQL restore remains an operator acceptance step. See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) and [`STATUS.md`](STATUS.md).
