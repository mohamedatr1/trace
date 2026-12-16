# TRACE Operations Runbook

**Last updated:** 2026-12-16
**Context:** TRACE runs as native processes: FastAPI API (with in-process scheduler), Next.js web app, native PostgreSQL or SQLite, optional Tor sidecar. Commands assume you run from the repository root on the host; `apps/api/.env.local` (if present) is loaded by the backend. Most operational controls are available in the dashboard **Control Center** (owner/admin accounts).

## Service Map

| Component | Process | Local dev | Health signal |
|---|---|---|---|
| API + worker | `uvicorn app.main:app --host 127.0.0.1 --port 8000` in `apps/api` (venv) | `scripts/run-dev.ps1` | `GET /health` → 200 `{"status":"ok",...}`; `GET /api/v1/jobs`, `GET /api/v1/admin/worker/status` |
| Web | Next.js dev server or `node .next/standalone/server.js` in `apps/web` | `npm run dev` / standalone | `GET http://localhost:3000/` → 200 |
| Database | Native PostgreSQL 16 or SQLite `apps/api/trace.db` | SQLite by default | API `/health` + login; Control Center → Database migration status |
| Worker scheduler | In-process thread in the API | Starts automatically (`WORKER_INTERVAL_MINUTES=60`) | Control Center → Worker (running/interval/last run); `/api/v1/admin/worker/status` |
| Tor sidecar (optional) | `apps/api/tools/tor/tor.exe` | `scripts/tor_start.ps1` / dashboard / `TOR_AUTOSTART` | `GET /api/v1/admin/tor/status`, `GET /api/v1/egress` (`tor.reachable`, `is_tor`) |

## First-Line Triage (dashboard)

Sign in as a platform admin (owner/admin) and open **Control Center**:

1. **Preflight** (`/api/v1/admin/preflight`) — checks ports, Python/Node, database, tools.
2. **Worker** — verify RUNNING, inspect interval and last run; use Run now to trigger a monitoring pass, Start/Stop to control the scheduler.
3. **Database** — Alembic revision vs head; Run migrations if outdated (startup normally auto-upgrades).
4. **Tor** — status/start/stop; egress panel in Overview/Sources shows whether clearnet is direct or proxied.
5. **Jobs** — queued/running/failed jobs with errors; cancel queued jobs if needed.
6. **Usage** — LLM token/cost summary per workspace.
7. **Evals / Benchmarks** — run on demand to check copilot behavior and latency.
8. **Backup** — run backup now; check returned path/bytes.

## API and Web Triage

- **API down:** check the process/service logs; run `uvicorn app.main:app --host 127.0.0.1 --port 8000` from `apps/api` in the venv to see startup errors. Ensure working directory is `apps/api` (or `DATABASE_URL` uses an absolute SQLite path).
- **Startup migration failure:** check DB connectivity/credentials and `alembic_version`; back up before manual intervention. `cd apps/api && .venv\Scripts\alembic -c alembic.ini current` / `upgrade head`.
- **Web blank/API errors:** confirm `NEXT_PUBLIC_API_URL` matches the API origin at build time (Next embeds it) and the API `CORS_ORIGINS` includes the web origin with scheme/port; verify the cookie is returned (HTTPS + `Secure`, `SameSite=lax`) and `FRONTEND_ORIGIN` matches for OIDC.
- **SQLite "database is locked":** WAL + 30 s busy timeout are enabled and collection commits per source; under heavy concurrency migrate to PostgreSQL. Check disk space and stale long-running transactions.
- **Disk full:** backups (`apps/api/backups/`, newest 14 kept), SQLite `-wal` growth, and logs; free space before running collections/backups.

## Jobs Queue, Worker, and SSE

- **Tables/endpoints:** `jobs` table; `POST /api/v1/jobs` (kinds `collect` or `monitor`), `POST /api/v1/collect/async`, `GET /api/v1/jobs?workspace_id=&status=`, `GET /api/v1/jobs/{id}`, `POST /api/v1/jobs/{id}/cancel` (queued only), `GET /api/v1/jobs/{id}/stream` (SSE polling every ~0.7 s until terminal status).
- **Stuck queued job:** ensure scheduler is running (Control Center Worker or `POST /api/v1/admin/worker/start` with `interval_minutes`), or set a non-zero `WORKER_INTERVAL_MINUTES` and restart the API. Enqueueing a job also auto-starts the scheduler if stopped.
- **Stuck running job / crash recovery:** running jobs carry a `worker_id` lease (`lease_expires_at`, `heartbeat_at`, `attempts`, `max_attempts`). The worker's heartbeat thread renews the lease while a job executes; when a process crashes or is killed the lease expires and the scheduler reclaims the job automatically (requeued if `attempts < max_attempts`, otherwise marked `failed` with `job lease expired after N attempts`). Reclaim runs on `Scheduler.start()` and periodically in the worker loop; the lease is re-checked inside the conditional UPDATE so a live job is never stolen. Collect retries delete prior partial local evidence/search terms/runs linked by `collection_runs.job_id` before re-fetching remote sources. If the worker is disabled, restart it from Control Center → Worker or `POST /api/v1/admin/worker/start`.
- **Scheduler behavior:** one loop runs queued jobs, scheduled monitoring for all workspaces (about every 5 minutes internal check), scheduled retention when `RETENTION_DAYS > 0`, and backups when `BACKUP_ENABLED=true`. Stopping the worker leaves manual endpoints working.
- **Concurrent API processes:** job claims/leases use atomic conditional updates, but scheduled monitoring/backup timers are per-process — run a single API process with the scheduler enabled unless you have a deliberate multi-worker design.

## Tor and Egress Triage

- **`.onion` collect fails with `tor_unreachable`:** start Tor (Control Center → Tor → Start, `TOR_AUTOSTART=true`, or `cd apps/api && ./scripts/tor_start.ps1`), check `TRACE_TOR_SOCKS_URL` (default `socks5h://127.0.0.1:9050`), confirm `GET /api/v1/egress` shows Tor reachable. `.onion` never falls back to direct.
- **Bundled Tor binary missing:** `cd apps/api && .venv\Scripts\python scripts\download_tor.py` (downloads into gitignored `tools/tor/`).
- **Operator IP concealment check:** `GET /api/v1/egress?refresh=true` reports direct exit, proxy (if `TRACE_PROXY_URL` set) and Tor exit. If direct == target-visible IP, configure `TRACE_PROXY_URL` and `TRACE_USE_DOH=1`. Remember the TLS collector and non-DoH DNS are direct, and `host_probe` fails closed when a proxy is configured but unreachable.
- **Leaked DNS:** enable `TRACE_USE_DOH=1` (Cloudflare DoH through the proxy-aware client); verify with packet capture or resolver logs.

## Source Failure Triage

- Collection results are per-source: a failed source never aborts others. Check the per-source `status`/`error` in the `/collect` response or job result/evidence metadata.
- Common causes: upstream outage/timeout (e.g., crt.sh 5xx — reported as failed for that source), robots.txt refusal (`web_fetch` status `blocked`), SSRF block (private/metadata URL), missing BYO key (`hibp_breach`/`virustotal` report unavailable; `cisa_kev` NVD enrichment unavailable without `NVD_API_KEY`), Tor unreachable, search engine blocking datacenter IPs (web_search falls back to Bing).
- `host_probe`/`subdomain_enum` unavailable? Active sources are **denied by default** unless `TRACE_ACTIVE_SCOPE` authorizes the target (`example.com`, `*.example.com`, CIDR, single IP, or `*` explicit opt-in); also check `TRACE_HOST_PROBE` kill switch. When a proxy is configured, probes tunnel through it and fail closed if the tunnel is unreachable. Per-host HTTP fetches are paced by `OUTBOUND_PER_HOST_PER_MIN`/`OUTBOUND_BURST` and robots `Crawl-delay`; if a fetch seems slow check those settings and the target's robots file.
- Verify registry availability from **Sources** or `GET /api/v1/sources` (operational vs not-ready counts).

## Auth, Sessions, and LLM Triage

- **Locked out:** login throttle clears after `LOGIN_WINDOW_MINUTES` (15 default). Platform admins can issue a password-reset link (`POST /api/v1/admin/password-reset/link`) or inspect `login_attempts`. Ensure SMTP is configured in production; without SMTP, reset/verification links are returned only to the in-process test client, or on loopback when `TRACE_DEV_AUTH_LINKS=1` is explicitly set (never enable that behind a reverse proxy or on a shared host).
- **Session issues:** list/revoke sessions in the UI/API (`/api/v1/auth/sessions`); expiry is `SESSION_TTL_HOURS` (168 default). For API clients, exchange bearer for cookie via `POST /api/v1/auth/cookie-exchange`.
- **MFA lost device:** use a stored single-use recovery code at MFA login; regenerate recovery codes after re-enroll. If all factors are lost, an operator can clear `mfa_enabled`/`mfa_secret` in the database during verified identity recovery.
- **Copilot errors or extractive fallback:** check Control Center → Settings for provider/key (`*_CONFIGURED`), test connectivity to the provider base URL, inspect `model_usage` and audit events (`copilot.ask`, `copilot.auto_collect`). `opencode-go` requires the gateway-added `x-opencode-session` header. With no provider configured, extractive mode is expected.

## Audit, Backups, and Retention

- Verify audit integrity: `GET /api/v1/audit?workspace_id=...` → `chain_valid: true`. Appends are serialized (process lock + PostgreSQL transaction advisory lock per chain scope / SQLite write lock before reading the tail), so concurrent writes no longer fork the chain; a false value indicates tampering or DB corruption — preserve the DB before investigation.
- Backups: Control Center → Run backup or `POST /api/v1/admin/backup/run`; files land in `apps/api/backups/` (newest 14 kept). Follow [`BACKUP_AND_RECOVERY.md`](BACKUP_AND_RECOVERY.md) for restore. The PostgreSQL restore drill (`apps/api/scripts/pg_restore_drill.py`) was executed successfully on 2026-12-16; re-run after schema changes.
- Retention: **disabled by default** (`RETENTION_DAYS=0`). Setting it `> 0` enables scheduled evidence-only purges; run manually via `POST /api/v1/admin/retention/run` with workspace admin rights. Reports, audit events, model usage, jobs and account records are not purged by the retention setting. Workspace owners can delete individual evidence via the UI/API; owner workspace deletion cascades all workspace-scoped data and records a global `workspace.delete` audit event.
- CSP/headers check: web responses should include `Content-Security-Policy` (from `next.config.mjs` and/or your proxy) and `X-Content-Type-Options: nosniff`; API responses include `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. Generated proxy templates add these and forwarding headers; run uvicorn with `--proxy-headers --forwarded-allow-ips=127.0.0.1`.
- Index health: if search misses evidence, run `POST /api/v1/admin/index/rebuild` for the workspace.

## Maintenance Checklist

- Keep `pip-audit`, `gitleaks`, Bandit SAST, pytest, frontend Vitest/typecheck/build and the DAST smoke clean; rebuild the web app after dependency updates. Run `.github/workflows/ci.yml` checks locally before upgrades.
- Back up before upgrades; startup auto-applies Alembic migrations (head `0004_rls`; PostgreSQL uses RLS). Run `apps/api/scripts/pg_restore_drill.py` after schema changes and on your production PostgreSQL host.
- Rotate LLM/source/OIDC/SMTP/SCIM secrets after exposure; stored secrets are encrypted with `TRACE_SECRET_KEY`/`.secret_key` — back that key up separately. Rotate any proxy URL credentials (`TRACE_PROXY_URL` is stored as an admin setting).
- Monitor backups artifacts and disk usage; schedule restore drills (PostgreSQL drill executed locally 2026-12-16; schedule recurring drills on the deployment host).
- Periodically review `AGENTS.md`-level policy docs: [`SECURITY.md`](SECURITY.md), [`SOURCE_COLLECTION_POLICY.md`](SOURCE_COLLECTION_POLICY.md), [`THREAT_MODEL.md`](THREAT_MODEL.md).
