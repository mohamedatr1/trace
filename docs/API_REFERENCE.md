# TRACE API Reference

**Last updated:** 2026-12-16
**Source of truth:** `apps/api/app/main.py`, `apps/api/app/routes.py` (28 route decorators), `apps/api/app/control.py` (57 route decorators). Base prefix `/api/v1`; interactive OpenAPI docs at `/docs` unless `TRACE_DISABLE_DOCS=1`.

## Authentication, Errors, Conventions

- **Browser auth:** login/register/MFA/OIDC set an HttpOnly `trace_token` cookie (`SameSite=lax`, `Secure` on HTTPS, `max_age` = `SESSION_TTL_HOURS`). The web client also sends `credentials: "include"`.
- **API client auth:** `Authorization: Bearer <token>` is accepted; the bearer header takes precedence over the cookie when both are present. `POST /api/v1/auth/cookie-exchange` converts a valid bearer token into a cookie session.
- **Tokens:** opaque 256-bit tokens; only SHA-256 hashes are stored. Sessions expire after `SESSION_TTL_HOURS` (default 168) and are listed/revoked per user.
- **Roles:** workspace roles `viewer < analyst < admin < owner`. Non-members receive `404`; insufficient workspace role `403`. **Platform admin** endpoints (Control Center `/admin/*`, agents, backup, drill, eval, benchmark, retention, workspace export, admin password-reset link) require the user's `role` to be `owner` or `admin` (checked via `adminops.is_platform_admin`); several also require a workspace membership role.
- **Error envelope:** `{"detail": ..., "code": ...}`; validation errors return 422 `{"detail": "Validation error", "code": "validation_error", "errors": [...]}`. Rate-limit 429 returns `code: "rate_limited"`.
- **Rate limit:** per-IP fixed window on `/api/v1/*` (`RATE_LIMIT_PER_MIN`, default 600 requests/minute, 0 disables). Login has its own account throttle (`LOGIN_MAX_FAILED` per `LOGIN_WINDOW_MINUTES` → 429).
- **Security headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **CORS:** allowlist from `CORS_ORIGINS` with credentials enabled.

### Service routes (not under `/api/v1`)

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/` | public | Service info (`service`, `version`, `docs`, `health`, `api_base`) |
| GET | `/health` | public | `{"status":"ok","service":"trace-api","version":"1.0.0"}` |
| GET | `/docs`, `/redoc`, `/openapi.json` | public | Disabled when `TRACE_DISABLE_DOCS=1` |
| GET | `/api/v1/health` | public | Same health payload under the API prefix |

## Core Workspace API (`routes.py`)

| Method | Path | Min role | Description |
|---|---|---|---|
| POST | `/auth/register` | public | Create account (min 10-char password). First user becomes platform `owner`; otherwise `analyst`. Creates a **Default Workspace** and membership, sets session cookie. 409 on duplicate email. |
| POST | `/auth/login` | public | Email + password. Throttled (429). Sets cookie and returns user + token; if MFA is enabled returns `mfa_required` and a short-lived `mfa_token` instead of a session. |
| GET | `/auth/me` | authenticated | Current user (`id`, `email`, `display_name`, `role`, `mfa_enabled`, `email_verified`, etc.). |
| POST | `/auth/logout` | authenticated | Deletes the current session (from bearer or cookie) and clears the cookie. |
| POST | `/workspaces` | authenticated | Create a workspace (creator becomes `owner`). |
| GET | `/workspaces` | authenticated | List workspaces the user is a member of. |
| POST | `/investigations` | workspace `analyst` | Create investigation `{workspace_id, title, scope, targets}` (status starts `draft`). |
| GET | `/investigations` | workspace `viewer` | List investigations (`workspace_id` query). |
| GET | `/investigations/{id}` | workspace `viewer` | Get one investigation. |
| PATCH | `/investigations/{id}` | workspace `analyst` | Update title/scope/targets/status (`draft`/`running`/`paused`/`completed`/`cancelled`). |
| POST | `/collect` | workspace `analyst` | Synchronous collection `{workspace_id, target, sources?, investigation_id?}`. Validates source ids against `SOURCE_REGISTRY`. Returns per-source statuses, `run_id`, `sources`, `evidence_ids`, `entities`, `relationships`. |
| GET | `/sources` | authenticated | Source registry (id, name, description, availability), operational/ready summary and evidence counts. Public sources work without keys; `cisa_kev` adds NVD when keyed; `hibp_breach`/`virustotal` report unavailable without keys; `host_probe` reflects the kill switch. |
| GET | `/egress` | authenticated | IP concealment report: direct exit IP, configured proxy status/exit IP, Tor reachable/exit IP/`is_tor`; `?refresh=true` bypasses the short cache. |
| GET | `/search` | workspace `viewer` | `q` (required), `workspace_id?`, `entity_type?`, `limit` 1–100. Entity matching (exact/prefix/partial/token/fuzzy) plus BM25 evidence search over `search_terms` (with full-scan fallback), phrase bias and `coverage_note`. |
| GET | `/entities` | workspace `viewer` | List/filter entities (`workspace_id`, `type`, `q`, limits). |
| GET | `/entities/{id}` | workspace `viewer` | Entity detail with relationships/evidence. |
| POST | `/entities/merge` | workspace `analyst` | Merge two entities of the same type: re-points/dedupes relationships, rewrites evidence metadata entity ids, merges metadata, keeps max confidence, audits. |
| GET | `/graph` | workspace `viewer` | Graph `{nodes, edges, truncated, count, aggregated_leaves}`. Filters: `workspace_id?`, `investigation_id?`, `limit` 1–1000 (default 300), `aggregate_leaves` (default true). Relevance = degree×2 + type weight + confidence; pendant url/document leaves fold into neighbor `meta.aggregated_leaves`/`samples`. |
| GET | `/evidence` | workspace `viewer` | List evidence (`workspace_id`, `investigation_id?`, `source_id?`, `limit`). |
| GET | `/evidence/{id}` | workspace `viewer` | Evidence detail. |
| POST | `/copilot/ask` | workspace `viewer` | Grounded Q&A `{workspace_id, question, investigation_id?}`. Uses configured LLM with citation validation or transparent extractive fallback; auto-runs targeted collection and re-asks when evidence is insufficient and a target is extractable; records `model_usage` and audit `copilot.ask`/`copilot.auto_collect`. |
| POST | `/monitoring/watch` | workspace `analyst` | Create watch `{workspace_id, target, ...}` (alias: `POST /monitoring/watches`). Supports domain/URL/username/crypto address targets. |
| GET | `/monitoring/watches` | workspace `viewer` | List watches (`workspace_id`). |
| POST | `/monitoring/run` | workspace `analyst` | Run monitoring synchronously for the workspace; first run establishes baseline, changes produce deduped alerts. |
| GET | `/monitoring/alerts` | workspace `viewer` | List alerts (`workspace_id`, limit). |
| GET | `/reports/{investigation_id}/export` | workspace `viewer` | Export an investigation as `format=json|csv|html|pdf` (PDF via reportlab; HTML values escaped; CSV cells starting with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` to neutralize spreadsheet formula injection). If the id is a persisted report id, delegates to persisted-report export (`json`/`pdf`). |
| GET | `/audit` | workspace `viewer` | Audit events (`workspace_id`, limit) with `chain_valid` recomputed for the workspace. |

## Control Plane, Auth Extensions & Enterprise API (`control.py`)

### Admin settings & operations (platform admin)

| Method | Path | Description |
|---|---|---|
| GET | `/admin/settings` | Effective runtime settings with secrets masked (`*_CONFIGURED` booleans) and `*_OVERRIDDEN` flags. |
| PUT | `/admin/settings` | Body `{"values": {...}}` of `OVERRIDABLE` keys; empty string deletes the override; secrets stored Fernet-encrypted (`enc:v1:`); applied live. |
| GET | `/admin/worker/status` | Scheduler running state, interval, last run. |
| POST | `/admin/worker/start` | Body `{"interval_minutes"?: int}`; starts the in-process scheduler. |
| POST | `/admin/worker/stop` | Stops the scheduler. |
| POST | `/admin/worker/run-now` | Runs a monitoring pass immediately. |
| GET | `/admin/tor/status` | Tor port/process status. |
| POST | `/admin/tor/start` | Start the bundled Tor sidecar (`apps/api/tools/tor/tor.exe`). |
| POST | `/admin/tor/stop` | Stop the Tor sidecar. |
| GET | `/admin/migrate/status` | Alembic current/head revision status. |
| POST | `/admin/migrate/run` | Run `alembic upgrade head`. |
| GET | `/admin/preflight` | Preflight checks (`backend_port`, `web_port` query params): ports, Python/Node, DB, tools. |
| GET | `/admin/deployment/configs` | Generate systemd / NSSM / Caddy / nginx deployment configs (`backend_port`, `web_port`, `host`). |
| POST | `/admin/deployment/drill` | Run install drill: preflight, real backup, live self-signed TLS handshake. |
| POST | `/admin/eval/run` | Run the 5-case AI eval harness for a workspace and persist an `EvalRun`. |
| GET | `/admin/eval/runs` | List eval runs (`workspace_id?`). |
| POST | `/admin/benchmark/run` | Run the benchmark suite and persist a `BenchmarkRun`. |
| GET | `/admin/benchmark/runs` | List benchmark runs (`workspace_id?`). |
| POST | `/admin/retention/run` | Body `{workspace_id, days}` (days > 0; platform admin + workspace admin). Deletes old evidence and its index rows. |
| GET | `/admin/workspace-export` | Full workspace JSON bundle (`workspace_id` query): entities, evidence, relationships, investigations, collection_runs, watches, observations, alerts, reports (with nested versions), report_versions, jobs, agent_runs, eval_runs, benchmark_runs, model_usage, audit_events and search_terms. |
| GET | `/admin/agents/runs` | Last 30 agent runs (`workspace_id?`). |
| POST | `/admin/backup/run` | Run a database backup now. |
| GET | `/admin/usage/summary` | Model usage/token/cost summary (`workspace_id?`). |
| POST | `/admin/index/rebuild` | Rebuild the `search_terms` inverted index for a workspace. |
| POST | `/admin/password-reset/link` | Admin-issued single-use password reset link for a user email. |

### MFA (authenticated unless noted)

| Method | Path | Description |
|---|---|---|
| POST | `/auth/mfa/enroll` | Generate TOTP secret + QR SVG (segno) + 8 recovery codes; not enabled until verified. |
| POST | `/auth/mfa/verify` | Verify a TOTP code and enable MFA. |
| POST | `/auth/mfa/disable` | Disable MFA (requires current password + TOTP code). |
| POST | `/auth/mfa/login` | Public step-up after password login: `{mfa_token, code}` where `code` is a TOTP code or a single-use recovery code; sets the session cookie. MFA token is HMAC-signed, 600 s lifetime. |
| POST | `/auth/mfa/recovery/regenerate` | Regenerate single-use recovery codes (requires TOTP code). |

### OIDC SSO (public)

| Method | Path | Description |
|---|---|---|
| GET | `/auth/oidc/status` | `{configured: bool}`. |
| GET | `/auth/oidc/login` | Discovers the issuer, stores state (600 s) and redirects (307) to the IdP authorization endpoint. |
| GET | `/auth/oidc/callback` | Exchanges code, fetches userinfo, JIT-provisions the user + Default Workspace, sets cookie and redirects to `FRONTEND_ORIGIN`. |

### Reports, uploads, jobs (workspace roles)

| Method | Path | Min role | Description |
|---|---|---|---|
| POST | `/reports` | workspace `analyst` | Create persisted report (version 1 + snapshot). |
| GET | `/reports` | workspace `viewer` | List persisted reports (`workspace_id`). |
| GET | `/reports/{id}` | workspace `viewer` | Get report. |
| PATCH | `/reports/{id}` | workspace `analyst` | Update title/body/status; increments `version` and appends a `report_versions` row. |
| GET | `/reports/{id}/versions` | workspace `viewer` | List version history. |
| GET | `/reports/{id}/export` | workspace `viewer` | Export persisted report (`format=json|pdf`). |
| POST | `/evidence/upload` | workspace `analyst` | Multipart `workspace_id`, `investigation_id?`, `file`. 10 MB cap; extension allowlist `.txt .md .csv .json .html .pdf .png .jpg .jpeg`; signature sniffing (PDF parsed with pypdf in a 15 s subprocess, first 20 pages → 20k chars text; PNG/JPEG magic; MZ/ELF rejected; UTF-8 text checked); SHA-256 hash; `source_id="upload"`; document entity + media metadata (EXIF/PNG, optional ExifTool; GPS → location entity + `located_at` relationship); indexed in `search_terms`; audited. |
| DELETE | `/evidence/{id}` | workspace `analyst` | Delete evidence and its search terms; audited. |
| POST | `/jobs` | workspace `analyst` | Enqueue job `{workspace_id, kind: collect|monitor, ...}`; starts the scheduler if stopped; returns 202. |
| GET | `/jobs` | workspace `viewer` | List last 50 jobs (`workspace_id?`, `status?`). |
| GET | `/jobs/{id}` | workspace `viewer` | Get job status/result. |
| POST | `/jobs/{id}/cancel` | workspace `analyst` | Cancel a `queued` job (→ `cancelled`). |
| GET | `/jobs/{id}/stream` | workspace `viewer` | SSE stream of job status (polls every 0.7 s) until terminal state. |
| POST | `/collect/async` | workspace `analyst` | 202 wrapper that creates a `collect` job (async collection). |

**Job recovery:** running jobs carry a worker lease (`worker_id`, `heartbeat_at`, `lease_expires_at`, `attempts`/`max_attempts`). Crashed/killed workers stop heartbeating; the scheduler reclaims expired leases (and legacy running rows without a lease), requeues them while `attempts < max_attempts`, and marks them failed otherwise. Collect retries clean up prior partial local evidence/search terms/runs linked by `collection_runs.job_id` before re-running; remote sources are re-fetched.

### Sessions, recovery, SCIM, workspace lifecycle

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/auth/sessions` | authenticated | List own sessions (current one marked). |
| DELETE | `/auth/sessions/{id}` | authenticated | Revoke one of own sessions. |
| POST | `/auth/cookie-exchange` | authenticated (bearer) | Exchange a valid bearer token for an HttpOnly cookie session. |
| POST | `/auth/password-reset/request` | public | Request reset link (1 h single-use token). Delivered via SMTP when configured; otherwise returns `dev_reset_url` only for loopback/testclient requests. |
| POST | `/auth/password-reset/confirm` | public | Set new password (min 10 chars); invalidates existing sessions. |
| POST | `/auth/email-verification/request` | authenticated | Send verification link (24 h token; SMTP or loopback `dev_verify_url`). |
| POST | `/auth/email-verification/confirm` | public | Confirm email verification token. |
| GET | `/scim/v2/Users` | `SCIM_TOKEN` bearer | List users (503 if `SCIM_TOKEN` unset). |
| POST | `/scim/v2/Users` | `SCIM_TOKEN` bearer | Create `analyst` user + Default Workspace; optional membership in `SCIM_DEFAULT_WORKSPACE_ID`. |
| DELETE | `/workspaces/{id}` | owner | Delete a workspace and cascade its data (owner-only). |

## Endpoint Scope Notes (what does not exist)

- No CRUD create/update endpoints for collector sources — the 30-source registry is code-defined; `/sources` is read-only.
- No dark-web marketplace search or automated `.onion` crawling; `darkweb_tor` collects user-supplied `.onion` targets only, and Threat Intel offers an Ahmia link-out.
- No generic user-management admin endpoints beyond SCIM-lite and admin password-reset links.
- Per-host outbound limiter settings (`OUTBOUND_PER_HOST_PER_MIN`, `OUTBOUND_BURST`) and `TRACE_ACTIVE_SCOPE` are configurable through runtime settings (`PUT /api/v1/admin/settings` for overridable keys) or environment variables; there is no dedicated per-host control endpoint. API rate limit and login throttle are configurable as settings.
- No frontend-facing GraphQL or WebSocket API; job progress uses SSE polling.

## Roles Summary

| Capability | viewer | analyst | admin | owner |
|---|---|---|---|---|
| Read workspace data, search, graph, evidence, audit, copilot ask | ✓ | ✓ | ✓ | ✓ |
| Collect, create/update investigations, watches, run monitoring, merge entities, upload/delete evidence, author reports, jobs | — | ✓ | ✓ | ✓ |
| Workspace admin actions (e.g. retention run) | — | — | ✓ | ✓ |
| Delete workspace | — | — | — | ✓ |

Platform-admin endpoints additionally require the user's platform role to be `owner` or `admin`. See [`SECURITY.md`](SECURITY.md) and [`../STATUS.md`](../STATUS.md).
