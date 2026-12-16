# TRACE Architecture

**Last updated:** 2026-12-16
**Status:** Living document, reconciled against the final code. Verification evidence lives in [`../STATUS.md`](../STATUS.md).

TRACE is an AI-native OSINT platform. It collects public-source intelligence about a target, stores each finding as hashed evidence, links findings into an evidence-backed graph of entities and relationships, supports grounded analyst Q&A through an LLM gateway, monitors targets, and produces versioned reports and exports. It is a **modular monolith**: one FastAPI backend and one Next.js frontend in a single repository.

## System Context

```
┌──────────────────────────────┐    HTTPS / JSON + HttpOnly cookie (bearer fallback)
│ Browser                      │──────────────────────────────────────────────┐
│ apps/web (Next.js 15, :3000) │                                              │
└──────────────────────────────┘                                              ▼
                                                       ┌──────────────────────────────────────┐
                                                       │ apps/api (FastAPI, :8000)            │
                                                       │ /health, /api/v1/*, /docs (optional) │
                                                       │ routes.py + control.py               │
                                                       │ worker scheduler (same process)      │
                                                       └───────────┬──────────────────────────┘
                                                                   │ SQLAlchemy 2
                                   ┌───────────────────────────────┴───────────────────────────┐
                                   ▼                                                           ▼
                     ┌──────────────────────────┐                              ┌──────────────────────────────┐
                     │ SQLite (dev) / native    │                              │ Outbound egress              │
                     │ PostgreSQL 16 (prod)     │                              │ direct / TRACE_PROXY_URL /   │
                     │ 24 tables (see DATA_MODEL)│                              │ Tor SOCKS (onion + egress)   │
                     └──────────────────────────┘                              └──────────────────────────────┘
```

Optional external services: an OpenAI-compatible LLM provider (server-side only), optional Tor sidecar on `127.0.0.1:9050`, optional SMTP server, optional OIDC identity provider, and operator-supplied NVD/HIBP/VirusTotal API keys.

## Modules (`apps/api/app`)

| File | Responsibility |
|---|---|
| `main.py` | FastAPI factory, lifespan (`init_db`, runtime settings load, Alembic stamp/upgrade, scheduler autostart, optional Tor autostart), CORS allowlist with credentials, security headers, per-IP rate limiting, structured `{detail, code}` errors, `/`, `/health`, `/api/v1/health`, optional `/docs` disable (`TRACE_DISABLE_DOCS`) |
| `config.py` | Env settings, optional `apps/api/.env.local` loader (real env wins), `OVERRIDABLE` runtime keys (DB-backed overrides win), LLM provider presets |
| `db.py` | SQLAlchemy 2 engine/session; SQLite WAL + 30s busy timeout + `foreign_keys=ON`; `init_db()` creates missing tables |
| `models.py` | 24 ORM tables (see [`DATA_MODEL.md`](DATA_MODEL.md)) |
| `security.py` | PBKDF2-HMAC-SHA256 password hashing (260k iterations), opaque token hashing, session creation/expiry, cookie + bearer extraction, workspace membership/RBAC helpers |
| `ssrf.py` | SSRF validation: http(s) only, no userinfo, all resolved A/AAAA public, blocked ranges/metadata hosts, redirect validation |
| `collectors.py` | Collector registry (30 sources), target classification, content extractors, robots.txt parser/enforcement, proxied HTTP/Tor clients, collection orchestration (`process_collection`), monitoring core, egress probe, `SOURCE_REGISTRY` metadata |
| `collectors.py` (crawler subsystem) | First-party polite crawler used by the `crawler` source and domain discovery; robots-enforced, same-host BFS depth ≤ 2, pages indexed into `search_terms` |
| `llm.py` | Server-side LLM gateway: provider presets, fallback provider, prompt-injection delimiters, citation validation, extractive fallback, `model_usage` recording |
| `agents.py` | Deterministic planner / extractor / verifier / graph-analyst / report-writer agents; persisted `AgentRun` rows; report drafts |
| `worker.py` | Durable DB-backed job queue (`jobs`: enqueue, atomic claim, run, cancel, SSE polling); in-process scheduler thread for queued jobs + scheduled monitoring, retention, backups |
| `adminops.py` | Platform admin check, encrypted secret settings (`enc:v1:`), runtime settings view, Tor process control, Alembic status/run, preflight and generated deployment configs, install drill, backup, retention, workspace export, index rebuild |
| `routes.py` | Core workspace API under `/api/v1` (auth, workspaces, investigations, collect, sources, egress, search, entities, graph, evidence, copilot, monitoring, investigation report exports, audit) |
| `control.py` | Extended API under `/api/v1` (admin settings/worker/Tor/migrate/preflight/configs/drill/backup/usage/index/eval/benchmark/agents/retention/workspace-export, MFA, OIDC, persisted reports, evidence upload/delete, jobs, sessions, password reset, email verification, SCIM-lite, workspace delete, cookie exchange) |
| `evals.py` | Deterministic AI eval harness (5 cases), persisted `EvalRun` |
| `bench.py` | In-process benchmark runner (latency distributions, concurrent search, report generation), persisted `BenchmarkRun` |
| `alembic/` | Migration environment + revisions `0001_initial`, `0002_enterprise`, `0003_job_leases`, `0004_rls` |
| `rls.py` / `outbound.py` | PostgreSQL Row-Level Security helpers (scope GUC, policies, enable/disable) and per-host outbound token bucket / crawl-delay limiter |

The frontend (`apps/web`) is a single client-side workstation shell (`components/Workstation.tsx`) with view components (`Views.tsx`, `GraphView.tsx`, `EntityPanel.tsx`, `TimelinePanel.tsx`) and a thin fetch client (`lib/api.ts`). It talks only to `NEXT_PUBLIC_API_URL`.

## Data Flow

1. **Collection:** `POST /api/v1/collect` (or `/collect/async` → `jobs` → worker) classifies the target (`domain`, `ip`, `url`, `email`, `username`, `phone`, `crypto`, `organization`/free-text, `cve`, or `.onion` URL), selects default sources or the caller's `sources` subset, and runs each source independently via `process_collection`. A failed source never aborts the others; each source commits its own evidence so concurrent collections no longer hit SQLite write locks.
2. **Evidence:** every result records `source_id`, `content_hash` (SHA-256), `raw_excerpt` (bounded), `meta` JSON (`transport`, timing, source-specific fields) and timestamps. Raw large bodies are not retained. Each evidence write updates the `search_terms` inverted index.
3. **Entities & relationships:** normalized entities are deduplicated on `(workspace_id, type, normalized_value)`; relationships are deduplicated on `(workspace_id, source, target, type)` and carry `evidence_ids`, confidence and timestamps. Shared IPs/certificates never imply ownership.
4. **Search & graph:** `/search` ranks entity matches and BM25 evidence hits (persisted inverted index with full-scan fallback and a coverage note). `/graph` returns relevance-ranked nodes/edges with a truncation flag and leaf aggregation; the frontend renders layouts, communities, map, timeline and exports client-side.
5. **AI:** `/copilot/ask` builds a bounded evidence context, calls the configured LLM (with fallback provider) or runs extractive fallback, validates citations against supplied evidence ids, records `model_usage`, and may auto-collect once when evidence is insufficient. Free-text collections also run deterministic agents and persist `AgentRun` rows (including a draft persisted report).
6. **Monitoring:** watches (domain, URL, username, crypto address, etc.) are checked on demand or by the scheduler; the first run establishes a baseline, later changes emit deduplicated `alerts`.
7. **Operations:** the scheduler also processes queued `jobs` (async collect/monitor), retention purges (`RETENTION_DAYS`) and scheduled backups (`BACKUP_ENABLED`). All admin controls are exposed through `control.py` and the Control Center UI.

## Multi-Tenancy and Authorization

- Workspace is the tenant boundary; nearly every domain table carries `workspace_id`.
- Role hierarchy: `viewer < analyst < admin < owner` enforced per endpoint via `require_member` (404 for non-members, 403 for insufficient role).
- Platform administration (Control Center endpoints) requires the user's `role` to be `owner` or `admin`; workspace deletion is owner-only.
- Isolation is enforced by application filters on every route **and**, on PostgreSQL, by Row-Level Security (`0004_rls`, 19 tenant tables, `ENABLE` + `FORCE`, transaction-local `trace.workspace_ids` scope; request sessions start deny-all and auth narrows to memberships). SQLite relies on application filters + cross-tenant tests. See [`SECURITY.md`](SECURITY.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md).

## Background Processing

- **Queue:** `jobs` table (`kind` = `collect` | `monitor`, payload, status queued/running/completed/failed/cancelled, result/error, timestamps, `worker_id`, `heartbeat_at`, `lease_expires_at`, `attempts`, `max_attempts`). Claim is an atomic conditional update assigning a unique `worker_id` and lease; a heartbeat thread renews the lease while the job runs; stale leases from crashed/killed workers are reclaimed (requeue up to `max_attempts`, then fail) with the lease re-checked inside the conditional UPDATE. Collect retries clean prior partial local evidence/search terms/runs by `job_id`.
- **Scheduler:** started by the API lifespan when `WORKER_INTERVAL_MINUTES > 0` (default 60; `0` disables). It also runs scheduled monitoring, retention (`RETENTION_DAYS`) and backups (`BACKUP_ENABLED`). Dashboard start/stop/run-now controls the same singleton.
- **Real-time progress:** `GET /api/v1/jobs/{id}/stream` is an SSE endpoint polling job status every ~0.7 s until the job reaches a terminal state.
- **No external broker:** no Redis or Celery dependency.

## Outbound Network and Concealment

- All clearnet HTTP collectors route through `ssrf.fetch_validated`: direct connections are pinned to the validated public IP literal with the original `Host` header and TLS SNI/certificate hostname verification; manual redirects are revalidated per hop; proxied requests (`TRACE_PROXY_URL`) validate locally per hop and the trusted proxy resolves the hostname remotely. DNS uses Cloudflare DoH through the proxy-aware client when `TRACE_USE_DOH` is enabled (recommended with a proxy).
- Per-host outbound token bucket (`outbound.py`, `OUTBOUND_PER_HOST_PER_MIN`/`OUTBOUND_BURST`) and robots.txt `Crawl-delay` pace HTTP fetches through `fetch_validated`.
- `tls` validates resolved addresses via SSRF and connects directly to a validated IP with SNI and certificate verification (it does not traverse an HTTP proxy).
- `darkweb_tor` uses `TRACE_TOR_SOCKS_URL` (`socks5h://127.0.0.1:9050` default) exclusively, with no direct fallback; text content types only, 1 MB cap, `.onion`→`.onion` redirects only.
- `host_probe` performs bounded TCP probes (16 common ports, public IPs only) and `subdomain_enum` performs DNS brute-force/AXFR; **both active sources are denied unless `TRACE_ACTIVE_SCOPE` authorizes the target**. `host_probe` tunnels SOCKS5/HTTP-CONNECT through the proxy when configured and fails closed if the tunnel is unreachable.
- `GET /api/v1/egress` reports direct, proxy and Tor exit IPs honestly; the UI displays them.

## Deployment Shape

Native processes only (Python 3.12 venv + uvicorn, Node 22 + Next.js standalone/dev, native PostgreSQL 16 or SQLite, optional Tor sidecar). Existing databases auto-upgrade to the latest Alembic revision on startup. The dashboard generates systemd/NSSM/Caddy/nginx configs and runs preflight/install drills. See [`DEPLOYMENT.md`](DEPLOYMENT.md).

## Known Limits

- PostgreSQL backup/restore drill, 3-minute PostgreSQL soak and a clean-host-style fresh-directory production install were executed on this host (see [`../STATUS.md`](../STATUS.md)); no independent external penetration test, multi-hour soak, or separate-machine service-manager/TLS-proxy execution has been done.
- SQLite has no RLS; proxy mode cannot pin the validated IP (trusted proxy resolves remotely); the outbound limiter is in-process and HTTP-only; CSP uses `'unsafe-inline'` for Next.js compatibility.
- Autonomous multi-step agents are planned; current agents are deterministic.
- Frontend has Vitest unit tests (77) plus Playwright browser probes for E2E; see [`TESTING_STRATEGY.md`](TESTING_STRATEGY.md).
