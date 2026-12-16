# TRACE Architecture (Overview)

**Last updated:** 2026-12-16
The full architecture document is [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). This root page is the short entry point.

## In One Paragraph

TRACE is a **modular monolith**: a FastAPI backend (`apps/api`, port 8000, `/api/v1`) and a Next.js 15 frontend (`apps/web`, port 3000) backed by one relational database (SQLite locally, native PostgreSQL in production). Analysts work inside **workspaces** (the tenant boundary); investigations, collection runs, evidence, entities, relationships, watches, alerts, jobs, reports and audit events are all scoped by `workspace_id`. Collection runs 30 registered public-source collectors against a target, persists SHA-256-hashed evidence and normalized entities, and builds evidence-backed relationships. A durable DB-backed `jobs` queue plus in-process scheduler handles async collection, monitoring, retention and backups. An optional server-side **LLM gateway** powers a grounded copilot with citation validation and an extractive fallback, alongside deterministic agents and an eval harness. Every operational control (runtime settings, worker, Tor, migrations, preflight, backups, benchmarks, evals) is exposed through an admin-only Control Center in the web UI.

## Data Flow

```
target ──► classify target type ──► collector registry (30 sources, partial-failure isolated)
              │                              │
              │                              ├─► SSRF validation + robots.txt (web_fetch/TLS/crawler)
              │                              ├─► proxy / Tor / DoH egress policy
              │                              ▼
              └──────────────► evidence (SHA-256 hash, excerpt, meta, timestamps)
                                   │  ├─► search_terms (BM25 inverted index)
                                   │  ├─► entities (normalized, unique per workspace+type+value)
                                   │  └─► relationships (evidence-backed, confidence, evidence_ids)
                                   ▼
         search · graph API · copilot (grounded LLM or extractive) · monitoring/alerts
                                   │
                                   ▼
              persisted reports (+ versions) · exports (JSON/CSV/HTML/PDF) · audit hash chain
```

## Runtime Shape

- **API + worker** (`apps/api`): FastAPI app with HttpOnly cookie sessions (bearer fallback), RBAC, PBKDF2 passwords, TOTP MFA, OIDC SSO, SCIM-lite, per-IP rate limiting, security headers, CSP at Next/proxy layer, optional `/docs` disable; Alembic migrations (`0001_initial`, `0002_enterprise`, `0003_job_leases`, `0004_rls`) auto-applied at startup; in-process scheduler with lease-based durable jobs started from the lifespan when `WORKER_INTERVAL_MINUTES > 0`.
- **Web** (`apps/web`): Next.js App Router, React 19, Tailwind v4, custom SVG + d3-force graph, 13 views, Simple/Expert modes, Control Center.
- **Data** (`apps/api/app/models.py`): 24 tables — users, sessions, auth token requests, login attempts, app settings, workspaces/members, investigations, collection runs, evidence, entities, relationships, search terms, watches/observations/alerts, reports/report versions, audit events, jobs, model usage, eval runs, benchmark runs, agent runs. Existing databases auto-upgrade to the Alembic head.
- **Deployment:** native processes only (Python 3.12 venv + uvicorn, Node 22 + Next standalone, native PostgreSQL 16 or SQLite, optional local Tor sidecar). See [`DEPLOYMENT.md`](DEPLOYMENT.md).

## Key Design Decisions

- Workspace-scoped tenant isolation is enforced in application code on every route (non-members 404, insufficient roles 403) and, on PostgreSQL, by Row-Level Security (`0004_rls`, 19 tenant tables, transaction-local `trace.workspace_ids` scope; request sessions default deny-all and auth narrows to memberships). SQLite relies on application filters only.
- Outbound collection is SSRF-guarded (all resolved addresses must be public, per-hop redirect validation) and robots.txt-enforced; relationships record observed links, never ownership proof.
- Clearnet egress is direct unless `TRACE_PROXY_URL` is set; `.onion` collection is Tor-only with no direct fallback; `host_probe` tunnels through the concealment proxy when configured (fail-closed).
- Graph rendering uses custom SVG/d3-force instead of a heavy graph library (ADR 0002); API latency is measured by the dashboard benchmark runner, with no dedicated large-graph rendering benchmark.
- CI (`.github/workflows/ci.yml`) runs native jobs: backend Python 3.12 pytest, frontend Node 22 typecheck/build, gitleaks + pip-audit, docs YAML/link checks.

Implementation status and verification evidence are tracked in [`STATUS.md`](STATUS.md).
