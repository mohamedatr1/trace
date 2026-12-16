# ADR 0001: Modular Monolith Backend with a Single Next.js Frontend

- **Status:** Accepted (current architecture; revisit triggers below)
- **Date:** 2026-12-15 (updated 2026-12-16 for the final native-process, worker, and Alembic design)
- **Deciders:** TRACE platform/architecture owners (documented retrospectively from the observed codebase)

## Context

TRACE is an AI-native OSINT platform that needs to authenticate users, isolate workspace (tenant) data, collect from 30 public sources, store evidence and entities, expose a graph, answer grounded questions via an optional LLM, run monitoring and background jobs, and export versioned reports. The product is self-hosted and runs on a single host as **native processes** (Python 3.12 venv + uvicorn, Node 22 + Next.js, native PostgreSQL or SQLite, optional Tor sidecar).

Forces considered:

- **Delivery reliability** — splitting into service-per-module microservices or an external message broker adds deployment, messaging and debugging overhead before scale requires it.
- **Data integrity** — evidence, entities, relationships, search index, reports, and audit chain are tightly coupled; one transactional database simplifies consistency and querying.
- **Single-host self-hosting** — operators should be able to run TRACE with Python, Node, and PostgreSQL/SQLite, without external brokers or orchestration layers.
- **Background work** — async collection, monitoring, retention, and backups need persistence and restart-safety without adding Redis/Celery.

## Decision

Adopt a **modular monolith**:

1. **Backend:** one FastAPI application (`apps/api`) organized by modules within `app/` (`routes.py`, `control.py`, `collectors.py`, `llm.py`, `agents.py`, `worker.py`, `adminops.py`, `evals.py`, `bench.py`, `security.py`, `ssrf.py`, `models.py`, `db.py`, `config.py`). Both routers mount under `/api/v1`; the worker scheduler runs in-process inside the API lifespan.
2. **Frontend:** one Next.js 15 App Router app (`apps/web`) rendered client-side, talking only to `NEXT_PUBLIC_API_URL` with cookie sessions (bearer fallback). The graph uses custom SVG + d3-force.
3. **Database:** one relational database (SQLite for dev, native PostgreSQL 16 for production) accessed through SQLAlchemy 2 with portable types. Existing databases auto-upgrade via Alembic (`0001_initial`, `0002_enterprise`, `0003_job_leases`, `0004_rls`).
4. **Job queue:** a durable DB-backed `jobs` table with atomic claims, processed by the in-process scheduler; SSE (`GET /api/v1/jobs/{id}/stream`) reports progress. No external message broker.
5. **Deployment:** native processes only — uvicorn, Next standalone server (or dev server), native database, optional local Tor binary. Configuration is environment variables plus DB-backed runtime settings with Fernet-encrypted secrets.

## Consequences

**Positive**

- One codebase, one deploy unit per app, simple local development (Python + Node only).
- Strong consistency: collection, evidence, search index, entities, relationships, reports, and audit share one transaction boundary (with per-source commits during collection to avoid lock contention).
- Background processing works with zero extra infrastructure; jobs survive restarts via DB status.
- Easier security review: one auth/authorization surface, one SSRF layer, one settings store.

**Negative / Trade-offs**

- Scale-out is vertical or single-host database-bound; the scheduler's monitoring/backup timers are per-process (run one scheduler-enabled API process per database; job claims are atomic).
- SQLite write concurrency requires WAL/busy-timeout and per-source commits; PostgreSQL is recommended for production concurrency.
- The in-process scheduler is not independently scalable; a dedicated worker process would be the next step if throughput requires it.
- The modular monolith relies on discipline to keep module boundaries clean (`control.py` is large).

## Revisit Triggers

- Sustained collection throughput or multi-tenant load exceeds one host/process.
- SQLite write contention in real deployments (move to PostgreSQL first).
- Need for independent deployment/scaling of background workers or collector fleet.
- Addition of streaming ingestion or cross-service event consumers.

## Alternatives Considered

1. **Microservices / service-per-module** with an external broker — rejected for operational overhead and consistency complexity on a self-hosted product.
2. **Separate worker service with Celery/Redis** — rejected; DB-backed jobs plus in-process scheduler cover current needs without a broker dependency.
3. **Graph database for graph queries** — rejected; workspace-scoped relational entities/relationships with indexed queries and server caps are sufficient at current scale.
4. **External search engine (Elasticsearch etc.)** — rejected; persisted `search_terms` inverted index with BM25 covers workspace-scale search without extra infrastructure.
