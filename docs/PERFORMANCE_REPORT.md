# TRACE Performance Report

**Last updated:** 2026-12-16
**Status:** Short benchmark measurements (in-process, demo dataset) plus a real 3-minute HTTP sustained-load soak against PostgreSQL 16 and a PostgreSQL backup/restore timing drill were run on the dev host on 2026-12-16. **Multi-hour soak and reverse-proxy end-to-end latency have not been measured.** Numbers below are honest observations from a specific host and dataset and should not be generalized.

## Measurement Method

- **Tool:** `POST /api/v1/admin/benchmark/run` (`apps/api/app/bench.py`), run from the Control Center **Benchmarks** panel; persisted as a `BenchmarkRun` row (`summary`, `metrics`).
- **Method:** in-process FastAPI `TestClient` calls (no network hop/proxy/TLS overhead) against the seeded fictional demo dataset; measures latency distributions for health, search, graph and entities, an 8-way concurrent search, JSON + PDF report generation, and database row counts. Latency flags are the p95 values returned by the benchmark summary and shown in the Control Center table.
- **Where/when:** browser Control Center QA on the live dev stack, owner account, 2026-12-15.
- **Dataset:** fictional demo seed (`Operation Northwind`: 66 entities, 33 evidence, 80 relationships, 3 investigations, 5 alerts, watches, persisted reports, agent runs) on SQLite on the dev machine. Host CPU/RAM were not recorded in the QA artifact.
- **Caveat:** these are short in-process benchmark runs, not an end-to-end HTTP load test or a long-running soak; results are not a capacity statement.

## Measured Results (2026-12-15, browser Control Center QA)

| Measurement | Result (p95) | Notes |
|---|---|---|
| Health endpoint | **2.82 ms** | In-process |
| Search | **8.58 ms** | BM25 + entity search on demo dataset |
| Graph | **11.6 ms** | Graph API on demo dataset |
| Concurrent-8 search | **75.78 ms** | 8 concurrent search calls |
| Benchmark run errors | **0** | Health p95, search p95, graph p95, concurrent-8 p95, 0 errors reported by Control Center |
| Entities, JSON/PDF report generation, DB row counts | Collected per run | Persisted in `BenchmarkRun.metrics`; table shown in the Control Center |

An earlier backend test run also recorded benchmark execution with measured latency distributions (p50/p95/p99 per endpoint) and persisted `BenchmarkRun` rows; exact distributions live in the persisted run metrics rather than this doc.

## Sustained-Load Soak (2026-12-16, real HTTP, PostgreSQL 16)

- **Tool:** `scripts/soak_test.py` against a single-process uvicorn API (`apps/api`, Python 3.12.13, httpx 0.28.1 client) connected to a local **PostgreSQL 16** database (`trace_drill_soak`, migrated to `0004_rls`), `WORKER_INTERVAL_MINUTES=0`, `TRACE_HOST_PROBE=0`, no LLM/proxy; `RATE_LIMIT_PER_MIN` raised to a very high value for the load window (the script also confirmed the API supports `0` to disable now).
- **Method:** register + seed workspace/investigation/evidence/report, then 8 concurrent worker threads for **180 seconds** mixing health (20%), search (20%), entities (15%), graph (15%), audit (12%), create investigation (9%), create report (6%), upload evidence (3%). Host CPU/RAM specs were not captured in the artifact.
- **Result:** **5,719 requests, 5,719 2xx, 0 4xx, 0 5xx, 0 transport errors (100% success)**, **31.74 req/s**; latency p50 **202.7 ms**, p95 **611.6 ms**, p99 **1,285.7 ms**, max **3,791.0 ms**, mean 251.9 ms.
- **Memory:** API process Working Set 103.4 MB → 107.3 MB (+3.9 MB), Private bytes 85.6 MB → 99.3 MB, peak working set 112.7 MB over the 3-minute window.
- **Post-soak DB counts:** 541 investigations, 198 evidence, 198 entities, 1,830 search terms, 349 reports/versions, 1,090 audit events (concurrent audit appends serialized; 0 errors).
- **Caveat:** single process on the dev host, 3-minute window, synthetic endpoints (no live external collection/LLM calls); not a capacity guarantee. The script is reproducible (`scripts/soak_test.py --base-url ... --duration 180 --concurrency 8`).

## PostgreSQL Backup/Restore Drill Timings (2026-12-16)

- `alembic upgrade head` on fresh PostgreSQL 16: **9.2 s**; backup `pg_dump -Fc` (88,813 bytes): **6.8 s**; `pg_restore --no-owner --no-privileges --exit-on-error`: **2.4 s**; verification + fresh app boot against restored DB (25 tables, 19 RLS policies, audit chains valid, `/health` 200): **12.9 s**; total drill **~101 s** including DB create/drop and seeding. See [`BACKUP_AND_RECOVERY.md`](BACKUP_AND_RECOVERY.md).

## Not Measured (No Data)

| Area | Status |
|---|---|
| Multi-hour soak (memory/leak growth over hours, DB bloat/VACUUM) | **Not run** (only a 3-minute soak was run) |
| Multi-process / production concurrency and PostgreSQL tuning | **Not run** (single uvicorn process, local PG) |
| Large-dataset / large-graph scale (thousands of entities in API and browser rendering) | **Not run** |
| Real HTTP end-to-end latency through reverse proxy (Caddy/nginx TLS) | **Not run** |
| Live collection source latency (external network variance) | **Not systematically benchmarked**; upstream outages/timeouts documented in source notes |
| Frontend bundle/runtime performance beyond build first-load size (172 kB first load, Next 15.5.29) | Only build output recorded |

## Measurement Rules Going Forward

1. Run on a defined host (record CPU/RAM/disk, OS, Python/Node versions, SQLite vs PostgreSQL, dataset size, commit).
2. Report distributions (median, p95, p99, n) with the run date; keep old runs for comparison.
3. Never mix mocked/in-process results with real-network or production results; label them separately.
4. Leave "No data" for anything unmeasured — never estimate a number as if it were observed.
5. Use the recorded 3-minute soak and restore timings as a baseline only; run longer soaks and production-like PostgreSQL tuning before capacity planning.

## How to Re-Run

1. Sign in as owner/admin and open **Control Center → Benchmarks**, click Run.
2. Or call `POST /api/v1/admin/benchmark/run` with an owner/admin session; results persist as `BenchmarkRun` and are visible via `GET /api/v1/admin/benchmark/runs`.
3. For a production-like measurement, run on the target host with a production-like dataset and record the environment with the run.
