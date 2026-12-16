# TRACE Performance Report

**Last updated:** 2026-12-16
**Status:** First measurements taken via the dashboard benchmark runner (in-process, demo dataset). **Sustained-load/soak testing and PostgreSQL measurements have not been run.** Numbers below are honest observations from a specific host and dataset and should not be generalized.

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

## Not Measured (No Data)

| Area | Status |
|---|---|
| Sustained-load / soak (minutes–hours, memory growth, DB lock contention) | **Not run** |
| PostgreSQL 16 latency vs SQLite | **Not run** |
| Large-dataset / large-graph scale (thousands of entities in API and browser rendering) | **Not run** |
| Real HTTP end-to-end latency through reverse proxy | **Not run** |
| Live collection source latency (external network variance) | **Not systematically benchmarked**; upstream outages/timeouts documented in source notes |
| Frontend bundle/runtime performance beyond build first-load size (148 kB first load, Next 15.5.29) | Only build output recorded |

## Measurement Rules Going Forward

1. Run on a defined host (record CPU/RAM/disk, OS, Python/Node versions, SQLite vs PostgreSQL, dataset size, commit).
2. Report distributions (median, p95, p99, n) with the run date; keep old runs for comparison.
3. Never mix mocked/in-process results with real-network or production results; label them separately.
4. Leave "No data" for anything unmeasured — never estimate a number as if it were observed.
5. Add a sustained-soak procedure and a PostgreSQL run before using this report for capacity planning.

## How to Re-Run

1. Sign in as owner/admin and open **Control Center → Benchmarks**, click Run.
2. Or call `POST /api/v1/admin/benchmark/run` with an owner/admin session; results persist as `BenchmarkRun` and are visible via `GET /api/v1/admin/benchmark/runs`.
3. For a production-like measurement, run on the target host with a production-like dataset and record the environment with the run.
