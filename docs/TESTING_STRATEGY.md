# TRACE Testing Strategy & Status

**Last updated:** 2026-12-16
**Evidence rule:** Only checks actually executed and observed are reported as passing. Live GitHub Actions results are linked after push (see [`../STATUS.md`](../STATUS.md) Evidence Log).

## Test Layers & Ownership

| Layer | Scope | Tooling | Status / evidence |
|---|---|---|---|
| Backend unit/integration | SSRF validation/redirects/pinned-IP rebinding/outbound limiter, active-scope matching, target classification, parsers/extractors, robots, TLS SSRF, auth/tenancy/RBAC, enterprise flows (cookie sessions, reset, MFA, OIDC mocked, SCIM, uploads, retention/export completeness, job recovery/leases + SSE, async collect), audit chain concurrency, RLS/export/CSV/CSP checks, control plane (settings masking/encryption, worker lifecycle, real Tor start/stop, Alembic, persisted reports, evals, benchmarks, preflight/configs), copilot (extractive, citation validation, auto-research, injection), monitoring/audit, BM25 search, universal collectors, engine-upgrade suites | pytest + FastAPI TestClient, throwaway SQLite DB (+ optional PostgreSQL RLS test when a PG test DB is provided) | **226 passed, 1 skipped** (Python 3.12, 2026-12-16 after hardening changes; 16 test files incl. `test_job_recovery.py`, `test_audit_concurrency.py`, `test_outbound_policy.py`, `test_rls_export_csp.py`); PostgreSQL RLS verified separately on PG 16 with a non-superuser `NOBYPASSRLS` role (`pg_rls_verify.py`, exit 0) |
| Frontend unit/component tests | `lib/utils.ts` (24 tests), `lib/api.ts` (35 tests), `components/ui.tsx` (18 tests) | Vitest 5 + jsdom + React Testing Library | **77 passed** in 3 files (`npm test`, exit 0); config `apps/web/vitest.config.mts` |
| Frontend typecheck | TypeScript strict compile | `npm run typecheck` (`tsc --noEmit`) | **exit 0** |
| Frontend production build | Next.js 15 build | `npm run build` | **exit 0** — routes `/`, `/_not-found`, `/icon.svg`; 172 kB first load |
| Frontend E2E / browser QA | Register → collect → graph → geospatial map → pulses; every view; Simple/Expert; Control Center admin pass + analyst denial; MFA/SSO UI; upload/report authoring | Playwright + Brave via `apps/api/scripts/probe_visual.py`, `probe_admin.py` (QA-only install in backend venv, not app dependency) | **exit 0** across all views, 0 page errors, 0 horizontal overflow at 1440×900 and 768×1024; Control Center hidden for analyst; only expected 401 session probe |
| Security checks — SAST | Bandit static analysis over `apps/api/app` | `bandit==1.9.4` (`requirements-dev.txt`), `python -m bandit -q -r app -x __pycache__ -ll` | **exit 0**, 0 Medium/High findings (59 Low-informational findings remain, triaged; B501/B608 annotated `# nosec` with rationale; MD5 favicon hash uses `usedforsecurity=False`) |
| Security checks — secrets / dependencies | `gitleaks`; `pip-audit -r apps/api/requirements.txt` | gitleaks-action@v2 in CI; pip-audit | `pip-audit`: **no known vulnerabilities** (incl. `psycopg2-binary==2.9.13`); gitleaks local/CI clean |
| Security checks — DAST smoke | HTTP-level smoke against a running API + web build: headers, 401s, cross-tenant 404/403, upload rejection, audit chain, web CSP/security headers, 429 rate limit | `scripts/dast_smoke.py` (httpx; refuses non-localhost) | **43/43 passed, exit 0** against local API + Next production server on 2026-12-16 (API-only run 34/34 exit 0); CI runs API-only `dast` job |
| Internal adversarial review | Manual code review + temp exploit checks for reset-link leak, cross-workspace IDOR/rogue rows, lease-reclaim race, workspace erase cascade, RLS/export/audit/SSRF scope | temp scripts + targeted tests | Findings fixed: C1 reset-link leak via loopback proxy (`TRACE_DEV_AUTH_LINKS=1` opt-in), H1 lease-reclaim TOCTOU, H2 cross-workspace `investigation_id` IDOR/read leaks, M1 collection_runs/model_usage erase cascade, M3 first-user bootstrap race; M2 reverse-proxy headers added to generated templates; residual risks documented in [`SECURITY.md`](SECURITY.md). **No independent external penetration test.** |
| Operations drills | PostgreSQL backup/restore, sustained-load soak, clean-host-style production install | `apps/api/scripts/pg_restore_drill.py`, `scripts/soak_test.py`, fresh-directory install drill | PostgreSQL restore drill **exit 0** (row counts/RLS/audit chains/app boot verified, ~101 s); soak (3 min, concurrency 8, PostgreSQL 16, single uvicorn) **exit 0** — 5,719/5,719 2xx, 0 errors, 31.74 rps, p95 611.6 ms, p99 1,285.7 ms, working set +3.9 MB; clean-host-style drill results recorded in [`../STATUS.md`](../STATUS.md) Evidence Log |
| AI evals | Citation precision, insufficiency, fabricated citations, prompt injection containment, live-LLM validity | `POST /api/v1/admin/eval/run` (`evals.py`) | **5/5 pass** in extractive mode (tests) and live-LLM mode (browser QA); persisted `EvalRun` |
| Performance | Latency distributions, concurrent search, report generation, sustained HTTP soak | `POST /api/v1/admin/benchmark/run` (`bench.py`), `scripts/soak_test.py` | Short benchmark numbers + 3-minute PostgreSQL soak recorded in [`PERFORMANCE_REPORT.md`](PERFORMANCE_REPORT.md) |
| Live verification (manual/QA scripts) | Real network collection, Tor circuit + `.onion`, LLM provider, free-text company research, geo enrichment, concurrent collects | `scripts/smoke_collect.py`, `probe_universal.py`, `probe_tor_circuit.py`, `probe_onion_api.py`, `probe_geo_api.py` | Recorded in [`../STATUS.md`](../STATUS.md) Evidence Log |

## Exact Commands

```powershell
# Backend suite (from apps/api; throwaway SQLite DB)
cd apps/api
.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider
# (full suite ~10 minutes; individual files are fast, e.g. pytest tests/test_ssrf.py -q)

# Bandit SAST
.venv\Scripts\python.exe -m bandit -q -r app -x __pycache__ -ll

# Dependency audit
.venv\Scripts\python.exe -m pip_audit -r requirements.txt

# PostgreSQL RLS verification + PG backup/restore drill (needs local PostgreSQL)
.venv\Scripts\python.exe scripts\pg_rls_verify.py
.venv\Scripts\python.exe scripts\pg_restore_drill.py

# DAST smoke against a disposable local API (add --web-url for CSP/header checks)
.venv\Scripts\python.exe scripts\dast_smoke.py --api-url http://127.0.0.1:8788

# Soak test against a running API
.venv\Scripts\python.exe scripts\soak_test.py --base-url http://127.0.0.1:8899 --duration 180 --concurrency 8

# Frontend
cd apps/web
npm test
npm run typecheck
npm run build
```

CI runs the equivalent steps with clean environments.

## Test Isolation and Honesty Rules

- Tests use a throwaway SQLite database and never call the network for unit/integration paths: collectors are stubbed only where testing dedup/failure-isolation; SSRF/TLS/robots tests inject resolvers or httpx transports; OIDC tests use mocked IdP transport; Tor tests skip when the bundled sidecar is unavailable; PostgreSQL RLS/restore drills require a local PG server and are skipped/failed explicitly when unavailable.
- No mocked result is presented as a live-network result; live checks are recorded separately in the Evidence Log with date and outcome.
- The backend test suite takes roughly 10 minutes because password hashing uses 260k PBKDF2 iterations across many auth flows.

## CI Workflow (`.github/workflows/ci.yml`)

Native GitHub Actions jobs:

| Job | What it does |
|---|---|
| `changes` | Path filters for backend/frontend changes |
| `backend` | Python **3.12** only (`fastapi==0.168.1` requires ≥ 3.11); installs `requirements.txt` + `requirements-dev.txt`; runs Bandit SAST (`-ll`); runs pytest on the backend suite |
| `frontend` | Node 22; `npm ci`; `npm run typecheck`; `npm test` (Vitest); `npm run build` |
| `dast` | Python 3.12; installs backend requirements; starts a disposable uvicorn API; runs `scripts/dast_smoke.py --api-url ...` |
| `security` | `gitleaks-action@v2` secret scan + `pip-audit` dependency audit |
| `docs` | PyYAML parse of `.github/workflows/ci.yml` + internal Markdown link check for root docs (`README.md`, `STATUS.md`, `CHANGELOG.md`, `ARCHITECTURE.md`, `SECURITY.md`, `DEPLOYMENT.md`) and `docs/**/*.md` |

## Not Yet Verified

- Independent external penetration test / bug bounty (internal review + SAST/DAST baseline only).
- Service-manager/TLS reverse-proxy execution on a separate clean machine (fresh-directory production install drill executed on this host; see STATUS for scope).
- Multi-process distributed outbound rate limiting and long-duration (hours) soak.

## When Adding Tests

- Backend feature/fix → add a pytest case in the closest `tests/test_*.py` (or a new file) using the TestClient fixture and temp SQLite DB; keep network calls stubbed.
- Frontend behavior → add a Vitest test under `apps/web` (and keep browser probes for full E2E flows); run `npm test`, `npm run typecheck` and `npm run build`.
- New source or endpoint → update [`SOURCE_COLLECTION_POLICY.md`](SOURCE_COLLECTION_POLICY.md), [`API_REFERENCE.md`](API_REFERENCE.md), [`DATA_MODEL.md`](DATA_MODEL.md) if schema changes, and [`../STATUS.md`](../STATUS.md).
