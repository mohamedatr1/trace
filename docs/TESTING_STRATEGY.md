# TRACE Testing Strategy & Status

**Last updated:** 2026-12-16
**Evidence rule:** Only checks actually executed and observed are reported as passing. Live GitHub Actions results are linked after first push (see [`../STATUS.md`](../STATUS.md) Evidence Log).

## Test Layers & Ownership

| Layer | Scope | Tooling | Status / evidence |
|---|---|---|---|
| Backend unit/integration | SSRF validation/redirects, target classification, parsers/extractors, robots, TLS SSRF, auth/tenancy/RBAC, enterprise flows (cookie sessions, reset, MFA, OIDC mocked, SCIM, uploads, retention/export, jobs + SSE, async collect), control plane (settings masking/encryption, worker lifecycle, real Tor start/stop, Alembic, persisted reports, evals, benchmarks, preflight/configs), copilot (extractive, citation validation, auto-research, injection), monitoring/audit, BM25 search, universal collectors, engine-upgrade suites | pytest + FastAPI TestClient, throwaway SQLite DB | **168 passed, 0 failed, exit 0** (2026-12-16, Python 3.12) across 12 files: `test_ssrf.py`, `test_auth_and_tenancy.py`, `test_collect_search.py`, `test_copilot_monitoring_audit.py`, `test_control.py`, `test_finishline.py`, `test_universal.py`, `test_enterprise.py`, `test_parsers.py`, `test_engines_upgrade.py`, `test_phasebc.py`, `test_security_fixes.py` |
| Frontend typecheck | TypeScript strict compile | `npm run typecheck` (`tsc --noEmit`) | **exit 0** |
| Frontend production build | Next.js 15 build | `npm run build` | **exit 0** — routes `/`, `/_not-found`, `/icon.svg`; 148 kB first load |
| Frontend E2E / browser QA | Register → collect → graph → geospatial map → pulses; every view; Simple/Expert; Control Center admin pass + analyst denial; MFA/SSO UI; upload/report authoring | Playwright + Brave via `apps/api/scripts/probe_visual.py`, `probe_admin.py` (Playwright is a QA-only install in the backend venv, not an app dependency) | **exit 0** across all views, 0 page errors, 0 horizontal overflow at 1440×900 and 768×1024; Control Center hidden for analyst; only expected 401 session probe in console |
| Frontend unit/component tests | — | none configured | **Not implemented** — no unit test runner; E2E coverage relies on browser probes |
| Security checks | Secret scan, dependency audit | `gitleaks`, `pip-audit -r requirements.txt` | `pip-audit`: **no known vulnerabilities**; gitleaks runs in CI and locally |
| AI evals | Citation precision, insufficiency, fabricated citations, prompt injection containment, live-LLM validity | `POST /api/v1/admin/eval/run` (`evals.py`) | **5/5 pass** in extractive mode (tests) and live-LLM mode (browser QA); persisted `EvalRun` |
| Performance | Latency distributions, concurrent search, report generation | `POST /api/v1/admin/benchmark/run` (`bench.py`) | Measured in browser QA; see [`PERFORMANCE_REPORT.md`](PERFORMANCE_REPORT.md). No sustained-load soak |
| Live verification (manual/QA scripts) | Real network collection, Tor circuit + `.onion`, LLM provider, free-text company research, geo enrichment, concurrent collects | `scripts/smoke_collect.py`, `probe_universal.py`, `probe_tor_circuit.py`, `probe_onion_api.py`, `probe_geo_api.py` | Recorded in [`../STATUS.md`](../STATUS.md) Evidence Log |

## Exact Commands

```powershell
# Backend suite (from apps/api; throwaway SQLite DB)
cd apps/api
.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider
# (the full suite takes ~7 minutes; individual files are fast, e.g. pytest tests/test_control.py -q)

# Dependency audit
.venv\Scripts\python.exe -m pip_audit -r requirements.txt

# Frontend
cd apps/web
npm run typecheck
npm run build
```

CI runs the equivalent steps with clean environments.

## Test Isolation and Honesty Rules

- Tests use a throwaway SQLite database and never call the network for unit/integration paths: collectors are stubbed only where testing dedup/failure-isolation; SSRF/TLS/robots tests inject resolvers or httpx transports; OIDC tests use mocked IdP transport; Tor tests use the bundled sidecar (skipped/marked if unavailable) and live Tor checks are manual scripts.
- No mocked result is presented as a live-network result; live checks are recorded separately in the Evidence Log with date and outcome.
- The backend test suite takes roughly 7 minutes because password hashing uses 260k PBKDF2 iterations across many auth flows.

## CI Workflow (`.github/workflows/ci.yml`)

Native GitHub Actions jobs:

| Job | What it does |
|---|---|
| `changes` | Path filters for backend/frontend/docs changes |
| `backend` | Python **3.12** only (`fastapi==0.168.1` requires ≥ 3.11); installs `requirements.txt`; runs pytest on the backend suite |
| `frontend` | Node 22; `npm ci`/install; `npm run typecheck`; `npm run build` |
| `security` | `gitleaks-action@v2` secret scan + `pip-audit` dependency audit |
| `docs` | PyYAML parse of `.github/workflows/ci.yml` + internal Markdown link check for root docs (`README.md`, `STATUS.md`, `CHANGELOG.md`, `ARCHITECTURE.md`, `SECURITY.md`, `DEPLOYMENT.md`) and `docs/**/*.md` |

## Not Yet Verified

- Sustained-load/soak testing and PostgreSQL performance measurement.
- Clean-host production install drill (service manager + TLS proxy + native PostgreSQL).
- PostgreSQL backup restore drill (SQLite drill passed).
- Frontend unit/component tests (no runner configured).
- SAST/DAST and external penetration testing.

## When Adding Tests

- Backend feature/fix → add a pytest case in the closest `tests/test_*.py` (or a new file) using the TestClient fixture and temp SQLite DB; keep network calls stubbed.
- Frontend behavior → extend `scripts/probe_visual.py` / `probe_admin.py` or add a unit runner proposal; at minimum run typecheck + build.
- New source or endpoint → update [`SOURCE_COLLECTION_POLICY.md`](SOURCE_COLLECTION_POLICY.md), [`API_REFERENCE.md`](API_REFERENCE.md), [`DATA_MODEL.md`](DATA_MODEL.md) if schema changes, and [`../STATUS.md`](../STATUS.md).
