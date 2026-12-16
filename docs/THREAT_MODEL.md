# TRACE Threat Model

**Last updated:** 2026-12-16
**Method:** Lightweight STRIDE analysis over the TRACE architecture (FastAPI API + Next.js web + relational DB + optional Tor sidecar + outbound collectors), updated after the job-recovery, SSRF, RLS, outbound-policy and CSP hardening changes. This is a working baseline, not a formal audit. Update it when new modules are added.

## Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Workspace investigation data | Confidential OSINT: targets, evidence, entities, relationships, reports, uploaded document extracts | `workspaces`, `investigations`, `evidence`, `entities`, `relationships`, `collection_runs`, `reports`, `report_versions` |
| User credentials & sessions | Account takeover → full workspace or platform access | `users.password_hash`, `users.mfa_secret`, `users.mfa_recovery_hashes`, `sessions.token_hash`, hashed auth tokens |
| Platform secrets | Billing abuse, IdP compromise, source API quota abuse | Env / `.env.local`, encrypted `app_settings` (`enc:v1:`), `TRACE_SECRET_KEY` or `.secret_key` |
| Audit trail | Integrity and accountability evidence | `audit_events` (hash chain) |
| Database & backups | All of the above at rest | PostgreSQL data directory / SQLite file / backup artifacts |
| Host and operator identity | IP address, filesystem, service availability | API host, outbound network, Tor process, operator workstation |

## Actors

- **Unauthenticated internet user** — can reach `/auth/*` (login, register, reset, OIDC), `/scim/v2/Users`, `/health`, and `/docs` unless disabled.
- **Authenticated workspace member** — `viewer`, `analyst`, `admin`, `owner` with scoped workspace access.
- **Platform admin** — user account with platform role `owner`/`admin`, able to use Control Center endpoints (settings, worker, Tor, migrations, backups, exports, evals).
- **Malicious target or third-party site** — controls DNS, HTTP responses, TLS certificates, `.onion` content, uploaded documents, or collected text designed to attack TRACE or the analyst.
- **Local attacker / insider** — read access to host files, env, database backups, or process list.
- **LLM provider / IdP / SMTP provider** — external sub-processors when configured by the operator.

## Trust Boundaries

1. **Browser ↔ Web/API:** internet-facing when deployed; cookie session (`HttpOnly`, `SameSite=lax`, `Secure` on HTTPS) or bearer header for API clients; CORS allowlist; CSP + security headers at Next.js and generated reverse-proxy configs.
2. **API ↔ Database:** application-enforced workspace filtering on every route **plus PostgreSQL RLS** (`0004_rls`, 19 tenant tables, `ENABLE` + `FORCE`, policy keyed on transaction-local `trace.workspace_ids`). Request sessions default to deny-all and auth narrows to the caller's memberships. SQLite has no RLS. Direct `SessionLocal` sessions (worker/scripts) default to system scope `'*'`. Local database credentials remain a hard boundary.
3. **API ↔ Outbound targets:** hostile input; SSRF guard with pinned validated IP + Host/SNI (direct mode), robots.txt + crawl delay, per-host outbound limiter, response size/time limits, Tor isolation for `.onion`, proxy concealment (proxy mode resolves hostnames at the trusted proxy), active sources denied unless `TRACE_ACTIVE_SCOPE` authorizes the target.
4. **API ↔ LLM provider:** the analyst's question and selected evidence excerpts leave the host when an external provider is configured; output is untrusted and citation-validated. Collection sends target identifiers to public data-source providers.
5. **Collected content ↔ Analyst browser:** untrusted text rendered through React escaping; HTML exports escape values; CSV formula prefixes neutralized; CSP at app/proxy layer.
6. **Platform admin ↔ Tenant data:** admin endpoints are powerful (workspace export, retention deletion, backup, settings); protect admin accounts with MFA and strong credentials.
7. **Reverse proxy ↔ API/Web:** generated nginx/Caddy templates preserve client IP/scheme via `X-Forwarded-*`; uvicorn must run with `--proxy-headers --forwarded-allow-ips=127.0.0.1` (generated service configs include this). Custom proxies must preserve these headers or rate limiting sees one IP and cookie `Secure` may be wrong.

## STRIDE Analysis

| Threat | Scenario | Mitigation | Residual risk |
|---|---|---|---|
| **Spoofing** | Credential stuffing or brute force against login | PBKDF2 hashes, login throttle (429 after `LOGIN_MAX_FAILED` per window), min-10-char policy, optional TOTP MFA, per-IP API rate limit | No CAPTCHA or breached-password check; distributed brute force possible; MFA recovery codes are low-entropy (8 hex chars) |
| **Spoofing** | Forged OIDC callback or stolen IdP code | State value stored server-side with 600 s expiry; code exchanged directly with the configured issuer | OIDC state is a single server-side row not bound to a browser cookie; misconfigured issuer/client; JIT provisioning trusts IdP email |
| **Spoofing** | Attacker registers the first account on a fresh DB during a race and becomes platform owner | First-user owner decision serialized by a process lock + PostgreSQL advisory xact lock; email uniqueness | Operators must control initial bootstrap / registration; multi-process race on SQLite not relevant to single-process dev, PostgreSQL locked |
| **Tampering** | Member of workspace A accesses or mutates workspace B by changing `workspace_id` or object id | `require_member` on every workspace route (404 non-member, 403 role); list endpoints filter to caller's memberships; cross-tenant tests; cross-workspace `investigation_id` writes rejected; read paths filtered by workspace; PostgreSQL RLS defense-in-depth | SQLite has no RLS; direct system-scope sessions bypass RLS by design; a missed filter in a future route on SQLite is an escape |
| **Tampering** | Analyst with `viewer` role performs writes | Role hierarchy checks on collect, investigations, watches, reports, uploads, merge, jobs, deletes | Platform admin check uses global `user.role`, not workspace role — verify before granting admin to multi-tenant users |
| **Tampering** | Audit log altered or deleted | Per-workspace SHA-256 hash chain with `prev_hash`; verification endpoint; appends serialized (process lock + PG advisory transaction lock per scope / SQLite write lock before tail read; monotonic timestamps) | DB owner can rewrite chain if hashes recomputed; chain is tamper-evident, not tamper-proof; workspace deletion erases workspace audit rows after writing a global accountability event |
| **Tampering** | Malicious document upload | 10 MB cap, extension allowlist, signature sniffing, PDF parsed in timeout-bounded subprocess with pypdf, MZ/ELF rejected | Parser vulnerabilities in pypdf/Pillow/ExifTool remain a supply-chain risk; keep dependencies updated |
| **Repudiation** | User denies collection or deletion | Audit events with `user_id`, action, detail, hash chain | Shared accounts or stolen sessions obscure attribution |
| **Information Disclosure** | SSRF to cloud metadata or internal network via `web_fetch`, TLS, crawler, domain discovery | SSRF guard: http(s) only, no userinfo, invalid port rejected, every A/AAAA must be public, blocked private/loopback/link-local/metadata, per-hop redirect validation; direct connections pinned to validated IP with original Host + TLS SNI/cert verification, fresh client per hop; TLS collector pins validated IP with SNI/verification; robots fetch SSRF-validated | With `TRACE_PROXY_URL` the trusted proxy resolves hostnames remotely (no local IP pinning); hostile DNS behind a compromised proxy remains |
| **Information Disclosure** | Password-reset/verification token leak via reverse proxy | Raw dev links only for in-process `testclient`, or loopback with explicit `TRACE_DEV_AUTH_LINKS=1`; SMTP for real deployments | Operators must not enable `TRACE_DEV_AUTH_LINKS=1` behind a proxy or on shared hosts |
| **Information Disclosure** | Operator IP leaked to targets or via DNS | Optional `TRACE_PROXY_URL` for HTTP collectors; `TRACE_USE_DOH` for DNS; `/egress` reports direct/proxy/Tor exit IPs honestly; Tor-only `.onion`; `host_probe` tunnels through proxy and fails closed | Clearnet is DIRECT unless a proxy is configured; TLS collector connects directly to validated IP (not proxied); DoH must be enabled explicitly |
| **Information Disclosure** | Secrets leaked via API response, logs, backups, or dashboard | Secrets server-side only; settings API masks secrets with `*_CONFIGURED`; Fernet encryption `enc:v1:` at rest; MFA secret not returned after enrollment; never put secrets in `NEXT_PUBLIC_*` | Process env visible to local host users; backups contain encrypted secrets + session hashes; logs may include exception text; `TRACE_PROXY_URL` (may contain credentials) is stored as a normal setting visible to platform admin; `/api/v1/egress` reveals operator egress state to any authenticated user |
| **Information Disclosure** | Session theft via XSS | HttpOnly cookie prevents JS access; bearer fallback still exists for API clients; React escaping; HTML exports escape values; CSV formula neutralization; CSP + security headers at Next.js and proxy templates | CSP uses `script-src 'unsafe-inline'` for Next.js inline bootstrap; a future XSS could act with the session cookie |
| **Information Disclosure** | Cross-tenant data in exports/graph/entity lookups via rogue `investigation_id` | Workspace validation on report/upload/job writes; workspace filters added to graph/entity/export read paths; workspace export includes only workspace-scoped rows | SQLite relies on application filters (RLS only on PostgreSQL) |
| **Information Disclosure** | Unauthenticated access to `/docs` or SCIM | `TRACE_DISABLE_DOCS=1` hides docs; SCIM requires `SCIM_TOKEN` and returns 503 when unset | Operators must set both; defaults are permissive for local development |
| **Denial of Service** | Expensive collections, uploads, or graph queries exhaust CPU/DB | Per-IP API rate limit, bounded graph limit (max 1000), upload cap 10 MB, 10 s/2 MB fetch caps, source timeouts, bounded `host_probe` 16 ports, per-host HTTP outbound token bucket + robots crawl delay, active scope allowlist | Outbound limiter is in-process and HTTP-only (not TLS/DNS/third-party APIs); no global concurrency cap; LLM calls can be costly if key is abused; no sustained-load guarantee beyond recorded soak results |
| **Denial of Service** | Concurrent writes lock SQLite | SQLite WAL + 30 s busy timeout; per-source commits in collection; atomic job claims; audit append serialization | Heavy concurrent load should use PostgreSQL |
| **Denial of Service / Integrity** | Process crashes after a job is set `running` | Job leases with unique worker_id + heartbeat thread; stale lease reclamation requeues up to `max_attempts` then fails; lease re-checked inside conditional UPDATE prevents reclaiming a live renewed lease; retries clean prior partial local evidence/search terms/runs by `job_id` | Remote network sources are re-fetched on retry; monitor retries rely on alert dedupe; a worker that hangs without dying keeps its lease alive |
| **Elevation of Privilege** | Prompt injection via collected page tells copilot to leak secrets or call tools | Copilot only uses bounded workspace evidence; external content delimited as untrusted; no tool execution / no autonomous actions; citation validation; injection eval case | Model may still follow injected instructions within the answer (treated as untrusted content); LLM provider sees selected evidence excerpts |
| **Elevation of Privilege** | Workspace member escalates to platform admin via settings endpoint | Admin endpoints check `user.role` in (`owner`, `admin`) | First registered user becomes owner (bootstrap serialized); operators must control registration afterwards |
| **Elevation of Privilege** | Host compromise via Tor sidecar control | Tor start/stop only runs bundled `tools/tor/tor.exe`; admin-only; path fixed by code | Local host users could replace the binary if file permissions are weak |

## Security-Relevant Configuration

- `TRACE_DISABLE_DOCS=1` in production.
- `TRACE_SECRET_KEY` set (or `.secret_key` protected) and backed up separately.
- Run PostgreSQL for RLS (`0004_rls`); confirm Alembic head is `0004_rls`.
- SMTP configured so reset/verification links are not returned as dev URLs; never set `TRACE_DEV_AUTH_LINKS=1` in production.
- `CORS_ORIGINS` and `FRONTEND_ORIGIN` set to the real UI origin only.
- Reverse proxy preserves CSP/security headers and `X-Forwarded-*`; uvicorn `--proxy-headers --forwarded-allow-ips=127.0.0.1`.
- Egress: `TRACE_PROXY_URL` + `TRACE_USE_DOH=1` when concealment is required; `TRACE_HOST_PROBE=0` if active probing is out of scope.
- Active probing: `TRACE_ACTIVE_SCOPE` empty (default deny) or limited to authorized targets (`example.com`, `*.example.com`, CIDR, IP, or `*` explicit opt-in).
- Outbound politeness: `OUTBOUND_PER_HOST_PER_MIN` / `OUTBOUND_BURST`; robots `Crawl-delay` honored (in-process, HTTP fetches).
- Job recovery: `JOB_LEASE_SECONDS`, `JOB_HEARTBEAT_SECONDS`, `JOB_MAX_ATTEMPTS`.
- Backup encryption and access controls; PostgreSQL restore drill executed and recorded in `STATUS.md`.

## Open Questions / Future Work

1. Nonce/hash-based CSP to remove `'unsafe-inline'` from `script-src`.
2. Evaluate removing the bearer fallback from browser flows.
3. Bind OIDC state to a browser cookie; increase MFA recovery-code entropy / salted hashing.
4. Distributed (multi-process) outbound rate limiting and optional scope gating for the crawler.
5. Independent external penetration test / bug bounty; keep Bandit SAST, DAST smoke, pip-audit and gitleaks green.
6. Revisit this model whenever new sources, upload parsers, integrations, or autonomous agents are added.
