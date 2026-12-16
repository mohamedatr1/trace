# TRACE Security Baseline

**Last updated:** 2026-12-16
**Scope:** Application and deployment baseline for TRACE, reconciled with the final code in `apps/api` and `apps/web`. An **internal** adversarial review plus automated SAST (`bandit`) and a DAST smoke script were run on 2026-12-16; **no independent external penetration test or security certification has been performed.** This is a working baseline, not a certification.

For threat analysis see [`THREAT_MODEL.md`](THREAT_MODEL.md). For data handling see [`PRIVACY_AND_DATA_GOVERNANCE.md`](PRIVACY_AND_DATA_GOVERNANCE.md). For deployment steps see [`DEPLOYMENT.md`](DEPLOYMENT.md).

## Reporting a Vulnerability

There is no dedicated security email or bug bounty configured. Report suspected vulnerabilities privately to the project maintainer (do not open a public issue with exploit details). Include affected endpoint/file, reproduction steps, and impact. Do not test against systems or data you do not own or have permission to assess.

## Implemented Controls

| Area | Control | Where |
|---|---|---|
| Password storage | PBKDF2-HMAC-SHA256, 260,000 iterations, 16-byte random salt, constant-time compare; min 10-char password on register/reset | `apps/api/app/security.py`, `routes.py`, `control.py` |
| Sessions | Opaque 256-bit `secrets.token_urlsafe(32)` tokens stored only as SHA-256 hashes; expiry after `SESSION_TTL_HOURS` (default 168), expired rows deleted; session list + revoke; password reset invalidates sessions | `security.py`, `control.py` |
| Cookie handling | HttpOnly `trace_token` cookie, `SameSite=lax`, `Secure` when request is HTTPS, `max_age` = session TTL; bearer header accepted for API clients; frontend never persists bearer tokens in `localStorage` | `routes.py`, `control.py`, `apps/web/lib/api.ts` |
| Login & API throttling | Login throttle: `LOGIN_MAX_FAILED` (10) failures in `LOGIN_WINDOW_MINUTES` (15) → 429; per-IP fixed-window API rate limit on `/api/v1/*` (`RATE_LIMIT_PER_MIN`, default 600, dashboard-configurable, bounded bucket map, 429 responses include security headers) | `routes.py`, `main.py` |
| MFA | TOTP (pyotp) enroll with QR (segno), verify, password-confirmed disable, login step-up via HMAC-signed short-lived MFA token, 8 single-use SHA-256-hashed recovery codes (regenerable) | `control.py` |
| SSO / provisioning | Generic OIDC Authorization Code flow (discovery, state with 600 s expiry, code exchange, userinfo, JIT user + Default Workspace); SCIM-lite `/scim/v2/Users` protected by static `SCIM_TOKEN` (503 if unset) | `control.py` |
| Password reset / email verification | Single-use hashed tokens (1 h reset, 24 h verify); SMTP delivery when configured. Without SMTP, raw links are returned **only** to the in-process `testclient`, or to a loopback peer when `TRACE_DEV_AUTH_LINKS=1` is explicitly set — never by default (prevents account takeover via a local reverse proxy). | `control.py` |
| Authorization | Workspace RBAC `viewer < analyst < admin < owner`; non-member 404, insufficient role 403; platform admin = user role `owner`/`admin`; workspace deletion owner-only; cross-workspace `investigation_id` writes rejected; first-user owner bootstrap serialized (process lock + PostgreSQL advisory lock) | `security.py`, `routes.py`, `control.py`, `adminops.py` |
| Tenant isolation | Application filters on every route **plus PostgreSQL Row-Level Security** (`0004_rls`): 19 tenant tables `ENABLE` + `FORCE ROW LEVEL SECURITY` with policy `trace_workspace_isolation` keyed on transaction-local `trace.workspace_ids` (`'*'` system, comma list = authenticated user's memberships, empty = deny). Request sessions start deny-all; auth narrows to memberships. Verified on PostgreSQL 16 with a non-superuser `NOBYPASSRLS` role (cross-tenant SELECT/INSERT blocked). SQLite has no RLS and relies on application filters + tests. | `rls.py`, `db.py`, `security.py`, `alembic/versions/0004_rls.py` |
| Secret storage | Server-side only; dashboard-managed secrets (`LLM_API_KEY`, `OIDC_CLIENT_SECRET`, `NVD_API_KEY`, `SMTP_PASSWORD`, `SCIM_TOKEN`, `HIBP_API_KEY`, `VT_API_KEY`, MFA signing key) encrypted at rest with Fernet (`enc:v1:`), key from `TRACE_SECRET_KEY` or gitignored `apps/api/.secret_key`; settings API masks secrets (`*_CONFIGURED`) | `adminops.py` |
| API hardening | Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`); CORS credentials allowlist; structured errors `{detail, code}`; `/docs`, `/redoc`, `/openapi.json` disabled when `TRACE_DISABLE_DOCS=1` | `main.py` |
| CSP | Next.js sets CSP + `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy` for all routes (`apps/web/next.config.mjs`); generated Caddy/nginx templates add the same headers and nginx forwarding headers; dev-only CSP relaxations (`unsafe-eval`, `ws:`) are gated on `NODE_ENV=development` | `apps/web/next.config.mjs`, `adminops.py` |
| SSRF protection | `http`/`https` only; no userinfo; invalid ports rejected; every resolved A/AAAA must be public (private/loopback/link-local/reserved/multicast/unspecified, `0.0.0.0`, cloud metadata `169.254.169.254`, `metadata.google.internal`, `*.localhost` blocked); manual redirects (max 3) revalidated per hop; 10 s timeout; 2 MB body cap. **DNS-rebinding fix:** direct connections are pinned to the validated IP literal while preserving the original `Host` header and TLS SNI/certificate hostname verification via `sni_hostname`; fresh client per hop. Proxy mode validates locally each hop but the operator-trusted proxy resolves the hostname remotely. | `apps/api/app/ssrf.py`, `tests/test_ssrf.py` |
| TLS collector | Validates host with `ssrf.resolve_public_ips` before connecting, connects to validated IP with SNI = hostname, full certificate + hostname verification, no unverified retry; regression tests refuse private/metadata targets | `collectors.py`, `tests/test_ssrf.py` |
| robots.txt & outbound politeness | robots.txt fetched (SSRF-validated) and enforced before page fetch; 2xx rules incl. `Disallow: /`, named groups, `*`/`$`; 4xx allowed; 5xx/network error/blocked robots fetch → conservative block; refusal returns `blocked` with no body fetched and no evidence stored. Per-host token bucket (`OUTBOUND_PER_HOST_PER_MIN` default 30, `OUTBOUND_BURST` default 5, `0` disables) + robots `Crawl-delay` (capped 60 s) applied in `ssrf.fetch_validated` (in-process; HTTP fetches only) | `collectors.py`, `outbound.py`, `ssrf.py` |
| Active-scan authorization | Active sources (`host_probe`, `subdomain_enum`) are **denied by default**; `TRACE_ACTIVE_SCOPE` (comma-separated domains, `*.example.com`, CIDRs, single IPs, or `*`) must authorize the target. `host_probe` also has `TRACE_HOST_PROBE=0` kill switch and tunnels via proxy fail-closed when configured. TRACE is **not** a comprehensive penetration-testing tool. | `config.py`, `collectors.py` |
| Outbound concealment | Clearnet HTTP via `TRACE_PROXY_URL` when set (optional DoH); `.onion` only via Tor SOCKS (`darkweb_tor`, no direct fallback, text-only, 1 MB cap, `.onion`→`.onion` redirects); `host_probe` tunnels through proxy (fail-closed); `/egress` reports exit IPs honestly | `collectors.py`, `routes.py` |
| Prompt-injection defenses | Workspace evidence only; external content delimited as untrusted; citation validation against supplied evidence ids; unsupported citations stripped or downgraded to extractive; adversarial eval case | `llm.py`, `evals.py` |
| Upload handling | 10 MB cap; extension allowlist; signature sniffing (PDF text parsed with pypdf in a timeout-bounded subprocess, PNG/JPEG magic, MZ/ELF rejected, UTF-8 text check); content stored as hashed evidence, not executed; cross-workspace `investigation_id` rejected | `control.py` |
| Audit integrity | Per-workspace SHA-256 hash chain (`prev_hash`/`hash`); `GET /api/v1/audit` recomputes `chain_valid`; appends serialized by process lock + PostgreSQL transaction advisory lock per chain scope + SQLite write-lock acquisition before reading the tail, with monotonic timestamps; concurrent-writer tests pass; deletions, merges, settings, logins and admin actions audited | `models.py`, `routes.py`, `control.py`, `tests/test_audit_concurrency.py` |
| CSV exports | All CSV cells starting with `=`, `+`, `-`, `@`, tab or CR (including after leading ASCII whitespace) are prefixed with `'` to neutralize spreadsheet formula injection; HTML exports escape values | `routes.py`, `tests/test_rls_export_csp.py` |
| Background jobs | Atomic claim with worker ownership + renewable lease (`JOB_LEASE_SECONDS`, heartbeat thread); stale leases from crashed/killed workers reclaimed (requeue up to `max_attempts`, then fail) with lease-recheck inside the conditional UPDATE to prevent double execution; collect retries clean prior partial local evidence/search terms/runs by `job_id` | `worker.py`, `models.py`, `alembic/versions/0003_job_leases.py` |
| Workspace export / erasure | Workspace export covers all workspace-scoped data types (entities, evidence, relationships, investigations, collection runs, watches/observations/alerts, reports + versions, jobs, agent/eval/benchmark runs, model usage, audit events, search terms, workspace metadata/members). Owner-only deletion cascades every workspace-scoped table (including collection runs, model usage and workspace audit rows) and records a global `workspace.delete` accountability event. | `control.py` |
| Supply chain / CI | `gitleaks` secret scan, `pip-audit` dependency audit, `bandit` SAST (`-ll`, 0 Medium/High), backend pytest, frontend Vitest + typecheck + build, and a DAST smoke script (`scripts/dast_smoke.py`) in `.github/workflows/ci.yml`; pinned `requirements.txt` / `requirements-dev.txt` | `.github/workflows/ci.yml`, `apps/api/requirements-dev.txt` |

## Known Gaps and Residual Risks

- **SQLite has no row-level security:** tenant isolation relies on application filters + cross-tenant tests. PostgreSQL RLS (`0004_rls`) is the defense-in-depth layer there; run production on PostgreSQL for that layer.
- **RLS system scope:** direct `SessionLocal` usage (worker, scripts, trusted internal code) defaults to scope `'*'`; any future request handler that bypasses `get_db`/auth scoping would bypass RLS. Request sessions (`get_db`) default to deny-all and are narrowed by auth.
- **SSRF proxy residual:** with `TRACE_PROXY_URL` configured, the proxy resolves the target hostname remotely and cannot be pinned to the locally validated IP; DNS validation still happens locally before each hop, and the proxy must be operator-trusted. Direct mode is pinned.
- **Per-host limiter scope:** the token bucket/crawl delay applies to `ssrf.fetch_validated` HTTP fetches in-process only (not across multiple API processes; not applied to the TLS collector, DNS, or third-party API calls; active probing is scope-gated separately).
- **Active scanning:** `host_probe`/`subdomain_enum` are denied unless `TRACE_ACTIVE_SCOPE` authorizes the target; the scope allowlist is a technical guardrail, not legal authorization, and the crawler is governed by robots/limiter rather than the scope allowlist. TRACE is not a comprehensive penetration-testing or exploitation tool.
- **CSP uses `'unsafe-inline'`** for Next.js inline bootstrap/styles; this weakens XSS defense compared with a nonce/hash CSP. `connect-src` includes the configured API origin. A stricter nonce-based CSP is future work.
- **Reverse-proxy configuration:** generated nginx/Caddy templates add CSP/security headers and forwarding headers; generated systemd/NSSM commands pass `--proxy-headers --forwarded-allow-ips=127.0.0.1`. If you write your own proxy config, preserve `X-Forwarded-For`/`X-Forwarded-Proto` and Uvicorn proxy-header trust, otherwise rate limiting sees one proxy IP and `Secure` cookies depend on the forwarded scheme.
- **Audit chain:** concurrent appends are serialized, but a database owner can still rewrite the chain if they recompute hashes; the chain is tamper-evident, not tamper-proof.
- **Public API docs unless disabled:** `/docs`, `/redoc`, `/openapi.json` are on by default for local development; set `TRACE_DISABLE_DOCS=1` in production.
- **Dev auth links:** `TRACE_DEV_AUTH_LINKS=1` exposes reset/verification links on loopback without SMTP; never enable it behind a reverse proxy or on a shared host.
- **OIDC / MFA hardening:** OIDC state is stored server-side as a single row not bound to a browser cookie; MFA recovery codes are 8 hex chars (32 bits) stored as unsalted SHA-256. Low-priority hardening items; use strong IdP configuration.
- **Operator information exposure:** `/api/v1/egress` returns the operator's direct/proxy/Tor egress state to any authenticated user; `TRACE_PROXY_URL` (which may contain credentials) is stored as a normal runtime setting (admin-only endpoint, not masked). Treat platform-admin and workspace membership accordingly.
- **Email tokens:** without SMTP and without `TRACE_DEV_AUTH_LINKS=1`, reset/verification links are not returned by the API; configure SMTP for real deployments.
- **No independent external penetration test or bug bounty.** An internal adversarial review, Bandit SAST, pip-audit/gitleaks and a DAST smoke script are baseline checks, not a substitute for independent testing.
- **Backups and secret key:** database backups contain session hashes, MFA secrets (encrypted), and encrypted settings. Back up the Fernet key (`TRACE_SECRET_KEY` or `.secret_key`) separately; losing it makes encrypted settings unrecoverable. PostgreSQL restore drill results are recorded in [`STATUS.md`](../STATUS.md).
- **Environment visibility:** `.env.local` and environment variables are visible to local process owners; use OS-level file permissions and a service-manager secret store.

## OWASP API Security Top 10 (2023) Snapshot

| Risk | Status / notes |
|---|---|
| API1 Broken Object Level Authorization | Workspace membership checks on every route, cross-tenant tests, PostgreSQL RLS defense-in-depth (19 tables); SQLite relies on application filters; cross-workspace `investigation_id` writes rejected |
| API2 Broken Authentication | PBKDF2, hashed opaque sessions, expiry, throttling, MFA, optional SSO, serialized first-user bootstrap; CSP present (`unsafe-inline` caveat) |
| API3 Broken Object Property Level Authorization | Response models/field mapping; secrets masked; no mass-assignment of admin fields |
| API4 Unrestricted Resource Consumption | Per-IP API rate limit, 10 MB uploads, 2 MB fetch caps, bounded graph limit (1000), bounded source timeouts, per-host HTTP outbound limiter + crawl delay, active scope allowlist, job lease recovery |
| API5 Broken Function Level Authorization | RBAC hierarchy + platform-admin check; tested analyst/admin denial paths |
| API6 Unrestricted Access to Sensitive Business Flows | Collect/monitor/upload require analyst; admin operations require platform admin; active probing requires scope authorization |
| API7 Server-Side Request Forgery | SSRF guard + redirect validation + pinned validated IP with Host/SNI in direct mode; proxy-mode residual documented |
| API8 Security Misconfiguration | Security headers, optional docs disable, CORS allowlist, errors don't leak stack traces; CSP + headers in Next config and generated proxy templates |
| API9 Improper Inventory Management | OpenAPI disabled optionally; no versioned API deprecation policy yet |
| API10 Unsafe Consumption of APIs | Outbound responses size/time bounded and parsed defensively; LLM output citation-validated and delimited; CSV formula neutralization |

## Deployment Hardening Checklist

- [ ] Run production on **PostgreSQL** so RLS (`0004_rls`) is active; verify `alembic upgrade head` reaches `0004_rls`.
- [ ] Terminate TLS at a reverse proxy (Caddy/nginx configs generated in Control Center include CSP/security headers and forwarding headers) and keep API/web ports on loopback.
- [ ] Set `TRACE_DISABLE_DOCS=1`, exact `CORS_ORIGINS`, and `FRONTEND_ORIGIN`.
- [ ] If using your own proxy, preserve the generated CSP/security headers and `X-Forwarded-*` headers, and run uvicorn with `--proxy-headers --forwarded-allow-ips=127.0.0.1` (or your proxy IP).
- [ ] Set `TRACE_SECRET_KEY` (or protect `apps/api/.secret_key`), restrict permissions on `.env.local`, DB files and backups; store the key separately from backups.
- [ ] Configure SMTP so reset/verification links are not returned in API responses; never enable `TRACE_DEV_AUTH_LINKS=1` in production.
- [ ] Set `TRACE_PROXY_URL` and `TRACE_USE_DOH=1` if operator-IP concealment is required; verify `GET /api/v1/egress`; remember proxy mode resolves hostnames at the trusted proxy.
- [ ] Set `TRACE_ACTIVE_SCOPE` only to targets you are authorized to probe, or leave it empty to keep active sources denied; set `TRACE_HOST_PROBE=0` if active probing is out of scope.
- [ ] Enable backups (`BACKUP_ENABLED=true`) and rehearse restore (see [`BACKUP_AND_RECOVERY.md`](BACKUP_AND_RECOVERY.md)); keep the Fernet key separate.
- [ ] Review generated service configs (systemd/NSSM) and run the Control Center preflight + install drill.
- [ ] Require strong passwords; enroll MFA for admin accounts; keep `pip-audit`, `gitleaks`, Bandit and DAST CI jobs green.
- [ ] Confirm legal basis and scope before collecting against any target; see [`SOURCE_COLLECTION_POLICY.md`](SOURCE_COLLECTION_POLICY.md).
