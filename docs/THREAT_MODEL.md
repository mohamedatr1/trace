# TRACE Threat Model

**Last updated:** 2026-12-16
**Method:** Lightweight STRIDE analysis over the TRACE architecture (FastAPI API + Next.js web + relational DB + optional Tor sidecar + outbound collectors). This is a working baseline, not a formal audit. Update it when new modules are added.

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

1. **Browser ↔ Web/API:** internet-facing when deployed; cookie session (`HttpOnly`, `SameSite=lax`, `Secure` on HTTPS) or bearer header for API clients; CORS allowlist.
2. **API ↔ Database:** application-enforced workspace filtering; no RLS. Local database credentials are a hard boundary.
3. **API ↔ Outbound targets:** hostile input; SSRF guard, robots.txt, response size/time limits, Tor isolation for `.onion`, proxy concealment.
4. **API ↔ LLM provider:** collected evidence excerpts leave the host when an external provider is configured; output is untrusted and citation-validated.
5. **Collected content ↔ Analyst browser:** untrusted text rendered through React escaping; exports escape HTML.
6. **Platform admin ↔ Tenant data:** admin endpoints are powerful (workspace export, retention deletion, backup, settings); protect admin accounts with MFA and strong credentials.

## STRIDE Analysis

| Threat | Scenario | Mitigation | Residual risk |
|---|---|---|---|
| **Spoofing** | Credential stuffing or brute force against login | PBKDF2 hashes, login throttle (429 after `LOGIN_MAX_FAILED` per window), min-10-char policy, optional TOTP MFA, per-IP API rate limit | No CAPTCHA or breached-password check; distributed brute force possible |
| **Spoofing** | Forged OIDC callback or stolen IdP code | State value stored server-side with 600 s expiry; code exchanged directly with the configured issuer | Misconfigured issuer/client; JIT provisioning trusts IdP email |
| **Tampering** | Member of workspace A accesses or mutates workspace B by changing `workspace_id` or object id | `require_member` on every workspace route (404 non-member, 403 role); list endpoints filter to caller's memberships; cross-tenant tests pass | No PostgreSQL RLS; a missed filter is a direct escape |
| **Tampering** | Analyst with `viewer` role performs writes | Role hierarchy checks on collect, investigations, watches, reports, uploads, merge, jobs, deletes | Platform admin check uses global `user.role`, not workspace role — verify before granting admin to multi-tenant users |
| **Tampering** | Audit log altered or deleted | Per-workspace SHA-256 hash chain with `prev_hash`; verification endpoint | DB owner can rewrite chain if chain recomputed; concurrent writes can interleave ordering |
| **Tampering** | Malicious document upload | 10 MB cap, extension allowlist, signature sniffing, PDF parsed in timeout-bounded subprocess with pypdf, MZ/ELF rejected | Parser vulnerabilities in pypdf/Pillow/ExifTool remain a supply-chain risk; keep dependencies updated |
| **Repudiation** | User denies collection or deletion | Audit events with `user_id`, action, detail, hash chain | Shared accounts or stolen sessions obscure attribution |
| **Information Disclosure** | SSRF to cloud metadata or internal network via `web_fetch`, TLS, crawler, domain discovery | SSRF guard: http(s) only, no userinfo, all resolved addresses must be public, blocked private/loopback/link-local/metadata, per-hop redirect validation; TLS pins validated IP with SNI/verification; robots fetch SSRF-validated | DNS-rebinding TOCTOU in `web_fetch` (httpx re-resolves); hostile DNS could race validation |
| **Information Disclosure** | Operator IP leaked to targets or via DNS | Optional `TRACE_PROXY_URL` for HTTP collectors; `TRACE_USE_DOH` for DNS; `/egress` reports direct/proxy/Tor exit IPs honestly; Tor-only `.onion`; `host_probe` tunnels through proxy and fails closed | Clearnet is DIRECT unless a proxy is configured; TLS collector connects directly to validated IP (not proxied); DoH must be enabled explicitly |
| **Information Disclosure** | Secrets leaked via API response, logs, backups, or dashboard | Secrets server-side only; settings API masks secrets with `*_CONFIGURED`; Fernet encryption `enc:v1:` at rest; MFA secret not returned after enrollment; never put secrets in `NEXT_PUBLIC_*` | Process env visible to local host users; backups contain encrypted secrets + session hashes; logs may include exception text |
| **Information Disclosure** | Session theft via XSS | HttpOnly cookie prevents JS access; bearer fallback still exists for API clients; React escaping; HTML exports escape values; no `dangerouslySetInnerHTML` observed | No CSP configured by the app; any future XSS could act with the session cookie |
| **Information Disclosure** | Unauthenticated access to `/docs` or SCIM | `TRACE_DISABLE_DOCS=1` hides docs; SCIM requires `SCIM_TOKEN` and returns 503 when unset | Operators must set both; defaults are permissive for local development |
| **Denial of Service** | Expensive collections, uploads, or graph queries exhaust CPU/DB | Per-IP API rate limit, bounded graph limit (max 1000), upload cap 10 MB, 10 s/2 MB fetch caps, source timeouts, bounded `host_probe` 16 ports | No per-host outbound limiter or global concurrency cap; LLM calls can be costly if key is abused; no sustained-load testing |
| **Denial of Service** | Concurrent writes lock SQLite | SQLite WAL + 30 s busy timeout; per-source commits in collection; atomic job claims | Heavy concurrent load should use PostgreSQL |
| **Elevation of Privilege** | Prompt injection via collected page tells copilot to leak secrets or call tools | Copilot only uses bounded workspace evidence; external content delimited as untrusted; no tool execution / no autonomous actions; citation validation; injection eval case | Model may still follow injected instructions within the answer (treated as untrusted content); LLM provider sees selected evidence excerpts |
| **Elevation of Privilege** | Workspace member escalates to platform admin via settings endpoint | Admin endpoints check `user.role` in (`owner`, `admin`) | First registered user becomes owner; operators must control initial bootstrap and registration |
| **Elevation of Privilege** | Host compromise via Tor sidecar control | Tor start/stop only runs bundled `tools/tor/tor.exe`; admin-only; path fixed by code | Local host users could replace the binary if file permissions are weak |

## Security-Relevant Configuration

- `TRACE_DISABLE_DOCS=1` in production.
- `TRACE_SECRET_KEY` set (or `.secret_key` protected) and backed up separately.
- SMTP configured so reset/verification links are not returned as dev URLs.
- `CORS_ORIGINS` and `FRONTEND_ORIGIN` set to the real UI origin only.
- Egress: `TRACE_PROXY_URL` + `TRACE_USE_DOH=1` when concealment is required; `TRACE_HOST_PROBE=0` if active probing is out of scope.
- Backup encryption and access controls; Postgres restore drill still to be executed.

## Open Questions / Future Work

1. Add PostgreSQL RLS as defense-in-depth for workspace isolation.
2. Pin validated IPs in `web_fetch` transport to close the DNS-rebinding TOCTOU.
3. Add per-host outbound rate limiting and crawl-delay support.
4. Add CSP at the web app/proxy and evaluate removing the bearer fallback from browser flows.
5. Add SAST/DAST and an external penetration test; add serialized audit-chain writes.
6. Revisit this model whenever new sources, upload parsers, integrations, or autonomous agents are added.
