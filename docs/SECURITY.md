# TRACE Security Baseline

**Last updated:** 2026-12-16
**Scope:** Application and deployment baseline for TRACE, reconciled with the final code in `apps/api` and `apps/web`. No penetration test or external security review has been completed; this is a working baseline, not a certification.

For threat analysis see [`THREAT_MODEL.md`](THREAT_MODEL.md). For data handling see [`PRIVACY_AND_DATA_GOVERNANCE.md`](PRIVACY_AND_DATA_GOVERNANCE.md). For deployment steps see [`DEPLOYMENT.md`](DEPLOYMENT.md).

## Reporting a Vulnerability

There is no dedicated security email or bug bounty configured. Report suspected vulnerabilities privately to the project maintainer (do not open a public issue with exploit details). Include affected endpoint/file, reproduction steps, and impact. Do not test against systems or data you do not own or have permission to assess.

## Implemented Controls

| Area | Control | Where |
|---|---|---|
| Password storage | PBKDF2-HMAC-SHA256, 260,000 iterations, 16-byte random salt, constant-time compare; min 10-char password on register/reset | `apps/api/app/security.py`, `routes.py`, `control.py` |
| Sessions | Opaque 256-bit `secrets.token_urlsafe(32)` tokens stored only as SHA-256 hashes; expiry after `SESSION_TTL_HOURS` (default 168), expired rows deleted; session list + revoke; password reset invalidates sessions | `security.py`, `control.py` |
| Cookie handling | HttpOnly `trace_token` cookie, `SameSite=lax`, `Secure` when request is HTTPS, `max_age` = session TTL; bearer header accepted for API clients; frontend never persists bearer tokens in `localStorage` | `routes.py`, `control.py`, `apps/web/lib/api.ts` |
| Login & API throttling | Login throttle: `LOGIN_MAX_FAILED` (10) failures in `LOGIN_WINDOW_MINUTES` (15) → 429; per-IP fixed-window API rate limit on `/api/v1/*` (`RATE_LIMIT_PER_MIN`, default 600, dashboard-configurable) | `routes.py`, `main.py` |
| MFA | TOTP (pyotp) enroll with QR (segno), verify, password-confirmed disable, login step-up via HMAC-signed short-lived MFA token, 8 single-use SHA-256-hashed recovery codes (regenerable) | `control.py`, `control.py` |
| SSO / provisioning | Generic OIDC Authorization Code flow (discovery, state with 600 s expiry, code exchange, userinfo, JIT user + Default Workspace); SCIM-lite `/scim/v2/Users` protected by static `SCIM_TOKEN` (503 if unset) | `control.py` |
| Password reset / email verification | Single-use hashed tokens (1 h reset, 24 h verify); SMTP delivery when configured; without SMTP only loopback/test-client requests receive `dev_reset_url`/`dev_verify_url` | `control.py` |
| Authorization | Workspace RBAC `viewer < analyst < admin < owner`; non-member 404, insufficient role 403; platform admin = user role `owner`/`admin`; workspace deletion owner-only | `security.py`, `routes.py`, `control.py`, `adminops.py` |
| Secret storage | Server-side only; dashboard-managed secrets (`LLM_API_KEY`, `OIDC_CLIENT_SECRET`, `NVD_API_KEY`, `SMTP_PASSWORD`, `SCIM_TOKEN`, `HIBP_API_KEY`, `VT_API_KEY`, MFA signing key) encrypted at rest with Fernet (`enc:v1:`), key from `TRACE_SECRET_KEY` or gitignored `apps/api/.secret_key`; settings API masks secrets (`*_CONFIGURED`) | `adminops.py` |
| API hardening | Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`); CORS credentials allowlist; structured errors `{detail, code}`; `/docs`, `/redoc`, `/openapi.json` disabled when `TRACE_DISABLE_DOCS=1` | `main.py` |
| SSRF protection | `http`/`https` only; no userinfo; host resolved and every A/AAAA must be public (private/loopback/link-local/reserved/multicast/unspecified, `0.0.0.0`, cloud metadata `169.254.169.254`, `metadata.google.internal`, `*.localhost` blocked); manual redirects (max 3) re-validated per hop; 10 s timeout; 2 MB body cap | `apps/api/app/ssrf.py` |
| TLS collector | Validates host with `ssrf.resolve_public_ips` before connecting, connects to validated IP with SNI = hostname, full certificate + hostname verification, no unverified retry; regression tests refuse private/metadata targets | `collectors.py`, `tests/test_ssrf.py` |
| robots.txt | Fetched (SSRF-validated) and enforced before page fetch; 2xx rules incl. `Disallow: /`, named groups, `*`/`$`; 4xx allowed; 5xx/network error/blocked robots fetch → conservative block; refusal returns `blocked` with no body fetched and no evidence stored | `collectors.py` |
| Outbound concealment | Clearnet HTTP via `TRACE_PROXY_URL` when set (optional DoH); `.onion` only via Tor SOCKS (`darkweb_tor`, no direct fallback, text-only, 1 MB cap, `.onion`→`.onion` redirects); `host_probe` tunnels through proxy (fail-closed) and has `TRACE_HOST_PROBE` kill switch; `/egress` reports exit IPs honestly | `collectors.py`, `routes.py` |
| Prompt-injection defenses | Workspace evidence only; external content delimited as untrusted; citation validation against supplied evidence ids; unsupported citations stripped or downgraded to extractive; adversarial eval case | `llm.py`, `evals.py` |
| Upload handling | 10 MB cap; extension allowlist; signature sniffing (PDF text parsed with pypdf in a timeout-bounded subprocess, PNG/JPEG magic, MZ/ELF rejected, UTF-8 text check); content stored as hashed evidence, not executed | `control.py` |
| Audit integrity | Per-workspace SHA-256 hash chain (`prev_hash`/`hash`); `GET /api/v1/audit` recomputes `chain_valid`; deletions, merges, settings, logins and admin actions audited | `models.py`, `routes.py`, `control.py` |
| Supply chain / CI | `gitleaks` secret scan and `pip-audit` dependency audit in `.github/workflows/ci.yml`; pinned `requirements.txt`; Dependabot-style manual updates | `.github/workflows/ci.yml` |

## Known Gaps and Residual Risks

- **No PostgreSQL row-level security:** tenant isolation is enforced by application filters. Cross-workspace tests exist, but any missed filter is a direct escape; defense-in-depth RLS is not implemented.
- **DNS-rebinding TOCTOU:** `web_fetch` validates DNS then `httpx` resolves again on connect; a hostile resolver could differ. The TLS collector pins the validated IP. Hardening with pinned-IP transports is future work.
- **No per-host outbound rate limiter:** robots.txt is enforced and there is no crawl-delay support; repeated collections against the same host are not rate-limited (only the global per-IP API rate limit exists).
- **Audit chain concurrency:** concurrent writers are not serialized, so event ordering (and verification during heavy concurrent writes) can interleave.
- **No CSP by default:** the API sets basic security headers; a Content-Security-Policy must be added at the reverse proxy or frontend layer. Generated Caddy/nginx templates provide TLS termination.
- **Public API docs unless disabled:** `/docs`, `/redoc`, `/openapi.json` are on by default for local development; set `TRACE_DISABLE_DOCS=1` in production.
- **CSV exports:** values are escaped for CSV structure but spreadsheet formula injection (leading `=`, `+`, `-`, `@`) is not neutralized. Open exports from untrusted data in a safe viewer.
- **Email tokens in dev mode:** without SMTP, reset/verification links are returned in the API response for loopback/test-client requests; do not expose such environments publicly.
- **OIDC:** JIT provisioning trusts the IdP-verified email; configure a trusted issuer/client. Tokens are validated via the provider's userinfo endpoint and code exchange.
- **No SAST, DAST, penetration test, or bug bounty.**
- **Backups and secret key:** database backups contain session hashes, MFA secrets (encrypted), and encrypted settings. Back up the Fernet key (`TRACE_SECRET_KEY` or `.secret_key`) separately; losing it makes encrypted settings unrecoverable. Postgres restore drill has not been executed (SQLite drill passed).
- **Environment visibility:** `.env.local` and environment variables are visible to local process owners; use OS-level file permissions and a service-manager secret store.

## OWASP API Security Top 10 (2023) Snapshot

| Risk | Status / notes |
|---|---|
| API1 Broken Object Level Authorization | Workspace membership checks on every route; cross-tenant tests pass; RLS absent |
| API2 Broken Authentication | PBKDF2, hashed opaque sessions, expiry, throttling, MFA, optional SSO; no CSP for XSS defense-in-depth |
| API3 Broken Object Property Level Authorization | Response models/field mapping; secrets masked; no mass-assignment of admin fields |
| API4 Unrestricted Resource Consumption | Per-IP API rate limit, 10 MB uploads, 2 MB fetch caps, bounded graph limit (1000), bounded source timeouts; no per-host outbound limiter |
| API5 Broken Function Level Authorization | RBAC hierarchy + platform-admin check; tested analyst/admin denial paths |
| API6 Unrestricted Access to Sensitive Business Flows | Collect/monitor/upload require analyst; admin operations require platform admin |
| API7 Server-Side Request Forgery | SSRF guard + redirect validation + TLS IP pinning; TOCTOU residual in web_fetch |
| API8 Security Misconfiguration | Security headers, optional docs disable, CORS allowlist, errors don't leak stack traces; CSP/operator proxy config required |
| API9 Improper Inventory Management | OpenAPI disabled optionally; no versioned API deprecation policy yet |
| API10 Unsafe Consumption of APIs | Outbound responses size/time bounded and parsed defensively; LLM output citation-validated and delimited |

## Deployment Hardening Checklist

- [ ] Terminate TLS at a reverse proxy (Caddy/nginx configs generated in Control Center) and keep API/web ports on loopback.
- [ ] Set `TRACE_DISABLE_DOCS=1`, exact `CORS_ORIGINS`, and `FRONTEND_ORIGIN`.
- [ ] Add a Content-Security-Policy and other headers at the proxy.
- [ ] Set `TRACE_SECRET_KEY` (or protect `apps/api/.secret_key`), restrict permissions on `.env.local`, DB files and backups; store the key separately from backups.
- [ ] Configure SMTP so reset/verification links are not returned in API responses.
- [ ] Set `TRACE_PROXY_URL` and `TRACE_USE_DOH=1` if operator-IP concealment is required; verify `GET /api/v1/egress`.
- [ ] Enable backups (`BACKUP_ENABLED=true`) and rehearse restore (see [`BACKUP_AND_RECOVERY.md`](BACKUP_AND_RECOVERY.md)).
- [ ] Review generated service configs (systemd/NSSM) and run the Control Center preflight + install drill.
- [ ] Require strong passwords; enroll MFA for admin accounts; keep `pip-audit` and `gitleaks` CI jobs green.
- [ ] Confirm legal basis and scope before collecting against any target; see [`SOURCE_COLLECTION_POLICY.md`](SOURCE_COLLECTION_POLICY.md).
