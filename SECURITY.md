# TRACE Security

**Last updated:** 2026-12-16
Full baseline: [`docs/SECURITY.md`](docs/SECURITY.md) · Threat analysis: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). This is a working security baseline, not a certification; no penetration test or external security review has been performed.

## Reporting a Vulnerability

No dedicated security email or bug bounty exists yet. Report suspected vulnerabilities privately to the project maintainer with affected endpoint/file, reproduction steps, and impact; do not open a public issue containing exploit details and do not test against systems or data you do not own or have permission to assess.

## Controls Implemented

- **Passwords and sessions:** PBKDF2-HMAC-SHA256 (260,000 iterations, random salt) password hashes; opaque 256-bit session tokens stored only as SHA-256 hashes; sessions expire after `SESSION_TTL_HOURS` (default 168); login throttling (`LOGIN_MAX_FAILED` per `LOGIN_WINDOW_MINUTES` → 429); min-10-char password policy; password reset and email verification tokens hashed, single-use and time-limited.
- **Browser sessions:** HttpOnly `trace_token` cookie (`SameSite=lax`, `Secure` when the request is HTTPS), bearer header accepted for API clients; session list and per-session revoke; the web client does not persist bearer tokens in `localStorage`.
- **Authorization:** workspace-level role hierarchy (`viewer < analyst < admin < owner`); non-members receive 404, insufficient role 403; platform administration and Control Center endpoints require a user role of owner/admin; workspace deletion is owner-only.
- **MFA and SSO:** TOTP MFA (pyotp, QR enrollment, single-use SHA-256-hashed recovery codes, password-confirmed disable), generic OIDC Authorization Code flow with state expiry, SCIM-lite provisioning protected by a static bearer token (`SCIM_TOKEN`; endpoint returns 503 when unset).
- **Secrets:** server-side only; dashboard-managed secrets (`LLM_API_KEY`, `OIDC_CLIENT_SECRET`, `NVD_API_KEY`, `SMTP_PASSWORD`, `SCIM_TOKEN`, `HIBP_API_KEY`, `VT_API_KEY`, MFA signing key) encrypted at rest with Fernet (`enc:v1:`), key from `TRACE_SECRET_KEY` or a gitignored `.secret_key`; settings API masks secrets and returns only `*_CONFIGURED` booleans.
- **API hardening:** per-IP fixed-window rate limit on `/api/v1/*` (`RATE_LIMIT_PER_MIN`, default 600), security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`), structured error envelope `{detail, code}`, CORS allowlist with credentials, optional `/docs` disable (`TRACE_DISABLE_DOCS=1`).
- **Outbound collection:** SSRF guard on `web_fetch`, robots.txt and TLS (`tls` validates all resolved addresses, connects to a validated IP with SNI and full certificate/hostname verification); per-hop redirect validation; 10s timeout and 2MB body caps; robots.txt enforced before page fetch with conservative blocking on unreachable/5xx robots; `.onion` fetches are Tor-only with no direct fallback; credentials are never used to bypass access controls.
- **Uploads:** 10MB cap, extension allowlist and signature sniffing; PDF parsed with pypdf in a timeout-bounded subprocess; MZ/ELF executables rejected; stored as hashed evidence.
- **Integrity and audit:** per-workspace SHA-256 audit hash chain with verification endpoint; evidence deletion and retention purge audited.
- **Supply chain / CI:** `gitleaks` secret scan and `pip-audit` dependency audit in CI; dependencies pinned in `requirements.txt`.

## Known Gaps and Operational Requirements

- **No database-level tenancy isolation (RLS)** — isolation relies on application filters in every handler, verified by cross-workspace tests, but a missed filter would be a direct escape.
- **DNS-rebinding TOCTOU** remains in `web_fetch` (validation resolution vs. client connection); TLS pins the validated IP.
- **No per-host outbound rate limiter** (global API rate limit and robots.txt enforcement exist; no crawl-delay support).
- **Audit hash chain concurrency:** concurrent writers can interleave ordering; chain verification recomputes the chain per workspace.
- **No CSP configured by the app** — set CSP and TLS termination at a reverse proxy (generated configs from the Control Center include TLS proxy templates); keep API/web ports on loopback.
- **`/docs`, `/redoc`, `/openapi.json` are public unless `TRACE_DISABLE_DOCS=1`** — disable in production.
- **PostgreSQL restore drill not executed** (SQLite drill passed); back up the database and the secret key separately.
- **CSV export:** values are escaped for CSV structure but spreadsheet formula injection is not neutralized; review spreadsheets opened from untrusted data.
- **No SAST, DAST, external penetration test, or bug bounty.**
- **Secrets in environment/process:** environment variables are visible to local process owners; use a service-manager secret store or file permissions in production.

## Production Hardening Checklist

See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) and [`docs/SECURITY.md`](docs/SECURITY.md): terminate TLS at a reverse proxy, restrict `/docs` (`TRACE_DISABLE_DOCS=1`), set exact `CORS_ORIGINS` and `FRONTEND_ORIGIN`, keep ports on loopback, restrict filesystem permissions on `.env.local`/`.secret_key`/database/backups, add CSP and security headers at the proxy, set `TRACE_PROXY_URL` + `TRACE_USE_DOH=1` if operator-IP concealment is required, enable `BACKUP_ENABLED` and verify restores, and keep dependencies updated (`pip-audit`).
