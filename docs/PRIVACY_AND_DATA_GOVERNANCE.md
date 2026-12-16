# TRACE Privacy & Data Governance

**Last updated:** 2026-12-16
**Status:** Baseline describing what the system does today. Not legal advice; operators must confirm obligations under applicable law (e.g., GDPR/UK GDPR, CCPA/CPRA, local surveillance/computer-misuse laws).

## Roles & Data Categories

TRACE is self-hosted software. The deploying organization is normally the **data controller** for workspace data; TRACE maintainers do not receive workspace data. If the operator configures an external LLM provider, SMTP relay, OIDC identity provider, or BYO-key enrichment API, that provider processes selected data as a **sub-processor** chosen by the operator.

| Data category | Examples | Where stored | Sensitivity |
|---|---|---|---|
| Account data | Email, display name, PBKDF2 password hash, platform role, MFA secret, hashed recovery codes, email-verified flag | `users` | Personal data; credential material |
| Session data | SHA-256 hash of opaque session token (raw token only in the user's HttpOnly cookie, or bearer header for API clients); hashed password-reset / email-verification tokens | `sessions`, `auth_token_requests` | Credential-equivalent |
| Login attempts | Email, success flag, timestamp | `login_attempts` | Account security telemetry |
| Workspace and investigation data | Workspace name/members, investigation titles, scope notes, target values | `workspaces`, `workspace_members`, `investigations`, `collection_runs` | Confidential client work; may contain personal data |
| Collected evidence and intelligence | Hashed excerpts, titles, source metadata, normalized entities, relationships, uploaded document extracts and EXIF metadata, search terms | `evidence`, `entities`, `relationships`, `search_terms` | May contain personal data about data subjects; derived from public sources |
| Monitoring data | Watches, observations, alerts | `watches`, `observations`, `alerts` | Target change history |
| Reports | Authored report bodies, version history | `reports`, `report_versions` | Confidential work product |
| AI records | Prompt/completion token counts, estimated cost, provider/model/mode (`model_usage`); eval/benchmark/agent outputs | `model_usage`, `eval_runs`, `benchmark_runs`, `agent_runs` | Usage metadata and derived outputs |
| Configuration & secrets | Runtime settings (`app_settings`), secrets Fernet-encrypted (`enc:v1:`) | `app_settings`, `.env.local`, `.secret_key` | Operator secrets |
| Audit trail | Actor, action, detail JSON, hash chain | `audit_events` | Accountability evidence |
| Browser storage | Cached user profile and UI preferences (workspace/investigation id, Simple/Expert mode) in `localStorage`; session in HttpOnly cookie | User browser | Low sensitivity profile/UI state; no bearer token persisted |

## Cookies & Sessions

- Login, registration, MFA completion, and OIDC callback set an HttpOnly `trace_token` cookie (`SameSite=lax`, `Secure` on HTTPS, `max_age` = `SESSION_TTL_HOURS`). The web client never stores bearer tokens in `localStorage`; `POST /api/v1/auth/cookie-exchange` and legacy `localStorage` tokens are removed on load.
- Users can list and revoke their sessions (`/api/v1/auth/sessions`). Password reset invalidates existing sessions.
- Raw session tokens are not stored server-side; only SHA-256 hashes are persisted.

## Retention & Deletion Controls

- **Retention window:** `RETENTION_DAYS=0` (disabled) by default; the scheduler runs a retention pass when a positive number of days is configured, and admins can run it on demand via `POST /api/v1/admin/retention/run` (workspace admin + platform admin).
- **Evidence deletion:** `DELETE /api/v1/evidence/{id}` removes the evidence row and its search-index terms; audited as `evidence.delete`.
- **Report retention:** reports and their version history remain until the workspace is deleted; there is no separate report retention setting.
- **Login attempt telemetry:** used for throttling; no automatic pruning is configured beyond normal DB maintenance. Operators should include it in retention policy or periodically prune.
- **Model usage records:** retained for cost reporting (`/api/v1/admin/usage/summary`) until deleted with the workspace.

## Access, Portability & Erasure

- **Workspace export (data access / portability):** `GET /api/v1/admin/workspace-export?workspace_id=...` returns a JSON bundle of entities, evidence, and relationships (platform admin + workspace viewer). Reports, audit events and usage records are not included in this bundle.
- **Workspace deletion (erasure):** `DELETE /api/v1/workspaces/{id}` (owner-only) cascades workspace-scoped data: members, investigations, collection runs, evidence, search terms, entities, relationships, watches/observations/alerts, reports/versions, jobs, agent/eval/benchmark runs and audit events. Account-level deletion is not exposed through the API; operators remove users directly in the database if required.
- **Uploaded files:** original files are not retained on disk; extracted text (first 20,000 chars for PDFs) and metadata are stored as hashed evidence.
- **Backups:** database backups contain all of the above until backup retention removes them; operators must apply their own backup retention and encryption policy.

## AI Data Handling

- With no LLM provider configured, the copilot runs fully locally in extractive mode and no data leaves the host.
- With a provider configured, selected workspace evidence excerpts and the analyst's question are sent to that provider (OpenAI, Anthropic, OpenRouter, Ollama, OpenCode Go, or custom base URL). Only token counts, model, provider, mode and estimated cost are stored in `model_usage` — not full prompts or completions.
- External content is delimited as untrusted; LLM answers are citation-validated against supplied evidence ids; autonomous tool execution does not exist.
- Copilot auto-research may run a targeted collection for the question's target when evidence is insufficient; that collection follows the same source policy and audit rules.

## Third Parties and Sub-processors (operator-configured)

| Party | When configured | Data shared |
|---|---|---|
| LLM provider (`LLM_PROVIDER`/`LLM_BASE_URL`) | Operator sets provider + key | Selected evidence excerpts, question (and fallback provider on failure) |
| Public source endpoints | Always for collection | Target values (domain, IP, username, address, etc.) sent to public APIs listed in [`SOURCE_COLLECTION_POLICY.md`](SOURCE_COLLECTION_POLICY.md) |
| SMTP server | `SMTP_HOST` set | Email address + reset/verification link |
| OIDC provider | `OIDC_ISSUER` set | Standard OpenID Connect flow data |
| Cloudflare DoH | `TRACE_USE_DOH=1` | DNS queries |
| NVD / HIBP / VirusTotal | Operator supplies key | CVE id / email / IP-domain-URL query respectively |
| Tor network | `.onion` collection / Tor egress check | Target `.onion` address; origin IP hidden by Tor |

## Operator Checklist

1. Publish a privacy notice stating what is collected, lawful basis, retention period and how data subjects can request access/erasure.
2. Set `RETENTION_DAYS` to the organization's retention window and periodically prune login attempts.
3. Protect database, backups and `.env.local`/`.secret_key`; encrypt backups at rest.
4. Disable `/docs` in production (`TRACE_DISABLE_DOCS=1`) and use HTTPS so the session cookie is `Secure`.
5. Review third-party sub-processors and configure data-processing agreements where required.
6. Honor takedown/erasure requests using evidence deletion, retention purge, and workspace deletion; keep audit records of the actions.
