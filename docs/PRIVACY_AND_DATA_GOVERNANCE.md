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

## External Data Transmissions (read before enabling integrations)

TRACE itself is self-hosted, but two classes of data leave the host by design when features are enabled:

1. **External LLM provider (optional, operator-configured).** When `LLM_PROVIDER` / `LLM_BASE_URL` / `LLM_API_KEY` (or the dashboard runtime settings) are configured, the copilot transmits the analyst's question **and selected workspace evidence excerpts** (titles, excerpt text, metadata, and evidence ids used for citations) to that model provider. On failure, the configured `LLM_FALLBACK_PROVIDER` may receive the same request. Only token counts, model, provider, mode and estimated cost are stored locally in `model_usage` — full prompts and completions are not persisted. Copilot auto-research may additionally trigger a targeted collection for the question's target, which follows the same source policy below. With **no provider configured**, the copilot runs in local extractive mode and no prompt/evidence data leaves the host.
2. **Public data sources (always during collection).** Collection sends the target query — e.g. domain, IP, URL, username, email, phone number, crypto address, company/person name — to the third-party public endpoints used by the selected collectors (DNS resolvers, RDAP, crt.sh, search engines, Wayback, Common Crawl, Wikidata, Wikipedia, SEC EDGAR, GitHub, blockchain APIs, and optional BYO-key services such as NVD, HIBP and VirusTotal). The exact endpoint per source is listed in [`SOURCE_COLLECTION_POLICY.md`](SOURCE_COLLECTION_POLICY.md). A concealment proxy (`TRACE_PROXY_URL`) or Tor changes the network path, not the fact that the query reaches those providers. Do not submit targets whose identifiers are confidential unless you are permitted to disclose them to those providers.

## Cookies & Sessions

- Login, registration, MFA completion, and OIDC callback set an HttpOnly `trace_token` cookie (`SameSite=lax`, `Secure` on HTTPS, `max_age` = `SESSION_TTL_HOURS`). The web client never stores bearer tokens in `localStorage`; `POST /api/v1/auth/cookie-exchange` and legacy `localStorage` tokens are removed on load.
- Users can list and revoke their sessions (`/api/v1/auth/sessions`). Password reset invalidates existing sessions.
- Raw session tokens are not stored server-side; only SHA-256 hashes are persisted.

## Retention & Deletion Controls

- **Retention is disabled by default:** `RETENTION_DAYS=0` means **no automatic purge runs**; data is kept indefinitely until an operator sets a positive number of days (or triggers a purge manually). When enabled, the retention pass deletes **evidence rows older than the cutoff and their `search_terms` index rows only** — it does not purge reports, audit events, model usage, jobs, alerts, observations or account records. Admins can run it on demand via `POST /api/v1/admin/retention/run` (workspace admin + platform admin); scheduled retention runs from the worker's daily task when a positive window is configured.
- **Evidence deletion:** `DELETE /api/v1/evidence/{id}` removes the evidence row and its search-index terms; audited as `evidence.delete`.
- **Report retention:** reports and their version history remain until the workspace is deleted; there is no separate report retention setting.
- **Login attempt telemetry:** used for throttling; no automatic pruning is configured beyond normal DB maintenance. Operators should include it in retention policy or periodically prune.
- **Model usage records:** retained for cost reporting (`/api/v1/admin/usage/summary`) until deleted with the workspace.

## Access, Portability & Erasure

- **Workspace export (data access / portability):** `GET /api/v1/admin/workspace-export?workspace_id=...` (platform admin + workspace member) returns a JSON bundle covering every workspace-scoped data type: workspace metadata and members, `entities`, `evidence`, `relationships`, `investigations`, `collection_runs`, `watches`, `observations`, `alerts`, `reports` (full body plus nested `versions`/`report_versions`), top-level `report_versions`, `jobs`, `agent_runs`, `eval_runs`, `benchmark_runs`, `model_usage`, `audit_events` (detail and hash-chain fields) and `search_terms`. The `admin.workspace.export` audit event recorded for the export request itself is written after the bundle snapshot and is therefore not part of that same bundle. Account-level records (`users`, `sessions`, `login_attempts`, `auth_token_requests`), global `app_settings`/secrets and server logs are not part of a workspace bundle.
- **Workspace deletion (erasure):** `DELETE /api/v1/workspaces/{id}` (owner-only) cascades all workspace-scoped data: workspace members, investigations, collection runs, evidence, search terms, entities, relationships, watches/observations/alerts, reports/versions, jobs, agent/eval/benchmark runs, model usage and workspace-scoped audit events. A `workspace.delete` accountability event (with workspace id and name) is written to the global audit chain before erasure. Account-level deletion is not exposed through the API; operators remove users directly in the database if required.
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
2. Retention is **off by default** (`RETENTION_DAYS=0`); set it to the organization's retention window and separately prune login attempts and other records that the evidence-only retention pass does not touch.
3. Protect database, backups and `.env.local`/`.secret_key`; encrypt backups at rest. Review whether an external LLM provider is permitted to receive selected evidence excerpts and the analyst's question before configuring one.
4. Disable `/docs` in production (`TRACE_DISABLE_DOCS=1`) and use HTTPS so the session cookie is `Secure`.
5. Review third-party sub-processors and configure data-processing agreements where required.
6. Honor takedown/erasure requests using evidence deletion, retention purge, workspace deletion, and the complete workspace export for access requests; keep audit records of the actions.
7. Inform data subjects (where required) that target identifiers are sent to public data-source providers during collection and, if configured, that evidence excerpts and questions are sent to the LLM provider.
