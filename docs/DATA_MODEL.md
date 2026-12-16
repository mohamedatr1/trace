# TRACE Data Model

**Last updated:** 2026-12-16
**Source of truth:** `apps/api/app/models.py` (24 tables) and `apps/api/alembic/versions/` (`0001_initial`, `0002_enterprise`). Portable SQLAlchemy types only (no PostgreSQL-specific column types in core paths); works on SQLite and PostgreSQL.

## Conventions

- IDs are 32-char hex UUID strings (`uuid4().hex`); timestamps are naive UTC `DateTime` unless noted.
- Every tenant-owned table carries `workspace_id` with an index and a foreign key to `workspaces.id`; isolation is enforced in application code (no RLS).
- JSON columns are SQLAlchemy `JSON` (text-backed on SQLite, JSON on PostgreSQL).
- Schema creation: `Base.metadata.create_all` creates missing tables; existing databases are stamped/upgraded to the latest Alembic head at startup (`init_db` + `adminops.ensure_stamped`) and from the Control Center (`/api/v1/admin/migrate/*`).
- SQLite connections enable `PRAGMA journal_mode=WAL`, `busy_timeout=30000`, `foreign_keys=ON`.

## Tables (24)

### Identity, Sessions, Auth Policy

| Table | Columns | Notes |
|---|---|---|
| `users` | `id` PK, `email` unique indexed, `password_hash`, `display_name`, `role` (default `analyst`), `mfa_secret`, `mfa_enabled` (default false), `mfa_recovery_hashes` JSON list, `email_verified` (default false), `created_at` | Passwords are PBKDF2-HMAC-SHA256 (260k iterations, random salt). `role` is the platform role: `owner`/`admin` unlock Control Center endpoints. |
| `sessions` | `id` PK, `user_id` FK `users.id` indexed, `token_hash` unique indexed, `created_at` | Stores only SHA-256 of the raw opaque session token (cookie `trace_token` or bearer header). Expired sessions (older than `SESSION_TTL_HOURS`, default 168) are rejected and deleted. `id` lets users list/revoke sessions. |
| `login_attempts` | `id` PK, `email` indexed, `success` bool, `created_at` | Backs login throttling (`LOGIN_MAX_FAILED` failures in `LOGIN_WINDOW_MINUTES` → HTTP 429). |
| `auth_token_requests` | `id` PK, `user_id` FK `users.id` indexed, `kind` (`password_reset` / `email_verification`), `token_hash` unique indexed, `expires_at`, `used_at` nullable, `created_at` | Single-use, time-limited (1h reset / 24h verification) hashed tokens. |
| `app_settings` | `key` PK, `value` text, `updated_at` | Dashboard runtime overrides (`OVERRIDABLE` keys in `config.py`) and internal settings such as the MFA signing key and OIDC state. Secret values are Fernet-encrypted with the `enc:v1:` prefix. |

### Tenancy & Investigations

| Table | Columns | Notes |
|---|---|---|
| `workspaces` | `id` PK, `name`, `created_by` FK `users.id` nullable, `created_at` | Tenant boundary. Registration creates a default workspace. |
| `workspace_members` | `id` PK, `workspace_id` FK `workspaces.id` indexed, `user_id` FK `users.id` indexed, `role` (`viewer`/`analyst`/`admin`/`owner`), `created_at` | Unique `(workspace_id, user_id)` (`uq_ws_user`). |
| `investigations` | `id` PK, `workspace_id` FK indexed, `title`, `scope`, `targets` JSON list, `status` (`draft`/`running`/`paused`/`completed`/`cancelled`), `owner_id` FK `users.id` nullable, `created_at`, `updated_at` | Scopes collection runs, evidence, relationships and exports. |

### Collection, Evidence, Search

| Table | Columns | Notes |
|---|---|---|
| `collection_runs` | `id` PK, `workspace_id` FK indexed, `investigation_id` FK `investigations.id` nullable indexed, `user_id` FK `users.id` nullable, `target_raw`, `target_type`, `status`, `sources` JSON, `created_at` | One row per collect request; per-source statuses live in evidence metadata/run results. |
| `evidence` | `id` PK, `workspace_id` FK indexed, `investigation_id` FK nullable indexed, `collection_run_id` FK `collection_runs.id` nullable indexed, `source_id`, `title`, `content_hash` (SHA-256), `raw_excerpt`, `meta` JSON, `collected_at` | Hashed excerpts only; raw large bodies not persisted. `source_id="upload"` for uploaded documents. Deleting evidence removes its `search_terms` rows and is audited. |
| `search_terms` | `id` PK, `workspace_id` FK indexed, `term`, `evidence_id` FK `evidence.id` indexed, `tf` int | Inverted index for BM25 evidence search; unique `(workspace_id, term, evidence_id)`. Maintained on evidence writes and rebuildable via `/api/v1/admin/index/rebuild`. |

### Entities & Graph

| Table | Columns | Notes |
|---|---|---|
| `entities` | `id` PK, `workspace_id` FK indexed, `type`, `normalized_value`, `display_value`, `confidence`, `verification`, `meta` JSON, `first_seen`, `last_seen` | Unique `(workspace_id, type, normalized_value)`; index `ix_entity_ws_type`. Types include domain, ip, url, organization, certificate, vulnerability, document, email, phone, username, crypto_address, location, person, etc. `meta.geo` on IPs is observed geolocation; derived domain geo carries `geo_source=derived_from_resolved_ip`. Merge is same-type only. |
| `relationships` | `id` PK, `workspace_id` FK indexed, `investigation_id` FK nullable indexed, `source_entity_id` FK `entities.id` indexed, `target_entity_id` FK `entities.id` indexed, `type`, `confidence`, `evidence_ids` JSON list, `first_seen`, `last_seen` | Unique per `(workspace_id, source, target, type)`. Evidence-backed observations (e.g. `resolves_to`, `presents`, `issued_for`, `subdomain_of`, `mx_to`, `ns_to`, `references`, `hosts`, `located_at`); never ownership assertions. |

### Monitoring

| Table | Columns | Notes |
|---|---|---|
| `watches` | `id` PK, `workspace_id` FK indexed, `user_id` FK `users.id` nullable, `target`, `normalized_target`, `target_type`, `created_at` | Deduped per workspace/target. |
| `observations` | `id` PK, `workspace_id` FK indexed, `watch_id` FK `watches.id` nullable indexed, `target`, `source_id`, `value_hash`, `meta` JSON, `evidence_id` FK `evidence.id` nullable, `collected_at` | Latest observed snapshot value for change detection. |
| `alerts` | `id` PK, `workspace_id` FK indexed, `watch_id` FK `watches.id` nullable, `target`, `change_type`, `old_value`, `new_value`, `dedupe_hash` unique (with workspace), `evidence_id` FK nullable, `created_at` | Alerts are deduplicated; first watch run sets the baseline without alerts. |

### Reports, AI, Benchmarks, Jobs

| Table | Columns | Notes |
|---|---|---|
| `reports` | `id` PK, `workspace_id` FK indexed, `investigation_id` FK `investigations.id` nullable indexed, `title`, `body`, `status`, `version`, `created_by` FK `users.id` nullable, `created_at`, `updated_at` | Persisted authorable reports; `version` increments on PATCH. |
| `report_versions` | `id` PK, `report_id` FK `reports.id` indexed, `version`, `title`, `body`, `status`, `created_by` FK nullable, `created_at` | Immutable snapshot of each report version. |
| `agent_runs` | `id` PK, `workspace_id` FK indexed, `user_id` FK nullable, `agent_name` (`planner`/`extractor`/`verifier`/`graph_analyst`/`report_writer`), `target`, `status`, `output` JSON, `created_at` | Deterministic agent outputs per free-text collection; listed in Control Center (`/api/v1/admin/agents/runs`). |
| `eval_runs` | `id` PK, `workspace_id` FK nullable indexed, `triggered_by` FK `users.id` nullable, `summary` JSON, `cases` JSON, `created_at` | Eval harness results (5 deterministic cases). |
| `benchmark_runs` | `id` PK, `workspace_id` FK nullable indexed, `triggered_by` FK `users.id` nullable, `summary` JSON, `metrics` JSON, `created_at` | Latency distributions, concurrent search, report generation timings. |
| `jobs` | `id` PK, `workspace_id` FK indexed, `kind` (`collect`/`monitor`), `payload` JSON, `status` (`queued`/`running`/`succeeded`/`failed`/`cancelled`), `result` JSON, `error`, `created_by` FK nullable, `created_at`, `started_at`, `finished_at` | Durable queue; atomic claim by scheduler. |
| `model_usage` | `id` PK, `workspace_id` FK nullable indexed, `user_id` FK nullable, `provider`, `model`, `mode`, `prompt_tokens`, `completion_tokens`, `est_cost_usd`, `created_at` | Recorded per LLM call; summarized by `/api/v1/admin/usage/summary`. |

### Audit

| Table | Columns | Notes |
|---|---|---|
| `audit_events` | `id` PK, `workspace_id` FK indexed, `user_id` FK nullable, `action`, `detail` JSON, `prev_hash`, `hash`, `created_at` | Per-workspace SHA-256 hash chain; `GET /api/v1/audit` recomputes `chain_valid`. Concurrent writes are not serialized (ordering caveat). |

## Deletion, Retention, Cascade Notes

- `DELETE /api/v1/evidence/{id}` removes search index rows and the evidence row; it is audited (`evidence.delete`).
- `POST /api/v1/admin/retention/run` deletes evidence older than the given days for a workspace (platform admin + workspace admin) and removes its index rows.
- `DELETE /api/v1/workspaces/{id}` is owner-only and cascades workspace-scoped data (members, investigations, evidence, entities, relationships, watches/observations/alerts, reports/versions, jobs, agent/eval/benchmark runs, search terms, audit events). SQLite enforces declared foreign keys; cascade deletion is implemented in application code.
- Uploaded files are not stored on disk: content is parsed and stored as hashed evidence excerpts/metadata.

## Migrations

| Revision | Purpose |
|---|---|
| `0001_initial` | Initial schema (core tables). |
| `0002_enterprise` | Adds the enterprise/control-plane columns and tables missing on pre-existing databases (`users` MFA/verification columns, `auth_token_requests`, `jobs`, `search_terms`, `model_usage`, `eval_runs`, `benchmark_runs`, `agent_runs`, `reports`/`report_versions`, etc.). |

Existing databases are stamped/upgraded to head automatically at API startup; the Control Center shows Alembic status and can run migrations. A real pre-upgrade database was upgraded in place with account data preserved (`alembic_version=0002_enterprise`).
