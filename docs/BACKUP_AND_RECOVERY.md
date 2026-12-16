# TRACE Backup and Recovery

**Last updated:** 2026-12-16
**Verified?** **Yes, both SQLite and PostgreSQL drills were executed on this host (2026-12-16).** The SQLite backup drill (`apps/api/scripts/backup_drill.py`) passed and the dashboard backup endpoint ran during admin QA. The PostgreSQL drill (`apps/api/scripts/pg_restore_drill.py`) ran against PostgreSQL 16 at `127.0.0.1:55432`: `alembic upgrade head` → `0004_rls` (25 tables, RLS enabled+forced on 19, 19 policies), seeded realistic data (2 users, 3 workspaces, investigation, 2 evidence rows, entities/relationships, watch/alert, report v2, jobs, model_usage, 14 audit events with valid chains), real `adminops.run_backup()` (`pg_dump -Fc`, 88,813 bytes, 6.8 s), dropped the source DB, restored with `pg_restore --no-owner --no-privileges --exit-on-error` (2.4 s, exit 0), verified every table's row counts matched, `alembic_version = 0004_rls`, 19 RLS policies enabled+forced, both audit chains valid, and a fresh app process booted against the restored DB with `/health` 200 and `ensure_stamped` a no-op (3.7 s). Total drill time ~101 s, exit 0. See [`../STATUS.md`](../STATUS.md) Evidence Log for the recorded run.

## What Must Be Backed Up

| Item | Where | Why | Notes |
|---|---|---|---|
| Primary database | PostgreSQL database `trace` (production) or SQLite file `apps/api/trace.db` (dev) | All workspace, investigation, evidence, entities, relationships, watches/alerts, jobs, reports/versions, users (hashes, MFA secrets encrypted), sessions (hashes), audit chain, settings | SQLite runs in WAL mode; back up the DB safely (use the API backup endpoint or `sqlite3 .backup`, not a raw copy while running) |
| Secret encryption key | `TRACE_SECRET_KEY` env var or gitignored `apps/api/.secret_key` | Decrypts dashboard-managed secret settings (`enc:v1:`) | Store separately from backups (e.g., secret manager); without it encrypted secrets are unrecoverable |
| Environment/config | Host env file / `.env.local` | Reproduces the deployment (ports, origins, proxy/Tor, SMTP, OIDC) | Never commit; store encrypted |
| Proxy/TLS/service configs | Host files generated from Control Center | Reproducible deployment | Regenerable from `/api/v1/admin/deployment/configs` |
| Tor bundle | `apps/api/tools/tor/` (gitignored) | `.onion` collection | Re-fetchable with `scripts/download_tor.py` |
| Application source | Git commit / repository | Redeploy | Pin to a commit/tag |

No raw fetched page bodies or uploaded files are stored outside the database; evidence is stored as hashed excerpts and metadata in `evidence`. Backups therefore cover all application data.

## Automatic and Dashboard Backups

- Set `BACKUP_ENABLED=true` (Settings/env) to have the worker scheduler run backups on its cycle. Default is off.
- Dashboard: **Control Center → Run backup** (`POST /api/v1/admin/backup/run`). It writes a timestamped backup under `apps/api/backups/` and returns `{kind, path, bytes}`: SQLite uses `VACUUM INTO` (consistent while running); PostgreSQL uses `pg_dump -Fc` (requires `pg_dump` on the host, otherwise returns 503). It keeps the **most recent 14** backups and is audited (`admin.backup.run`). It ran successfully on SQLite in browser QA.
- The install drill (`POST /api/v1/admin/deployment/drill`) also creates a real backup as part of its checks.
- Include `apps/api/backups/` in your external backup/offsite rotation. Backups include encrypted secrets and credential hashes — treat them as sensitive and encrypt them at rest.

## Restore Drill: SQLite (verified)

`apps/api/scripts/backup_drill.py` copies the SQLite database and verifies it can be opened with expected tables and row counts. Re-run it after schema changes.

Manual SQLite restore:

1. Stop the API process.
2. Preserve the current DB file (e.g., `trace.db.bak`) and remove stale `-wal`/`-shm` files for the target.
3. Copy the verified backup over `trace.db` (same absolute path as `DATABASE_URL`).
4. Start the API; startup upgrades to Alembic head if needed.
5. Verify: `GET /health`, login, `/api/v1/audit` (`chain_valid: true`), evidence/entity counts, Dashboard preflight.

## Backup: PostgreSQL (native)

```bash
# Custom-format dump (includes schema + data, restorable with pg_restore)
pg_dump -Fc -U trace -h 127.0.0.1 -d trace -f trace-$(date +%Y%m%d-%H%M).dump

# Plain SQL alternative
pg_dump -U trace -h 127.0.0.1 -d trace > trace-$(date +%Y%m%d-%H%M).sql
```

Also back up the secret key separately (see above). The app's dashboard/scheduled backup shells out to `pg_dump -Fc` when PostgreSQL is configured (requires `pg_dump` on PATH; artifacts land in `apps/api/backups/trace-*.dump`, newest 14 kept), so you can use it directly or schedule your own `pg_dump` via cron/Task Scheduler and rotate/offsite the artifacts.

## Restore Drill: PostgreSQL (verified procedure + executed drill)

Run the reproducible drill script from the repository root with the API venv Python and `pg_dump`/`pg_restore` available (set `PG_BIN` or `PATH` to the PostgreSQL `bin` directory; override connection defaults with `PGHOST`/`PGPORT`/`PGUSER` if not using `127.0.0.1:55432` / `postgres`):

```powershell
apps\api\.venv\Scripts\python.exe apps\api\scripts\pg_restore_drill.py
```

The script creates throwaway databases (`trace_drill_src` → `trace_drill_restore`), runs the real Alembic migrations and `adminops.run_backup()`, restores with `pg_restore`, verifies row counts/RLS/audit chains/app boot, prints `PG_RESTORE_DRILL_RESULT=<json>` and exits 0 on success. It removes the drill dump and temporary files and drops both drill databases; existing backup files are preserved (restored if pruning occurred).

Manual procedure:

1. Stop the API process so no scheduler/writer is active.
2. Create a fresh database owned by the app role: `createdb -U postgres -O trace trace_restore` (or drop/recreate `trace` during a maintenance window).
3. Restore:
   - Custom format: `pg_restore -U trace -h 127.0.0.1 -d trace_restore --no-owner --role=trace trace-YYYYMMDD-HHMM.dump`
   - Plain SQL: `psql -U trace -h 127.0.0.1 -d trace_restore -f trace-YYYYMMDD-HHMM.sql`
4. Point `DATABASE_URL` at the restored database and start the API. Startup checks Alembic revision and upgrades to head if needed (`0004_rls`); the Control Center shows migration status.
5. Post-restore verification:
   - `GET /health` returns 200; login with an existing account (401-not-500 on wrong password).
   - `alembic_version` is at the expected head; `users`, `workspaces`, `evidence`, `entities` counts match the pre-backup expectations.
   - `GET /api/v1/audit?workspace_id=...` reports `chain_valid: true`.
   - Encrypted settings decrypt correctly (meaning the same secret key was restored) — check `GET /api/v1/admin/settings` shows `*_CONFIGURED`.
   - Run a copilot/extractive query and export a report.
6. Record the drill date, backup file, duration, and any discrepancies in the run log (the 2026-12-16 drill is recorded in [`../STATUS.md`](../STATUS.md)).

## Backup Retention and Security

- Keep backups encrypted at rest and restrict filesystem access; they contain password hashes, session hashes, MFA secrets (encrypted), audit events and all workspace OSINT.
- Apply your organization's retention schedule to backup artifacts; application-level `RETENTION_DAYS` purges live evidence, not historical backups.
- Store the secret encryption key separately from backups so one compromised artifact does not expose both.

## Recovery Point / Recovery Time Targets (template)

| Metric | Target | Notes |
|---|---|---|
| RPO | _TBD by operator_ (e.g., 24 h with daily dumps + scheduled app backups) | Depends on backup frequency |
| RTO | _TBD by operator_ | Drill measurements: backup 6.8 s, restore 2.4 s, verification+boot 6.2 s, total ~101 s for the seeded dataset on the local PostgreSQL 16 cluster; measure on your production host |
| Drill cadence | _TBD_ (recommended quarterly) | Record date, artifact, duration, result; re-run `pg_restore_drill.py` after schema changes |
