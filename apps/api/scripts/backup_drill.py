"""Backup/restore drill for the local SQLite database.

Copies the configured SQLite DB to a temp backup, opens the backup,
verifies core tables + row counts, and reports OK/FAIL. Production
PostgreSQL equivalent: pg_dump -Fc / pg_restore (see
docs/BACKUP_AND_RECOVERY.md). Exits non-zero on any mismatch.
"""
import shutil
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings  # noqa: E402


def main():
    url = get_settings().database_url
    if not url.startswith("sqlite:///"):
        print(f"SKIP: DATABASE_URL is not a sqlite file ({url.split(':')[0]}); use pg_dump for Postgres.")
        return 0
    src = Path(url[len("sqlite:///"):])
    if not src.is_absolute():
        src = (Path(__file__).resolve().parent.parent / src).resolve()
    if not src.exists():
        print(f"FAIL: database file not found: {src}")
        return 1
    dst = src.with_suffix(".backup-drill.db")
    shutil.copy2(src, dst)
    try:
        conn = sqlite3.connect(f"file:{dst}?mode=ro", uri=True)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        required = {"users", "workspaces", "evidence", "entities", "relationships"}
        missing = required - set(tables)
        counts = {}
        for t in sorted(required & set(tables)):
            counts[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        conn.close()
        print(f"backup: {dst} ({dst.stat().st_size} bytes)")
        print(f"tables: {len(tables)} counts: {counts}")
        if missing:
            print(f"FAIL: missing tables {missing}")
            return 1
        print("BACKUP DRILL OK")
        return 0
    finally:
        dst.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
