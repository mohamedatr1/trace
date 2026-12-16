"""Job leases / retry bookkeeping on jobs and CollectionRun.job_id.

Adds jobs.worker_id, jobs.lease_expires_at, jobs.heartbeat_at, jobs.attempts,
jobs.max_attempts, and collection_runs.job_id (+ index). Idempotent: columns
and indexes are added only when absent, matching the 0002 style. Portable
across SQLite and PostgreSQL.
"""
import sqlalchemy as sa
from alembic import op

revision = "0003_job_leases"
down_revision = "0002_enterprise"
branch_labels = None
depends_on = None


def _add_column_if_missing(table: str, column: sa.Column) -> bool:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return False
    existing = {c["name"] for c in inspector.get_columns(table)}
    if column.name in existing:
        return False
    op.add_column(table, column)
    return True


def upgrade() -> None:
    _add_column_if_missing(
        "jobs", sa.Column("worker_id", sa.String(length=128), nullable=True))
    _add_column_if_missing(
        "jobs", sa.Column("lease_expires_at", sa.DateTime(), nullable=True))
    _add_column_if_missing(
        "jobs", sa.Column("heartbeat_at", sa.DateTime(), nullable=True))
    _add_column_if_missing(
        "jobs", sa.Column("attempts", sa.Integer(), nullable=False,
                          server_default=sa.text("0")))
    _add_column_if_missing(
        "jobs", sa.Column("max_attempts", sa.Integer(), nullable=False,
                          server_default=sa.text("3")))
    _add_column_if_missing(
        "collection_runs", sa.Column("job_id", sa.String(length=32), nullable=True))

    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "collection_runs" in inspector.get_table_names():
        columns = {c["name"] for c in inspector.get_columns("collection_runs")}
        indexes = {i["name"] for i in inspector.get_indexes("collection_runs")}
        if "job_id" in columns and "ix_collection_runs_job_id" not in indexes:
            op.create_index(
                "ix_collection_runs_job_id", "collection_runs", ["job_id"],
                unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())
    if "collection_runs" in tables:
        columns = {c["name"] for c in inspector.get_columns("collection_runs")}
        indexes = {i["name"] for i in inspector.get_indexes("collection_runs")}
        if "ix_collection_runs_job_id" in indexes:
            op.drop_index("ix_collection_runs_job_id", table_name="collection_runs")
        if "job_id" in columns:
            with op.batch_alter_table("collection_runs") as batch_op:
                batch_op.drop_column("job_id")
    if "jobs" in tables:
        columns = {c["name"] for c in inspector.get_columns("jobs")}
        drop_cols = [c for c in ("worker_id", "lease_expires_at", "heartbeat_at",
                                 "attempts", "max_attempts") if c in columns]
        if drop_cols:
            with op.batch_alter_table("jobs") as batch_op:
                for col in drop_cols:
                    batch_op.drop_column(col)
