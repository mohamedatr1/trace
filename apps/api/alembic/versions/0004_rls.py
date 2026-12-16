"""Alembic migration: enable PostgreSQL Row-Level Security on tenant tables.

Only runs on PostgreSQL; SQLite is a no-op. Idempotent: policies are dropped
before recreation and missing tables are skipped gracefully.
"""
from alembic import op

revision = "0004_rls"
down_revision = "0003_job_leases"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    from app import rls

    rls.enable_rls(bind)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    from app import rls

    rls.disable_rls(bind)
