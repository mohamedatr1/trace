"""Enterprise tier schema: users.mfa_recovery_hashes + email_verified,
and creation of jobs/search_terms/model_usage/auth_token_requests/
agent_runs/app_settings/reports tables when missing.

Idempotent: columns are added only when absent (existing databases created
by create_all before these models existed upgrade cleanly, user data kept).
"""
import sqlalchemy as sa
from alembic import op

revision = "0002_enterprise"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def _add_column_if_missing(table: str, column: sa.Column):
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return
    existing = {c["name"] for c in inspector.get_columns(table)}
    if column.name not in existing:
        op.add_column(table, column)


def upgrade() -> None:
    import app.models  # noqa: F401
    from app.db import Base

    # New tables (jobs, search_terms, model_usage, auth_token_requests,
    # agent_runs, app_settings, reports, report_versions, eval/benchmark runs)
    Base.metadata.create_all(bind=op.get_bind(), checkfirst=True)
    # New users columns on pre-existing databases.
    _add_column_if_missing(
        "users", sa.Column("mfa_recovery_hashes", sa.JSON(), nullable=True))
    _add_column_if_missing(
        "users", sa.Column("email_verified", sa.Boolean(),
                           nullable=False, server_default=sa.false()))


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "users" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("users")}
        for col in ("email_verified", "mfa_recovery_hashes"):
            if col in existing:
                with op.batch_alter_table("users") as batch_op:
                    batch_op.drop_column(col)
