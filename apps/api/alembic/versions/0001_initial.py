"""Initial schema: create all TRACE tables (idempotent via checkfirst).

Existing databases created by init_db/create_all upgrade cleanly: tables
that already exist are left untouched.
"""
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    import app.models  # noqa: F401  (register mappers)
    from app.db import Base

    Base.metadata.create_all(bind=op.get_bind(), checkfirst=True)


def downgrade() -> None:
    import app.models  # noqa: F401
    from app.db import Base

    Base.metadata.drop_all(bind=op.get_bind(), checkfirst=True)
