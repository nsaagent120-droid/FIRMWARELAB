"""aial ai_calls status and error

Revision ID: c842eb5ff43c
Revises: 53e0baa6841a
Create Date: 2026-12-15
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c842eb5ff43c"
down_revision = "53e0baa6841a"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add attempt status + error detail to the ai_calls audit table."""
    with op.batch_alter_table("ai_calls") as batch:
        batch.add_column(
            sa.Column("status", sa.String(length=16), nullable=False, server_default="ok")
        )
        batch.add_column(sa.Column("error", sa.Text(), nullable=False, server_default=""))


def downgrade() -> None:
    """Remove the status/error columns."""
    with op.batch_alter_table("ai_calls") as batch:
        batch.drop_column("error")
        batch.drop_column("status")
