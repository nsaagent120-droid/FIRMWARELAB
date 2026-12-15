"""Alembic environment for FIRMSTRIKE migrations (programmatic config).

``firmstrike.core.db`` points ``script_location`` here and injects the
database URL; this file only wires the connection to the model metadata.
"""

from __future__ import annotations

from alembic import context
from sqlalchemy import create_engine

from firmstrike.core.db import Base

config = context.config
target_metadata = Base.metadata


def run_migrations() -> None:
    """Run migrations against the URL configured by ``core.db``."""
    url = config.get_main_option("sqlalchemy.url")
    if url is None:
        raise RuntimeError("sqlalchemy.url is not configured")
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                render_as_batch=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


run_migrations()
