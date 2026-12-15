"""Filesystem locations used by FIRMSTRIKE.

Everything lives under ``FIRMSTRIKE_HOME`` (default ``~/.firmstrike``) so the
tool never writes outside its own directory and tests can redirect it with a
single environment variable.
"""

from __future__ import annotations

import os
from pathlib import Path


def firmstrike_home() -> Path:
    """Return the FIRMSTRIKE home directory (not created by this function)."""
    override = os.environ.get("FIRMSTRIKE_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".firmstrike"


def default_db_path() -> Path:
    """Return the path of the default SQLite database file."""
    override = os.environ.get("FIRMSTRIKE_DB")
    if override:
        return Path(override).expanduser()
    return firmstrike_home() / "firmstrike.db"


def default_db_url() -> str:
    """Return the SQLAlchemy URL for the default database."""
    return f"sqlite+pysqlite:///{default_db_path()}"


def evidence_dir() -> Path:
    """Return the local evidence store directory."""
    return firmstrike_home() / "evidence"
