"""SQLAlchemy models and database bootstrap (Phase 1).

Tables: ``scans``, ``targets``, ``findings``, ``remediations``, ``ai_calls``,
``exploit_validations``, ``audit_log``, ``evidence``.

Migrations live in ``firmstrike/migrations`` and are applied with
``firmstrike db migrate`` (alembic); ``firmstrike db init`` creates the
schema directly from the metadata and stamps alembic at ``head``.
"""

from __future__ import annotations

import datetime as dt
import uuid
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    func,
    select,
    text,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from firmstrike.core.paths import default_db_url


class Base(DeclarativeBase):
    """Declarative base for every FIRMSTRIKE table."""


def _utcnow() -> dt.datetime:
    """Return the current UTC time (naive, for SQLite storage)."""
    return dt.datetime.now(dt.UTC).replace(tzinfo=None)


class Scan(Base):
    """One analysis run over a firmware image."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)
    firmware_path: Mapped[str] = mapped_column(Text)
    profile: Mapped[str] = mapped_column(String(64), default="etsi-303-645")
    status: Mapped[str] = mapped_column(String(32), default="created")
    options: Mapped[dict[str, Any] | None] = mapped_column("options", JSON, nullable=True)


class Target(Base):
    """A scanned/attacked target (device, ip, domain, radio, ...)."""

    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)
    kind: Mapped[str] = mapped_column(String(32))
    identifier: Mapped[str] = mapped_column(Text)
    details: Mapped[dict[str, Any] | None] = mapped_column("details", JSON, nullable=True)


class Finding(Base):
    """A security finding with evidence (FS-YYYY-NNNN identifiers)."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    scan_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("scans.id"), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)
    module: Mapped[str] = mapped_column(String(16), default="m2")
    kind: Mapped[str] = mapped_column(String(64), default="generic")
    severity: Mapped[str] = mapped_column(String(16), default="info")
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text, default="")
    secret_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict[str, Any] | None] = mapped_column("details", JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="open")


class Remediation(Base):
    """A generated patch with its build/regression verification flags."""

    __tablename__ = "remediations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)
    finding_id: Mapped[str] = mapped_column(String(32), ForeignKey("findings.id"))
    strategy: Mapped[str] = mapped_column(String(64))
    patch_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    build_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    regression_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    rollback_plan: Mapped[str | None] = mapped_column(Text, nullable=True)


class AiCall(Base):
    """Trace of one AI provider call (tokens, cost, redaction, hashes)."""

    __tablename__ = "ai_calls"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)
    scan_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("scans.id"), nullable=True)
    provider: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(128))
    tokens_in: Mapped[int] = mapped_column(Integer, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    redacted: Mapped[bool] = mapped_column(Boolean, default=True)
    prompt_hash: Mapped[str] = mapped_column(String(64), default="")
    response_hash: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(16), default="ok")  # ok|error|skipped|budget
    error: Mapped[str] = mapped_column(Text, default="")


class ExploitValidation(Base):
    """A reproduced PoC with the observed signal (M10, Phase 5)."""

    __tablename__ = "exploit_validations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)
    finding_id: Mapped[str] = mapped_column(String(32), ForeignKey("findings.id"))
    poc_path: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(32), default="emulation")
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    signal: Mapped[str | None] = mapped_column(String(64), nullable=True)
    environment: Mapped[str | None] = mapped_column(Text, nullable=True)
    verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)


class AuditEntry(Base):
    """One tamper-evident audit record (hash chain + GPG signature)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(128))
    target: Mapped[str] = mapped_column(Text)
    decision: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(Text, default="")
    hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(Text, default="")


class Evidence(Base):
    """A stored evidence file (hash-verified on every read)."""

    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"))
    path: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    original_name: Mapped[str] = mapped_column(Text, default="")


def create_default_engine() -> Engine:
    """Create an engine for the default (or ``FIRMSTRIKE_DB``) database."""
    url = default_db_url()
    if url.startswith("sqlite"):
        Path(url.split("///", 1)[1]).parent.mkdir(parents=True, exist_ok=True)
    return create_engine(url, future=True)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a session factory bound to ``engine``."""
    return sessionmaker(bind=engine, expire_on_commit=False)


def init_db(engine: Engine) -> None:
    """Create every table from the metadata (``firmstrike db init``)."""
    Base.metadata.create_all(engine)


def _alembic_config(url: str) -> Config:
    """Build an alembic Config pointing at the packaged migrations."""
    migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
    cfg = Config()
    cfg.set_main_option("script_location", str(migrations_dir))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


def stamp_head(url: str) -> None:
    """Mark an existing schema as fully migrated (``alembic stamp head``)."""
    from firmstrike.core.errors import ConfigurationError

    try:
        command.stamp(_alembic_config(url), "head")
    except Exception as exc:  # alembic raises its own error hierarchy
        raise ConfigurationError(f"alembic stamp failed: {exc}") from exc


def migrate(url: str) -> str:
    """Apply all pending migrations; return the current revision id."""
    from firmstrike.core.errors import ConfigurationError

    cfg = _alembic_config(url)
    try:
        command.upgrade(cfg, "head")
        with create_engine(url, future=True).connect() as connection:
            row = connection.execute(text("SELECT version_num FROM alembic_version")).first()
    except Exception as exc:  # alembic raises its own error hierarchy
        raise ConfigurationError(f"alembic upgrade failed: {exc}") from exc
    return str(row[0]) if row is not None else "head"


def generate_finding_id(session: Session, *, year: int | None = None) -> str:
    """Return the next ``FS-YYYY-NNNN`` identifier for ``year``."""
    current_year = year if year is not None else dt.datetime.now(dt.UTC).year
    prefix = f"FS-{current_year}-"
    existing = session.scalar(
        select(func.count()).select_from(Finding).where(Finding.id.startswith(prefix))
    )
    return f"{prefix}{(existing or 0) + 1:04d}"
