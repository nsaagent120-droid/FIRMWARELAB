"""Tamper-evident audit log (Phase 1).

Every entry's ``hash`` is ``SHA-256(fields + previous hash)`` forming a
chain ordered by ``id``; every entry is GPG-signed over its hash. Verification
replays the chain and re-checks each signature — any modification, deletion
or forged signature is detected (fail-closed).
"""

from __future__ import annotations

import datetime as dt
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from firmstrike.core.db import AuditEntry, create_default_engine, make_session_factory
from firmstrike.core.errors import AuditIntegrityError
from firmstrike.core.signing import GpgSignatureProvider, SignatureProvider

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class VerificationReport:
    """Outcome of :meth:`AuditLogger.verify`."""

    ok: bool
    checked: int
    errors: list[str] = field(default_factory=list)


def compute_hash(entry: AuditEntry, previous_hash: str) -> str:
    """Return the chain hash for ``entry`` given the previous hash."""
    payload = "|".join(
        [
            entry.timestamp.isoformat(),
            entry.scan_id or "",
            entry.action,
            entry.target,
            entry.decision,
            entry.reason,
            previous_hash,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLogger:
    """Append-only audit writer/verifier bound to a session factory."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        provider: SignatureProvider | None = None,
    ) -> None:
        """Use ``provider`` for signatures (defaults to external GPG)."""
        self.session_factory = session_factory
        self.provider: SignatureProvider = provider or GpgSignatureProvider()

    @classmethod
    def default(cls) -> AuditLogger:
        """Logger on the default database with the GPG provider."""
        factory = make_session_factory(create_default_engine())
        return cls(factory)

    @classmethod
    def on_path(
        cls, db_path: Path | str, *, provider: SignatureProvider | None = None
    ) -> AuditLogger:
        """Logger on a specific SQLite file (used by tests and the CLI)."""
        from sqlalchemy import create_engine

        engine = create_engine(f"sqlite+pysqlite:///{db_path}", future=True)
        return cls(make_session_factory(engine), provider=provider)

    def log(
        self,
        action: str,
        target: str,
        decision: str,
        reason: str = "",
        *,
        scan_id: str | None = None,
        timestamp: dt.datetime | None = None,
    ) -> AuditEntry:
        """Append one signed entry (caller-visible id after commit)."""
        with self.session_factory() as session:
            previous = session.scalar(select(AuditEntry).order_by(AuditEntry.id.desc()).limit(1))
            entry = AuditEntry(
                timestamp=timestamp or dt.datetime.now(dt.UTC).replace(tzinfo=None),
                scan_id=scan_id,
                action=action,
                target=target,
                decision=decision,
                reason=reason,
                hash="",
                signature="",
            )
            entry.hash = compute_hash(
                entry, previous.hash if previous is not None else GENESIS_HASH
            )
            entry.signature = self.provider.sign(entry.hash.encode("utf-8")).decode(
                "utf-8", errors="replace"
            )
            session.add(entry)
            session.commit()
            session.refresh(entry)
        return entry

    def entries(self) -> list[AuditEntry]:
        """Return every entry ordered by chain position."""
        with self.session_factory() as session:
            return list(session.scalars(select(AuditEntry).order_by(AuditEntry.id)))

    def verify(self) -> VerificationReport:
        """Replay the hash chain and verify every signature (fail-closed)."""
        errors: list[str] = []
        entries = self.entries()
        previous = GENESIS_HASH
        for entry in entries:
            expected = compute_hash(entry, previous)
            if entry.hash != expected:
                errors.append(
                    f"chain broken at entry #{entry.id}: stored hash does not match content"
                )
                return VerificationReport(ok=False, checked=len(entries), errors=errors)
            previous = entry.hash
        for entry in entries:
            try:
                valid = self.provider.verify(
                    entry.hash.encode("utf-8"), entry.signature.encode("utf-8")
                )
            except Exception as exc:  # fail-closed: any verify failure is fatal
                errors.append(f"signature check failed at entry #{entry.id}: {exc}")
                return VerificationReport(ok=False, checked=len(entries), errors=errors)
            if not valid:
                errors.append(f"invalid signature at entry #{entry.id}")
                return VerificationReport(ok=False, checked=len(entries), errors=errors)
        return VerificationReport(ok=True, checked=len(entries), errors=[])

    def export_json(self) -> list[dict[str, Any]]:
        """Return every entry as JSON-serialisable dictionaries."""
        return [
            {
                "id": entry.id,
                "timestamp": entry.timestamp.isoformat(),
                "scan_id": entry.scan_id,
                "action": entry.action,
                "target": entry.target,
                "decision": entry.decision,
                "reason": entry.reason,
                "hash": entry.hash,
                "signature": entry.signature,
            }
            for entry in self.entries()
        ]


def verify_or_raise(logger: AuditLogger) -> VerificationReport:
    """Verify the chain and raise :class:`AuditIntegrityError` on failure."""
    report = logger.verify()
    if not report.ok:
        raise AuditIntegrityError("; ".join(report.errors))
    return report
