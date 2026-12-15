"""EvidenceStore — hash-verified local evidence storage (Phase 1).

Files are copied under ``FIRMSTRIKE_HOME/evidence/<scan_id>/`` with their
SHA-256 recorded in the ``evidence`` table. :meth:`EvidenceStore.get`
re-hashes the file on every read and raises on any mismatch.
"""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from firmstrike.core.db import Evidence, make_session_factory
from firmstrike.core.errors import EvidenceIntegrityError, FirmstrikeError
from firmstrike.core.paths import evidence_dir

_CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of a file (streamed)."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


class EvidenceStore:
    """Store and verify evidence files, tracked in the ``evidence`` table."""

    def __init__(
        self,
        base_dir: Path | None = None,
        *,
        session_factory: sessionmaker[Session] | None = None,
    ) -> None:
        """Use ``base_dir`` (default ``FIRMSTRIKE_HOME/evidence``)."""
        self.base_dir = base_dir or evidence_dir()
        if session_factory is None:
            from firmstrike.core.db import create_default_engine

            session_factory = make_session_factory(create_default_engine())
        self.session_factory = session_factory

    def store(self, path: Path | str, scan_id: str) -> str:
        """Copy ``path`` into the store for ``scan_id``; return the evidence id.

        Records SHA-256 + size in the database. Raises if the source is
        missing (never stores unverifiable material).
        """
        source = Path(path)
        if not source.is_file():
            raise FirmstrikeError(f"evidence source not found: {source}")
        digest = sha256_file(source)
        evidence_id = uuid.uuid4().hex
        target_dir = self.base_dir / scan_id
        target_dir.mkdir(parents=True, exist_ok=True)
        destination = target_dir / f"{evidence_id}{source.suffix}"
        destination.write_bytes(source.read_bytes())
        record = Evidence(
            id=evidence_id,
            scan_id=scan_id,
            path=str(destination),
            sha256=digest,
            size=destination.stat().st_size,
            original_name=source.name,
        )
        with self.session_factory() as session:
            session.add(record)
            session.commit()
        return evidence_id

    def get(self, evidence_id: str) -> Path:
        """Return the evidence path after re-verifying its hash."""
        with self.session_factory() as session:
            record = session.get(Evidence, evidence_id)
            if record is None:
                raise EvidenceIntegrityError(f"unknown evidence id: {evidence_id}")
            stored_hash = record.sha256
            path = Path(record.path)
        if not path.is_file():
            raise EvidenceIntegrityError(f"evidence file missing: {path}")
        actual = sha256_file(path)
        if actual != stored_hash:
            raise EvidenceIntegrityError(
                f"evidence tamper detected for {evidence_id}: "
                f"stored {stored_hash[:12]}…, found {actual[:12]}…"
            )
        return path

    def verify_all(self) -> list[str]:
        """Return the list of evidence ids whose hash no longer matches."""
        corrupted: list[str] = []
        with self.session_factory() as session:
            records = list(session.query(Evidence).all())
        for record in records:
            path = Path(record.path)
            if not path.is_file() or sha256_file(path) != record.sha256:
                corrupted.append(record.id)
        return corrupted
