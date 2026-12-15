"""EvidenceStore tests — hashing, tamper detection, DB bookkeeping."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from firmstrike.core.db import Base, Evidence
from firmstrike.core.errors import EvidenceIntegrityError, FirmstrikeError
from firmstrike.core.evidence import EvidenceStore, sha256_file


def _store(tmp_path: Path) -> EvidenceStore:
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'evidence.db'}", future=True)
    Base.metadata.create_all(engine)
    factory: sessionmaker[Session] = sessionmaker(bind=engine, expire_on_commit=False)
    return EvidenceStore(tmp_path / "store", session_factory=factory)


def test_store_and_get_roundtrip(tmp_path: Path) -> None:
    """ACCEPTANCE: store() then get() returns the identical file."""
    store = _store(tmp_path)
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"FIRMWARE-CONTENT-1234")

    evidence_id = store.store(source, scan_id="scan-1")
    recovered = store.get(evidence_id)
    assert recovered.read_bytes() == b"FIRMWARE-CONTENT-1234"
    assert recovered.parent.name == "scan-1"

    with store.session_factory() as session:
        record = session.get(Evidence, evidence_id)
        assert record is not None
        assert record.sha256 == sha256_file(recovered)
        assert record.size == len(b"FIRMWARE-CONTENT-1234")
        assert record.original_name == "firmware.bin"


def test_tampered_file_is_detected(tmp_path: Path) -> None:
    """ACCEPTANCE: modifying a stored file breaks get() (tamper detected)."""
    store = _store(tmp_path)
    source = tmp_path / "dump.bin"
    source.write_bytes(b"original")
    evidence_id = store.store(source, scan_id="scan-1")

    stored_path = store.get(evidence_id)
    stored_path.write_bytes(b"tampered!")

    with pytest.raises(EvidenceIntegrityError, match="tamper detected"):
        store.get(evidence_id)


def test_missing_file_is_detected(tmp_path: Path) -> None:
    """A deleted evidence file raises EvidenceIntegrityError."""
    store = _store(tmp_path)
    source = tmp_path / "gone.bin"
    source.write_bytes(b"x")
    evidence_id = store.store(source, scan_id="scan-1")
    store.get(evidence_id).unlink()
    with pytest.raises(EvidenceIntegrityError, match="missing"):
        store.get(evidence_id)


def test_unknown_id_raises(tmp_path: Path) -> None:
    """Unknown evidence ids are a typed integrity error."""
    store = _store(tmp_path)
    with pytest.raises(EvidenceIntegrityError, match="unknown evidence id"):
        store.get("does-not-exist")


def test_missing_source_raises(tmp_path: Path) -> None:
    """Storing a non-existent source fails loudly (no silent no-op)."""
    store = _store(tmp_path)
    with pytest.raises(FirmstrikeError, match="source not found"):
        store.store(tmp_path / "absent.bin", scan_id="scan-1")


def test_verify_all_reports_corrupted(tmp_path: Path) -> None:
    """verify_all() lists exactly the corrupted evidence ids."""
    store = _store(tmp_path)
    good = tmp_path / "good.bin"
    good.write_bytes(b"good")
    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"bad")
    id_good = store.store(good, scan_id="scan-1")
    id_bad = store.store(bad, scan_id="scan-1")

    assert store.verify_all() == []
    store.get(id_bad).write_bytes(b"modified")
    assert store.verify_all() == [id_bad]
    assert id_good not in store.verify_all()


def test_multiple_scans_are_isolated(tmp_path: Path) -> None:
    """Evidence files land in per-scan directories."""
    store = _store(tmp_path)
    source = tmp_path / "a.bin"
    source.write_bytes(b"data")
    first = store.store(source, scan_id="scan-A")
    second = store.store(source, scan_id="scan-B")
    assert first != second
    assert store.get(first).parent.name == "scan-A"
    assert store.get(second).parent.name == "scan-B"

    with store.session_factory() as session:
        rows = list(session.scalars(select(Evidence)))
        assert {row.scan_id for row in rows} == {"scan-A", "scan-B"}
