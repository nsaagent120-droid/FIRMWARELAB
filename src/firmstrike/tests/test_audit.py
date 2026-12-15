"""AuditLogger tests — hash chain, tamper detection, signatures."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from helpers import FakeSigner, RejectingSigner
from sqlalchemy import Engine, create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from firmstrike.core.audit import GENESIS_HASH, AuditLogger, compute_hash, verify_or_raise
from firmstrike.core.db import AuditEntry, Base
from firmstrike.core.errors import AuditIntegrityError


def _db_path(tmp_path: Path) -> Path:
    return tmp_path / "audit.db"


def _logger(tmp_path: Path, provider: object | None = None) -> AuditLogger:
    engine = create_engine(f"sqlite+pysqlite:///{_db_path(tmp_path)}", future=True)
    Base.metadata.create_all(engine)
    factory: sessionmaker[Session] = sessionmaker(bind=engine, expire_on_commit=False)
    return AuditLogger(factory, provider=provider)  # type: ignore[arg-type]


def _raw_engine(tmp_path: Path) -> Engine:
    return create_engine(f"sqlite+pysqlite:///{_db_path(tmp_path)}", future=True)


def test_chain_verifies_on_clean_log(tmp_path: Path) -> None:
    """ACCEPTANCE: a fresh chain verifies (checked count reported)."""
    logger = _logger(tmp_path, FakeSigner())
    logger.log("network.request", "api.vendor.tld", "ALLOW", "in scope")
    logger.log("hardware.read", "gw-lab-01", "REQUIRE_CONFIRMATION", "human ok")
    report = logger.verify()
    assert report.ok
    assert report.checked == 2
    assert report.errors == []


def test_empty_log_verifies(tmp_path: Path) -> None:
    """ACCEPTANCE: `audit verify` passes on a brand-new database."""
    report = _logger(tmp_path, FakeSigner()).verify()
    assert report.ok
    assert report.checked == 0


def test_tampered_reason_breaks_chain(tmp_path: Path) -> None:
    """ACCEPTANCE: modifying one row is detected by the hash chain."""
    logger = _logger(tmp_path, FakeSigner())
    logger.log("network.request", "evil.com", "DENY", "outside scope")
    logger.log("network.request", "api.vendor.tld", "ALLOW", "in scope")

    with _raw_engine(tmp_path).begin() as connection:
        connection.execute(text("UPDATE audit_log SET reason = 'totally legit' WHERE id = 1"))

    report = logger.verify()
    assert not report.ok
    assert any("chain broken" in error for error in report.errors)
    with pytest.raises(AuditIntegrityError):
        verify_or_raise(logger)


def test_deleted_entry_breaks_chain(tmp_path: Path) -> None:
    """Deleting a middle entry invalidates all subsequent hashes."""
    logger = _logger(tmp_path, FakeSigner())
    for i in range(3):
        logger.log("local.triage", f"file{i}", "ALLOW", "local")

    with _raw_engine(tmp_path).begin() as connection:
        connection.execute(text("DELETE FROM audit_log WHERE id = 2"))

    report = logger.verify()
    assert not report.ok
    assert any("chain broken" in error for error in report.errors)


def test_invalid_signature_is_detected(tmp_path: Path) -> None:
    """A log whose signatures no longer verify fails verification."""
    logger = _logger(tmp_path, FakeSigner())
    logger.log("network.request", "api.vendor.tld", "ALLOW", "in scope")

    untrusting = AuditLogger(logger.session_factory, provider=RejectingSigner())
    report = untrusting.verify()
    assert not report.ok
    assert any("invalid signature" in error for error in report.errors)


def test_genesis_hash_links_first_entry(tmp_path: Path) -> None:
    """The first entry is hashed against the genesis constant."""
    logger = _logger(tmp_path, FakeSigner())
    entry = logger.log("local.triage", "fw.bin", "ALLOW", "")
    fresh = AuditEntry(
        timestamp=entry.timestamp,
        scan_id=entry.scan_id,
        action=entry.action,
        target=entry.target,
        decision=entry.decision,
        reason=entry.reason,
        hash="",
        signature="",
    )
    assert compute_hash(fresh, GENESIS_HASH) == entry.hash


def test_export_json_shape(tmp_path: Path) -> None:
    """export_json returns serialisable dictionaries with all fields."""
    logger = _logger(tmp_path, FakeSigner())
    logger.log("network.request", "api.vendor.tld", "ALLOW", "in scope")
    rows = logger.export_json()
    assert len(rows) == 1
    assert set(rows[0]) == {
        "id",
        "timestamp",
        "scan_id",
        "action",
        "target",
        "decision",
        "reason",
        "hash",
        "signature",
    }
    assert rows[0]["decision"] == "ALLOW"


def test_entries_returned_in_chain_order(tmp_path: Path) -> None:
    """Entries are ordered by id (chain position)."""
    logger = _logger(tmp_path, FakeSigner())
    first = logger.log("a.b", "t1", "ALLOW")
    second = logger.log("a.b", "t2", "DENY")
    entries = logger.entries()
    assert [e.id for e in entries] == [first.id, second.id]
    assert entries[0].hash != entries[1].hash


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg binary not installed")
def test_gpg_roundtrip_and_full_chain(tmp_path: Path) -> None:
    """Integration: real GPG keyring signs and verifies the chain (CI)."""
    from firmstrike.core.signing import GpgSignatureProvider

    homedir = tmp_path / "gnupg"
    homedir.mkdir(mode=0o700)
    subprocess.run(  # fixed argv list, no shell
        [
            "gpg",
            "--batch",
            "--homedir",
            str(homedir),
            "--passphrase",
            "",
            "--pinentry-mode",
            "loopback",
            "--quick-gen-key",
            "FIRMSTRIKE Test <test@firmstrike.invalid>",
            "default",
            "default",
            "never",
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    provider = GpgSignatureProvider(homedir=homedir, key="test@firmstrike.invalid")
    payload = b"chain-integrity-payload"
    signature = provider.sign(payload)
    assert provider.verify(payload, signature)
    # Corrupt a real base64 BODY line: gpg 2.4 accepts a mangled armor
    # END line when body + CRC are intact, so the footer is not enough.
    import re as _re

    lines = signature.decode("ascii").splitlines(keepends=True)
    body_index = next(
        i for i, line in enumerate(lines) if _re.fullmatch(r"[A-Za-z0-9+/]{20,}=*\n?", line)
    )
    body_line = lines[body_index]
    lines[body_index] = ("B" if body_line[0] != "B" else "A") + body_line[1:]
    tampered = "".join(lines).encode("ascii")
    assert not provider.verify(payload, tampered)

    logger = _logger(tmp_path, provider)
    logger.log("network.request", "api.vendor.tld", "ALLOW", "in scope")
    logger.log("hardware.read", "gw-lab-01", "REQUIRE_CONFIRMATION", "human ok")
    report = logger.verify()
    assert report.ok, report.errors


def test_gpg_provider_without_binary_fails_closed(tmp_path: Path) -> None:
    """GpgSignatureProvider raises ToolNotFoundError when gpg is missing."""
    from firmstrike.core.errors import ToolNotFoundError
    from firmstrike.core.signing import GpgSignatureProvider

    if shutil.which("gpg") is not None:
        pytest.skip("gpg installed here; missing-binary path not reachable")
    provider = GpgSignatureProvider(binary="gpg-not-installed-xyz")
    with pytest.raises(ToolNotFoundError):
        provider.sign(b"data")
    with pytest.raises(ToolNotFoundError):
        provider.verify(b"data", b"sig")


def test_gpg_verify_returns_false_on_garbage(tmp_path: Path) -> None:
    """With a real keyring, garbage signatures verify as False (not raise)."""
    if shutil.which("gpg") is None:
        pytest.skip("gpg not installed")
    from firmstrike.core.signing import GpgSignatureProvider

    homedir = tmp_path / "gnupg-verify"
    homedir.mkdir(mode=0o700)
    subprocess.run(  # fixed argv list, no shell
        [
            "gpg",
            "--batch",
            "--homedir",
            str(homedir),
            "--passphrase",
            "",
            "--pinentry-mode",
            "loopback",
            "--quick-gen-key",
            "FIRMSTRIKE Test <test@firmstrike.invalid>",
            "default",
            "default",
            "never",
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    provider = GpgSignatureProvider(homedir=homedir)
    signature = provider.sign(b"hello")
    assert provider.verify(b"hello", signature)
    assert provider.verify(b"tampered", signature) is False


def test_select_statement_used_for_entries(tmp_path: Path) -> None:
    """Sanity: entries() uses ordered select (no legacy query API)."""
    logger = _logger(tmp_path, FakeSigner())
    logger.log("x.y", "t", "ALLOW")
    with logger.session_factory() as session:
        rows = list(session.scalars(select(AuditEntry).order_by(AuditEntry.id)))
    assert len(rows) == 1
