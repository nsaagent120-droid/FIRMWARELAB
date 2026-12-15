"""M6 crypto module tests (Phase 3).

The DVAR ``xor_recover`` acceptance case lives here: encrypt with the
published scheme, recover the exact key + password, and refuse anything
that does not re-encrypt exactly.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from firmstrike.modules.m6_crypto import (
    container_classify,
    decrypt,
    flash_diff,
    kms_extract,
    xor_recover,
)

# ---------------------------------------------------------------------------
# container_classify
# ---------------------------------------------------------------------------


def test_classify_salted_and_pgp(tmp_path: Path) -> None:
    """OpenSSL Salted__ and PGP armour classify with high confidence."""
    salted = tmp_path / "blob1.bin"
    salted.write_bytes(b"Salted__" + os.urandom(64))
    report = container_classify.classify_file(salted)
    assert report.primary == "openssl-salted"
    assert report.containers[0].confidence == "high"

    pgp = tmp_path / "msg.asc"
    pgp.write_text("-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----\n")
    assert container_classify.classify_file(pgp).primary == "pgp"


def test_classify_pem_and_none(tmp_path: Path) -> None:
    """PEM armour is recognised; plain text reports 'none' honestly."""
    pem = tmp_path / "cert.pem"
    pem.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    assert container_classify.classify_file(pem).primary == "pem"

    text = tmp_path / "readme.txt"
    text.write_text("just some ordinary text file, nothing encrypted\n")
    assert container_classify.classify_file(text).primary == "none"


def test_classify_high_entropy_raw(tmp_path: Path) -> None:
    """A large random blob is flagged raw-entropy with low confidence."""
    blob = tmp_path / "rand.bin"
    blob.write_bytes(os.urandom(4096))
    report = container_classify.classify_file(blob)
    assert report.primary == "raw-entropy"
    assert report.entropy >= 7.0
    assert report.containers[0].confidence == "low"


def test_classify_tree_filters_none(tmp_path: Path) -> None:
    """classify_tree keeps only files with a real container."""
    (tmp_path / "a.bin").write_bytes(b"Salted__" + b"\x01" * 32)
    (tmp_path / "b.txt").write_text("plain text here\n")
    results = container_classify.classify_tree(tmp_path)
    assert len(results) == 1
    assert results[0].primary == "openssl-salted"


# ---------------------------------------------------------------------------
# xor_recover — DVAR acceptance
# ---------------------------------------------------------------------------


def test_xor_recover_dvar_acceptance() -> None:
    """stored[i]=pw[i]^key[(i-1)%20], octet 0 clear, L<=12 → exact recovery."""
    password = b"hunter2"  # L = 7 (<= 12)
    key = b"0123456789abcdefghij"  # 20-char printable DVAR key
    stored = xor_recover.encrypt_dvar(password, key, 48)

    assert stored[0] == password[0]  # first byte in clear

    recovery = xor_recover.recover_key(stored)
    assert recovery.key == key  # the exact 20-byte key
    assert recovery.password == password
    assert recovery.password_length == 7
    assert recovery.pad_byte == 0x20


def test_xor_recover_zero_pad_variant() -> None:
    """A NUL-padded DVAR blob recovers with pad_byte=0."""
    password = b"s3cret!"
    key = b"abcdefghijklmnopqrst"
    stored = xor_recover.encrypt_dvar(password, key, 40, pad_byte=0x00)
    recovery = xor_recover.recover_key(stored, pad_byte=0x00)
    assert recovery.key == key
    assert recovery.password == password


def test_xor_recover_max_length() -> None:
    """The 12-byte password boundary (L=12) still recovers."""
    password = b"abcdefghijkl"  # exactly 12
    key = b"K1K2K3K4K5K6K7K8K9K0"  # 20 chars
    stored = xor_recover.encrypt_dvar(password, key, 36)
    recovery = xor_recover.recover_key(stored)
    assert recovery.key == key
    assert recovery.password == password


def test_xor_recover_rejects_non_dvar(tmp_path: Path) -> None:
    """Random data that cannot re-encrypt exactly is refused, not guessed."""
    blob = os.urandom(64)
    with pytest.raises(xor_recover.XorRecoveryError):
        xor_recover.recover_key(blob)


def test_xor_recover_rejects_short_blob() -> None:
    """Blobs shorter than the key+max-password window are refused."""
    with pytest.raises(xor_recover.XorRecoveryError):
        xor_recover.recover_key(b"short")


def test_xor_recover_rejects_bad_params() -> None:
    """encrypt_dvar validates its own parameters (typed errors)."""
    with pytest.raises(xor_recover.XorRecoveryError):
        xor_recover.encrypt_dvar(b"", b"k" * 20, 40)  # empty password
    with pytest.raises(xor_recover.XorRecoveryError):
        xor_recover.encrypt_dvar(b"pw", b"short", 40)  # bad key length


def test_xor_recover_file_roundtrip(tmp_path: Path) -> None:
    """recover_file reads the blob from disk and returns the same key."""
    password = b"firmware1"
    key = b"abcdefghijklmnopqrst"
    path = tmp_path / "dvar.bin"
    path.write_bytes(xor_recover.encrypt_dvar(password, key, 44))
    recovery = xor_recover.recover_file(path)
    assert recovery.key == key
    assert recovery.password == password


# ---------------------------------------------------------------------------
# kms_extract
# ---------------------------------------------------------------------------


def test_kms_scan_tree(tmp_path: Path) -> None:
    """Key files, PEM armour and hardcoded secrets are inventoried redacted."""
    (tmp_path / "device.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQ\n-----END RSA PRIVATE KEY-----\n"
    )
    (tmp_path / "app.key").write_bytes(b"\x01\x02\x03\x04keybytes")
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "app.conf").write_text("password = hunterpass99\n")
    report = kms_extract.scan_tree(tmp_path)
    kinds = {key.kind for key in report.keys}
    assert "pem-private-key" in kinds
    assert "key-file" in kinds
    assert "hardcoded-secret" in kinds
    for key in report.keys:
        assert len(key.fingerprint) == 16
        payload = str(key.as_dict())
        assert "MIIEpAIBAAKCAQ" not in payload  # material never echoed
        assert "hunterpass99" not in payload


def test_kms_single_file(tmp_path: Path) -> None:
    """scan_file flags a keystore by extension with a stable fingerprint."""
    p12 = tmp_path / "store.p12"
    p12.write_bytes(b"\x30\x82fake-keystore")
    hits = kms_extract.scan_file(p12)
    assert hits and hits[0].kind == "keystore"
    assert len(hits[0].fingerprint) == 16


# ---------------------------------------------------------------------------
# flash_diff
# ---------------------------------------------------------------------------


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def test_flash_diff_three_identical(tmp_path: Path) -> None:
    """Three identical dumps report identical=True (no invented diffs)."""
    dumps = [_write(tmp_path / f"d{i}.bin", b"\xaa" * 256) for i in range(3)]
    report = flash_diff.diff_dumps(dumps)
    assert report.identical
    assert report.regions == []


def test_flash_diff_stable_change(tmp_path: Path) -> None:
    """A real change (two dumps agree, one differs) is a stable region."""
    base = bytearray(b"\xaa" * 256)
    modified = bytearray(base)
    modified[100:110] = b"\x55" * 10
    dumps = [
        _write(tmp_path / "a.bin", bytes(base)),
        _write(tmp_path / "b.bin", bytes(base)),
        _write(tmp_path / "c.bin", bytes(modified)),
    ]
    report = flash_diff.diff_dumps(dumps)
    assert not report.identical
    assert len(report.regions) == 1
    region = report.regions[0]
    assert region.offset == 100 and region.length == 10
    assert region.stable  # two agree → genuine change, not bit rot
    assert report.unstable_offsets == []


def test_flash_diff_unstable_read_detection(tmp_path: Path) -> None:
    """Three-way disagreement marks an unstable read (bit rot candidate)."""
    base = bytearray(b"\xaa" * 128)
    b2, b3 = bytearray(base), bytearray(base)
    base[64] = 0x11
    b2[64] = 0x22
    b3[64] = 0x33
    dumps = [
        _write(tmp_path / "r1.bin", bytes(base)),
        _write(tmp_path / "r2.bin", bytes(b2)),
        _write(tmp_path / "r3.bin", bytes(b3)),
    ]
    report = flash_diff.diff_dumps(dumps)
    assert 64 in report.unstable_offsets
    assert any("unstable" in note for note in report.notes)
    assert any(not region.stable for region in report.regions)


def test_flash_diff_two_dumps(tmp_path: Path) -> None:
    """The 2-dump convenience path reports the changed byte."""
    a = _write(tmp_path / "a.bin", b"\x00" * 64)
    b = _write(tmp_path / "b.bin", b"\x00" * 32 + b"\xff" + b"\x00" * 31)
    report = flash_diff.diff_pair(a, b)
    assert len(report.regions) == 1
    assert report.regions[0].offset == 32


def test_flash_diff_size_mismatch_note(tmp_path: Path) -> None:
    """Different dump sizes compare the common prefix with an explicit note."""
    a = _write(tmp_path / "a.bin", b"\x01" * 100)
    b = _write(tmp_path / "b.bin", b"\x01" * 80)
    report = flash_diff.diff_dumps([a, b])
    assert report.identical  # common prefix matches
    assert any("sizes differ" in note for note in report.notes)


def test_flash_diff_input_validation(tmp_path: Path) -> None:
    """1 or 4 dumps are rejected; a missing file raises FileNotFoundError."""
    one = _write(tmp_path / "one.bin", b"x")
    with pytest.raises(ValueError):
        flash_diff.diff_dumps([one])
    with pytest.raises(FileNotFoundError):
        flash_diff.diff_dumps([one, tmp_path / "missing.bin"])


# ---------------------------------------------------------------------------
# decrypt
# ---------------------------------------------------------------------------


def _aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    return encryptor.update(padded) + encryptor.finalize()


def test_decrypt_cbc_roundtrip() -> None:
    """AES-256-CBC decrypts via openssl or cryptography (engine recorded)."""
    key = os.urandom(32)
    iv = os.urandom(16)
    plaintext = b"firmstrike secret payload!"
    ciphertext = _aes_cbc_encrypt(plaintext, key, iv)
    result = decrypt.decrypt(ciphertext, algorithm="aes-256-cbc", key=key, iv=iv, prefer="openssl")
    assert result.method in {"openssl", "cryptography"}
    assert result.plaintext.startswith(plaintext)


def test_decrypt_cryptography_fallback() -> None:
    """Forcing the library engine works even if openssl were absent."""
    key = os.urandom(16)
    iv = os.urandom(16)
    ciphertext = _aes_cbc_encrypt(b"abc", key, iv)
    result = decrypt.decrypt(
        ciphertext, algorithm="aes-128-cbc", key=key, iv=iv, prefer="cryptography"
    )
    assert result.method == "cryptography"
    assert result.plaintext.startswith(b"abc")


def test_decrypt_rejects_bad_parameters() -> None:
    """Wrong key length, missing IV and unknown algorithms fail typed."""
    with pytest.raises(decrypt.DecryptError):
        decrypt.decrypt(b"x" * 16, algorithm="aes-256-cbc", key=b"short", iv=b"0" * 16)
    with pytest.raises(decrypt.DecryptError):
        decrypt.decrypt(b"x" * 16, algorithm="aes-256-cbc", key=b"k" * 32, iv=None)
    with pytest.raises(decrypt.DecryptError):
        decrypt.decrypt(b"x" * 16, algorithm="rot13", key=b"k" * 32, iv=None)
    with pytest.raises(decrypt.DecryptError):
        decrypt.decrypt(b"x" * 16, algorithm="aes-256-ecb", key=b"k" * 32, iv=b"0" * 16)


def test_decrypt_wrong_key_fails() -> None:
    """A wrong key fails PKCS#7 validation — no silent garbage (deterministic)."""
    key = b"\x01" * 32
    wrong = b"\x02" * 32
    iv = b"\x03" * 16
    ciphertext = _aes_cbc_encrypt(b"payload", key, iv)
    with pytest.raises(decrypt.DecryptError, match="padding"):
        decrypt.decrypt(
            ciphertext, algorithm="aes-256-cbc", key=wrong, iv=iv, prefer="cryptography"
        )


def test_decrypt_file_and_random_key(tmp_path: Path) -> None:
    """decrypt_file round-trips through disk; random_key has the right size."""
    key = decrypt.random_key(256)
    assert len(key) == 32
    iv = os.urandom(16)
    plaintext = b"on-disk payload"
    path = tmp_path / "ct.bin"
    path.write_bytes(_aes_cbc_encrypt(plaintext, key, iv))
    out = tmp_path / "pt.bin"
    result = decrypt.decrypt_file(path, algorithm="aes-256-cbc", key=key, iv=iv, out=out)
    assert out.read_bytes().startswith(plaintext)
    assert result.method in {"openssl", "cryptography"}
