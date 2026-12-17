"""Phase 14 — security hardening tests (zip-slip, plugin env isolation)."""

from __future__ import annotations

from pathlib import Path

import yaml

from firmstrike.core.plugins import load_registry, run_plugin
from firmstrike.modules.m1_acquisition.intake import hash_image
from firmstrike.modules.m2_static.extract import _extract_cpio, _safe_member_path


def _newc_entry(name: str, payload: bytes = b"x", *, mode: int = 0o100644) -> bytes:
    """Build one newc CPIO member (header + name + data, 4-aligned)."""
    name_bytes = name.encode() + b"\x00"
    header = b"070701" + b"".join(
        f"{value:08x}".encode()
        for value in (
            0,  # ino
            mode,
            0,  # uid
            0,  # gid
            1,  # nlink
            0,  # mtime
            len(payload),
            0,  # devmajor
            0,  # devminor
            0,  # rdevmajor
            0,  # rdevminor
            len(name_bytes),
            0,  # check
        )
    )
    blob = header + name_bytes
    if len(blob) % 4:
        blob += b"\x00" * (4 - len(blob) % 4)
    blob += payload
    if len(blob) % 4:
        blob += b"\x00" * (4 - len(blob) % 4)
    return blob


def test_safe_member_path_rejects_traversal(tmp_path: Path) -> None:
    root = tmp_path / "work"
    root.mkdir()
    assert _safe_member_path(root, "etc/passwd") is not None
    assert _safe_member_path(root, "../evil") is None
    assert _safe_member_path(root, "a/../../evil") is None
    assert _safe_member_path(root, "/etc/passwd") is None
    assert _safe_member_path(root, "C:\\windows") is None
    assert _safe_member_path(root, "") is None


def test_cpio_zip_slip_blocked(tmp_path: Path) -> None:
    """F-01: a malicious member name must never escape out_dir."""
    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "evil.txt"
    data = b"".join(
        [
            _newc_entry("../evil.txt", b"pwned"),
            _newc_entry("/tmp/evil-abs.txt", b"pwned"),
            _newc_entry("etc/good.txt", b"good-content"),
            _newc_entry("TRAILER!!!", b""),
        ]
    )
    warnings: list[str] = []
    extracted = _extract_cpio(data, 0, out, warnings=warnings)
    # nothing written outside the extraction root
    assert not victim.exists()
    assert not Path("/tmp/evil-abs.txt").exists()
    # the legitimate member still extracts
    assert (out / "etc" / "good.txt").read_bytes() == b"good-content"
    assert len(extracted) == 1
    # rejections are reported honestly
    assert sum("zip-slip guard" in w for w in warnings) == 2


def test_intake_hashes_are_crosscheck_only() -> None:
    """F-02: sha1/md5 present for dump cross-check, sha256 is the identity."""
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as handle:
        handle.write(b"payload")
        path = Path(handle.name)
    try:
        info = hash_image(path)
        assert len(info["sha256"]) == 64
        assert len(info["sha1"]) == 40  # legacy cross-check only
        assert len(info["md5"]) == 32
    finally:
        path.unlink(missing_ok=True)


def test_plugin_env_isolation(tmp_path: Path, monkeypatch) -> None:
    """F-04: copyleft subprocess gets a sanitised env — secrets never pass."""
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("FIRMSTRIKE_PLUGIN_PROBE", "yes")
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_KEY", "super-secret-key")
    registry_path = tmp_path / "reg.yaml"
    registry_path.write_text(
        yaml.safe_dump(
            {
                "plugins": {
                    "probe-in": {
                        "entry": "firmstrike.plugins.demo:env_probe",
                        "license": "MIT",
                    },
                    "probe-sub": {
                        "entry": "firmstrike.plugins.demo:env_probe",
                        "license": "GPL-3.0-only",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    registry = load_registry(registry_path)
    # in-process mode sees the parent env (by design, permissive licence)
    assert (
        run_plugin(registry, "probe-in", {"marker": "FIRMSTRIKE_PLUGIN_PROBE"})["visible"] is True
    )
    # subprocess mode is sanitised: marker AND secret key are invisible
    result = run_plugin(registry, "probe-sub", {"marker": "FIRMSTRIKE_PLUGIN_PROBE"})
    assert result["visible"] is False
    result = run_plugin(registry, "probe-sub", {"marker": "FIRMSTRIKE_CONFIRM_KEY"})
    assert result["visible"] is False


def test_bandit_config_documents_skips() -> None:
    """F-06: the suppression list stays explicit, small and parseable."""
    import tomllib

    config = Path("bandit.toml").read_text(encoding="utf-8")
    parsed = tomllib.loads(config)
    skips = parsed["tool"]["bandit"]["skips"]
    assert skips == ["B101", "B105", "B404", "B603", "B607", "B112"]
    # every skip is justified in the file header
    assert "path traversal" in config  # fixed findings documented too


def test_decrypt_ecb_still_available_for_analysis() -> None:
    """F-03: ECB decryption must keep working (it is the analysis target)."""
    from firmstrike.modules.m6_crypto.decrypt import decrypt

    key = b"0123456789abcdef"
    # ECB of b"firmstrike-test!" with AES key (computed via cryptography itself)
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ct = enc.update(b"firmstrike-test!") + enc.finalize()
    result = decrypt(ct, algorithm="aes-128-ecb", key=key, prefer="cryptography")
    assert result.plaintext == b"firmstrike-test!"
    assert result.method == "cryptography"  # exercises the annotated ECB path
