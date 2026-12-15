"""Deterministic signature providers and YAML config builders for tests."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml


class FakeSigner:
    """Deterministic, self-contained signature provider for tests."""

    def sign(self, data: bytes) -> bytes:
        """Return a fake-but-deterministic signature over ``data``."""
        digest = hashlib.sha256(b"firmstrike-test-salt" + data).hexdigest()
        return f"FAKE-SIG:{digest}".encode()

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Return True iff the signature matches the fake scheme."""
        return signature == self.sign(data)


class RejectingSigner:
    """Signs like :class:`FakeSigner` but always fails verification."""

    def sign(self, data: bytes) -> bytes:
        """Return a signature that will never verify."""
        return b"REJECT"

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Always reject (used for the invalid-signature path)."""
        return False


class MissingGpgVerifier:
    """Mimics GpgSignatureProvider when the gpg binary is absent."""

    def sign(self, data: bytes) -> bytes:
        """Signing is not available either."""
        from firmstrike.core.errors import ToolNotFoundError

        raise ToolNotFoundError("gpg", hint="install GPG (apt install gnupg)")

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Verification fails closed with the same error."""
        from firmstrike.core.errors import ToolNotFoundError

        raise ToolNotFoundError("gpg", hint="install GPG (apt install gnupg)")


def write_policy(path: Path, *, network_decision: str = "ALLOW") -> Path:
    """Write a minimal but complete firmstrike.policy.yaml."""
    policy = {
        "version": 1,
        "default_decision": "DENY",
        "local": {"decision": "ALLOW"},
        "network": {"decision": network_decision, "require_scope": True},
        "hardware": {
            "decision": "REQUIRE_CONFIRMATION",
            "require_scope": True,
            "flash_writes": {"decision": "DENY"},
        },
        "exploitation": {"decision": "REQUIRE_CONFIRMATION", "require_scope": True},
    }
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    return path


def write_scope(
    path: Path,
    *,
    expires: str = "2099-12-31T23:59:59Z",
    signed: bool = True,
    signer: FakeSigner | None = None,
) -> Path:
    """Write a minimal authorized.yaml (+ detached signature when ``signed``)."""
    scope = {
        "version": 1,
        "signed_by": "Test Scope <scope@test.invalid>",
        "gpg_fingerprint": "TEST",
        "expires": expires,
        "targets": {
            "devices": [{"id": "gw-lab-01"}],
            "ips": ["192.0.2.10/32"],
            "domains": ["api.vendor.tld", "*.lab.example.org"],
            "radio": [{"band": "ISM-868", "device_ids": ["00:11:22:33:44:55"]}],
            "cloud_buckets": [],
        },
    }
    path.write_text(yaml.safe_dump(scope), encoding="utf-8")
    if signed:
        provider = signer or FakeSigner()
        Path(f"{path}.sig").write_bytes(provider.sign(path.read_bytes()))
    return path


# ---------------------------------------------------------------------------
# Phase 2 fixtures: firmware-like archives built locally (no downloads)
# ---------------------------------------------------------------------------


def make_cpio(entries: dict[str, bytes]) -> bytes:
    """Build a POSIX cpio ``newc`` archive (little-endian)."""
    out = bytearray()
    for name, data in entries.items():
        encoded = (name if name.endswith("\0") else name + "\0").encode()
        fields = [1, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0]
        header = ("070701" + "".join(f"{f:08x}" for f in fields)).encode()
        out += header + encoded
        entry_len = len(header) + len(encoded)
        if entry_len % 4:
            out += b"\0" * (4 - entry_len % 4)
        out += data
        if len(data) % 4:
            out += b"\0" * (4 - len(data) % 4)
    out += b"TRAILER!!!\0" + b"\0" * (4 - (len(b"TRAILER!!!\0") % 4))
    return bytes(out)


def make_zip(entries: dict[str, bytes]) -> bytes:
    """Build a zip archive with fixed (reproducible) timestamps."""
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            archive.writestr(info, data)
    return buffer.getvalue()


def make_squashfs_like(size: int = 0x2000) -> bytes:
    """Synthetic squashfs superblock (magic + bytes_used) + filler."""
    blob = bytearray(size)
    blob[0:4] = b"hsqs"  # little-endian magic
    blob[40:48] = (size - 0x48).to_bytes(8, "little")  # bytes_used excludes sb
    blob[0x48:] = b"\x55" * (size - 0x48)
    return bytes(blob)


def compile_elf(directory, name: str, source: str | None = None) -> Path | None:
    """Compile a tiny ELF with the system compiler; None when unavailable."""
    import shutil
    import subprocess

    compiler = shutil.which("gcc") or shutil.which("cc")
    if compiler is None:
        return None
    src = Path(directory) / f"{name}.c"
    src.write_text(
        source or ('#include <stdio.h>\nint main(void) { puts("firmstrike fixture"); return 0; }\n')
    )
    out = Path(directory) / name
    subprocess.run(
        [compiler, "-o", str(out), str(src)],
        check=False,
        capture_output=True,
        timeout=60,
    )
    return out if out.is_file() else None


def make_firmware_cpio(tmp_path: Path) -> Path:
    """Build a realistic fixture firmware: cpio archive with findings planted.

    Planted signals (used by acceptance tests):
    - secret: ``psk="supersecretwpakey123"`` (wpa.conf)
    - secret: ``AKIAEXAMPLEKEY234567`` (aws.conf)
    - secret: ``password = admin123`` (app.conf)
    - secret: JWT (app.conf)
    - weak rule: ``telnetd`` binary present
    - weak rule: ``PermitRootLogin yes`` (sshd_config)
    - weak rule: ``PermitEmptyPasswords yes``
    - component: os-release + telnetd version banner
    """

    entries: dict[str, bytes] = {}
    entries["etc/os-release"] = (
        b'NAME="FixtureOS"\nID=fixtureos\nVERSION="1.2.3"\nVERSION_ID="1.2.3"\n'
    )
    entries["etc/issue"] = b"FixtureOS v1.2.3 - firmware build 42\n"
    entries["etc/passwd"] = b"root:x:0:0:root:/root:/bin/sh\n"
    entries["etc/wpa_supplicant/wpa.conf"] = (
        b'network={\n  ssid="home"\n  psk="supersecretwpakey123"\n}\n'
    )
    entries["etc/ssl/aws.conf"] = b"aws_access_key_id=AKIAEXAMPLEKEY234567\n"
    entries["usr/bin/app.conf"] = (
        b"password = admin123\n"
        b"token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        b"eyJzdWIiOiIxIn0.abcdefghijklmnopqrstuvwxyz0123456789\n"
    )
    entries["etc/ssh/sshd_config"] = b"PermitRootLogin yes\nPermitEmptyPasswords yes\n"
    entries["sbin/telnetd"] = b"#!/bin/sh\necho telnet daemon\n"
    entries["usr/sbin/telnetd"] = b"\x7fELF-fake-telnetd-binary-with-banner\n"
    entries["usr/bin/busybox"] = b"telnetd telnet daemon fixture\n"
    entries["etc/init.d/rcS"] = b"#!/bin/sh\n/usr/sbin/telnetd &\n"

    archive = tmp_path / "fixture-firmware.cpio"
    archive.write_bytes(make_cpio(entries))

    # Compiled ELF (binary hardening + component inventory), if a compiler exists
    elf = compile_elf(tmp_path, "init.elf")
    if elf is not None:
        elf_bytes = elf.read_bytes()
        binary_entries = dict(entries)
        binary_entries["sbin/init"] = elf_bytes
        archive.write_bytes(make_cpio(binary_entries))
    return archive
