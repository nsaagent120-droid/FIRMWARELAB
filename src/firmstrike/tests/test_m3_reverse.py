"""M3 reverse-engineering module tests (Phase 3).

Ghidra/cwe_checker are absent in this environment — their wrappers are
tested with fake executables on PATH plus honest-absence assertions.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from firmstrike.core.errors import ToolNotFoundError
from firmstrike.modules.m3_reverse import (
    arch_detect,
    crypto_patterns,
    cwe_checker,
    endpoint_extract,
    flow_trace,
    ghidra_headless,
)
from firmstrike.tests.helpers import compile_elf

# ---------------------------------------------------------------------------
# arch_detect
# ---------------------------------------------------------------------------


def test_arch_detect_compiled_elf(tmp_path: Path) -> None:
    """A compiled ELF yields a concrete arch (lief or header fallback)."""
    elf = compile_elf(tmp_path, "probe")
    if elf is None:
        pytest.skip("no C compiler available")
    info = arch_detect.detect_arch(elf)
    assert info.method in {"lief", "elf-header"}
    assert info.arch not in {"", "unknown"}
    assert info.bits in {32, 64}
    assert info.endianness in {"little", "big"}


def test_arch_detect_header_fallback(tmp_path: Path) -> None:
    """The pure header reader identifies a synthetic 32-bit LE ELF."""
    path = tmp_path / "synthetic.elf"
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 1  # 32-bit
    header[5] = 1  # little-endian
    header[18:20] = (0x3E).to_bytes(2, "little")  # x86_64 machine (allowed)
    path.write_bytes(bytes(header))
    info = arch_detect.detect_arch(path, use_lief=False)
    assert info.method == "elf-header"
    assert info.arch == "x86_64"
    assert info.bits == 32  # class byte says 32 — reported as-is, not guessed


def test_arch_detect_unknown_for_garbage(tmp_path: Path) -> None:
    """Non-ELF input is honestly 'unknown' — never a guessed arch."""
    path = tmp_path / "blob.bin"
    path.write_bytes(b"definitely not an elf")
    info = arch_detect.detect_arch(path)
    assert info.arch == "unknown"
    assert info.method == "none"
    assert info.notes


def test_which_tools_inventory() -> None:
    """The tool inventory reports booleans for the optional RE tools."""
    inventory = arch_detect.which_tools()
    assert set(inventory) >= {"analyzeHeadless", "cwe_checker", "radare2"}
    assert all(isinstance(value, bool) for value in inventory.values())


# ---------------------------------------------------------------------------
# ghidra_headless
# ---------------------------------------------------------------------------


def test_ghidra_absent_is_honest(tmp_path: Path) -> None:
    """Without Ghidra the wrapper reports unavailability — no fake results."""
    result = ghidra_headless.run_headless(tmp_path / "fw.bin", tmp_path / "work")
    assert result.available is False
    assert any("tool unavailable" in note for note in result.notes)
    assert result.functions == []


def test_ghidra_require_raises(tmp_path: Path, monkeypatch) -> None:
    """require_headless raises a typed ToolNotFoundError when absent."""
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    with pytest.raises(ToolNotFoundError):
        ghidra_headless.require_headless()


def test_ghidra_fake_analyzeheadless(tmp_path: Path, monkeypatch) -> None:
    """A fake analyzeHeadless on PATH is invoked with fixed argv and parsed."""
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\x7fELF" + b"\0" * 64)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "analyzeHeadless"
    # argv: <bin> <project> <name> -import <fw> -deleteProject -postScript <json>
    fake.write_text(
        "#!/bin/sh\n"
        'echo \'{"functions":["main","sub_401000"],"imports":["puts","malloc"]}\' > "$7"\n'
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH', '')}")

    export = tmp_path / "export.json"
    result = ghidra_headless.run_headless(firmware, tmp_path / "work", script_json=export)
    assert result.available is True
    assert result.method == "analyzeHeadless"
    assert "main" in result.functions
    assert "puts" in result.imports


def test_ghidra_failure_is_reported(tmp_path: Path, monkeypatch) -> None:
    """A crashing analyzeHeadless yields an honest failure note."""
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"data")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "analyzeHeadless"
    fake.write_text("#!/bin/sh\nexit 3\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH', '')}")
    result = ghidra_headless.run_headless(firmware, tmp_path / "work")
    assert result.available is True
    assert result.functions == []
    assert any("exit 3" in note for note in result.notes)


# ---------------------------------------------------------------------------
# crypto_patterns
# ---------------------------------------------------------------------------


def test_patterns_constants_and_markers(tmp_path: Path) -> None:
    """AES S-box, MD5/SHA constants and container markers are detected."""
    blob = (
        b"\x00" * 16
        + crypto_patterns.AES_SBOX
        + b"\x01" * 8
        + (0x67452301).to_bytes(4, "little")
        + b"\x02" * 8
        + (0x428A2F98).to_bytes(4, "big")
        + b"Salted__"
        + b"-----BEGIN PGP MESSAGE-----\naGVsbG8=\n-----END PGP MESSAGE-----\n"
    )
    report = crypto_patterns.scan_bytes(blob, "plant")
    patterns = set(report.patterns)
    assert {"aes_sbox", "md5_constants", "sha256_constants"} <= patterns
    assert {"openssl_salted", "pgp_message"} <= patterns


def test_pattern_repeated_block_iv_reuse() -> None:
    """The same 16-byte block with differing context flags IV reuse/ECB."""
    block = b"SECRETIVREUSE123"  # 16 bytes, not all-0/all-F
    blob = block + b"AAAAAAAAAAAAAAAA" + block + b"BBBBBBBBBBBBBBBB"
    report = crypto_patterns.scan_bytes(blob, "plant")
    hits = [hit for hit in report.hits if hit.pattern == "repeated_block"]
    assert hits
    assert hits[0].severity == "medium"
    assert "IV reuse" in hits[0].description


def test_pattern_repeated_block_ignores_flash_fill() -> None:
    """All-0xFF repeats (erased flash) are not reported as reuse."""
    blob = b"\xff" * 128
    report = crypto_patterns.scan_bytes(blob, "fill")
    assert "repeated_block" not in report.patterns


def test_pattern_base64_blob() -> None:
    """A long base64 run is reported with its decoded size."""
    payload = b"QUJDRA" * 80  # 480 chars of base64
    report = crypto_patterns.scan_bytes(payload, "b64")
    assert "base64_blob" in report.patterns


def test_pattern_clean_data_has_no_hits() -> None:
    """Ordinary text produces no crypto hits (no false positives)."""
    report = crypto_patterns.scan_bytes(b"hello world, nothing to see here\n" * 4, "clean")
    assert report.hits == []


# ---------------------------------------------------------------------------
# endpoint_extract
# ---------------------------------------------------------------------------


def test_endpoints_urls_hosts_ips() -> None:
    """URLs, host:port pairs and IPv4 endpoints are extracted."""
    blob = (
        b"connect to https://api.example.com/v1/x now; "
        b"broker.local:1883 and 192.168.1.10:8443; "
        b"also 10.0.0.5 alone; duplicate broker.local:1883"
    )
    report = endpoint_extract.scan_bytes(blob, "src")
    values = {(e.kind, e.value, e.port) for e in report.endpoints}
    assert ("url", "https://api.example.com/v1/x", None) in values
    assert ("host", "broker.local", 1883) in values
    assert ("ip", "192.168.1.10", 8443) in values
    assert ("ip", "10.0.0.5", None) in values
    # duplicate collapsed
    assert sum(1 for e in report.endpoints if e.value == "broker.local") == 1


def test_endpoints_reject_invalid_ip() -> None:
    """Out-of-range octets are rejected (no 999.1.1.1 endpoints)."""
    report = endpoint_extract.scan_bytes(b"bad ip 999.1.1.1 here", "src")
    assert report.endpoints == []


def test_endpoints_tree(tmp_path: Path) -> None:
    """Endpoint extraction walks a tree and deduplicates."""
    (tmp_path / "a.conf").write_text("server = mqtt://broker.example.com:1883\n")
    (tmp_path / "b.conf").write_text("server = mqtt://broker.example.com:1883\n")
    report = endpoint_extract.scan_tree(tmp_path)
    assert len(report.endpoints) == 1


# ---------------------------------------------------------------------------
# flow_trace
# ---------------------------------------------------------------------------


def test_flow_symbol_flow_on_elf(tmp_path: Path) -> None:
    """A compiled ELF yields symbol-flow nodes/edges (honestly labelled)."""
    elf = compile_elf(tmp_path, "flowapp")
    if elf is None:
        pytest.skip("no C compiler available")
    flow = flow_trace.trace(elf)
    if flow.method == "unavailable":
        pytest.skip("lief unavailable")
    assert flow.method == "symbol-flow"
    assert flow.nodes
    assert any("symbol-flow" in note for note in flow.notes)
    # main is defined, puts (via libc) is imported
    assert "main" in flow.nodes
    assert any(edge.dst == "puts" for edge in flow.edges)


def test_flow_unavailable_for_non_elf(tmp_path: Path) -> None:
    """Without symbols and without a disassembler the flow is unavailable."""
    path = tmp_path / "data.bin"
    path.write_bytes(b"no symbols here at all")
    flow = flow_trace.trace(path)
    assert flow.method == "unavailable"
    assert flow.edges == []
    assert any("not traced" in note for note in flow.notes)


def test_flow_prefers_ghidra_result(tmp_path: Path) -> None:
    """When a Ghidra result exists it becomes the flow method."""
    path = tmp_path / "x.bin"
    path.write_bytes(b"\x7fELF" + b"\0" * 32)
    ghidra = ghidra_headless.GhidraResult(
        available=True, functions=["main", "helper"], imports=["memcpy"]
    )
    flow = flow_trace.trace(path, ghidra=ghidra)
    assert flow.method == "ghidra"
    assert set(flow.nodes) == {"main", "helper", "memcpy"}


# ---------------------------------------------------------------------------
# cwe_checker
# ---------------------------------------------------------------------------


def test_cwe_checker_absent_is_honest() -> None:
    """Without cwe_checker the guard reports unavailability."""
    result = cwe_checker.run_cwe_checker(Path("/bin/ls"))
    assert result.available is False
    assert any("tool unavailable" in note for note in result.notes)
    assert result.findings == []


def test_cwe_checker_json_parser() -> None:
    """Both list and wrapped cwe_checker JSON shapes parse."""
    as_list = [{"cwe": "CWE-125", "description": "oob read", "address": "0x401000"}]
    findings = cwe_checker.parse_cwe_json(as_list)
    assert findings and findings[0].cwe == "CWE-125"
    wrapped = {"results": [{"cwe_id": "CWE-787", "message": "oob write"}]}
    findings = cwe_checker.parse_cwe_json(wrapped)
    assert findings and findings[0].cwe == "CWE-787"
    # unknown severity normalised to medium
    odd = [{"cwe": "CWE-1", "severity": "apocalyptic"}]
    assert cwe_checker.parse_cwe_json(odd)[0].severity == "medium"
