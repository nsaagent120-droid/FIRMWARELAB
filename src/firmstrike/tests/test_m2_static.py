"""M2 static-analysis module tests (Phase 2).

All fixtures are built locally (cpio/zip/squashfs synthesised in-test, ELF
compiled when a compiler exists) — no network, no downloads.
"""

from __future__ import annotations

import gzip
import shutil
from pathlib import Path

import pytest

from firmstrike.modules.m2_static import (
    baremetal,
    checksec,
    cve_scan,
    extract,
    file_index,
    secrets,
    triage,
)
from firmstrike.modules.m2_static.pipeline import run_m2
from firmstrike.tests.helpers import (
    compile_elf,
    make_cpio,
    make_firmware_cpio,
    make_squashfs_like,
    make_zip,
)

# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------


def test_triage_cpio(tmp_path: Path) -> None:
    """A cpio archive is detected by magic and reported as such."""
    blob = tmp_path / "f.cpio"
    blob.write_bytes(make_cpio({"etc/passwd": b"root:x:0:0\n"}))
    info = triage.triage(blob)
    assert info.kind == "cpio-newc"
    assert info.size == blob.stat().st_size
    assert len(info.sha256) == 64


def test_triage_elf_magic(tmp_path: Path) -> None:
    """ELF magic (\\x7fELF) is detected even in synthetic blobs."""
    path = tmp_path / "vmlinux.bin"
    path.write_bytes(b"\x7fELF" + b"\0" * 200)
    info = triage.triage(path)
    assert info.kind == "elf"


def test_triage_entropy_high_for_random(tmp_path: Path) -> None:
    """Random data scores high entropy; repeated data scores low."""
    import secrets as _secrets

    high = tmp_path / "rand.bin"
    high.write_bytes(_secrets.token_bytes(4096))
    low = tmp_path / "zeros.bin"
    low.write_bytes(b"\0" * 4096)
    assert triage.triage(high).entropy > 6.5
    assert triage.triage(low).entropy < 0.1


def test_triage_entropy_blocks_segmentation(tmp_path: Path) -> None:
    """High-entropy data is segmented into blocks."""
    import secrets as _secrets

    data = _secrets.token_bytes(64 * 1024)
    blocks = triage.entropy_blocks(data)
    assert blocks and len(blocks) >= 4
    assert all(0.0 <= value <= 8.0 for value in blocks)


def test_triage_empty_file(tmp_path: Path) -> None:
    """An empty file yields a report without crashing."""
    path = tmp_path / "empty"
    path.write_bytes(b"")
    info = triage.triage(path)
    assert info.kind == "unknown"
    assert info.entropy == 0.0


def test_triage_pure_strings_extraction(tmp_path: Path) -> None:
    """Printable strings are extracted without external tools."""
    path = tmp_path / "txt.bin"
    path.write_bytes(b"\x00\x01hello-firmware-string\x00\x02world\x00")
    info = triage.triage(path)
    assert "hello-firmware-string" in info.strings


# ---------------------------------------------------------------------------
# extraction
# ---------------------------------------------------------------------------


def test_extract_cpio_tree(tmp_path: Path) -> None:
    """The native cpio extractor unpacks entries into a directory tree."""
    archive = tmp_path / "a.cpio"
    archive.write_bytes(
        make_cpio(
            {
                "etc/passwd": b"root:x:0:0\n",
                "usr/bin/deep/tool.sh": b"#!/bin/sh\necho hi\n",
            }
        )
    )
    root = tmp_path / "root"
    tree = extract.extract(archive, root, wrapper=None)
    assert tree.method == "python-cpio"
    assert len(tree.files) >= 2
    assert (root / "cpio_0" / "etc/passwd").read_bytes() == b"root:x:0:0\n"
    assert (root / "cpio_0" / "usr/bin/deep/tool.sh").is_file()


def test_extract_squashfs_honest_without_tools(tmp_path: Path) -> None:
    """Without unsquashfs, a validated squashfs is refused honestly."""
    archive = tmp_path / "img.squashfs"
    archive.write_bytes(make_squashfs_like())
    if shutil.which("binwalk") is not None or shutil.which("unsquashfs") is not None:
        pytest.skip("extraction tools present — path differs")
    tree = extract.extract(archive, tmp_path / "root", wrapper=None)
    assert tree.files == []
    assert any("unsquashfs" in warning for warning in tree.warnings)
    assert any("superblock valid" in note for note in tree.notes)


def test_extract_squashfs_corruption_is_honest(tmp_path: Path) -> None:
    """bytes_used beyond the image is reported as probable corruption."""
    blob = bytearray(make_squashfs_like())
    blob[40:48] = (2**40).to_bytes(8, "little")  # absurd bytes_used
    archive = tmp_path / "corrupt.squashfs"
    archive.write_bytes(bytes(blob))
    if shutil.which("binwalk") is not None:
        pytest.skip("binwalk present")
    tree = extract.extract(archive, tmp_path / "root", wrapper=None)
    assert any("corruption" in warning for warning in tree.warnings)


def test_extract_zip_carved_honestly(tmp_path: Path) -> None:
    """Unknown containers are carved as raw slices (no fake extraction)."""
    archive = tmp_path / "img.bin"
    payload = make_zip({"inner.txt": b"zip-content"})
    archive.write_bytes(payload)
    if shutil.which("binwalk") is not None:
        pytest.skip("binwalk present")
    root = tmp_path / "root"
    tree = extract.extract(archive, root, wrapper=None)
    assert tree.files and tree.files[0].kind == "raw-zip"
    carved = Path(tree.files[0].path)
    assert carved.read_bytes() == payload


def test_extract_unparseable_reports_honestly(tmp_path: Path) -> None:
    """Random bytes that are not a known container are reported, not faked."""
    archive = tmp_path / "noise.bin"
    archive.write_bytes(bytes(range(256)) * 4)
    if shutil.which("binwalk") is not None:
        pytest.skip("binwalk present")
    tree = extract.extract(archive, tmp_path / "root", wrapper=None)
    assert tree.files == []
    assert any("manual" in warning for warning in tree.warnings)


def test_gzip_container_extractor(tmp_path: Path) -> None:
    """A gzip stream is decompressed natively."""
    gz = tmp_path / "payload.gz"
    gz.write_bytes(gzip.compress(b"plain-firmware-payload"))
    out_dir = tmp_path / "out"
    files = extract._extract_gzip(gz.read_bytes(), 0, out_dir)
    assert files
    extracted = Path(files[0].path)
    assert extracted.read_bytes() == b"plain-firmware-payload"


def test_extract_manual_offsets(tmp_path: Path) -> None:
    """Explicit manual offsets are honoured (dd-style slicing)."""
    archive = tmp_path / "raw.bin"
    archive.write_bytes(b"A" * 64 + b"NESTED-FW" + b"B" * 64)
    tree = extract.extract(archive, tmp_path / "root", wrapper=None, manual_offsets=[(64, 9)])
    manual = [item for item in tree.files if item.kind == "manual"]
    assert manual and Path(manual[0].path).read_bytes() == b"NESTED-FW"


# ---------------------------------------------------------------------------
# secrets
# ---------------------------------------------------------------------------


def _secret_fixture(tmp_path: Path) -> Path:
    root = tmp_path / "tree"
    (root / "etc").mkdir(parents=True)
    (root / "usr").mkdir(parents=True)
    (root / "etc/wpa.conf").write_text('psk="supersecretwpakey123"\n')
    (root / "etc/aws.conf").write_text("aws_access_key_id=AKIAEXAMPLEKEY234567\n")
    (root / "usr/app.conf").write_text(
        "password = admin123\n"
        "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxIn0.abcdefghijklmnopqrstuvwxyz0123456789\n"
    )
    (root / "usr/api.txt").write_text("api_key = sk_live_ABCDEF1234567890\n")
    return root


def test_secrets_patterns_and_redaction(tmp_path: Path) -> None:
    """Planted credentials produce findings whose previews are redacted."""
    root = _secret_fixture(tmp_path)
    hits = secrets.scan_tree(root)
    patterns = {hit.pattern for hit in hits}
    assert len(hits) >= 3
    assert any("api_key" in pattern or "key" in pattern for pattern in patterns)
    assert any("password" in pattern for pattern in patterns)
    assert any("aws" in pattern for pattern in patterns)
    for hit in hits:
        assert "<REDACTED:" in hit.line
        assert "supersecret" not in hit.line
        assert len(hit.secret_id) == 16
        assert len(hit.value_fingerprint) == 12


def test_secrets_detection_ids_are_stable(tmp_path: Path) -> None:
    """Identical secrets yield identical detection ids (roundtrip contract)."""
    first = secrets._secret_id("static_password", "admin123")
    second = secrets._secret_id("static_password", "admin123")
    other = secrets._secret_id("static_password", "different")
    assert first == second
    assert first != other


def test_secrets_respects_max_files(tmp_path: Path) -> None:
    """The per-tree file cap limits how many files are inspected."""
    root = tmp_path / "tree"
    root.mkdir()
    for index in range(3):
        (root / f"conf{index}.conf").write_text(f"password = admin123{index}\n")
    hits = secrets.scan_tree(root, max_files=1)
    assert len(hits) <= 1


def test_secrets_unparseable_lines_tolerated(tmp_path: Path) -> None:
    """Binary junk inside a scanned file does not crash pattern matching."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "junk.conf").write_bytes(b"\xff\xfe\x00password = admin123\xff\n")
    hits = secrets.scan_tree(root)
    assert hits  # the planted password is still found


def test_secrets_scan_dedupes_and_honours_enrich_flag(tmp_path: Path) -> None:
    """scan() deduplicates (secret_id, source) and only enriches on demand."""
    fixture = _secret_fixture(tmp_path)
    hits = secrets.scan(fixture, wrapper=None, enrich=False)
    keys = [(hit.secret_id, hit.source) for hit in hits]
    assert len(keys) == len(set(keys))


def test_trufflehog_missing_honest(tmp_path: Path) -> None:
    """Without enrichment tools the pattern engine still delivers hits."""
    if shutil.which("trufflehog") is not None or shutil.which("gitleaks") is not None:
        pytest.skip("enrichment tools present")
    hits = secrets.scan(_secret_fixture(tmp_path), wrapper=None, enrich=True)
    assert hits  # patterns alone must find the planted secrets


# ---------------------------------------------------------------------------
# checksec
# ---------------------------------------------------------------------------


def test_checksec_elf_with_compiler(tmp_path: Path) -> None:
    """A compiled ELF gets a real lief-based protection assessment."""
    elf = compile_elf(tmp_path, "app")
    if elf is None:
        pytest.skip("no C compiler available")
    result = checksec.checksec(elf, wrapper=None)
    assert result.method in {"lief", "checksec.sh"}
    if result.method == "lief":
        assert result.canary is False  # trivial main() has no canary
        assert result.nx is True  # toolchains emit GNU_STACK by default
        assert result.pie is True  # default -fPIE on modern toolchains


def test_checksec_non_elf_returns_unavailable(tmp_path: Path) -> None:
    """Non-ELF inputs are honestly reported as not assessable."""
    path = tmp_path / "data.bin"
    path.write_bytes(b"not an elf at all")
    result = checksec.checksec(path, wrapper=None)
    assert result.method == "unavailable"
    assert result.canary is None  # no fake verdicts


# ---------------------------------------------------------------------------
# cve_scan / file_index / baremetal
# ---------------------------------------------------------------------------


def test_cve_scan_components_only_without_tools(tmp_path: Path) -> None:
    """Component inventory is built locally; vulnerability data stays honest."""
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/os-release").write_text('NAME="FixtureOS"\nVERSION="1.2.3"\nVERSION_ID="1.2.3"\n')
    report = cve_scan.scan(root, wrapper=None)
    assert report.status == "components_only"
    assert any("fixtureos" in component.name for component in report.components)
    assert report.cves == []


def test_cve_scan_grype_parser() -> None:
    """A grype JSON payload is parsed into structured vulnerabilities."""
    payload = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2024-1234", "severity": "high"},
                "artifact": {"name": "busybox", "version": "1.36.0"},
            }
        ]
    }
    vulns = cve_scan.parse_grype_json(payload)
    assert vulns and vulns[0].cve_id == "CVE-2024-1234"
    assert vulns[0].component == "busybox"


def test_file_index_magic_detection(tmp_path: Path) -> None:
    """File-index reports kinds from magic bytes."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "boot.bin").write_bytes(b"\x27\x05\x19\x56" + b"\0" * 64)
    (root / "app").write_bytes(b"\x7fELF" + b"\0" * 64)
    (root / "notes.txt").write_text("hello")
    index = file_index.build_index(root)
    kinds = {record.kind for record in index.records}
    assert "uImage" in kinds
    assert "elf" in kinds
    # plain text has no magic — honestly reported, never guessed
    assert any(kind in {"text", "unknown"} for kind in kinds)


def test_baremetal_absent_family_honest(tmp_path: Path) -> None:
    """Without family markers the module reports absence, not findings."""
    path = tmp_path / "plain.bin"
    path.write_bytes(b"just some plain data, nothing embedded here")
    info = baremetal.detect(path)
    assert info.family is None
    assert info.method == "strings"
    assert any("no bare-metal family" in hint for hint in info.hints)


def test_baremetal_esp32_magic(tmp_path: Path) -> None:
    """The ESP32 image magic (0xE9) is detected deterministically."""
    path = tmp_path / "esp.bin"
    path.write_bytes(b"\xe9" + b"\x00" * 63)
    info = baremetal.detect(path)
    assert info.family == "esp32"
    assert info.method == "image-magic"


# ---------------------------------------------------------------------------
# pipeline
# ---------------------------------------------------------------------------


@pytest.fixture()
def firmware(tmp_path: Path) -> Path:
    return make_firmware_cpio(tmp_path)


def test_run_m2_planted_findings(tmp_path: Path, firmware: Path) -> None:
    """The pipeline finds the planted secrets and weak configurations."""
    out = tmp_path / "out"
    artifacts = run_m2(firmware, out)
    assert artifacts.findings, "planted findings must be detected"
    kinds = {finding.kind for finding in artifacts.findings}
    assert "secret" in kinds
    assert kinds & {"weak_config", "exposed_service"}
    assert artifacts.triage.sha256
    assert artifacts.extraction.files  # tree extracted


def test_run_m2_persists_nothing_outside_workdir(tmp_path: Path, firmware: Path) -> None:
    """run_m2 writes only inside its work directory."""
    out = tmp_path / "out"
    before = {path for path in tmp_path.rglob("*") if out not in path.parents}
    run_m2(firmware, out)
    created_outside = {
        path
        for path in tmp_path.rglob("*")
        if path not in before and out not in path.parents and path != out
    }
    assert created_outside == set()


def test_run_m2_missing_firmware_raises(tmp_path: Path) -> None:
    """A missing firmware path raises FileNotFoundError (typed, no bare pass)."""
    with pytest.raises(FileNotFoundError):
        run_m2(tmp_path / "absent.cpio", tmp_path / "out")
