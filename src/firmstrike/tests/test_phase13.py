"""Phase 13 acceptance tests — filled modules M1/M4/M5/M7/M8."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

import pytest

from firmstrike.core.errors import ConfigurationError

# ---------------------------------------------------------------------------
# M1 — acquisition intake
# ---------------------------------------------------------------------------


def test_classify_image_formats(tmp_path: Path) -> None:
    from firmstrike.modules.m1_acquisition.intake import classify_image

    cases = {
        "a.elf": (b"\x7fELF\x02\x01\x01", "elf"),
        "a.gz": (gzip.compress(b"data"), "gzip"),
        "a.cpio": (b"0707011234", "cpio-newc"),
        "a.sq": (b"hsqs\x00\x00\x00\x00", "squashfs"),
        "a.xz": (b"\xfd7zXZ\x00abc", "xz"),
        "a.bin": (b"\x00\x01\x02random", "raw/unknown"),
    }
    for name, (payload, expected) in cases.items():
        path = tmp_path / name
        path.write_bytes(payload)
        assert classify_image(path) == expected, name
    with pytest.raises(ConfigurationError, match="not found"):
        classify_image(tmp_path / "ghost")


def test_hash_and_double_read(tmp_path: Path) -> None:
    from firmstrike.modules.m1_acquisition.intake import (
        compare_reads,
        hash_image,
        intake_record,
    )

    a = tmp_path / "read1.bin"
    b = tmp_path / "read2.bin"
    c = tmp_path / "read3.bin"
    a.write_bytes(b"flash-content")
    b.write_bytes(b"flash-content")
    c.write_bytes(b"flash-CONTENT")
    info = hash_image(a)
    assert info["sha256"] == hashlib.sha256(b"flash-content").hexdigest()
    assert info["size"] == 13
    ok, detail = compare_reads(a, b)
    assert ok and "identical" in detail
    ok, detail = compare_reads(a, c)
    assert not ok and "mismatch" in detail

    record = intake_record(a, second=c, device="gw-lab-01", source="flashrom ch341a")
    assert record["double_read"] == "mismatch"
    assert "MISMATCH" in record["warning"]
    assert record["device"] == "gw-lab-01" and record["version"] == 1


def test_cli_intake_match_and_mismatch(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    runner = CliRunner()
    one = tmp_path / "r1.bin"
    two = tmp_path / "r2.bin"
    one.write_bytes(b"same-bytes")
    two.write_bytes(b"same-bytes")
    out = tmp_path / "intake.json"
    res = runner.invoke(
        app,
        [
            "intake",
            "--image",
            str(one),
            "--second",
            str(two),
            "--device",
            "gw-lab-01",
            "--out",
            str(out),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "double_read=match" in res.output
    payload = json.loads(out.read_text())
    assert payload["file"]["sha256"] and payload["double_read"] == "match"

    two.write_bytes(b"different!")
    res = runner.invoke(
        app, ["intake", "--image", str(one), "--second", str(two), "--out", str(out)]
    )
    assert res.exit_code == 1
    assert "MISMATCH" in res.output


# ---------------------------------------------------------------------------
# M4 — emulation readiness
# ---------------------------------------------------------------------------


def test_emu_decide_pure() -> None:
    from firmstrike.modules.m4_emulation.readiness import decide

    status, reason, qemu = decide("X86_64", False)
    assert status == "ready" and "native" in reason and qemu == ""
    status, reason, qemu = decide("ARM", True)
    assert status == "ready" and qemu == "qemu-arm-static"
    status, reason, qemu = decide("ARM", False)
    assert status == "blocked" and "qemu-arm-static" in reason
    status, reason, _ = decide("S390", False)
    assert status == "blocked" and "unsupported" in reason


def test_emu_assess_native_elf(tmp_path: Path) -> None:
    from helpers import compile_elf

    from firmstrike.modules.m4_emulation.readiness import assess

    elf = compile_elf(tmp_path, "tiny")
    if elf is None:
        pytest.skip("gcc unavailable")
    report = assess(elf)
    assert report["version"] == 1
    assert report["arch"] in {"X86_64", "X86"}  # native fixture
    assert report["status"] == "ready"
    assert report["emulated"] is False
    assert report["emulation_command"][0].endswith("tiny") or report["emulation_command"][
        0
    ].startswith("qemu")


def test_emu_assess_unsupported_and_cli(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from firmstrike.cli.main import app
    from firmstrike.modules.m4_emulation.readiness import assess

    garbage = tmp_path / "not-elf.bin"
    garbage.write_bytes(b"\x00\x01 not an elf at all")
    report = assess(garbage)
    assert report["status"] == "unsupported" and report["emulated"] is False

    runner = CliRunner()
    res = runner.invoke(app, ["emu-plan", "--binary", str(garbage)])
    assert res.exit_code == 1 and "unsupported" in res.output


# ---------------------------------------------------------------------------
# M5 — fuzz planning
# ---------------------------------------------------------------------------


def test_fuzz_plan_honest_gate(tmp_path: Path) -> None:
    from helpers import compile_elf, make_cpio

    from firmstrike.modules.m5_dynamic.fuzz import build_fuzz_plan

    elf = compile_elf(tmp_path, "target")
    payload = {
        "etc/config.txt": b"seed line one\nseed line two\n",
        "bin/target": elf.read_bytes() if elf else b"not-an-elf",
    }
    firmware = tmp_path / "fw.cpio"
    firmware.write_bytes(make_cpio(payload))
    plan = build_fuzz_plan(firmware)
    assert plan["version"] == 1 and plan["executed"] is False
    assert plan["seeds"]["count"] >= 1
    assert plan["tool"] == "afl-fuzz"
    # afl-fuzz is not installed here → honest blocked plan
    assert plan["tool_available"] is False
    assert plan["status"] == "blocked" and "no fuzzing executed" in plan["reason"]
    assert "never starts a fuzzing campaign" in plan["note"]
    with pytest.raises(ConfigurationError, match="not found"):
        build_fuzz_plan(tmp_path / "ghost.cpio")


def test_cli_fuzz_plan(tmp_path: Path) -> None:
    from helpers import make_cpio
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    firmware = tmp_path / "fw.cpio"
    firmware.write_bytes(make_cpio({"etc/banner": b"hello seed\n"}))
    out = tmp_path / "fuzz-plan.json"
    runner = CliRunner()
    res = runner.invoke(app, ["fuzz-plan", "--firmware", str(firmware), "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert "status=blocked" in res.output and "executed=false" in res.output
    payload = json.loads(out.read_text())
    assert payload["executed"] is False


# ---------------------------------------------------------------------------
# M7 — static surface
# ---------------------------------------------------------------------------


def test_surface_hints_and_zero_packets(tmp_path: Path) -> None:
    from helpers import make_cpio

    from firmstrike.modules.m7_network.surface import collect_surface

    firmware = tmp_path / "fw.cpio"
    firmware.write_bytes(
        make_cpio(
            {
                "etc/dropbear/config": b"Port 22\nPasswordAuthentication no\n",
                "etc/config/mqtt": b"listener :1883\nprotocol mqtt\n",
                "etc/modbus.conf": b"modbus tcp unit 1\n",
                "etc/upnpd.conf": b"enable_upnp=1 ssdp port 1900\n",
                "etc/inetd.conf": b"telnetd stream tcp nowait /usr/sbin/telnetd\n",
            }
        )
    )
    report = collect_surface(firmware)
    assert report["packets_sent"] == 0
    ports = {e["port"] for e in report["services"]}
    assert 1883 in ports and 1900 in ports and 22 in ports
    protocols = {e["protocol"] for e in report["protocols"]}
    assert {"mqtt", "modbus", "upnp", "telnet"} <= protocols
    assert "zero packets sent" in report["note"]
    assert report["files_scanned"] >= 4


def test_cli_surface(tmp_path: Path) -> None:
    from helpers import make_cpio
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    firmware = tmp_path / "fw.cpio"
    firmware.write_bytes(make_cpio({"etc/x.conf": b"listen :8080 http-alt\n"}))
    out = tmp_path / "surface.json"
    runner = CliRunner()
    res = runner.invoke(app, ["surface", "--firmware", str(firmware), "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert "packets_sent=0" in res.output
    payload = json.loads(out.read_text())
    assert payload["packets_sent"] == 0


# ---------------------------------------------------------------------------
# M8 — exploitability triage
# ---------------------------------------------------------------------------


def test_triage_compiled_elf(tmp_path: Path) -> None:
    from helpers import compile_elf

    from firmstrike.modules.m8_exploit.triage import triage

    elf = compile_elf(tmp_path, "probe")
    if elf is None:
        pytest.skip("gcc unavailable")
    report = triage(elf)
    controls = report["controls"]
    assert report["version"] == 1
    # gcc defaults on this toolchain: PIE + NX yes, no canary without -fstack-protector
    assert controls["pie"] is True
    assert controls["nx"] is True
    assert controls["canary"] is False
    assert "stack canary" in report["hardening_gaps"]
    assert report["risk"] in {"moderate", "high"}
    assert "no binary executed" in report["note"]


def test_triage_non_elf_and_cli(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from firmstrike.cli.main import app
    from firmstrike.modules.m8_exploit.triage import triage

    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"definitely not elf")
    with pytest.raises(ConfigurationError, match="not a parsable ELF"):
        triage(junk)

    from helpers import compile_elf

    elf = compile_elf(tmp_path, "out")
    if elf is None:
        pytest.skip("gcc unavailable")
    runner = CliRunner()
    out = tmp_path / "triage.json"
    res = runner.invoke(app, ["exploit-triage", "--binary", str(elf), "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert "risk=" in res.output and "static triage only" in res.output
    payload = json.loads(out.read_text())
    assert payload["controls"]["pie"] is True
    res = runner.invoke(app, ["exploit-triage", "--binary", str(junk)])
    assert res.exit_code == 1 and "not a parsable ELF" in res.output
