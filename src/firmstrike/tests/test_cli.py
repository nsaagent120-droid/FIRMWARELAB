"""CLI acceptance tests for the Phase 0 bootstrap."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from firmstrike import __version__
from firmstrike.cli.main import app

runner = CliRunner()

EXPECTED_SUBCOMMANDS = [
    "scan",
    "attack",
    "diff",
    "crypto",
    "remediate",
    "validate",
    "aial",
    "audit",
    "db",
]


def test_help_lists_every_subcommand() -> None:
    """`firmstrike --help` lists all nine master-plan subcommands."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in EXPECTED_SUBCOMMANDS:
        assert command in result.output, f"missing subcommand: {command}"


def test_version_flag() -> None:
    """`firmstrike --version` prints the distribution version."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"firmstrike {__version__}"


def test_no_args_shows_help() -> None:
    """Running with no arguments shows help instead of doing nothing."""
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "Usage" in result.output or "usage" in result.output


def _strip_ansi(text: str) -> str:
    """Remove ANSI colour codes (CI terminals colourise typer errors)."""
    import re

    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def test_scan_requires_firmware_option() -> None:
    """`scan` without --firmware fails with a usage error (exit 2)."""
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 2
    assert "--firmware" in _strip_ansi(result.output)


def test_scan_missing_firmware_exits_nonzero(tmp_path) -> None:
    """`scan` with a nonexistent firmware fails honestly (exit 1, no crash)."""
    result = runner.invoke(app, ["scan", "--firmware", str(tmp_path / "missing.cpio")])
    assert result.exit_code == 1
    assert "not found" in result.output


def test_scan_cli_full_pipeline(tmp_path, monkeypatch) -> None:
    """`firmstrike scan` runs the real pipeline end to end (Phase 2)."""
    from firmstrike.tests.helpers import make_firmware_cpio

    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    firmware = make_firmware_cpio(tmp_path)
    result = runner.invoke(
        app,
        ["scan", "--firmware", str(firmware), "--report", str(tmp_path / "reports")],
    )
    assert result.exit_code == 0, result.output
    assert "finding(s)" in result.output
    assert "report[html]" in result.output
    assert "report[sarif]" in result.output
    assert (tmp_path / "reports" / "report.html").is_file()
    assert (tmp_path / "reports" / "report.sarif").is_file()


def test_subcommand_stubs_promise_correct_phase() -> None:
    """Each remaining stub points at the phase that will implement it.

    ``db`` and ``audit`` are implemented since Phase 1 and are tested in
    ``test_cli_audit_and_db`` below.
    """
    cases: list[tuple[list[str], str]] = []
    for argv, phase in cases:
        result = runner.invoke(app, argv)
        assert result.exit_code == 1, argv
        assert phase in result.output, argv


def _combined(result: object) -> str:
    """Return stdout+stderr whatever the runner capture mode is."""
    import contextlib

    output = getattr(result, "output", "")
    with contextlib.suppress(ValueError):
        output += getattr(result, "stderr", "")
    return output


def test_cli_audit_verify_passes_on_fresh_db(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """ACCEPTANCE: `firmstrike audit verify` passes on a new database."""
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path))
    assert runner.invoke(app, ["db", "init"]).exit_code == 0
    result = runner.invoke(app, ["audit", "verify"])
    assert result.exit_code == 0, _combined(result)
    assert "OK" in _combined(result)


def test_cli_audit_verify_fails_on_tampered_db(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """ACCEPTANCE: `firmstrike audit verify` fails after a row is modified."""
    import sqlite3

    from helpers import FakeSigner

    from firmstrike.core.audit import AuditLogger

    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path))
    assert runner.invoke(app, ["db", "init"]).exit_code == 0

    db_file = tmp_path / "firmstrike.db"
    logger = AuditLogger.on_path(db_file, provider=FakeSigner())
    logger.log("network.request", "api.vendor.tld", "ALLOW", "in scope")
    logger.log("network.request", "evil.com", "DENY", "outside scope")

    connection = sqlite3.connect(db_file)
    connection.execute("UPDATE audit_log SET reason = 'forged' WHERE id = 1")
    connection.commit()
    connection.close()

    result = runner.invoke(app, ["audit", "verify"])
    assert result.exit_code == 1, _combined(result)
    assert "chain broken" in _combined(result)


def test_cli_audit_export_json(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """`firmstrike audit export --format json` emits the entries as JSON."""
    import json

    from helpers import FakeSigner

    from firmstrike.core.audit import AuditLogger

    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path))
    assert runner.invoke(app, ["db", "init"]).exit_code == 0
    logger = AuditLogger.on_path(tmp_path / "firmstrike.db", provider=FakeSigner())
    logger.log("local.triage", "fw.bin", "ALLOW", "local")

    result = runner.invoke(app, ["audit", "export", "--format", "json"])
    assert result.exit_code == 0, _combined(result)
    rows = json.loads(result.output)
    assert len(rows) == 1
    assert rows[0]["action"] == "local.triage"


def test_cli_audit_export_rejects_unknown_format(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Unknown export formats exit with code 2 (usage error)."""
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path))
    assert runner.invoke(app, ["db", "init"]).exit_code == 0
    result = runner.invoke(app, ["audit", "export", "--format", "xml"])
    assert result.exit_code == 2


def test_console_script_installed() -> None:
    """The `firmstrike` console script resolves and reports its version."""
    binary = shutil.which("firmstrike")
    if binary is None:  # pragma: no cover - only when not pip-installed
        import pytest

        pytest.skip("firmstrike not installed (pip install -e .)")
    completed = subprocess.run(  # fixed argv, no shell
        [binary, "--version"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0
    assert completed.stdout.strip() == f"firmstrike {__version__}"


def test_diff_command_reports_regions(tmp_path) -> None:
    """`firmstrike diff` compares two dumps (M6 flash_diff)."""
    old_fw = tmp_path / "old.bin"
    new_fw = tmp_path / "new.bin"
    old_fw.write_bytes(b"\xaa" * 128)
    new_fw.write_bytes(b"\xaa" * 64 + b"\x55" * 16 + b"\xaa" * 48)
    result = runner.invoke(app, ["diff", "--old", str(old_fw), "--new", str(new_fw)])
    assert result.exit_code == 0, result.output
    assert "region(s) differ" in result.output
    assert "0x40" in result.output


def test_diff_command_identical(tmp_path) -> None:
    """Identical dumps say so — no invented findings."""
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"\x01" * 64)
    b.write_bytes(b"\x01" * 64)
    result = runner.invoke(app, ["diff", "--old", str(a), "--new", str(b)])
    assert result.exit_code == 0, result.output
    assert "byte-identical" in result.output


def test_crypto_recover_writes_findings(tmp_path) -> None:
    """`crypto recover` classifies, scans patterns and writes JSON findings."""
    blob = tmp_path / "img.bin"
    blob.write_bytes(b"Salted__" + os.urandom(64))
    out = tmp_path / "findings"
    result = runner.invoke(app, ["crypto", "recover", "--firmware", str(blob), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "container: openssl-salted" in result.output
    assert "xor_recover: not a DVAR blob" in result.output
    findings = out / "crypto-findings.json"
    assert findings.is_file()
    import json as _json

    payload = _json.loads(findings.read_text())
    assert payload["container"]["primary"] == "openssl-salted"


def test_crypto_recover_dvar_blob(tmp_path) -> None:
    """A real DVAR blob recovers its key through the CLI."""
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from firmstrike.modules.m6_crypto import xor_recover

    blob = tmp_path / "dvar.bin"
    blob.write_bytes(xor_recover.encrypt_dvar(b"topsecret", b"0123456789abcdefghij", 40))
    out = tmp_path / "findings"
    result = runner.invoke(app, ["crypto", "recover", "--firmware", str(blob), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "xor_recover: key=" in result.output
    assert "'topsecret'" in result.output


def test_reverse_command(tmp_path) -> None:
    """`firmstrike reverse` reports arch, endpoints and flow honestly."""
    from firmstrike.tests.helpers import compile_elf

    elf = compile_elf(tmp_path, "revapp")
    if elf is None:
        pytest.skip("no C compiler available")
    # plant an endpoint inside a sidecar file is not possible — the command
    # reads the binary itself; append nothing, just assert the three sections
    result = runner.invoke(app, ["reverse", "--firmware", str(elf)])
    assert result.exit_code == 0, result.output
    assert "arch:" in result.output
    assert "endpoints:" in result.output
    assert "flow: method=" in result.output


def test_reverse_missing_file(tmp_path) -> None:
    """A missing binary exits 1 with a clear message."""
    result = runner.invoke(app, ["reverse", "--firmware", str(tmp_path / "no.bin")])
    assert result.exit_code == 1
    assert "not found" in result.output


def _seed_policy(tmp_path, monkeypatch) -> None:
    """Point FIRMSTRIKE_POLICY/SCOPE at generated test files."""
    from helpers import write_policy, write_scope

    policy = write_policy(tmp_path / "firmstrike.policy.yaml")
    scope = write_scope(tmp_path / "authorized.yaml")
    monkeypatch.setenv("FIRMSTRIKE_POLICY", str(policy))
    monkeypatch.setenv("FIRMSTRIKE_SCOPE", str(scope))


def _seed_finding(tmp_path: Path, monkeypatch, finding_id: str = "FS-2026-0001") -> None:
    """Insert one finding row into the local test database."""
    from firmstrike.core.db import (
        Finding,
        create_default_engine,
        init_db,
        make_session_factory,
    )

    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir(exist_ok=True)
    engine = create_default_engine()
    init_db(engine)
    with make_session_factory(engine)() as session:
        session.add(
            Finding(
                id=finding_id,
                module="m2",
                kind="secret",
                severity="medium",
                title="Planted test finding",
                description="seeded for validate CLI test",
            )
        )
        session.commit()


def test_validate_unknown_method(tmp_path) -> None:
    """Unknown --method fails with the known-modes list."""
    result = runner.invoke(app, ["validate", "--finding", "FS-2026-0001", "--method", "telepathy"])
    assert result.exit_code == 1
    assert "unknown method" in result.output


def test_validate_missing_finding(tmp_path, monkeypatch) -> None:
    """A finding id absent from the DB exits 1 (no silent no-op)."""
    _seed_policy(tmp_path, monkeypatch)
    _seed_finding(tmp_path, monkeypatch, finding_id="FS-2026-7777")
    result = runner.invoke(app, ["validate", "--finding", "FS-2026-0001"])
    assert result.exit_code == 1
    assert "not found" in result.output


def test_validate_static_confirms_and_reports(tmp_path, monkeypatch) -> None:
    """Static validation: confirmed verdict + validation.json + baseline."""
    _seed_policy(tmp_path, monkeypatch)
    _seed_finding(tmp_path, monkeypatch)
    evidence = tmp_path / "ev.bin"
    evidence.write_bytes(b'etc/wpa.conf: psk="plantedvalue123"\n')
    out = tmp_path / "validation"
    result = runner.invoke(
        app,
        [
            "validate",
            "--finding",
            "FS-2026-0001",
            "--method",
            "static",
            "--evidence",
            str(evidence),
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "validate FS-2026-0001 [static]: confirmed" in result.output
    report = out / "validation.json"
    assert report.is_file()
    import json as _json

    payload = _json.loads(report.read_text())
    assert payload["verdict"] == "confirmed"
    baseline = out / "regression-baseline.json"
    assert baseline.is_file()
    # second run reports stability against the saved baseline
    again = runner.invoke(
        app,
        [
            "validate",
            "--finding",
            "FS-2026-0001",
            "--method",
            "static",
            "--evidence",
            str(evidence),
            "--out",
            str(out),
        ],
    )
    assert again.exit_code == 0, again.output
    assert "no regression" in again.output


def test_validate_emulation_requires_confirmation(tmp_path, monkeypatch) -> None:
    """emulation/material refuse without the operator token (fail-closed)."""
    _seed_policy(tmp_path, monkeypatch)
    _seed_finding(tmp_path, monkeypatch)
    monkeypatch.delenv("FIRMSTRIKE_CONFIRM_TOKEN", raising=False)
    result = runner.invoke(app, ["validate", "--finding", "FS-2026-0001", "--method", "emulation"])
    assert result.exit_code == 1
    assert "confirmation refused" in result.output or "no confirmation token" in result.output
    # wrong token also refused
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_TOKEN", "right-token")
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    wrong = runner.invoke(
        app,
        ["validate", "--finding", "FS-2026-0001", "--method", "emulation", "--confirm", "nope"],
    )
    assert wrong.exit_code == 1
    assert "confirmation refused" in wrong.output


def test_validate_poc_scaffold(tmp_path, monkeypatch) -> None:
    """--poc writes the watermarked scaffold next to the report."""
    _seed_policy(tmp_path, monkeypatch)
    _seed_finding(tmp_path, monkeypatch)
    evidence = tmp_path / "ev.bin"
    evidence.write_bytes(b"password = planted\n")
    out = tmp_path / "validation"
    result = runner.invoke(
        app,
        [
            "validate",
            "--finding",
            "FS-2026-0001",
            "--method",
            "static",
            "--evidence",
            str(evidence),
            "--poc",
            "hardcoded-credentials",
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    scaffolds = list((out / "poc").glob("poc-*.py"))
    assert len(scaffolds) == 1
    from firmstrike.modules.m10_validation.poc_templates import verify_watermark

    assert verify_watermark(scaffolds[0].read_text(encoding="utf-8"), "FS-2026-0001")


def _seed_weak_config_finding(tmp_path, monkeypatch) -> None:
    """Seed a weak_config finding whose details carry an evidence file."""
    from firmstrike.core.db import (
        Finding,
        create_default_engine,
        init_db,
        make_session_factory,
    )

    _seed_policy(tmp_path, monkeypatch)
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir(exist_ok=True)
    ev = tmp_path / "sshd_config"
    ev.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n")
    engine = create_default_engine()
    init_db(engine)
    with make_session_factory(engine)() as session:
        session.add(
            Finding(
                id="FS-2026-0001",
                module="m2",
                kind="weak_config",
                severity="high",
                title="Permissive SSH configuration",
                description="root login permitted",
                details={"path": str(ev)},
            )
        )
        session.commit()
    return ev


def test_remediate_unknown_finding(tmp_path, monkeypatch) -> None:
    """A missing finding exits 1 with an honest message."""
    _seed_policy(tmp_path, monkeypatch)
    _seed_finding(tmp_path, monkeypatch, finding_id="FS-2026-7777")
    result = runner.invoke(app, ["remediate", "--finding", "FS-2026-0001"])
    assert result.exit_code == 1
    assert "not found" in result.output


def test_remediate_generates_config_patch(tmp_path, monkeypatch) -> None:
    """weak_config finding → harden_config strategy + reviewable patch."""
    _seed_weak_config_finding(tmp_path, monkeypatch)
    out = tmp_path / "remediation"
    result = runner.invoke(
        app,
        ["remediate", "--finding", "FS-2026-0001", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "strategy=harden_config" in result.output
    patches = list((out / "FS-2026-0001").glob("*.patch"))
    assert len(patches) == 1
    assert "+PermitRootLogin no" in patches[0].read_text()


def test_remediate_auto_applies_with_rollback(tmp_path, monkeypatch) -> None:
    """--auto rewrites the evidence file in place and saves rollback.json."""
    ev = _seed_weak_config_finding(tmp_path, monkeypatch)
    out = tmp_path / "remediation"
    result = runner.invoke(
        app,
        ["remediate", "--finding", "FS-2026-0001", "--auto", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "auto: applied fix" in result.output
    assert "PermitRootLogin no" in ev.read_text()
    rb = out / "FS-2026-0001" / "rollback.json"
    assert rb.is_file()
    # rollback restores the original
    import json as _json

    from firmstrike.modules.m11_remediation.rollback_plan import (
        RollbackPlan,
        rollback,
    )

    plan = RollbackPlan.load(rb)
    assert plan.backups
    rollback(plan.backups[0])
    assert "PermitRootLogin yes" in ev.read_text()
    assert _json.loads(rb.read_text())["finding_id"] == "FS-2026-0001"


def test_remediate_policy_denied(tmp_path, monkeypatch) -> None:
    """local decision DENY → PolicyDeniedError path (exit 1)."""
    import yaml as _yaml

    _seed_weak_config_finding(tmp_path, monkeypatch)
    policy_path = tmp_path / "firmstrike.policy.yaml"
    payload = _yaml.safe_load(policy_path.read_text())
    payload["local"]["decision"] = "DENY"
    policy_path.write_text(_yaml.safe_dump(payload))
    result = runner.invoke(app, ["remediate", "--finding", "FS-2026-0001"])
    assert result.exit_code == 1
    assert "DENY" in result.output or "denied" in result.output.lower()


def test_remediate_verify_runs_checks(tmp_path, monkeypatch) -> None:
    """--verify runs the hardened-config regression check."""
    _seed_weak_config_finding(tmp_path, monkeypatch)
    out = tmp_path / "remediation"
    result = runner.invoke(
        app,
        ["remediate", "--finding", "FS-2026-0001", "--verify", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "hardened-config-check=PASS" in result.output


def _signed_scope(tmp_path, monkeypatch, *, signed: bool = True) -> Path:
    """Write a FakeSigner-signed scope + policy and point env at them."""
    from helpers import write_policy, write_scope

    policy = write_policy(tmp_path / "firmstrike.policy.yaml")
    scope = write_scope(tmp_path / "authorized.yaml", signed=signed)
    monkeypatch.setenv("FIRMSTRIKE_POLICY", str(policy))
    return scope


def _fake_gpg(monkeypatch) -> None:
    """Make GpgSignatureProvider.verify accept FakeSigner signatures."""
    from firmstrike.core.signing import GpgSignatureProvider

    monkeypatch.setattr(
        GpgSignatureProvider,
        "verify",
        lambda self, data, sig: sig.startswith(b"FAKE-SIG:"),
    )


def test_attack_rejects_bad_scope(tmp_path, monkeypatch) -> None:
    """Unsigned scope → fail-closed 'scope rejected' before planning."""
    scope = _signed_scope(tmp_path, monkeypatch, signed=False)
    _fake_gpg(monkeypatch)
    result = runner.invoke(
        app,
        ["attack", "--target", "gw-lab-01", "--firmware", "missing.bin", "--scope", str(scope)],
    )
    assert result.exit_code == 1
    assert "scope rejected" in result.output


def test_attack_requires_confirmation(tmp_path, monkeypatch) -> None:
    """Valid scope but no operator token → refused (REQUIRE_CONFIRMATION)."""
    scope = _signed_scope(tmp_path, monkeypatch)
    _fake_gpg(monkeypatch)
    monkeypatch.delenv("FIRMSTRIKE_CONFIRM_TOKEN", raising=False)
    result = runner.invoke(
        app,
        ["attack", "--target", "gw-lab-01", "--firmware", "missing.bin", "--scope", str(scope)],
    )
    assert result.exit_code == 1
    assert "confirmation" in result.output


def test_attack_rejects_wrong_token(tmp_path, monkeypatch) -> None:
    """A token that does not match the env secret is refused."""
    scope = _signed_scope(tmp_path, monkeypatch)
    _fake_gpg(monkeypatch)
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_TOKEN", "right-token")
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    result = runner.invoke(
        app,
        [
            "attack",
            "--target",
            "gw-lab-01",
            "--firmware",
            "missing.bin",
            "--scope",
            str(scope),
            "--confirm",
            "wrong-token",
        ],
    )
    assert result.exit_code == 1
    assert "refused" in result.output


def test_attack_full_plan_offline(tmp_path, monkeypatch) -> None:
    """Signed scope + token → real offline plan + chain artefacts."""
    from helpers import make_cpio

    scope = _signed_scope(tmp_path, monkeypatch)
    _fake_gpg(monkeypatch)
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_TOKEN", "right-token")
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    firmware = tmp_path / "fw.cpio"
    firmware.write_bytes(make_cpio({"etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n"}))
    windows = tmp_path / "windows.json"
    windows.write_text(
        '[{"start": "2099-03-03T08:00:00+00:00", '
        '"end": "2099-03-03T12:00:00+00:00", "label": "lab window"}]'
    )
    out = tmp_path / "plan"
    result = runner.invoke(
        app,
        [
            "attack",
            "--target",
            "gw-lab-01",
            "--firmware",
            str(firmware),
            "--scope",
            str(scope),
            "--confirm",
            "right-token",
            "--windows",
            str(windows),
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "planning only" in result.output
    assert "next allowed window" in result.output
    import json as _json

    plan = _json.loads((out / "attack-plan.json").read_text())
    assert plan["target"] == "gw-lab-01"
    assert plan["stages"][0]["id"] == "scope"
    assert plan["offline_stages"] >= 3
    chain_payload = _json.loads((out / "exploit-chain.json").read_text())
    assert "steps" in chain_payload


def test_attack_missing_windows_file(tmp_path, monkeypatch) -> None:
    """A missing schedule is reported honestly, not fatal."""
    scope = _signed_scope(tmp_path, monkeypatch)
    _fake_gpg(monkeypatch)
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_TOKEN", "t")
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    result = runner.invoke(
        app,
        [
            "attack",
            "--target",
            "gw-lab-01",
            "--firmware",
            "missing.bin",
            "--scope",
            str(scope),
            "--confirm",
            "t",
            "--windows",
            str(tmp_path / "nope.json"),
            "--out",
            str(tmp_path / "plan"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "window schedule not found" in result.output


def test_python_dash_m_entrypoint() -> None:
    """`python -m firmstrike --version` works without the console script."""
    completed = subprocess.run(  # fixed argv, no shell
        [sys.executable, "-m", "firmstrike", "--version"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0
    assert completed.stdout.strip() == f"firmstrike {__version__}"
