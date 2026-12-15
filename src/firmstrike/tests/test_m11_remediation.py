"""M11 remediation tests (Phase 6).

Strategy selection, patch generators, sandbox builds, regression checks
and rollback integrity — all offline and deterministic.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from firmstrike.core.errors import (
    ConfigurationError,
    EvidenceIntegrityError,
    ToolNotFoundError,
)
from firmstrike.modules.m11_remediation import (
    binary_patch,
    config_fix,
    crypto_migration,
    ota_checklist,
    regression_runner,
    rollback_plan,
    sandbox_build,
    strategy_selector,
)

# ---------------------------------------------------------------------------
# strategy_selector
# ---------------------------------------------------------------------------


def test_strategy_secret_rotate() -> None:
    """Hardcoded secrets map to rotate_and_remove with both generators."""
    strategy = strategy_selector.select_strategy(
        kind="secret", title="Hardcoded WPA PSK", severity="high"
    )
    assert strategy.strategy == "rotate_and_remove"
    assert "kms_fix" in strategy.generators
    assert strategy.risk == "high"


def test_strategy_config_and_crypto() -> None:
    """Weak config and weak crypto map to their dedicated strategies."""
    config = strategy_selector.select_strategy(
        kind="weak_config", title="telnetd enabled", severity="medium"
    )
    assert config.strategy == "harden_config"
    assert config.generators == ("config_fix",)
    crypto = strategy_selector.select_strategy(
        kind="crypto", title="MD5 in firmware manifest", severity="medium"
    )
    assert crypto.strategy == "crypto_migration"


def test_strategy_binary_and_ota_and_service() -> None:
    """Binary, component and exposed-service findings map correctly."""
    binary = strategy_selector.select_strategy(
        kind="binary", title="missing stack canary", severity="high"
    )
    assert binary.strategy == "rebuild_hardened"
    assert "sandbox_build" in binary.generators
    ota = strategy_selector.select_strategy(
        kind="component", title="outdated wolfSSL (CVE-2024-0001)", severity="critical"
    )
    assert ota.strategy == "ota_update"
    assert ota.risk == "high"
    service = strategy_selector.select_strategy(
        kind="exposed_service", title="MQTT broker anonymous", severity="medium"
    )
    assert service.strategy == "disable_service"


def test_strategy_unknown_is_manual_review() -> None:
    """Unrecognised shapes degrade honestly to manual_review (no generators)."""
    strategy = strategy_selector.select_strategy(
        kind="oddity", title="Something completely different", severity="info"
    )
    assert strategy.strategy == "manual_review"
    assert strategy.generators == ()
    assert strategy.as_dict()["strategy"] == "manual_review"


# ---------------------------------------------------------------------------
# config_fix / key rotation
# ---------------------------------------------------------------------------


def test_config_fix_rewrites_permit_root() -> None:
    """PermitRootLogin yes → no with a reviewable unified diff."""
    fix = config_fix.generate_config_fix(
        "PermitRootLogin yes\nHostKey /etc/ssh/ssh_host_rsa_key\n",
        target="sshd_config",
    )
    assert fix.changed
    assert "PermitRootLogin no" in fix.after
    assert "PermitRootLogin yes" not in fix.after
    assert "-PermitRootLogin yes" in fix.diff
    assert "+PermitRootLogin no" in fix.diff
    assert fix.changed_lines == 1


def test_config_fix_refuses_clean_input() -> None:
    """No known-bad pattern → typed refusal (never an empty patch)."""
    with pytest.raises(ConfigurationError, match="no known insecure"):
        config_fix.generate_config_fix("HostKey /etc/ssh/ssh_host_rsa_key\n")


def test_config_fix_write(tmp_path: Path) -> None:
    """write() emits both the .patch and the .fixed artefacts."""
    fix = config_fix.generate_config_fix("PasswordAuthentication yes\n")
    patch_path = fix.write(tmp_path)
    assert patch_path.is_file()
    assert (tmp_path / "config.fixed").is_file()
    assert "PasswordAuthentication no" in (tmp_path / "config.fixed").read_text()


def test_key_rotation_redacts_secrets() -> None:
    """password=/psk= lines are replaced with vault placeholders."""
    rotation = config_fix.generate_key_rotation(
        'psk="supersecret123"\nuser=admin\n', finding_id="FS-2026-0001"
    )
    assert rotation.changed
    assert "supersecret123" not in rotation.after
    assert "<ROTATE_IN_VAULT:FS-2026-0001>" in rotation.after
    assert "supersecret123" not in rotation.diff.replace('-psk="supersecret123"', "")


def test_key_rotation_refuses_no_secret() -> None:
    """No secret-shaped line → typed refusal."""
    with pytest.raises(ConfigurationError, match="no secret-shaped"):
        config_fix.generate_key_rotation("user=anonymous\n")


# ---------------------------------------------------------------------------
# crypto_migration / ota_checklist
# ---------------------------------------------------------------------------


def test_crypto_migration_detects_primitives() -> None:
    """MD5 + 3DES text yields a plan naming both replacements."""
    plan = crypto_migration.build_migration_plan(
        "FS-2026-0001", "manifest uses md5 and 3des for the update signature"
    )
    assert plan.primitives == {"md5": "SHA-256", "3des": "AES-256-CBC"}
    assert "SHA-256" in plan.document
    assert "Re-encrypt stored data" in plan.steps[-2]


def test_crypto_migration_refuses_clean_input() -> None:
    """No weak primitive → typed refusal (no empty plan)."""
    with pytest.raises(ConfigurationError, match="no known weak primitive"):
        crypto_migration.build_migration_plan("FS-1", "everything uses AES-GCM")


def test_crypto_migration_write(tmp_path: Path) -> None:
    """Plan writes to a Markdown file."""
    plan = crypto_migration.build_migration_plan("FS-2026-0002", "md5 checksums")
    path = plan.write(tmp_path)
    assert path.name == "crypto-migration-FS-2026-0002.md"
    assert path.read_text().startswith("# Crypto migration plan")


def test_ota_checklist_content_and_write(tmp_path: Path) -> None:
    """Checklist carries signing + anti-rollback + A/B steps."""
    checklist = ota_checklist.build_checklist("FS-1", components=["libopenssl"])
    doc = checklist.document
    assert "anti-rollback" in doc
    assert "A/B" in doc
    assert "libopenssl" in doc
    path = checklist.write(tmp_path)
    assert path.is_file()


def test_ota_checklist_refuses_empty_id() -> None:
    """Empty finding id → typed refusal."""
    with pytest.raises(ConfigurationError):
        ota_checklist.build_checklist("  ")


# ---------------------------------------------------------------------------
# binary_patch (lief)
# ---------------------------------------------------------------------------


def _elf_with_exec_stack(tmp_path: Path) -> Path | None:
    """Compile a tiny ELF, then mark its stack executable (vulnerable)."""
    gcc = shutil.which("gcc")
    if gcc is None:
        return None
    if binary_patch.lief is None:
        return None
    src = tmp_path / "vuln.c"
    src.write_text("int main(void) { return 0; }\n")
    out = tmp_path / "vuln"
    import subprocess

    subprocess.run([gcc, "-o", str(out), str(src)], check=True, capture_output=True)
    binary = binary_patch.lief.ELF.parse(str(out))
    assert binary is not None
    for seg in binary.segments:
        if str(seg.type).endswith("GNU_STACK"):
            seg.flags = type(seg.flags)(int(seg.flags) | 0x1)  # set PF_X
    binary.write(str(out))
    return out


def test_binary_patch_enables_nx(tmp_path: Path) -> None:
    """An executable-stack ELF is rewritten to NX (and the copy written)."""
    source = _elf_with_exec_stack(tmp_path)
    if source is None:
        pytest.skip("gcc or lief unavailable")
    result = binary_patch.patch_nx(source, tmp_path / "patched")
    assert result.available and result.changed
    assert not result.before_nx and result.after_nx
    assert (tmp_path / "patched").is_file()
    assert any("cleared PF_X" in note for note in result.notes)
    # second pass is a no-op (idempotent)
    again = binary_patch.patch_nx(tmp_path / "patched", tmp_path / "patched2")
    assert not again.changed


def test_binary_patch_non_elf_is_honest(tmp_path: Path) -> None:
    """A non-ELF input reports honestly and writes nothing."""
    text = tmp_path / "notes.txt"
    text.write_text("not an elf\n")
    result = binary_patch.patch_nx(text, tmp_path / "out")
    assert result.available and not result.changed
    assert any("not a valid ELF" in note for note in result.notes)
    assert not (tmp_path / "out").exists()


def test_binary_patch_missing_tool(tmp_path: Path, monkeypatch) -> None:
    """Without lief the patch raises a typed ToolNotFoundError."""
    monkeypatch.setattr(binary_patch, "lief", None)
    with pytest.raises(ToolNotFoundError, match="lief"):
        binary_patch.patch_nx(tmp_path / "x", tmp_path / "y")


# ---------------------------------------------------------------------------
# sandbox_build
# ---------------------------------------------------------------------------


def test_sandbox_build_good_source(tmp_path: Path) -> None:
    """A valid C file builds and is verified (when a compiler exists)."""
    src = tmp_path / "good.c"
    src.write_text("int main(void) { return 0; }\n")
    result = sandbox_build.build_source(src, out_dir=tmp_path / "build")
    if not result.available:
        pytest.skip("no compiler in sandbox")
    assert result.verified
    assert "build verified" in result.note


def test_sandbox_build_broken_source_fails(tmp_path: Path) -> None:
    """A broken C file fails honestly with compiler output."""
    src = tmp_path / "bad.c"
    src.write_text("int main(void) { return ; this is not C }\n")
    result = sandbox_build.build_source(src, out_dir=tmp_path / "build")
    if not result.available:
        pytest.skip("no compiler in sandbox")
    assert not result.verified
    assert "FAILED" in result.note


def test_sandbox_build_no_compiler(tmp_path: Path, monkeypatch) -> None:
    """No gcc/clang → available=False with an honest note (never a pass)."""
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    src = tmp_path / "any.c"
    src.write_text("int main(void) { return 0; }\n")
    result = sandbox_build.build_source(src)
    assert not result.available and not result.verified
    assert "tool unavailable" in result.note


# ---------------------------------------------------------------------------
# regression_runner
# ---------------------------------------------------------------------------


def test_regression_runner_pass_fail_timeout_missing() -> None:
    """Checks classify pass/fail/timeout/missing-tool distinctly."""
    ok = regression_runner.run_check(["true"], name="ok")
    assert ok.passed and ok.returncode == 0
    bad = regression_runner.run_check(["false"], name="bad")
    assert not bad.passed and bad.returncode == 1
    slow = regression_runner.run_check(["sleep", "3"], timeout=0.2)
    assert slow.timed_out and not slow.passed
    missing = regression_runner.run_check(["definitely-not-a-tool-xyz"])
    assert not missing.passed and "tool unavailable" in missing.output


def test_regression_runner_all_passed() -> None:
    """all_passed aggregates; empty list passes vacuously."""
    results = regression_runner.run_checks([["true"], ["true"]])
    assert regression_runner.all_passed(results)
    mixed = regression_runner.run_checks([["true"], ["false"]])
    assert not regression_runner.all_passed(mixed)
    assert regression_runner.all_passed([])


def test_regression_runner_rejects_empty_command() -> None:
    """Empty argv → typed refusal."""
    with pytest.raises(ConfigurationError, match="must not be empty"):
        regression_runner.run_check([])


# ---------------------------------------------------------------------------
# rollback_plan
# ---------------------------------------------------------------------------


def test_backup_and_rollback_restores_bytes(tmp_path: Path) -> None:
    """backup → modify → rollback restores the exact original."""
    original = tmp_path / "sshd_config"
    original.write_text("PermitRootLogin yes\n")
    backup = rollback_plan.backup_file(original, tmp_path / "backup")
    original.write_text("PermitRootLogin no\n")
    rollback_plan.rollback(backup)
    assert original.read_text() == "PermitRootLogin yes\n"


def test_rollback_refuses_tampered_backup(tmp_path: Path) -> None:
    """A modified backup fails the hash check (typed integrity error)."""
    original = tmp_path / "file.conf"
    original.write_text("before\n")
    backup = rollback_plan.backup_file(original, tmp_path / "backup")
    Path(backup.backup).write_text("tampered\n")
    with pytest.raises(EvidenceIntegrityError, match="integrity failure"):
        rollback_plan.rollback(backup)


def test_rollback_missing_backup_file(tmp_path: Path) -> None:
    """A deleted backup → typed integrity error (never silent success)."""
    original = tmp_path / "file.conf"
    original.write_text("before\n")
    backup = rollback_plan.backup_file(original, tmp_path / "backup")
    Path(backup.backup).unlink()
    with pytest.raises(EvidenceIntegrityError, match="backup missing"):
        rollback_plan.rollback(backup)


def test_rollback_plan_save_load_roundtrip(tmp_path: Path) -> None:
    """Plans persist as JSON and reload (corrupt file → empty plan)."""
    original = tmp_path / "cfg"
    original.write_text("x\n")
    backup = rollback_plan.backup_file(original, tmp_path / "backup")
    plan = rollback_plan.RollbackPlan(
        finding_id="FS-1", steps=["restore cfg from backup"], backups=[backup]
    )
    path = plan.save(tmp_path / "rollback.json")
    loaded = rollback_plan.RollbackPlan.load(path)
    assert loaded.finding_id == "FS-1"
    assert loaded.steps == ["restore cfg from backup"]
    assert loaded.backups[0].sha256 == backup.sha256
    corrupt = tmp_path / "bad.json"
    corrupt.write_text("{oops")
    assert rollback_plan.RollbackPlan.load(corrupt).finding_id == ""


def test_backup_missing_source_is_typed(tmp_path: Path) -> None:
    """Backing up a missing file raises a typed integrity error."""
    with pytest.raises(EvidenceIntegrityError, match="missing file"):
        rollback_plan.backup_file(tmp_path / "ghost", tmp_path / "backup")
