"""M10 validation tests (Phase 5).

PoC watermarks, policy gating, kill switch, crash detection and
regression tracking — all offline, tools absent → honest skips.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest
import yaml
from helpers import FakeSigner, write_scope

from firmstrike.core.errors import (
    ConfigurationError,
    KillSwitchError,
    PolicyDeniedError,
)
from firmstrike.core.policy import PolicyEngine
from firmstrike.modules.m10_validation import (
    crash_detector,
    poc_templates,
    regression_check,
    validator,
)
from firmstrike.modules.m10_validation.kill_switch import (
    KillSwitch,
    guard_step,
    require_confirmation,
)
from firmstrike.modules.m10_validation.validator import ValidationReport

# ---------------------------------------------------------------------------
# poc_templates
# ---------------------------------------------------------------------------


def test_all_nine_categories_build_and_compile() -> None:
    """9 categories: each scaffold builds, compiles and carries a watermark."""
    assert len(poc_templates.CATEGORIES) == 9
    for category in poc_templates.CATEGORIES:
        template = poc_templates.build_template(category, "FS-2026-0001")
        compile(template.content, template.filename, "exec")  # valid Python
        assert "AUTHORIZED TESTING ONLY" in template.content
        assert poc_templates.verify_watermark(template.content, "FS-2026-0001")
        assert not poc_templates.verify_watermark(template.content, "FS-2026-9999")
        assert template.category == category


def test_unknown_category_is_typed() -> None:
    """Unknown categories raise a typed ConfigurationError."""
    with pytest.raises(ConfigurationError, match="unknown PoC category"):
        poc_templates.build_template("ransomware", "FS-2026-0001")


def test_build_all_writes_nine_files(tmp_path: Path) -> None:
    """build_all writes 9 watermarked files into the output directory."""
    paths = poc_templates.build_all("FS-2026-0002", tmp_path)
    assert len(paths) == 9
    for path in paths:
        assert path.is_file()
        assert poc_templates.verify_watermark(path.read_text(encoding="utf-8"), "FS-2026-0002")


def test_template_static_check_confirms_planted_evidence(tmp_path: Path) -> None:
    """The generated scaffold's check() confirms real planted evidence."""
    template = poc_templates.build_template("hardcoded-credentials", "FS-2026-0003")
    namespace: dict[str, object] = {}
    exec(compile(template.content, template.filename, "exec"), namespace)
    check = namespace["check"]
    assert callable(check)
    result = check(b"config: password = supersecret999\n")
    assert result["verdict"] == "confirmed"
    clean = check(b"nothing interesting in this file\n")
    assert clean["verdict"] == "inconclusive"


def test_watermark_is_deterministic() -> None:
    """Same finding id → same watermark (regression-stable)."""
    assert poc_templates.watermark_for("FS-1") == poc_templates.watermark_for("FS-1")
    assert poc_templates.watermark_for("FS-1") != poc_templates.watermark_for("FS-2")


# ---------------------------------------------------------------------------
# kill_switch
# ---------------------------------------------------------------------------


def test_kill_switch_trips_on_deadline() -> None:
    """A passed deadline raises KillSwitchError at the next tick."""
    switch = KillSwitch(timeout_s=0.01)
    time.sleep(0.03)
    with pytest.raises(KillSwitchError, match="deadline exceeded"):
        switch.tick("step")


def test_kill_switch_manual_trip_is_sticky() -> None:
    """After a manual trip every later tick raises."""
    switch = KillSwitch(timeout_s=60)
    switch.trip("operator pressed stop")
    with pytest.raises(KillSwitchError, match="already tripped"):
        switch.tick()
    assert switch.tripped


def test_kill_switch_rejects_nonpositive_timeout() -> None:
    """timeout <= 0 is a configuration error."""
    with pytest.raises(ValueError):
        KillSwitch(timeout_s=0)


def test_kill_switch_remaining_and_guard() -> None:
    """remaining() counts down; guard_step runs the step when armed."""
    switch = KillSwitch(timeout_s=30)
    assert 0 < switch.remaining() <= 30
    assert guard_step(switch, "compute", lambda: 42) == 42


def test_confirmation_fail_closed(monkeypatch) -> None:
    """Missing or wrong tokens refuse; the exact token proceeds (legacy=1)."""
    with pytest.raises(KillSwitchError, match="no confirmation token"):
        require_confirmation("", None, action="emulation")
    with pytest.raises(KillSwitchError, match="confirmation refused"):
        require_confirmation("abc123", "wrong", action="emulation")
    with pytest.raises(KillSwitchError, match="confirmation refused"):
        require_confirmation("abc123", None, action="emulation")
    # raw legacy secret is refused by default (migration hatch explicit)
    with pytest.raises(KillSwitchError, match="legacy un-signed token"):
        require_confirmation("abc123", "abc123", action="emulation")
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    require_confirmation("abc123", "abc123", action="emulation")  # no raise


def test_random_token_roundtrip(monkeypatch) -> None:
    """with_random_token issues a token that satisfies the switch."""
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    switch, token = KillSwitch.with_random_token(timeout_s=10)
    assert not switch.tripped
    require_confirmation(token, token, action="emulation")


# ---------------------------------------------------------------------------
# validator
# ---------------------------------------------------------------------------


def _engine(tmp_path: Path, *, local_decision: str = "ALLOW", signed: bool = True) -> PolicyEngine:
    policy_path = tmp_path / "firmstrike.policy.yaml"
    policy = {
        "version": 1,
        "default_decision": "DENY",
        "local": {"decision": local_decision},
        "network": {"decision": "ALLOW", "require_scope": True},
        "hardware": {"decision": "REQUIRE_CONFIRMATION", "require_scope": True},
        "exploitation": {"decision": "REQUIRE_CONFIRMATION", "require_scope": True},
    }
    policy_path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    scope_path = write_scope(tmp_path / "authorized.yaml", signed=signed)
    return PolicyEngine.load(policy_path, scope_path, verifier=FakeSigner())


def test_static_validation_confirms_evidence(tmp_path: Path) -> None:
    """Static mode confirms planted evidence and is policy-gated."""
    evidence = tmp_path / "ev.bin"
    evidence.write_bytes(b'etc/wpa.conf: psk="supersecret123"\n')
    report = validator.validate_finding(
        "FS-2026-0001",
        mode="static",
        evidence=evidence,
        policy=_engine(tmp_path),
    )
    assert report.confirmed
    assert report.evidence_path == str(evidence)
    assert any("WPA PSK" in reason for reason in report.reasons)


def test_static_validation_inconclusive_without_marker(tmp_path: Path) -> None:
    """Evidence without markers is inconclusive — never confirmed."""
    evidence = tmp_path / "ev.bin"
    evidence.write_bytes(b"benign readme text only\n")
    report = validator.validate_finding(
        "FS-2026-0001", mode="static", evidence=evidence, policy=_engine(tmp_path)
    )
    assert report.verdict == "inconclusive"


def test_static_validation_without_evidence(tmp_path: Path) -> None:
    """No evidence file → inconclusive with an explicit reason."""
    report = validator.validate_finding("FS-2026-0001", mode="static", policy=_engine(tmp_path))
    assert report.verdict == "inconclusive"
    assert any("no local evidence" in reason for reason in report.reasons)


def test_unknown_mode_is_typed(tmp_path: Path) -> None:
    """Unknown validation modes raise ValueError."""
    with pytest.raises(ValueError, match="unknown validation mode"):
        validator.validate_finding("FS-1", mode="magic", policy=_engine(tmp_path))


def test_policy_denies_when_local_disabled(tmp_path: Path) -> None:
    """local decision DENY → PolicyDeniedError (validation gated)."""
    evidence = tmp_path / "ev.bin"
    evidence.write_bytes(b"password = x\n")
    with pytest.raises(PolicyDeniedError):
        validator.validate_finding(
            "FS-1",
            mode="static",
            evidence=evidence,
            policy=_engine(tmp_path, local_decision="DENY"),
        )


def test_emulation_denied_without_signed_scope(tmp_path: Path) -> None:
    """exploitation family requires a valid signed scope (fail-closed)."""
    with pytest.raises(PolicyDeniedError, match="scope"):
        validator.validate_finding(
            "FS-1",
            mode="emulation",
            policy=_engine(tmp_path, signed=False),
        )


def test_emulation_skipped_without_qemu(tmp_path: Path) -> None:
    """Without QEMU the emulation verdict is an honest skip."""
    import shutil

    if shutil.which("qemu-system-arm") or shutil.which("qemu-arm-static"):
        pytest.skip("qemu present")
    report = validator.validate_finding(
        "FS-1",
        mode="emulation",
        policy=_engine(tmp_path),
        target="gw-lab-01",
        confirmed=True,
    )
    assert report.verdict == "skipped"
    assert any("tool unavailable" in note for note in report.tool_notes)


def test_material_skipped_without_flashrom(tmp_path: Path) -> None:
    """Without flashrom the material verdict is an honest skip."""
    import shutil

    if shutil.which("flashrom"):
        pytest.skip("flashrom present")
    report = validator.validate_finding(
        "FS-1",
        mode="material",
        policy=_engine(tmp_path),
        target="gw-lab-01",
        confirmed=True,
    )
    assert report.verdict == "skipped"
    assert any("flashrom" in note for note in report.tool_notes)


def test_validation_uses_kill_switch(tmp_path: Path) -> None:
    """An already-tripped kill switch stops validation before it starts."""
    switch = KillSwitch(timeout_s=60)
    switch.trip("pre-tripped")
    with pytest.raises(KillSwitchError):
        validator.validate_finding("FS-1", mode="static", policy=_engine(tmp_path), switch=switch)


def test_validate_with_poc_records_watermark(tmp_path: Path) -> None:
    """validate_with_poc writes the scaffold only after the gate passes."""
    evidence = tmp_path / "ev.bin"
    evidence.write_bytes(b"password = planted\n")
    report = validator.validate_with_poc(
        "FS-2026-0007",
        "hardcoded-credentials",
        mode="static",
        evidence=evidence,
        policy=_engine(tmp_path),
        out_dir=tmp_path / "poc",
    )
    assert report.confirmed
    assert report.watermarked_poc
    scaffold = Path(report.watermarked_poc)
    assert scaffold.is_file()
    assert poc_templates.verify_watermark(scaffold.read_text(encoding="utf-8"), "FS-2026-0007")


def test_validation_report_is_json_friendly(tmp_path: Path) -> None:
    """as_dict round-trips through json (report contract)."""
    import json

    report = validator.validate_finding("FS-1", mode="static", policy=_engine(tmp_path))
    payload = json.dumps(report.as_dict())
    assert '"verdict"' in payload


# ---------------------------------------------------------------------------
# crash_detector
# ---------------------------------------------------------------------------


def test_crash_detector_finds_signals() -> None:
    """Common crash signatures are detected with evidence lines."""
    report = crash_detector.detect_crash_text(
        "starting up...\nSegmentation fault (core dumped)\n", "log"
    )
    assert report.crashed
    assert "segfault" in report.signals
    assert any("Segmentation fault" in line for line in report.evidence_lines)


def test_crash_detector_sanitiser_and_kernel() -> None:
    """ASan and kernel-oops signatures are recognised."""
    asan = crash_detector.detect_crash(b"ERROR: AddressSanitizer: heap-buffer-overflow")
    assert asan.crashed and "asan" in asan.signals
    oops = crash_detector.detect_crash(b"Kernel panic - not syncing: panic_on_oops set")
    assert oops.crashed and "kernel-oops" in oops.signals


def test_crash_detector_clean_output() -> None:
    """Clean output reports no crash (never a false positive)."""
    report = crash_detector.detect_crash_text("boot ok\nlogin: accepted\nall green\n")
    assert not report.crashed
    assert report.signals == []


def test_crash_detector_exit_codes() -> None:
    """Exit 139 → segfault; exit 0 → clean; negative → signal."""
    assert crash_detector.classify_exit_code(139).crashed
    assert "segfault" in crash_detector.classify_exit_code(139).signals
    assert not crash_detector.classify_exit_code(0).crashed
    assert crash_detector.classify_exit_code(-9).crashed


def test_crash_detector_file(tmp_path: Path) -> None:
    """A capture file on disk is scanned; a missing file is honest."""
    log = tmp_path / "run.log"
    log.write_text("line1\nassertion failed: x > 0\n")
    report = crash_detector.detect_crash_file(log)
    assert report.crashed and "assert" in report.signals
    missing = crash_detector.detect_crash_file(tmp_path / "nope.log")
    assert not missing.crashed


# ---------------------------------------------------------------------------
# regression_check
# ---------------------------------------------------------------------------


def _report(finding_id: str, verdict: str) -> ValidationReport:
    return ValidationReport(finding_id=finding_id, mode="static", verdict=verdict)


def test_regression_first_run_marks_all_new() -> None:
    """No baseline → everything is 'new' (and counts as regression)."""
    report = regression_check.compare(
        [_report("FS-1", "confirmed"), _report("FS-2", "inconclusive")], {}
    )
    assert [entry.status for entry in report.entries] == ["new", "new"]
    assert report.has_regression


def test_regression_stable_and_fixed_and_regressed() -> None:
    """Verdict transitions classify as stable/fixed/regressed correctly."""
    baseline = {
        "FS-1": "confirmed",  # → inconclusive = fixed
        "FS-2": "confirmed",  # → confirmed = stable
        "FS-3": "inconclusive",  # → confirmed = regressed
        "FS-4": "confirmed",  # absent now = changed
    }
    current = [
        _report("FS-1", "inconclusive"),
        _report("FS-2", "confirmed"),
        _report("FS-3", "confirmed"),
    ]
    report = regression_check.compare(current, baseline)
    by_id = {entry.finding_id: entry.status for entry in report.entries}
    assert by_id == {
        "FS-1": "fixed",
        "FS-2": "stable",
        "FS-3": "regressed",
        "FS-4": "changed",
    }
    assert report.has_regression
    assert report.fixed_count == 1


def test_regression_save_and_load_roundtrip(tmp_path: Path) -> None:
    """Saving a report makes it the next baseline (JSON round-trip)."""
    baseline = tmp_path / "baseline.json"
    first = regression_check.compare(
        [_report("FS-1", "confirmed")], {}, baseline_path=str(baseline)
    )
    first.save(baseline)
    loaded = regression_check.load_baseline(baseline)
    assert loaded == {"FS-1": "confirmed"}
    second = regression_check.compare_files([_report("FS-1", "confirmed")], baseline)
    assert all(entry.status == "stable" for entry in second.entries)
    assert not second.has_regression


def test_regression_missing_file_is_empty(tmp_path: Path) -> None:
    """A missing or corrupt baseline loads as {} (never crashes)."""
    assert regression_check.load_baseline(tmp_path / "absent.json") == {}
    corrupt = tmp_path / "bad.json"
    corrupt.write_text("{not json")
    assert regression_check.load_baseline(corrupt) == {}
