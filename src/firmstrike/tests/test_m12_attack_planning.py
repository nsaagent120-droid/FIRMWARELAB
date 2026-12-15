"""M12 attack planning tests (Phase 7).

Stage plans, exploit chains, inert payloads and test-window timing —
planning only, everything offline and deterministic.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from firmstrike.core.errors import ConfigurationError
from firmstrike.modules.m10_validation.poc_templates import verify_watermark
from firmstrike.modules.m12_attack_planning import (
    chain,
    payload,
    planner,
    timing,
)

# ---------------------------------------------------------------------------
# planner
# ---------------------------------------------------------------------------


def test_plan_is_scope_first_and_deterministic() -> None:
    """Every plan starts with the scope stage and is deterministic."""
    plan = planner.plan_attack("gw-lab-01", "fw.bin")
    assert plan.stages[0].id == "scope"
    assert plan.stages[0].policy_action == "exploitation.plan_scope"
    again = planner.plan_attack("gw-lab-01", "fw.bin")
    assert [s.id for s in plan.stages] == [s.id for s in again.stages]


def test_plan_marks_live_stages_with_confirmation() -> None:
    """Live stages are flagged; offline stages never require tokens."""
    plan = planner.plan_attack("gw", "fw.bin")
    for stage in plan.stages:
        if stage.requires_confirmation:
            assert not stage.offline_capable
    assert plan.needs_live_actions
    assert any(stage.id == "emulation" for stage in plan.offline_stages) is False


def test_plan_adds_kind_specific_stages() -> None:
    """Secret/exposed-service findings contribute their extra stages."""
    plan = planner.plan_attack(
        "gw", "fw.bin", findings=("FS-1", "FS-2"), kinds=("secret", "exposed_service")
    )
    ids = [stage.id for stage in plan.stages]
    assert "exfil_detect" in ids
    assert "service_probe" in ids
    assert plan.findings == ("FS-1", "FS-2")
    assert plan.warnings == []
    assert plan.estimated_minutes > 0
    assert any("confirmation" in risk for risk in plan.risks)


def test_plan_without_findings_warns_honestly() -> None:
    """No findings → explicit warning, not silent completeness."""
    plan = planner.plan_attack("gw", "")
    assert any("no findings" in warning for warning in plan.warnings)
    assert any("no firmware" in warning for warning in plan.warnings)


def test_plan_save_json(tmp_path: Path) -> None:
    """Plan persists with offline counts (report contract)."""
    import json

    plan = planner.plan_attack("gw", "fw.bin")
    path = plan.save(tmp_path / "plan.json")
    payload = json.loads(path.read_text())
    assert payload["target"] == "gw"
    assert payload["offline_stages"] == len(plan.offline_stages)
    assert payload["needs_live_actions"] is True


# ---------------------------------------------------------------------------
# chain
# ---------------------------------------------------------------------------


def test_chain_orders_by_rank_and_is_complete() -> None:
    """Leak → bypass → rce sorts correctly with satisfied prerequisites."""
    result = chain.build_chain([("FS-3", "rce"), ("FS-1", "secret"), ("FS-2", "auth_bypass")])
    kinds = [step.kind for step in result.steps]
    assert kinds == ["secret", "auth_bypass", "rce"]
    assert result.complete
    assert result.blockers == ()


def test_chain_reports_missing_prerequisites() -> None:
    """An rce without any bypass/emulation predecessor is a blocker."""
    result = chain.build_chain([("FS-9", "rce")])
    assert not result.complete
    assert result.blockers == ("FS-9",)
    assert result.as_dict()["complete"] is False


def test_chain_empty_is_incomplete() -> None:
    """An empty chain is never 'complete' (vacuous truth refused)."""
    result = chain.build_chain([])
    assert not result.complete


def test_chain_save(tmp_path: Path) -> None:
    """Chain persists as JSON with steps + blockers."""
    result = chain.build_chain([("FS-1", "secret")])
    path = result.save(tmp_path / "chain.json")
    assert path.is_file()
    assert '"complete"' in path.read_text()


# ---------------------------------------------------------------------------
# payload (inert + watermarked)
# ---------------------------------------------------------------------------


def test_payload_categories_exist() -> None:
    """4 inert categories are available."""
    assert payload.categories() == (
        "config_assert",
        "marker",
        "read_only_probe",
        "watermark_check",
    )


def test_payload_marker_is_inert_and_watermarked() -> None:
    """The marker payload only prints a proof string (no system calls)."""
    built = payload.build_payload("marker", "FS-2026-0001")
    assert built.watermark in built.content
    assert "FIRMSTRIKE-PROOF-FS-2026-0001" in built.content
    assert verify_watermark(built.content, "FS-2026-0001")
    assert not verify_watermark(built.content, "FS-2026-9999")
    # inert: no shell/exec/os.system in the marker template
    for needle in ("os.system", "subprocess", "exec(", "socket"):
        assert needle not in built.content
    compile(built.content, built.filename, "exec")  # valid Python


def test_payload_watermark_check_runs(tmp_path: Path) -> None:
    """The watermark_check payload actually verifies a PoC file."""
    built = payload.build_payload("watermark_check", "FS-1")
    poc = tmp_path / "poc.py"
    poc.write_text(f"# WATERMARK: {built.watermark}\n")
    script = tmp_path / "check.py"
    script.write_text(built.content)
    import subprocess
    import sys

    proc = subprocess.run([sys.executable, str(script), str(poc)], capture_output=True, text=True)
    assert proc.returncode == 0
    assert "OK" in proc.stdout


def test_payload_unknown_category_is_typed() -> None:
    """Unknown categories → ConfigurationError (no invented behaviour)."""
    with pytest.raises(ConfigurationError, match="unknown payload category"):
        payload.build_payload("reverse_shell", "FS-1")


def test_payload_write(tmp_path: Path) -> None:
    """Payloads write to their watermarked filename."""
    built = payload.build_payload("config_assert", "FS-2")
    path = built.write(tmp_path)
    assert path.name == "payload-config_assert-FS-2.py"
    assert path.is_file()


# ---------------------------------------------------------------------------
# timing
# ---------------------------------------------------------------------------


def _window(day: int, *, allowed: bool = True, label: str = "") -> timing.TimingWindow:
    start = dt.datetime(2026, 3, day, 8, 0, tzinfo=dt.UTC)
    end = dt.datetime(2026, 3, day, 12, 0, tzinfo=dt.UTC)
    return timing.TimingWindow(start=start, end=end, allowed=allowed, label=label)


def test_next_window_picks_soonest_allowed() -> None:
    """Restricted windows are skipped; soonest allowed wins."""
    now = dt.datetime(2026, 3, 1, 0, 0, tzinfo=dt.UTC)
    upcoming = timing.next_window(
        [_window(5, allowed=False, label="freeze"), _window(3), _window(4)],
        now=now,
    )
    assert upcoming is not None
    assert upcoming.start.day == 3


def test_next_window_currently_open_returns_now() -> None:
    """An already-open window is returned immediately."""
    now = dt.datetime(2026, 3, 3, 9, 0, tzinfo=dt.UTC)
    upcoming = timing.next_window([_window(3, label="open")], now=now)
    assert upcoming is not None and upcoming.label == "open"


def test_next_window_fail_closed_without_candidates() -> None:
    """Nothing upcoming → None (never an implicit 'go now')."""
    now = dt.datetime(2026, 4, 1, 0, 0, tzinfo=dt.UTC)
    assert timing.next_window([_window(3)], now=now) is None
    assert timing.next_window([], now=now) is None
    assert timing.next_window([_window(3, allowed=False)], now=now) is None


def test_parse_windows_roundtrip(tmp_path: Path) -> None:
    """save → parse round-trips the schedule."""
    windows = [_window(3, label="a"), _window(4, allowed=False, label="b")]
    path = timing.save_windows(windows, tmp_path / "windows.json")
    parsed = timing.parse_windows(path.read_text())
    assert len(parsed) == 2
    assert parsed[0].label == "a"
    assert parsed[1].allowed is False


def test_parse_windows_rejects_bad_input() -> None:
    """Malformed/naive/empty schedules raise typed ValueErrors."""
    with pytest.raises(ValueError, match="invalid window schedule"):
        timing.parse_windows("{not json")
    with pytest.raises(ValueError, match="must be a JSON list"):
        timing.parse_windows('{"start": "x"}')
    with pytest.raises(ValueError, match="timezone-aware"):
        timing.parse_windows('[{"start": "2026-03-03T08:00:00", "end": "2026-03-03T09:00:00"}]')
    with pytest.raises(ValueError, match="ends before it starts"):
        timing.parse_windows(
            '[{"start": "2026-03-03T09:00:00+00:00", "end": "2026-03-03T08:00:00+00:00"}]'
        )
    with pytest.raises(ValueError, match="missing"):
        timing.parse_windows('[{"start": "2026-03-03T08:00:00+00:00"}]')
