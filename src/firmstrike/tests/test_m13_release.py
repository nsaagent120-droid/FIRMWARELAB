"""M13 release-gate tests (Phase 9): lifecycle, regress, delta."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmstrike.core import lifecycle as lifecycle_mod
from firmstrike.core.errors import ConfigurationError
from firmstrike.core.findings import FindingDraft
from firmstrike.modules.m13_release import (
    FindingRecord,
    RegressionGate,
    compare_finding_sets,
    findings_from_scan,
    load_baseline,
    save_baseline,
    stable_key,
)
from firmstrike.modules.m13_release.delta import (
    build_delta,
    load_findings_json,
    render_markdown,
)

# ---------------------------------------------------------------------------
# stable keys + comparison
# ---------------------------------------------------------------------------


def test_stable_key_is_deterministic_and_content_based() -> None:
    """Same content → same key; session ids never influence the key."""
    a = stable_key(kind="secret", title="Hardcoded PSK", cwe="CWE-798")
    b = stable_key(kind="secret", title="Hardcoded PSK", cwe="CWE-798")
    assert a == b
    c = stable_key(kind="secret", title="Hardcoded PSK (other file)")
    assert a != c


def test_from_draft_ignores_session_id() -> None:
    """Two sessions, identical content → identical keys."""
    draft = FindingDraft(title="Hardcoded PSK", kind="secret", severity="high", module="m2")
    first = FindingRecord.from_draft("FS-2026-0001", draft)
    second = FindingRecord.from_draft("FS-2026-9999", draft)
    assert first.key == second.key
    assert first.finding_id == "FS-2026-0001"


def _rec(key: str, *, severity: str = "high", title: str = "t") -> FindingRecord:
    return FindingRecord(key=key, title=title, kind="secret", severity=severity)


def test_compare_new_fixed_unchanged_and_severity() -> None:
    """Key-based comparison classifies all five transition types."""
    base = [_rec("k1"), _rec("k2", severity="medium"), _rec("k3")]
    current = [_rec("k2", severity="high"), _rec("k3"), _rec("k4")]
    delta = compare_finding_sets(base, current)
    assert [r.key for r in delta.new] == ["k4"]
    assert [r.key for r in delta.fixed] == ["k1"]
    assert [r.key for r in delta.unchanged] == ["k3"]
    assert [b.key for b, _ in delta.severity_up] == ["k2"]
    assert delta.has_regression
    assert compare_finding_sets(base, base).has_regression is False


def test_severity_down_is_not_a_regression() -> None:
    """Severity decreases are improvements, never gate failures."""
    base = [_rec("k1", severity="critical")]
    current = [_rec("k1", severity="low")]
    delta = compare_finding_sets(base, current)
    assert not delta.has_regression
    assert len(delta.severity_down) == 1


def test_gate_respects_fail_on_policy() -> None:
    """fail_on drives the verdict: fixes alone never fail by default."""
    base = [_rec("k1")]
    current = [_rec("k1"), _rec("k2")]
    delta = compare_finding_sets(base, current)
    gate = RegressionGate(delta=delta)
    assert gate.failed
    assert "REGRESSION" in gate.summary()
    lenient = RegressionGate(delta=delta, fail_on=())
    assert not lenient.failed
    fix_only = compare_finding_sets([_rec("k1")], [])
    assert RegressionGate(delta=fix_only, fail_on=("fixed",)).failed
    payload = gate.as_dict()
    assert payload["failed"] is True
    assert len(payload["new"]) == 1


def test_baseline_roundtrip_and_fail_closed(tmp_path: Path) -> None:
    """save → load round-trips; broken baselines raise typed errors."""
    records = [_rec("k1", title="Hardcoded PSK"), _rec("k2", severity="low")]
    path = save_baseline(records, tmp_path / "findings.json", firmware="fw.bin")
    loaded = load_baseline(path)
    assert [r.key for r in loaded] == ["k1", "k2"]
    assert loaded[0].title == "Hardcoded PSK"
    with pytest.raises(ConfigurationError, match="not found"):
        load_baseline(tmp_path / "absent.json")
    corrupt = tmp_path / "bad.json"
    corrupt.write_text("{oops")
    with pytest.raises(ConfigurationError, match="unreadable"):
        load_baseline(corrupt)
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"version": 99, "findings": []}))
    with pytest.raises(ConfigurationError, match="unsupported baseline version"):
        load_baseline(wrong)


def test_findings_from_scan_and_findings_json(tmp_path: Path) -> None:
    """ScanOutcome findings → records → findings.json → records."""
    draft = FindingDraft(title="Telnet enabled", kind="weak_config", severity="high", module="m2")
    records = findings_from_scan([("FS-1", draft)])
    path = save_baseline(records, tmp_path / "findings.json")
    reloaded = load_findings_json(path)
    assert reloaded[0].key == records[0].key
    with pytest.raises(ConfigurationError, match="not found"):
        load_findings_json(tmp_path / "nope.json")
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"version": 1, "findings": "not-a-list"}))
    with pytest.raises(ConfigurationError, match="no findings list"):
        load_findings_json(empty)


# ---------------------------------------------------------------------------
# delta
# ---------------------------------------------------------------------------


def test_delta_improved_only_when_nothing_new() -> None:
    """IMPROVED requires fixes AND zero new/severity-up findings."""
    base = [_rec("k1"), _rec("k2")]
    fixed_only = build_delta(base, [_rec("k2")])
    assert fixed_only.improved
    with_new = build_delta(base, [_rec("k2"), _rec("k3")])
    assert not with_new.improved


def test_delta_component_downgrade_detection() -> None:
    """Version maps surface downgrades (release managers care)."""
    delta = build_delta(
        [],
        [],
        baseline_versions={"openssl": "3.0.2", "busybox": "1.36"},
        current_versions={"openssl": "2.8.0", "busybox": "1.36.1"},
    )
    by_name = {c.component: c for c in delta.component_changes}
    assert by_name["openssl"].direction == "downgrade"
    assert by_name["busybox"].direction == "upgrade"
    assert "busybox" not in [
        c.component for c in delta.component_changes if c.from_version == c.to_version
    ]


def test_delta_markdown_and_save(tmp_path: Path) -> None:
    """Markdown report names fixes/new/verdict; JSON artefact saves."""
    delta = build_delta([_rec("k1", title="Old leak")], [_rec("k2", title="New leak")])
    md = render_markdown(delta, baseline_label="1.0", current_label="1.1")
    assert "Old leak" in md and "New leak" in md
    assert "NOT IMPROVED" in md
    path = delta.save(tmp_path / "ota-delta.json")
    payload = json.loads(path.read_text())
    assert payload["improved"] is False
    assert len(payload["new"]) == 1


# ---------------------------------------------------------------------------
# lifecycle
# ---------------------------------------------------------------------------


def test_lifecycle_record_load_save(tmp_path: Path) -> None:
    """Events persist and reload in order; proven is never inferred."""
    life = lifecycle_mod.FindingLifecycle("FS-1")
    life.record("detected", detail="scan found it")
    life.record("proven", detail="static confirmed", watermark="abc123")
    assert life.path == ("detected", "proven")
    assert life.current == "proven"
    assert life.proven
    path = life.save(tmp_path / "FS-1.json")
    loaded = lifecycle_mod.FindingLifecycle.load("FS-1", tmp_path)
    assert loaded.path == ("detected", "proven")
    assert loaded.events[1].watermark == "abc123"
    assert path.is_file()


def test_lifecycle_missing_or_corrupt_is_empty(tmp_path: Path) -> None:
    """Missing/corrupt lifecycle files degrade to an empty history."""
    assert lifecycle_mod.FindingLifecycle.load("absent", tmp_path).current == "empty"
    (tmp_path / "bad.json").write_text("{nope")
    assert lifecycle_mod.FindingLifecycle.load("bad", tmp_path).events == []


def test_lifecycle_dossier_shape(tmp_path: Path) -> None:
    """Dossier merges finding row + events with the phase path."""
    life = lifecycle_mod.FindingLifecycle("FS-1")
    life.record("detected", detail="x")
    payload = life.dossier(finding={"id": "FS-1", "severity": "high"})
    assert payload["current_phase"] == "detected"
    assert payload["path"] == ["detected"]
    assert payload["finding"]["severity"] == "high"


def test_lifecycle_record_helper_and_bounds(tmp_path: Path) -> None:
    """record() convenience persists; the event cap fails closed."""
    lifecycle_mod.record("FS-2", "detected", detail="scan", root=tmp_path, artifact="/tmp/x")
    loaded = lifecycle_mod.FindingLifecycle.load("FS-2", tmp_path)
    assert loaded.events[0].artifact == "/tmp/x"
    # bounded growth
    life = lifecycle_mod.FindingLifecycle("FS-3")
    for _ in range(lifecycle_mod._MAX_EVENTS):
        life.record("detected")
    with pytest.raises(ConfigurationError, match="exceeded"):
        life.record("proven")
    with pytest.raises(ConfigurationError, match="finding id"):
        lifecycle_mod.lifecycle_path("  ")


def test_lifecycle_phases_cover_the_journey() -> None:
    """The documented phase vocabulary is stable (contracts matter)."""
    assert lifecycle_mod.PHASES[:3] == ("detected", "proven", "refuted")
    assert "regressed" in lifecycle_mod.PHASES
    assert "ota_verified" in lifecycle_mod.PHASES


# ---------------------------------------------------------------------------
# CLI: regress / delta / dossier
# ---------------------------------------------------------------------------


def _seed_scan_cli(tmp_path, monkeypatch, plant: bytes) -> Path:
    """Seed policy/db and return a firmware fixture with planted bytes."""
    from helpers import make_cpio, write_policy, write_scope

    policy = write_policy(tmp_path / "firmstrike.policy.yaml")
    scope = write_scope(tmp_path / "authorized.yaml")
    monkeypatch.setenv("FIRMSTRIKE_POLICY", str(policy))
    monkeypatch.setenv("FIRMSTRIKE_SCOPE", str(scope))
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir(exist_ok=True)
    firmware = tmp_path / "fw.cpio"
    firmware.write_bytes(
        make_cpio(
            {
                "etc/passwd": b"root:x:0:0::/root:/bin/sh\n",
                "etc/x": plant,
                # guaranteed m2 finding: a planted credential
                # (m2 pattern: password|passwd|pwd = ...)
                "etc/wpa.conf": b'password = "plantedvalue123"\n',
            }
        )
    )
    return firmware


def test_regress_same_release_passes(tmp_path, monkeypatch) -> None:
    """Scanning the same firmware twice → gate ok, exit 0."""
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    runner = CliRunner()
    firmware = _seed_scan_cli(tmp_path, monkeypatch, plant=b"nothing bad\n")
    # create baseline via scan command (writes findings.json)
    scan_out = tmp_path / "scan1"
    result = runner.invoke(app, ["scan", "--firmware", str(firmware), "--report", str(scan_out)])
    assert result.exit_code == 0, result.output
    baseline = scan_out / "findings.json"
    assert baseline.is_file()
    gate = runner.invoke(
        app,
        [
            "regress",
            "--baseline",
            str(baseline),
            "--firmware",
            str(firmware),
            "--report",
            str(tmp_path / "reg1"),
        ],
    )
    assert gate.exit_code == 0, gate.output
    assert "ok:" in gate.output
    assert (tmp_path / "reg1" / "regression.json").is_file()


def test_regress_detects_new_finding_and_fails(tmp_path, monkeypatch) -> None:
    """A firmware with an extra planted secret → REGRESSION, exit 1."""
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    runner = CliRunner()
    firmware = _seed_scan_cli(tmp_path, monkeypatch, plant=b"harmless\n")
    scan_out = tmp_path / "scan1"
    runner.invoke(app, ["scan", "--firmware", str(firmware), "--report", str(scan_out)])
    baseline = scan_out / "findings.json"
    # new release: add a planted credential
    from helpers import make_cpio

    firmware.write_bytes(
        make_cpio(
            {
                "etc/passwd": b"root:x:0:0::/root:/bin/sh\n",
                "etc/x": b"harmless\n",
                "etc/wpa.conf": b'password = "plantedvalue123"\n',
                "etc/secret.conf": b'password = "hunter2new"\n',
            }
        )
    )
    gate = runner.invoke(
        app,
        [
            "regress",
            "--baseline",
            str(baseline),
            "--firmware",
            str(firmware),
            "--report",
            str(tmp_path / "reg2"),
        ],
    )
    assert gate.exit_code == 1, gate.output
    assert "REGRESSION" in gate.output
    payload = json.loads((tmp_path / "reg2" / "regression.json").read_text())
    assert payload["failed"] is True


def test_regress_missing_baseline_fails_closed(tmp_path, monkeypatch) -> None:
    """A CI gate never passes because its baseline is missing."""
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    runner = CliRunner()
    firmware = _seed_scan_cli(tmp_path, monkeypatch, plant=b"x\n")
    result = runner.invoke(
        app,
        [
            "regress",
            "--baseline",
            str(tmp_path / "absent.json"),
            "--firmware",
            str(firmware),
        ],
    )
    assert result.exit_code == 1
    assert "baseline not found" in result.output


def test_delta_cli_produces_reports(tmp_path, monkeypatch) -> None:
    """delta command writes ota-delta.json + .md and prints verdict."""
    from typer.testing import CliRunner

    from firmstrike.cli.main import app
    from firmstrike.modules.m13_release import save_baseline

    runner = CliRunner()
    _seed_scan_cli(tmp_path, monkeypatch, plant=b"x\n")
    base = save_baseline(
        [FindingRecord(key="aaa", title="Old leak", kind="secret", severity="high")],
        tmp_path / "base.json",
    )
    cur = save_baseline(
        [FindingRecord(key="bbb", title="New leak", kind="secret", severity="critical")],
        tmp_path / "cur.json",
    )
    out = tmp_path / "delta_out"
    result = runner.invoke(
        app,
        ["delta", "--baseline", str(base), "--current", str(cur), "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "new=1" in result.output
    assert "NOT IMPROVED" in result.output
    assert (out / "ota-delta.json").is_file()
    assert (out / "ota-delta.md").is_file()


def test_dossier_unknown_finding_fails(tmp_path, monkeypatch) -> None:
    """dossier exits 1 when neither DB nor lifecycle knows the id."""
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    runner = CliRunner()
    _seed_scan_cli(tmp_path, monkeypatch, plant=b"x\n")
    result = runner.invoke(app, ["dossier", "--finding", "FS-4040-4040"])
    assert result.exit_code == 1
    assert "not found" in result.output


def test_dossier_after_scan_shows_detected(tmp_path, monkeypatch) -> None:
    """scan records 'detected' events the dossier then displays."""
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    runner = CliRunner()
    firmware = _seed_scan_cli(tmp_path, monkeypatch, plant=b"x\n")
    scan = runner.invoke(
        app,
        ["scan", "--firmware", str(firmware), "--report", str(tmp_path / "s")],
    )
    assert scan.exit_code == 0, scan.output
    # pick a real finding id from the scan output
    import re

    ids = re.findall(r"FS-\d{4}-\d{4}", scan.output)
    assert ids, scan.output
    result = runner.invoke(
        app,
        ["dossier", "--finding", ids[0], "--out", str(tmp_path / "dossier.json")],
    )
    assert result.exit_code == 0, result.output
    assert "phase=detected" in result.output
    payload = json.loads((tmp_path / "dossier.json").read_text())
    assert payload["current_phase"] == "detected"


def test_github_action_file_is_composite() -> None:
    """The shipped CI action is a parseable composite action."""
    import yaml

    path = Path(".github/actions/firmstrike-regress/action.yml")
    assert path.is_file()
    payload = yaml.safe_load(path.read_text())
    assert payload["runs"]["using"] == "composite"
    assert "regress" in str(payload["runs"]["steps"][1])
