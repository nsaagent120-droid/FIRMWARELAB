"""Phase 12 acceptance tests — STRIDE threat model feeding M12 (Feature 11)
and the licence-safe plugin registry (Feature 12)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

from firmstrike.core.errors import ConfigurationError
from firmstrike.core.plugins import (
    classify_licence,
    load_registry,
    run_plugin,
)
from firmstrike.modules.m12_attack_planning import planner
from firmstrike.modules.m12_attack_planning.threat_model import (
    STRIDE_CATEGORIES,
    ThreatModel,
    derive_threat_model,
)

# ---------------------------------------------------------------------------
# Feature 11 — STRIDE threat model
# ---------------------------------------------------------------------------


def _findings() -> list[dict]:
    return [
        {
            "id": "FS-2026-0001",
            "kind": "secret",
            "severity": "high",
            "title": "hardcoded admin password",
            "description": "password = hunter2",
            "component": "busybox",
        },
        {
            "id": "FS-2026-0002",
            "kind": "hardening",
            "severity": "medium",
            "title": "telnet service enabled",
            "description": "telnetd listening",
        },
        {"id": "FS-2026-0003", "kind": "rce", "severity": "critical", "title": "RCE in web UI"},
    ]


def test_stride_all_categories_and_evidence() -> None:
    model = derive_threat_model("fw.cpio", _findings())
    grouped = model.by_category()
    assert set(grouped) == set(STRIDE_CATEGORIES)
    # secret → spoofing + information disclosure, evidence-linked
    spoof = grouped["spoofing"]
    assert any("FS-2026-0001" in t.evidence for t in spoof)
    assert any("FS-2026-0003" in t.evidence for t in grouped["elevation_of_privilege"])
    # telnet keyword → information_disclosure from a hardening finding
    assert any("FS-2026-0002" in t.evidence for t in grouped["information_disclosure"])
    # every threat carries evidence + a stable id
    for threat in model.threats:
        assert threat.evidence and threat.id.startswith("TM-")
    assert "observed findings" in model.coverage_note


def test_stride_honest_empty_model() -> None:
    model = derive_threat_model("fw.cpio", [])
    assert model.threats == ()
    assert "not because it was analysed clean" in model.coverage_note
    assert all(model.by_category()[c] == [] for c in STRIDE_CATEGORIES)


def test_stride_save_load_and_fail_closed(tmp_path: Path) -> None:
    model = derive_threat_model("fw.cpio", _findings())
    path = model.save(tmp_path / "threat-model.json")
    loaded = ThreatModel.load(path)
    assert loaded.as_dict() == model.as_dict()
    with pytest.raises(ConfigurationError, match="not found"):
        ThreatModel.load(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text('{"version": 99}', encoding="utf-8")
    with pytest.raises(ConfigurationError, match="unsupported version"):
        ThreatModel.load(bad)
    rogue = tmp_path / "rogue.json"
    rogue.write_text(json.dumps({"version": 1, "stride": {"mind_control": []}}), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="unknown STRIDE"):
        ThreatModel.load(rogue)


def test_stride_feeds_attack_plan() -> None:
    model = derive_threat_model("fw.cpio", _findings())
    plan = planner.plan_attack(
        "gw-lab-01", "fw.cpio", findings=["FS-2026-0001"], threat_model=model.as_dict()
    )
    payload = plan.as_dict()
    assert payload["threat_model"] is not None
    assert "spoofing" in payload["threat_model"]["stride"]
    # default plan carries no model (backward compatible)
    plain = planner.plan_attack("gw-lab-01", "fw.cpio")
    assert plain.as_dict()["threat_model"] is None


def test_cli_threat_model_and_attack_flag(tmp_path, monkeypatch) -> None:
    from test_cli import _fake_gpg, _seed_finding, _seed_policy, _signed_scope
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    _seed_policy(tmp_path, monkeypatch)
    _seed_finding(tmp_path, monkeypatch)
    scope = _signed_scope(tmp_path, monkeypatch)
    _fake_gpg(monkeypatch)
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_TOKEN", "t")
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    tm_path = tmp_path / "tm.json"
    res = runner.invoke(
        app,
        ["threat-model", "--firmware", "fw.cpio", "--out", str(tm_path)],
    )
    assert res.exit_code == 0, res.output
    assert "threat-model:" in res.output
    payload = json.loads(tm_path.read_text())
    assert payload["version"] == 1 and "spoofing" in payload["stride"]

    # attack embeds the model when supplied
    from helpers import make_cpio

    firmware = tmp_path / "fw2.cpio"
    firmware.write_bytes(make_cpio({"etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n"}))
    out = tmp_path / "plan"
    res = runner.invoke(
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
            "t",
            "--threat-model",
            str(tm_path),
            "--out",
            str(out),
        ],
    )
    assert res.exit_code == 0, res.output
    plan = json.loads((out / "attack-plan.json").read_text())
    assert plan["threat_model"] is not None
    assert plan["threat_model"]["coverage_note"]


def test_cli_attack_rejects_corrupt_threat_model(tmp_path, monkeypatch) -> None:
    from helpers import make_cpio
    from test_cli import _fake_gpg, _seed_policy, _signed_scope
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    _seed_policy(tmp_path, monkeypatch)
    scope = _signed_scope(tmp_path, monkeypatch)
    _fake_gpg(monkeypatch)
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_TOKEN", "t")
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    bad = tmp_path / "bad-tm.json"
    bad.write_text("{nope", encoding="utf-8")
    firmware = tmp_path / "fw.cpio"
    firmware.write_bytes(make_cpio({"etc/issue": b"Linux\n"}))
    runner = CliRunner()
    res = runner.invoke(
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
            "t",
            "--threat-model",
            str(bad),
            "--out",
            str(tmp_path / "plan"),
        ],
    )
    assert res.exit_code == 1
    assert "threat model rejected" in res.output


# ---------------------------------------------------------------------------
# Feature 12 — licence-safe plugin registry
# ---------------------------------------------------------------------------


def test_classify_licence() -> None:
    assert classify_licence("MIT") == "permissive"
    assert classify_licence("Apache-2.0") == "permissive"
    assert classify_licence("GPL-3.0-only") == "copyleft"
    assert classify_licence("AGPL-3.0") == "copyleft"
    assert classify_licence("SSPL-1.0") == "copyleft"
    assert classify_licence("") == "unknown"
    assert classify_licence("Proprietary") == "unknown"


def test_load_real_registry_audits_and_isolates() -> None:
    registry = load_registry(Path("firmstrike.tools.yaml"))
    echo = registry.get("demo-echo")
    assert echo.licence_class == "permissive" and echo.mode == "inprocess"
    copyleft = registry.get("demo-copyleft")
    assert copyleft.licence_class == "copyleft"
    # golden rule: the inprocess REQUEST is overridden
    assert copyleft.requested_mode == "inprocess"
    assert copyleft.mode == "subprocess"
    assert "copyleft" in copyleft.isolation_reason


def test_load_registry_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="not found"):
        load_registry(tmp_path / "nope.yaml")
    # no plugins section → empty registry, not an error
    bare = tmp_path / "bare.yaml"
    bare.write_text("version: 1\ntools: {}\n", encoding="utf-8")
    assert load_registry(bare).plugins == ()
    # unknown licence is rejected, naming the offender
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        yaml.safe_dump({"plugins": {"shady": {"entry": "os:getenv", "license": "Proprietary"}}}),
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="shady"):
        load_registry(bad)
    # malformed entry / mode
    malformed = tmp_path / "malformed.yaml"
    malformed.write_text(
        yaml.safe_dump({"plugins": {"x": {"entry": "no-colon", "license": "MIT"}}}),
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="module:attr"):
        load_registry(malformed)


def test_run_plugin_inprocess(tmp_path: Path) -> None:
    registry = load_registry(Path("firmstrike.tools.yaml"))
    result = run_plugin(registry, "demo-echo", {"a": 1})
    assert result == {"plugin": "firmstrike.demo", "echo": {"a": 1}}


def test_run_plugin_copyleft_isolated(tmp_path: Path, monkeypatch) -> None:
    """Copyleft runs in a SUBPROCESS: the module never enters our sys.modules."""
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    sys.modules.pop("firmstrike.plugins.demo", None)
    registry = load_registry(Path("firmstrike.tools.yaml"))
    result = run_plugin(registry, "demo-copyleft", {"b": 2})
    assert result["echo"] == {"b": 2}
    assert "firmstrike.plugins.demo" not in sys.modules, (
        "copyleft plugin was imported in-process — isolation broken"
    )


def test_run_plugin_errors(tmp_path: Path) -> None:
    registry = load_registry(Path("firmstrike.tools.yaml"))
    with pytest.raises(ConfigurationError, match="unknown plugin"):
        run_plugin(registry, "nope", {})
    # broken entry, both modes
    broken = tmp_path / "broken.yaml"
    broken.write_text(
        yaml.safe_dump(
            {
                "plugins": {
                    "bad-in": {
                        "entry": "firmstrike.plugins.demo:missing",
                        "license": "MIT",
                    },
                    "bad-sub": {
                        "entry": "firmstrike.plugins.demo:missing",
                        "license": "GPL-3.0-only",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    reg = load_registry(broken)
    with pytest.raises(ConfigurationError, match=r"failed to import|no attribute"):
        run_plugin(reg, "bad-in", {})
    with pytest.raises(ConfigurationError, match="failed"):
        run_plugin(reg, "bad-sub", {})


def test_plugin_host_usage_errors() -> None:
    from firmstrike.core.plugin_host import main

    assert main([]) == 2
    assert main(["a", "b"]) == 2


def test_plugin_host_main_paths(capsys, monkeypatch) -> None:
    """Direct host execution: ok, bad payload, non-callable, non-dict, bad JSON."""
    import io
    import json as _json

    from firmstrike.core import plugin_host

    monkeypatch.setattr(sys, "stdin", io.StringIO('{"k": 1}'))
    assert plugin_host.main(["firmstrike.plugins.demo:run"]) == 0
    out = capsys.readouterr().out
    assert _json.loads(out)["echo"] == {"k": 1}

    monkeypatch.setattr(sys, "stdin", io.StringIO("[1]"))
    assert plugin_host.main(["firmstrike.plugins.demo:run"]) == 2

    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    assert plugin_host.main(["firmstrike.plugins.demo:__doc__"]) == 1
    capsys.readouterr()

    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    assert plugin_host.main(["builtins:print"]) == 1
    capsys.readouterr()

    monkeypatch.setattr(sys, "stdin", io.StringIO("{broken"))
    assert plugin_host.main(["firmstrike.plugins.demo:run"]) == 2


def test_cli_plugins_list_and_run(tmp_path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    monkeypatch.chdir(Path(__file__).resolve().parents[3])
    runner = CliRunner()
    res = runner.invoke(app, ["plugins"])
    assert res.exit_code == 0, res.output
    assert "demo-echo" in res.output and "demo-copyleft" in res.output
    assert "mode=subprocess" in res.output and "copyleft" in res.output

    res = runner.invoke(app, ["plugins", "--run", "demo-echo", "--payload", '{"x": 1}'])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output.strip().splitlines()[-1])["echo"] == {"x": 1}

    res = runner.invoke(app, ["plugins", "--run", "ghost"])
    assert res.exit_code == 1 and "unknown plugin" in res.output

    res = runner.invoke(app, ["plugins", "--run", "demo-echo", "--payload", "[]"])
    assert res.exit_code == 1 and "JSON object" in res.output


def test_cli_plugins_audit_failure(tmp_path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        yaml.safe_dump({"plugins": {"shady": {"entry": "os:getenv", "license": "????"}}}),
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(app, ["plugins", "--registry", str(bad)])
    assert res.exit_code == 1
    assert "licence audit failed" in res.output and "shady" in res.output
