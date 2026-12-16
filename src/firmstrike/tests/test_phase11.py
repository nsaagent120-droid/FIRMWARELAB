"""Phase 11 acceptance tests — two-person flash rule, scope proposal,
time-boxed signed confirmation tokens (Features 8, 9, 10)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from firmstrike.core import two_person
from firmstrike.core.errors import ConfigurationError
from firmstrike.core.tokens import (
    TokenError,
    check_confirmation,
    issue_token,
    verify_token,
)

# ---------------------------------------------------------------------------
# Feature 8 — two-person rule
# ---------------------------------------------------------------------------


def test_two_person_policy_parsing() -> None:
    assert two_person.required_from_policy({}) == (2, None)
    assert two_person.required_from_policy({"two_person_rule": {"required": 3}}) == (3, None)
    assert two_person.required_from_policy(
        {"two_person_rule": {"required": 2, "approvers": ["a", "b"]}}
    ) == (2, ["a", "b"])
    with pytest.raises(ConfigurationError, match="required"):
        two_person.required_from_policy({"two_person_rule": {"required": 1}})
    with pytest.raises(ConfigurationError, match="approvers"):
        two_person.required_from_policy({"two_person_rule": {"approvers": "not-a-list"}})


def test_two_person_gate_flow(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    image = tmp_path / "firmware.bin"
    image.write_bytes(b"firmware-image-bytes")

    ok, reason = two_person.check_two_persons("flash", image)
    assert not ok and "0/2" in reason

    two_person.record_approval("flash", image, "alice")
    ok, reason = two_person.check_two_persons("flash", image)
    assert not ok and "1/2" in reason and "alice" in reason

    # a duplicate id never counts twice
    with pytest.raises(ConfigurationError, match=r"second\s+DISTINCT"):
        two_person.record_approval("flash", image, "alice")

    two_person.record_approval("flash", image, "bob")
    ok, reason = two_person.check_two_persons("flash", image)
    assert ok and "2/2" in reason and "alice" in reason and "bob" in reason


def test_two_person_corrupt_record_blocks(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    image = tmp_path / "fw.bin"
    image.write_bytes(b"x")
    sha = two_person.target_digest(image)
    path = tmp_path / "home" / "approvals" / f"flash-{sha}.json"
    path.parent.mkdir(parents=True)
    path.write_text("{corrupt", encoding="utf-8")
    ok, reason = two_person.check_two_persons("flash", image)
    assert not ok and "invalid" in reason


def test_two_person_allowlist_enforced(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    image = tmp_path / "fw.bin"
    image.write_bytes(b"y")
    with pytest.raises(ConfigurationError, match="allowlist"):
        two_person.record_approval("flash", image, "mallory", allowed_approvers=["alice", "bob"])
    two_person.record_approval("flash", image, "alice", allowed_approvers=["alice", "bob"])


def test_cli_approve_flow(tmp_path: Path, monkeypatch) -> None:
    from helpers import write_policy
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    policy = tmp_path / "firmstrike.policy.yaml"
    write_policy(policy)
    monkeypatch.setenv("FIRMSTRIKE_POLICY", str(policy))
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    image = tmp_path / "mtd0.bin"
    image.write_bytes(b"flash-me")
    runner = CliRunner()

    # record first approver — gate still blocked (exit 0 = recorded)
    res = runner.invoke(
        app,
        ["approve", "--operation", "flash", "--target", str(image), "--by", "alice"],
    )
    assert res.exit_code == 0, res.output
    assert "1/2" in res.output
    # check → blocked, exit 1
    res = runner.invoke(app, ["approve", "--check", "--operation", "flash", "--target", str(image)])
    assert res.exit_code == 1 and "BLOCKED" in res.output
    # second distinct approver
    res = runner.invoke(
        app,
        ["approve", "--operation", "flash", "--target", str(image), "--by", "bob"],
    )
    assert res.exit_code == 0, res.output
    assert "2/2" in res.output
    res = runner.invoke(app, ["approve", "--check", "--operation", "flash", "--target", str(image)])
    assert res.exit_code == 0 and "SATISFIED" in res.output


# ---------------------------------------------------------------------------
# Feature 9 — firmware-derived scope proposal
# ---------------------------------------------------------------------------


def _scope_fixture(tmp_path: Path) -> Path:
    from helpers import make_cpio

    firmware = tmp_path / "fw.cpio"
    firmware.write_bytes(
        make_cpio(
            {
                "etc/hostname": b"gw-lab-01\n",
                "etc/os-release": b'ID=openwrt\nVERSION_ID="23.05"\n',
                "etc/nginx/nginx.conf": (
                    b"server {\n"
                    b"  server_name api.vendor.example.com;\n"
                    b"  listen 192.0.2.44;\n"
                    b"  # junk: version 1.2.3 and main.py must not match\n"
                    b"  access_log 999.1.1.1;   # invalid octet\n"
                    b"  error_log 127.0.0.1;    # loopback skipped\n"
                    b"}\n"
                ),
            }
        )
    )
    return firmware


def test_propose_scope_extracts_candidates(tmp_path: Path) -> None:
    from firmstrike.modules.m2_static.scope_propose import propose_scope

    proposal = propose_scope(_scope_fixture(tmp_path))
    assert "api.vendor.example.com" in proposal.domains
    assert "192.0.2.44" in proposal.ips
    assert "gw-lab-01" in proposal.hosts
    assert "999.1.1.1" not in proposal.ips
    assert "127.0.0.1" not in proposal.ips
    # no false positives from versions / file extensions
    assert not any(d.endswith(".py") for d in proposal.domains)


def test_propose_scope_cli_writes_inert_proposal(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    firmware = _scope_fixture(tmp_path)
    runner = CliRunner()
    out = tmp_path / "authorized.proposed.yaml"
    res = runner.invoke(app, ["propose-scope", "--firmware", str(firmware), "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert "NOT ACTIVE" in res.output
    text = out.read_text()
    assert "REPLACE_AFTER_REVIEW" in text
    assert "api.vendor.example.com" in text
    # the LIVE scope file is never created/modified
    assert not (tmp_path / "authorized.yaml").exists()


def test_propose_scope_refuses_live_scope_path(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    firmware = _scope_fixture(tmp_path)
    runner = CliRunner()
    res = runner.invoke(
        app,
        ["propose-scope", "--firmware", str(firmware), "--out", str(tmp_path / "authorized.yaml")],
    )
    assert res.exit_code == 1
    assert "refusing" in res.output


# ---------------------------------------------------------------------------
# Feature 10 — time-boxed signed confirmation tokens
# ---------------------------------------------------------------------------


def test_token_roundtrip_and_purpose(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    token = issue_token("attack.plan", ttl_seconds=60)
    assert token.startswith("fs2.")
    verify_token(token, "attack.plan")  # no raise
    with pytest.raises(TokenError, match="purpose mismatch"):
        verify_token(token, "remediate.auto")
    # key file is private
    key_file = tmp_path / "home" / "confirm.key"
    assert key_file.is_file() and key_file.stat().st_mode & 0o777 == 0o600


def test_token_expiry_and_tampering(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    past = time.time() - 3600
    expired = issue_token("attack.plan", ttl_seconds=60, now=past)
    with pytest.raises(TokenError, match="expired"):
        verify_token(expired, "attack.plan")
    fresh = issue_token("attack.plan", ttl_seconds=60)
    body, sig = fresh[len("fs2.") :].split(".")
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    with pytest.raises(TokenError, match="signature"):
        verify_token(f"fs2.{body}.{flipped}", "attack.plan")
    with pytest.raises(TokenError, match="malformed"):
        verify_token("fs2.nonsense", "attack.plan")


def test_check_confirmation_gates(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("FIRMSTRIKE_CONFIRM_TOKEN", raising=False)
    monkeypatch.delenv("FIRMSTRIKE_CONFIRM_LEGACY", raising=False)

    reason = check_confirmation(None, "attack.plan")
    assert reason and "no confirmation token" in reason

    # legacy raw refused by default (migration hatch is explicit)
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_TOKEN", "raw-secret")
    reason = check_confirmation("raw-secret", "attack.plan")
    assert reason and "legacy un-signed token rejected" in reason

    # with the hatch set, the legacy compare works as before
    monkeypatch.setenv("FIRMSTRIKE_CONFIRM_LEGACY", "1")
    assert check_confirmation("raw-secret", "attack.plan") is None
    reason = check_confirmation("wrong", "attack.plan")
    assert reason and "mismatch" in reason

    # signed tokens never need the legacy hatch
    monkeypatch.delenv("FIRMSTRIKE_CONFIRM_LEGACY", raising=False)
    signed = issue_token("attack.plan", ttl_seconds=60)
    assert check_confirmation(signed, "attack.plan") is None
    reason = check_confirmation(signed, "other.purpose")
    assert reason and "purpose mismatch" in reason


def test_cli_token_command(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from firmstrike.cli.main import app

    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    runner = CliRunner()
    res = runner.invoke(app, ["token", "--purpose", "attack.plan", "--ttl", "120"])
    assert res.exit_code == 0, res.output
    token = res.output.strip().splitlines()[0]
    assert token.startswith("fs2.")
    verify_token(token, "attack.plan")
    # bad ttl fails closed
    res = runner.invoke(app, ["token", "--purpose", "x", "--ttl", "0"])
    assert res.exit_code == 1


def test_killswitch_accepts_signed_rejects_purpose(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    from firmstrike.modules.m10_validation.kill_switch import (
        KillSwitchError,
        require_confirmation,
    )

    signed = issue_token("validate/emulation", ttl_seconds=60)
    require_confirmation("", signed, action="validate/emulation")  # no raise
    with pytest.raises(KillSwitchError, match="purpose mismatch"):
        require_confirmation("", signed, action="validate/material")
