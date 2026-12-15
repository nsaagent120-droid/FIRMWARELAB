"""PolicyEngine tests — Phase 1 acceptance criteria."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from helpers import FakeSigner, MissingGpgVerifier, RejectingSigner, write_policy, write_scope

from firmstrike.core.errors import ConfigurationError
from firmstrike.core.policy import Decision, PolicyEngine


def _engine(
    tmp_path: Path,
    *,
    signer: FakeSigner | RejectingSigner | MissingGpgVerifier | None = None,
    expires: str = "2099-12-31T23:59:59Z",
    signed: bool = True,
    now: dt.datetime | None = None,
    network_decision: str = "ALLOW",
) -> PolicyEngine:
    provider = signer if isinstance(signer, FakeSigner) else FakeSigner()
    policy_path = write_policy(
        tmp_path / "firmstrike.policy.yaml", network_decision=network_decision
    )
    scope_path = write_scope(
        tmp_path / "authorized.yaml", expires=expires, signed=signed, signer=provider
    )
    verifier = signer if signer is not None else provider
    return PolicyEngine.load(
        policy_path,
        scope_path,
        verifier=verifier,  # type: ignore[arg-type]
        now=now,
    )


def test_in_scope_network_target_is_allowed(tmp_path: Path) -> None:
    """ACCEPTANCE: check('network.request', 'api.vendor.tld') -> ALLOW."""
    engine = _engine(tmp_path)
    result = engine.check("network.request", "api.vendor.tld")
    assert result.decision is Decision.ALLOW
    assert result.allowed


def test_out_of_scope_target_is_denied(tmp_path: Path) -> None:
    """ACCEPTANCE: check('network.request', 'evil.com') -> DENY."""
    engine = _engine(tmp_path)
    result = engine.check("network.request", "evil.com")
    assert result.decision is Decision.DENY
    assert "outside signed scope" in result.reason


def test_expired_scope_is_denied(tmp_path: Path) -> None:
    """ACCEPTANCE: expired scope -> DENY even for in-scope targets."""
    engine = _engine(
        tmp_path,
        expires="2020-01-01T00:00:00Z",
        now=dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
    )
    result = engine.check("network.request", "api.vendor.tld")
    assert result.decision is Decision.DENY
    assert "expired" in result.reason


def test_invalid_signature_is_denied(tmp_path: Path) -> None:
    """ACCEPTANCE: bad GPG signature -> DENY (fail-closed)."""
    engine = _engine(tmp_path, signer=RejectingSigner())
    result = engine.check("network.request", "api.vendor.tld")
    assert result.decision is Decision.DENY
    assert "signature" in result.reason


def test_unsigned_scope_is_denied(tmp_path: Path) -> None:
    """A missing detached signature denies every scoped action."""
    engine = _engine(tmp_path, signed=False)
    result = engine.check("network.request", "api.vendor.tld")
    assert result.decision is Decision.DENY
    assert "not signed" in result.reason


def test_missing_gpg_fails_closed(tmp_path: Path) -> None:
    """Without gpg, signature verification fails closed (DENY)."""
    engine = _engine(tmp_path, signer=MissingGpgVerifier())
    result = engine.check("network.request", "api.vendor.tld")
    assert result.decision is Decision.DENY
    assert "cannot verify" in result.reason


def test_local_analysis_allowed_without_valid_scope(tmp_path: Path) -> None:
    """Offline local analysis stays available even with an invalid scope."""
    engine = _engine(tmp_path, signed=False)
    result = engine.check("local.triage", "firmware.bin")
    assert result.decision is Decision.ALLOW


def test_unknown_action_family_is_denied(tmp_path: Path) -> None:
    """default_decision = DENY for families not present in the policy."""
    engine = _engine(tmp_path)
    result = engine.check("mystery.thing", "x")
    assert result.decision is Decision.DENY
    assert "unknown action family" in result.reason


def test_hardware_requires_confirmation_in_scope(tmp_path: Path) -> None:
    """In-scope hardware actions get REQUIRE_CONFIRMATION from policy."""
    engine = _engine(tmp_path)
    result = engine.check("hardware.read", "gw-lab-01")
    assert result.decision is Decision.REQUIRE_CONFIRMATION
    assert result.needs_confirmation


def test_flash_write_is_denied_by_policy(tmp_path: Path) -> None:
    """hardware.flash_write is DENY even in scope (brick risk)."""
    engine = _engine(tmp_path)
    result = engine.check("hardware.flash_write", "gw-lab-01")
    assert result.decision is Decision.DENY


def test_ip_cidr_and_device_scope_matching(tmp_path: Path) -> None:
    """IPs, devices, radio ids and wildcard domains all match the scope."""
    engine = _engine(tmp_path)
    assert engine.target_in_scope("192.0.2.10")
    assert not engine.target_in_scope("192.0.2.11")
    assert engine.target_in_scope("gw-lab-01")
    assert engine.target_in_scope("00:11:22:33:44:55")
    assert engine.target_in_scope("node1.lab.example.org")
    assert not engine.target_in_scope("lab.example.org.evil.com")


def test_network_deny_when_policy_says_so(tmp_path: Path) -> None:
    """A stricter policy (network: DENY) is honoured inside the scope."""
    engine = _engine(tmp_path, network_decision="DENY")
    result = engine.check("network.request", "api.vendor.tld")
    assert result.decision is Decision.DENY


def test_missing_policy_file_raises(tmp_path: Path) -> None:
    """A missing configuration file is a typed ConfigurationError."""
    import pytest

    with pytest.raises(ConfigurationError):
        PolicyEngine.load(
            tmp_path / "absent.yaml",
            write_scope(tmp_path / "authorized.yaml"),
            verifier=FakeSigner(),
        )


def test_invalid_decision_value_raises_at_load(tmp_path: Path) -> None:
    """Malformed decision values fail fast at load time."""
    import pytest

    policy_path = tmp_path / "firmstrike.policy.yaml"
    policy_path.write_text("version: 1\nnetwork: {decision: MAYBE}\n", encoding="utf-8")
    scope_path = write_scope(tmp_path / "authorized.yaml")
    with pytest.raises(ConfigurationError, match="invalid decision"):
        PolicyEngine.load(policy_path, scope_path, verifier=FakeSigner())
