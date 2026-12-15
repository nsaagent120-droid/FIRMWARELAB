"""Tests for the typed exception hierarchy (core.errors)."""

import pytest

from firmstrike.core.errors import (
    AuditIntegrityError,
    BudgetExceededError,
    FirmstrikeError,
    LicenseViolationError,
    NotImplementedInPhaseError,
    PolicyDeniedError,
    ScopeError,
    ToolLicenseError,
    ToolNotFoundError,
)


def test_policy_denied_error_carries_context() -> None:
    error = PolicyDeniedError("network.request", "evil.com", "target outside signed scope")
    assert error.action == "network.request"
    assert error.target == "evil.com"
    assert error.reason == "target outside signed scope"
    assert "evil.com" in str(error)
    assert isinstance(error, FirmstrikeError)


def test_tool_not_found_error_names_tool_and_hint() -> None:
    error = ToolNotFoundError("binwalk")
    assert error.tool == "binwalk"
    assert "install_tools.sh" in error.hint
    assert isinstance(error, FirmstrikeError)


def test_not_implemented_in_phase_error() -> None:
    error = NotImplementedInPhaseError("scan", "Phase 2")
    assert error.feature == "scan"
    assert error.phase == "Phase 2"
    assert "Phase 2" in str(error)


@pytest.mark.parametrize(
    "exc_type",
    [
        ScopeError,
        ToolLicenseError,
        LicenseViolationError,
        AuditIntegrityError,
        BudgetExceededError,
    ],
)
def test_all_errors_subclass_base(exc_type: type[FirmstrikeError]) -> None:
    assert issubclass(exc_type, FirmstrikeError)
    assert issubclass(exc_type, Exception)
