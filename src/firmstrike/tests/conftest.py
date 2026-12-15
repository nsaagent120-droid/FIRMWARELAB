"""Shared pytest fixtures."""

from __future__ import annotations

import pytest
from helpers import FakeSigner


@pytest.fixture
def fake_signer() -> FakeSigner:
    """Deterministic signer used by policy/audit tests."""
    return FakeSigner()
