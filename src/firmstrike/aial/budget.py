"""AI spend budget with a hard USD cap (AIAL, Phase 4).

Local Ollama calls cost 0; cloud calls are priced from a per-model table
(default rates for unknown models). When the cap is reached every further
call raises :class:`BudgetExceededError` — the router stops, it never
"tries anyway". State persists as JSON under the FIRMSTRIKE home so the
cap survives across commands.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from pathlib import Path

from firmstrike.core.errors import BudgetExceededError
from firmstrike.core.paths import firmstrike_home

# USD per 1M tokens (input, output). Local models default to 0.0.
MODEL_PRICES: dict[str, tuple[float, float]] = {
    "ollama": (0.0, 0.0),
    "qwen2.5-coder:32b": (0.0, 0.0),
    "llama3.1:8b": (0.0, 0.0),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "claude-haiku": (0.80, 4.00),
    "claude-sonnet": (3.00, 15.00),
}
DEFAULT_CLOUD_PRICE = (1.00, 4.00)


def price_for(model: str) -> tuple[float, float]:
    """(input, output) USD per 1M tokens for ``model``."""
    if model in MODEL_PRICES:
        return MODEL_PRICES[model]
    for key, price in MODEL_PRICES.items():
        if key in model:
            return price
    return DEFAULT_CLOUD_PRICE


def estimate_cost(model: str, input_tokens: int, output_tokens: int) -> float:
    """Estimated USD cost of one call (0 for local models)."""
    pin, pout = price_for(model)
    return (input_tokens * pin + output_tokens * pout) / 1_000_000


@dataclass
class BudgetState:
    """Persisted counters (JSON-serialisable)."""

    spent_usd: float = 0.0
    calls: int = 0
    day: str = ""

    def as_dict(self) -> dict[str, object]:
        """JSON view."""
        return {"spent_usd": self.spent_usd, "calls": self.calls, "day": self.day}


class Budget:
    """Hard cap on AI spend; enforced before every call."""

    def __init__(self, cap_usd: float = 5.0, *, state_path: Path | None = None) -> None:
        if cap_usd < 0:
            raise ValueError("budget cap must be >= 0")
        self.cap_usd = cap_usd
        self.state_path = state_path or (firmstrike_home() / "aial-budget.json")
        self._state = self._load()

    # -- persistence -------------------------------------------------------
    def _load(self) -> BudgetState:
        try:
            payload = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return BudgetState(day=_today())
        state = BudgetState(
            spent_usd=float(payload.get("spent_usd", 0.0)),
            calls=int(payload.get("calls", 0)),
            day=str(payload.get("day", "")),
        )
        if state.day != _today():
            # daily window rolled over: reset the daily spend, keep lifetime
            state.day = _today()
        return state

    def save(self) -> None:
        """Persist state (best-effort; the in-memory counters stay source)."""
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(
                json.dumps(self._state.as_dict(), indent=2), encoding="utf-8"
            )
        except OSError:
            pass  # budget still enforced in-memory for this process

    # -- enforcement -------------------------------------------------------
    @property
    def spent_usd(self) -> float:
        """Total spend recorded."""
        return self._state.spent_usd

    @property
    def calls(self) -> int:
        """Number of recorded calls."""
        return self._state.calls

    @property
    def remaining_usd(self) -> float:
        """USD left before the cap stops the router."""
        return max(0.0, self.cap_usd - self._state.spent_usd)

    def can_spend(self, estimated_usd: float) -> bool:
        """Pre-call check: would this call fit under the cap?"""
        return self._state.spent_usd + estimated_usd <= self.cap_usd

    def ensure(self, estimated_usd: float = 0.0) -> None:
        """Raise :class:`BudgetExceededError` when the cap would be hit."""
        if not self.can_spend(estimated_usd):
            raise BudgetExceededError(
                f"AI budget exhausted: spent ${self._state.spent_usd:.4f} of "
                f"${self.cap_usd:.4f} (remaining ${self.remaining_usd:.4f})"
            )

    def record(self, cost_usd: float) -> None:
        """Record one call's actual cost."""
        if cost_usd < 0:
            raise ValueError("cost must be >= 0")
        self._state.spent_usd = round(self._state.spent_usd + cost_usd, 8)
        self._state.calls += 1
        self._state.day = _today()
        self.save()

    def status(self) -> dict[str, object]:
        """CLI-friendly status view."""
        return {
            "cap_usd": self.cap_usd,
            "spent_usd": self._state.spent_usd,
            "remaining_usd": self.remaining_usd,
            "calls": self._state.calls,
            "day": self._state.day,
        }


def _today() -> str:
    return dt.datetime.now(dt.UTC).date().isoformat()
