"""AI request router (AIAL, Phase 4).

Fallback chain (local Ollama first), per-provider retries, hard budget
enforcement, prompt sanitisation + redaction before upload, and an
``ai_calls`` audit row for every attempt. "AI proposes, engine verifies"
— the router only transports text; nothing it returns becomes a finding
without the verification loop.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy.orm import Session, sessionmaker

from firmstrike.aial.budget import Budget, estimate_cost
from firmstrike.aial.providers import Provider, ProviderResponse
from firmstrike.aial.redactor import SecretVault, redact
from firmstrike.aial.sanitizer import sanitize
from firmstrike.core.db import AiCall
from firmstrike.core.errors import AIProviderError, BudgetExceededError

_RETRIES_PER_PROVIDER = 1  # one retry → two attempts per provider


@dataclass
class Attempt:
    """One provider attempt (success or failure) — logged, never hidden."""

    provider: str
    model: str
    status: str  # "ok" | "error" | "skipped" | "budget"
    latency_ms: int = 0
    cost_usd: float = 0.0
    error: str = ""
    sanitized: list[str] = field(default_factory=list)
    redactions: int = 0


@dataclass
class RouteResult:
    """Successful routing outcome plus the full attempt trail."""

    response: ProviderResponse
    attempts: list[Attempt] = field(default_factory=list)


class AIRouter:
    """Route one prompt across providers with budget + audit enforced."""

    def __init__(
        self,
        providers: list[Provider],
        budget: Budget,
        *,
        session_factory: sessionmaker[Session] | None = None,
        retries: int = _RETRIES_PER_PROVIDER,
        redact_before_upload: bool = True,
    ) -> None:
        if not providers:
            raise ValueError("router needs at least one provider")
        self.providers = providers
        self.budget = budget
        self.session_factory = session_factory
        self.retries = max(0, retries)
        self.redact_before_upload = redact_before_upload

    # -- audit -------------------------------------------------------------
    def _log_call(
        self,
        prompt: str,
        attempt: Attempt,
        *,
        input_tokens: int = 0,
        output_tokens: int = 0,
        response_text: str = "",
    ) -> None:
        if self.session_factory is None:
            return
        row = AiCall(
            provider=attempt.provider,
            model=attempt.model,
            status=attempt.status,
            tokens_in=input_tokens,
            tokens_out=output_tokens,
            cost_usd=attempt.cost_usd,
            redacted=self.redact_before_upload,
            prompt_hash=hashlib.sha256(prompt.encode()).hexdigest(),
            response_hash=hashlib.sha256(
                (response_text or attempt.error or "").encode()
            ).hexdigest(),
            error=attempt.error[:500],
        )
        with self.session_factory() as session:
            session.add(row)
            session.commit()

    # -- main path ---------------------------------------------------------
    def analyze(
        self,
        prompt: str,
        *,
        system: str = "",
        max_tokens: int = 1024,
        vault: SecretVault | None = None,
    ) -> RouteResult:
        """Sanitise → redact → send with fallback/retries → audit every call.

        Raises :class:`BudgetExceededError` the moment the cap would be
        exceeded (no further providers are tried) and
        :class:`AIProviderError` when the whole chain fails.
        """
        sanitized = sanitize(prompt)
        outbound = sanitized.text
        redactions = 0
        if self.redact_before_upload or vault is not None:
            outbound, redactions = redact(outbound, vault)

        attempts: list[Attempt] = []
        errors: list[str] = []
        for provider in self.providers:
            if not provider.available:
                attempt = Attempt(
                    provider=provider.name,
                    model=provider.config.model,
                    status="skipped",
                    error="unavailable (missing API key)",
                    sanitized=sanitized.blocked,
                    redactions=redactions,
                )
                attempts.append(attempt)
                self._log_call(outbound, attempt)
                continue

            for _ in range(self.retries + 1):
                estimated = estimate_cost(provider.config.model, max_tokens // 2, max_tokens)
                try:
                    self.budget.ensure(estimated)
                except BudgetExceededError:
                    attempt = Attempt(
                        provider=provider.name,
                        model=provider.config.model,
                        status="budget",
                        error="budget cap reached",
                        sanitized=sanitized.blocked,
                        redactions=redactions,
                    )
                    attempts.append(attempt)
                    self._log_call(outbound, attempt)
                    raise
                started = time.monotonic()
                try:
                    response = provider.complete(outbound, system=system, max_tokens=max_tokens)
                except AIProviderError as exc:
                    latency = int((time.monotonic() - started) * 1000)
                    attempt = Attempt(
                        provider=provider.name,
                        model=provider.config.model,
                        status="error",
                        latency_ms=latency,
                        error=str(exc.detail if hasattr(exc, "detail") else exc),
                        sanitized=sanitized.blocked,
                        redactions=redactions,
                    )
                    attempts.append(attempt)
                    self._log_call(outbound, attempt)
                    errors.append(f"{provider.name}: {attempt.error}")
                    continue  # retry this provider, then fall through

                cost = estimate_cost(
                    provider.config.model,
                    response.input_tokens,
                    response.output_tokens,
                )
                self.budget.record(cost)
                attempt = Attempt(
                    provider=provider.name,
                    model=provider.config.model,
                    status="ok",
                    latency_ms=response.latency_ms,
                    cost_usd=cost,
                    sanitized=sanitized.blocked,
                    redactions=redactions,
                )
                attempts.append(attempt)
                self._log_call(
                    outbound,
                    attempt,
                    input_tokens=response.input_tokens,
                    output_tokens=response.output_tokens,
                    response_text=response.text,
                )
                return RouteResult(response=response, attempts=attempts)

        raise AIProviderError(
            "router", "all providers failed — " + ("; ".join(errors) or "no attempt made")
        )

    def close(self) -> None:
        """Close every provider client."""
        for provider in self.providers:
            provider.close()


def build_default_router(
    budget: Budget,
    *,
    session_factory: sessionmaker[Session] | None = None,
    transport: httpx.BaseTransport | None = None,
    **kwargs: Any,
) -> AIRouter:
    """Standard chain: Ollama → OpenAI → Anthropic (transport injectable)."""
    from firmstrike.aial.providers import build_provider, default_configs

    providers = [build_provider(config, transport=transport) for config in default_configs()]
    return AIRouter(providers, budget, session_factory=session_factory, **kwargs)


def now_iso() -> str:
    """UTC timestamp used by callers logging alongside the router."""
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
