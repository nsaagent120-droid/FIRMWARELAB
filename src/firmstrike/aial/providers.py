"""AI provider implementations (AIAL, Phase 4).

One abstract base + four concrete providers (Ollama local, OpenAI,
Anthropic, generic OpenAI-compatible custom endpoint). All HTTP goes
through httpx with an injectable transport so tests run fully offline
via ``httpx.MockTransport``. API keys come from the environment only —
they are never stored in code, logs, or prompts.
"""

from __future__ import annotations

import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import httpx

from firmstrike.core.errors import AIProviderError

_DEFAULT_TIMEOUT = 60.0


@dataclass
class ProviderResponse:
    """Normalised result of one provider call."""

    provider: str
    model: str
    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    finish_reason: str = ""

    @property
    def ok(self) -> bool:
        """A response is ok when it carries text."""
        return bool(self.text.strip())


@dataclass
class ProviderConfig:
    """Static configuration for one provider (keys read from env)."""

    name: str
    model: str
    base_url: str = ""
    api_key_env: str = ""
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def api_key(self) -> str | None:
        """The API key from the environment (None for local providers)."""
        if not self.api_key_env:
            return None
        return os.environ.get(self.api_key_env) or None


class Provider(ABC):
    """Abstract AI provider — transport-injectable for offline tests."""

    name: str = "base"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        self.config = config
        self.timeout = timeout
        client_kwargs: dict[str, Any] = {
            "transport": transport,
            "timeout": timeout,
            "headers": self._headers(),
        }
        if config.base_url:
            client_kwargs["base_url"] = config.base_url
        self._client = httpx.Client(**client_kwargs)

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        key = self.config.api_key
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return headers

    @abstractmethod
    def _payload(self, prompt: str, system: str, max_tokens: int) -> dict[str, Any]:
        """Build the provider-specific JSON body."""

    @abstractmethod
    def _parse(self, payload: dict[str, Any], model: str, latency_ms: int) -> ProviderResponse:
        """Parse the provider response JSON."""

    @property
    def available(self) -> bool:
        """Local providers are always configured; cloud needs an API key."""
        if self.config.api_key_env:
            return self.config.api_key is not None
        return True

    def complete(
        self,
        prompt: str,
        *,
        system: str = "",
        max_tokens: int = 1024,
    ) -> ProviderResponse:
        """Send one completion request (typed errors, no silent retries)."""
        if not self.available:
            raise AIProviderError(
                self.name,
                f"missing API key (set {self.config.api_key_env})",
            )
        body = self._payload(prompt, system, max_tokens)
        started = time.monotonic()
        try:
            response = self._client.post(self._endpoint(), json=body)
        except httpx.HTTPError as exc:
            raise AIProviderError(self.name, f"transport error: {exc}") from exc
        latency_ms = int((time.monotonic() - started) * 1000)
        if response.status_code >= 400:
            detail = response.text[:300]
            raise AIProviderError(self.name, f"HTTP {response.status_code}: {detail}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise AIProviderError(self.name, "response is not JSON") from exc
        return self._parse(payload, self.config.model, latency_ms)

    @abstractmethod
    def _endpoint(self) -> str:
        """Request path (joined with base_url by httpx)."""

    def close(self) -> None:
        """Release the HTTP client."""
        self._client.close()


class OllamaProvider(Provider):
    """Local Ollama (default, free, no key)."""

    name = "ollama"

    def _endpoint(self) -> str:
        return "/api/generate"

    def _payload(self, prompt: str, system: str, max_tokens: int) -> dict[str, Any]:
        return {
            "model": self.config.model,
            "prompt": prompt,
            "system": system,
            "stream": False,
            "options": {"num_predict": max_tokens},
        }

    def _parse(self, payload: dict[str, Any], model: str, latency_ms: int) -> ProviderResponse:
        text = str(payload.get("response", ""))
        return ProviderResponse(
            provider=self.name,
            model=model,
            text=text,
            input_tokens=int(payload.get("prompt_eval_count", 0)),
            output_tokens=int(payload.get("eval_count", 0)),
            latency_ms=latency_ms,
            finish_reason=str(payload.get("done_reason", "")),
        )


class OpenAIProvider(Provider):
    """OpenAI chat completions (cloud, opt-in via OPENAI_API_KEY)."""

    name = "openai"

    def _headers(self) -> dict[str, str]:
        headers = super()._headers()
        headers["Content-Type"] = "application/json"
        return headers

    def _endpoint(self) -> str:
        return "/chat/completions"

    def _payload(self, prompt: str, system: str, max_tokens: int) -> dict[str, Any]:
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        return {
            "model": self.config.model,
            "messages": messages,
            "max_tokens": max_tokens,
        }

    def _parse(self, payload: dict[str, Any], model: str, latency_ms: int) -> ProviderResponse:
        choices = payload.get("choices") or [{}]
        message = choices[0].get("message") or {}
        usage = payload.get("usage") or {}
        return ProviderResponse(
            provider=self.name,
            model=model,
            text=str(message.get("content", "")),
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            latency_ms=latency_ms,
            finish_reason=str(choices[0].get("finish_reason", "")),
        )


class AnthropicProvider(Provider):
    """Anthropic messages API (cloud, opt-in via ANTHROPIC_API_KEY)."""

    name = "anthropic"

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        key = self.config.api_key
        if key:
            headers["x-api-key"] = key
        headers["anthropic-version"] = "2023-06-01"
        return headers

    def _endpoint(self) -> str:
        return "/v1/messages"

    def _payload(self, prompt: str, system: str, max_tokens: int) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.config.model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system:
            body["system"] = system
        return body

    def _parse(self, payload: dict[str, Any], model: str, latency_ms: int) -> ProviderResponse:
        blocks = payload.get("content") or []
        text = "".join(
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        )
        usage = payload.get("usage") or {}
        return ProviderResponse(
            provider=self.name,
            model=model,
            text=text,
            input_tokens=int(usage.get("input_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            latency_ms=latency_ms,
            finish_reason=str(payload.get("stop_reason", "")),
        )


class CustomProvider(Provider):
    """Generic OpenAI-compatible endpoint (self-hosted gateways etc.)."""

    name = "custom"

    def _endpoint(self) -> str:
        return str(self.config.extra.get("endpoint", "/v1/chat/completions"))

    def _payload(self, prompt: str, system: str, max_tokens: int) -> dict[str, Any]:
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        return {
            "model": self.config.model,
            "messages": messages,
            "max_tokens": max_tokens,
        }

    def _parse(self, payload: dict[str, Any], model: str, latency_ms: int) -> ProviderResponse:
        # accept both OpenAI-shaped and {"response": "..."} shapes
        if "choices" in payload:
            choices = payload.get("choices") or [{}]
            message = choices[0].get("message") or {}
            text = str(message.get("content", ""))
            usage = payload.get("usage") or {}
            return ProviderResponse(
                provider=self.name,
                model=model,
                text=text,
                input_tokens=int(usage.get("prompt_tokens", 0)),
                output_tokens=int(usage.get("completion_tokens", 0)),
                latency_ms=latency_ms,
            )
        return ProviderResponse(
            provider=self.name,
            model=model,
            text=str(payload.get("response", "")),
            latency_ms=latency_ms,
        )


PROVIDER_TYPES: dict[str, type[Provider]] = {
    "ollama": OllamaProvider,
    "openai": OpenAIProvider,
    "anthropic": AnthropicProvider,
    "custom": CustomProvider,
}


def build_provider(config: ProviderConfig, **kwargs: Any) -> Provider:
    """Instantiate the provider named by ``config.name`` (typed error)."""
    provider_cls = PROVIDER_TYPES.get(config.name)
    if provider_cls is None:
        raise AIProviderError(
            config.name, f"unknown provider type (known: {sorted(PROVIDER_TYPES)})"
        )
    return provider_cls(config, **kwargs)


def default_configs() -> list[ProviderConfig]:
    """The standard fallback chain: local Ollama first, then cloud opt-in."""
    return [
        ProviderConfig(
            name="ollama",
            model=os.environ.get("FIRMSTRIKE_OLLAMA_MODEL", "qwen2.5-coder:32b"),
            base_url=os.environ.get("OLLAMA_HOST", "http://localhost:11434"),
        ),
        ProviderConfig(
            name="openai",
            model=os.environ.get("FIRMSTRIKE_OPENAI_MODEL", "gpt-4o-mini"),
            base_url="https://api.openai.com/v1",
            api_key_env="OPENAI_API_KEY",
        ),
        ProviderConfig(
            name="anthropic",
            model=os.environ.get("FIRMSTRIKE_ANTHROPIC_MODEL", "claude-haiku"),
            base_url="https://api.anthropic.com",
            api_key_env="ANTHROPIC_API_KEY",
        ),
    ]
