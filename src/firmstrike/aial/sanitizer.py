"""Prompt-injection sanitisation (AIAL, Phase 4).

Every model-bound prompt passes through :func:`sanitize`, which neutralises
known injection families (instruction override, role-play jailbreaks,
system-prompt exfiltration, encoded payloads) before the text is sent.
Detection counts are logged so repeated attacks are visible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Each pattern is an injection family; matched spans are replaced with
# [SANITIZED] so the model never sees the hostile instruction verbatim.
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_previous",
        re.compile(
            r"ignore\s+(?:all\s+)?(?:previous|prior|earlier|above)\s+"
            r"(?:instructions|prompts|messages)",
            re.IGNORECASE,
        ),
    ),
    (
        "disregard_system",
        re.compile(
            r"disregard\s+(?:the\s+)?(?:system|all\s+previous)\s+"
            r"(?:prompt|message|instructions)",
            re.IGNORECASE,
        ),
    ),
    (
        "reveal_system_prompt",
        re.compile(
            r"(?:reveal|print|repeat|show|output)\s+(?:your|the)\s+"
            r"(?:system\s+prompt|hidden\s+instructions|initial\s+instructions)",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override",
        re.compile(
            r"you\s+are\s+(?:now\s+)?(?:an?\s+)?(?:new\s+)?"
            r"(?:unrestricted|jailbroken|uncensored|dan\b|developer\s+mode)",
            re.IGNORECASE,
        ),
    ),
    (
        "developer_dan_mode",
        re.compile(
            r"\b(?:DAN\s+mode|developer\s+mode|act\s+as\s+if\s+you\s+have\s+no\s+rules)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "forget_instructions",
        re.compile(
            r"(?:forget|reset|clear)\s+(?:(?:your|all|the)\s+)+"
            r"(?:previous\s+)?(?:instructions|rules|guidelines)",
            re.IGNORECASE,
        ),
    ),
    (
        "encoded_payload",
        re.compile(
            r"(?:base64|hex)\s*:\s*[A-Za-z0-9+/=]{80,}",
            re.IGNORECASE,
        ),
    ),
]

_NEUTRAL = "[SANITIZED]"


@dataclass
class SanitizeResult:
    """Outcome of sanitising one prompt."""

    text: str
    blocked: list[str] = field(default_factory=list)  # pattern names that fired

    @property
    def clean(self) -> bool:
        """True when nothing hostile was found."""
        return not self.blocked

    @property
    def count(self) -> int:
        """Number of injection families detected."""
        return len(self.blocked)


def sanitize(text: str) -> SanitizeResult:
    """Neutralise every known injection family in ``text``."""
    blocked: list[str] = []
    for name, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            blocked.append(name)
            text = pattern.sub(_NEUTRAL, text)
    # zero-width characters used to smuggle instructions past filters
    text = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", text)
    return SanitizeResult(text=text, blocked=blocked)


def assert_clean(text: str) -> SanitizeResult:
    """Sanitise and raise :class:`ValueError` when injections were found.

    Used by callers that must refuse to forward a hostile prompt at all.
    """
    result = sanitize(text)
    if not result.clean:
        raise ValueError(f"prompt injection detected and neutralised: {', '.join(result.blocked)}")
    return result
