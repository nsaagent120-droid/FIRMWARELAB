"""Secret redaction before any prompt leaves the machine (AIAL, Phase 4).

``redact_before_upload`` is on by default: detected secrets are replaced
by ``<REDACTED:ID>`` placeholders (IDs match M2's ``secret_id``), and the
original values live only in an in-memory :class:`SecretVault` that can
restore them locally for roundtrip verification. Values never enter logs,
prompts, or the network.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from firmstrike.modules.m2_static import secrets as m2_secrets

PLACEHOLDER_PREFIX = "<REDACTED:"
PLACEHOLDER_SUFFIX = ">"


@dataclass
class SecretVault:
    """In-memory ``secret_id → original value`` map (never serialised)."""

    _values: dict[str, str] = field(default_factory=dict)

    def remember(self, secret_id: str, value: str) -> None:
        """Store one secret locally (idempotent)."""
        self._values.setdefault(secret_id, value)

    def get(self, secret_id: str) -> str | None:
        """Return the local original for an id, if present."""
        return self._values.get(secret_id)

    @property
    def size(self) -> int:
        """Number of retained secrets."""
        return len(self._values)

    def mapping(self) -> dict[str, str]:
        """A copy of the id→value map (for local roundtrip tests only)."""
        return dict(self._values)


def placeholder(secret_id: str) -> str:
    """The canonical placeholder for a secret id."""
    return f"{PLACEHOLDER_PREFIX}{secret_id}{PLACEHOLDER_SUFFIX}"


def redact(text: str, vault: SecretVault | None = None) -> tuple[str, int]:
    """Replace every M2-detectable secret in ``text`` with its placeholder.

    Returns the redacted text and the number of replacements. Detected
    values are remembered in ``vault`` (when given) so the local side can
    restore them — the vault is never uploaded.
    """
    replacements = 0
    for hit in m2_secrets.scan_text(text, source="<prompt>"):
        # re-locate the raw value with the same pattern engine
        raw = _raw_value(text, hit)
        if raw is None:
            continue
        if vault is not None:
            vault.remember(hit.secret_id, raw)
        if raw in text:
            text = text.replace(raw, placeholder(hit.secret_id))
            replacements += 1
    return text, replacements


def _raw_value(text: str, hit: m2_secrets.SecretHit) -> str | None:
    """Re-locate the raw value for ``hit`` inside ``text`` (same patterns)."""
    from firmstrike.modules.m2_static.secrets import _PATTERNS  # same engine

    for pattern in _PATTERNS:
        if pattern.name != hit.pattern:
            continue
        for match in pattern.regex.finditer(text):
            value = match.group(pattern.group)
            if m2_secrets._secret_id(pattern.name, value) == hit.secret_id:
                return value
    return None


def restore(text: str, vault: SecretVault) -> str:
    """Restore placeholders from the local vault (roundtrip verification)."""
    for secret_id, value in vault.mapping().items():
        text = text.replace(placeholder(secret_id), value)
    return text


def contains_placeholder(text: str) -> bool:
    """True when the text still carries redaction placeholders."""
    return PLACEHOLDER_PREFIX in text
