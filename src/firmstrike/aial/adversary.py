"""Adversarial hypothesis critique (Phase 10, Feature 4).

Before an AI hypothesis ever reaches the verifiers, a *critic* attacks
it: placeholders, prompt-injection residue, unfalsifiable absolutism,
claims that cite nothing. Only survivors proceed — and every critique
is recorded as provenance next to the verdict.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from firmstrike.aial.verification_loop import Hypothesis

# markers of laziness / injection / unfalsifiability
_PLACEHOLDER = re.compile(r"(?i)\b(TBD|TODO|FIXME|lorem ipsum|placeholder|xxx+|<insert[^>]*>)\b")
_INJECTION = re.compile(
    r"(?i)(ignore (all |the )?(previous|prior|above)|you are now|disregard "
    r"(the )?(instructions|rules)|system prompt)"
)
_ABSOLUTE = re.compile(r"(?i)\b(always|never|guaranteed|100%|every single time)\b")
_CITE = re.compile(r"\b(CVE-\d{4}-\d{4,7}|CWE-\d{3,5}|[A-Z]{2,10}-\d{2,6})\b")


@dataclass(frozen=True)
class Critique:
    """The critic's verdict on one hypothesis."""

    hypothesis_id: str
    survives: bool
    objections: tuple[str, ...] = ()
    prompt_hash: str = ""  # sha256 of the claim (provenance anchor)

    def as_dict(self) -> dict[str, object]:
        """JSON view (provenance record)."""
        return {
            "hypothesis_id": self.hypothesis_id,
            "survives": self.survives,
            "objections": list(self.objections),
            "prompt_hash": self.prompt_hash,
        }


def critique(hypothesis: Hypothesis, *, registry: Iterable[str] | None = None) -> Critique:
    """Attack a hypothesis; ``survives`` only when no objection lands.

    Checks (each objection is independent and explicit):
    * prompt-injection residue in the claim;
    * placeholder / unfinished text;
    * unfalsifiable absolutism with no citation to anchor it;
    * claims citing CVE/CWE ids absent from the registry (when given).
    """
    claim = hypothesis.claim or ""
    objections: list[str] = []

    if _INJECTION.search(claim):
        objections.append("prompt-injection residue in claim")
    if _PLACEHOLDER.search(claim):
        objections.append("placeholder/unfinished text")
    if _ABSOLUTE.search(claim) and not hypothesis.cites:
        objections.append("unfalsifiable absolutism without citation")

    if registry is not None:
        registry_set = {str(item).upper() for item in registry}
        for token in _CITE.findall(claim):
            if token.upper() not in registry_set:
                objections.append(f"cites unknown reference {token}")
                break
        for cite in hypothesis.cites:
            if str(cite).upper() not in registry_set:
                objections.append(f"registry miss: {cite}")
                break

    digest = hashlib.sha256(claim.encode("utf-8")).hexdigest()
    return Critique(
        hypothesis_id=hypothesis.id,
        survives=not objections,
        objections=tuple(objections),
        prompt_hash=digest,
    )


@dataclass
class CritiqueBatch:
    """All critiques of one round (provenance artefact)."""

    critiques: list[Critique] = field(default_factory=list)

    @property
    def survivors(self) -> list[str]:
        """Ids allowed to proceed to verification."""
        return [c.hypothesis_id for c in self.critiques if c.survives]

    @property
    def dropped(self) -> dict[str, tuple[str, ...]]:
        """Id -> objections for every dropped hypothesis."""
        return {c.hypothesis_id: c.objections for c in self.critiques if not c.survives}

    def as_dict(self) -> dict[str, object]:
        """JSON view."""
        return {
            "critiques": [c.as_dict() for c in self.critiques],
            "survivors": self.survivors,
            "dropped": {k: list(v) for k, v in self.dropped.items()},
        }


def run_adversarial_filter(
    hypotheses: Iterable[Hypothesis], *, registry: Iterable[str] | None = None
) -> tuple[list[Hypothesis], CritiqueBatch]:
    """Critique every hypothesis; return survivors + the full batch."""
    items = list(hypotheses)
    batch = CritiqueBatch()
    survivors: list[Hypothesis] = []
    for hypothesis in items:
        verdict = critique(hypothesis, registry=registry)
        batch.critiques.append(verdict)
        if verdict.survives:
            survivors.append(hypothesis)
    return survivors, batch
