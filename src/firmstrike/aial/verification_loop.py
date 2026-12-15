"""Verification loop — "AI proposes, engine verifies" (AIAL, Phase 4).

Hypotheses coming from any provider are untrusted until deterministic
verifiers accept them. Only validated hypotheses are converted into
findings; rejected ones keep their reasons for the audit trail.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from firmstrike.core.findings import FindingDraft


@dataclass(frozen=True)
class Hypothesis:
    """One AI-generated hypothesis (untrusted input)."""

    id: str
    claim: str
    cites: tuple[str, ...] = ()
    source: str = ""  # provider/model that proposed it

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "id": self.id,
            "claim": self.claim,
            "cites": list(self.cites),
            "source": self.source,
        }


@dataclass
class VerifyOutcome:
    """Verdict for one hypothesis."""

    hypothesis_id: str
    valid: bool
    reasons: list[str] = field(default_factory=list)


@dataclass
class VerificationReport:
    """All verdicts of one verification round."""

    outcomes: list[VerifyOutcome] = field(default_factory=list)
    hypotheses: dict[str, Hypothesis] = field(default_factory=dict)

    @property
    def valid_ids(self) -> list[str]:
        """Ids of hypotheses that passed every verifier."""
        return [o.hypothesis_id for o in self.outcomes if o.valid]

    @property
    def invalid_ids(self) -> list[str]:
        """Ids of rejected hypotheses."""
        return [o.hypothesis_id for o in self.outcomes if not o.valid]

    @property
    def valid_hypotheses(self) -> list[Hypothesis]:
        """The hypotheses that became findings (order preserved)."""
        return [self.hypotheses[hid] for hid in self.valid_ids]

    @property
    def valid_ratio(self) -> float:
        """Fraction of hypotheses that survived verification."""
        if not self.outcomes:
            return 0.0
        return len(self.valid_ids) / len(self.outcomes)


Verifier = Callable[[Hypothesis], tuple[bool, list[str]]]


def verifier_nonempty_claim(hypothesis: Hypothesis) -> tuple[bool, list[str]]:
    """The claim must be substantive (>= 10 characters)."""
    claim = hypothesis.claim.strip()
    if len(claim) < 10:
        return False, ["claim too short to be actionable"]
    return True, []


def verifier_cites_registry(registry: Iterable[str]) -> Verifier:
    """Every cited artefact must exist in the engine's registry.

    ``registry`` holds known evidence ids, finding ids and extracted file
    paths — a hypothesis citing nothing real cannot become a finding.
    """
    known = set(registry)

    def verify(hypothesis: Hypothesis) -> tuple[bool, list[str]]:
        if not hypothesis.cites:
            return False, ["hypothesis cites no evidence"]
        missing = [cite for cite in hypothesis.cites if cite not in known]
        if missing:
            return False, [f"unknown evidence: {', '.join(missing)}"]
        return True, []

    return verify


def verifier_no_placeholder(hypothesis: Hypothesis) -> tuple[bool, list[str]]:
    """Reject canned model filler that carries no analysis."""
    lowered = hypothesis.claim.lower()
    for marker in ("as an ai", "i cannot", "language model", "lorem ipsum"):
        if marker in lowered:
            return False, [f"placeholder claim ({marker!r})"]
    return True, []


DEFAULT_VERIFIERS: tuple[Verifier, ...] = (
    verifier_nonempty_claim,
    verifier_no_placeholder,
)


def verify_all(
    hypotheses: Iterable[Hypothesis],
    verifiers: Iterable[Verifier] = DEFAULT_VERIFIERS,
) -> VerificationReport:
    """Run every verifier over every hypothesis; collect all verdicts."""
    checks = list(verifiers)
    report = VerificationReport()
    for hypothesis in hypotheses:
        report.hypotheses[hypothesis.id] = hypothesis
        reasons: list[str] = []
        for check in checks:
            ok, why = check(hypothesis)
            if not ok:
                reasons.extend(why)
        report.outcomes.append(
            VerifyOutcome(
                hypothesis_id=hypothesis.id,
                valid=not reasons,
                reasons=reasons,
            )
        )
    return report


def to_findings(report: VerificationReport, *, module: str = "aial") -> list[FindingDraft]:
    """Convert ONLY validated hypotheses into finding drafts."""
    drafts: list[FindingDraft] = []
    for hypothesis in report.valid_hypotheses:
        drafts.append(
            FindingDraft(
                title=hypothesis.claim.strip()[:120],
                kind="ai_hypothesis",
                severity="medium",
                module=module,
                description=hypothesis.claim,
                details={
                    "hypothesis_id": hypothesis.id,
                    "cites": list(hypothesis.cites),
                    "source": hypothesis.source,
                    "verified": True,
                },
            )
        )
    return drafts


def run_verification_loop(
    hypotheses: Iterable[Hypothesis],
    *,
    registry: Iterable[str] | None = None,
    extra_verifiers: Iterable[Verifier] = (),
    module: str = "aial",
) -> tuple[VerificationReport, list[FindingDraft]]:
    """Full loop: verify → only valid hypotheses become findings."""
    verifiers: list[Verifier] = list(DEFAULT_VERIFIERS) + list(extra_verifiers)
    if registry is not None:
        verifiers.append(verifier_cites_registry(registry))
    report = verify_all(hypotheses, verifiers)
    return report, to_findings(report, module=module)
