"""Pipeline runner — correlates modules and produces the scan deliverables.

``run_scan`` executes M2 (static) → persists findings → builds the M9
reports (HTML, SARIF, STIX, ETSI matrix) → stores evidence → writes one
audit entry (signed when GPG is available; honestly noted when not).
"""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from firmstrike.core.audit import AuditLogger
from firmstrike.core.db import (
    Finding,
    Scan,
    create_default_engine,
    generate_finding_id,
    init_db,
    make_session_factory,
)
from firmstrike.core.errors import SignatureError, ToolNotFoundError
from firmstrike.core.evidence import EvidenceStore
from firmstrike.core.findings import FindingDraft
from firmstrike.core.paths import firmstrike_home
from firmstrike.core.tools import ToolsWrapper
from firmstrike.modules.m2_static.pipeline import ScanArtifacts, run_m2
from firmstrike.modules.m9_reporting import sarif, stix_export
from firmstrike.modules.m9_reporting.etsi_mapper import ComplianceMatrix, build_matrix
from firmstrike.modules.m9_reporting.html_report import ReportContext, write_report


@dataclass
class ScanOutcome:
    """Result of a full scan (CLI prints this)."""

    scan_id: str
    firmware: str
    findings: list[tuple[str, FindingDraft]] = field(default_factory=list)
    report_paths: dict[str, str] = field(default_factory=dict)
    matrix: ComplianceMatrix | None = None
    notes: list[str] = field(default_factory=list)
    artifacts: ScanArtifacts | None = None

    @property
    def finding_count(self) -> int:
        """Number of persisted findings."""
        return len(self.findings)


def _persist_findings(
    session: Session, scan_id: str, drafts: list[FindingDraft]
) -> list[tuple[str, FindingDraft]]:
    persisted: list[tuple[str, FindingDraft]] = []
    for draft in drafts:
        finding_id = generate_finding_id(session)
        session.add(
            Finding(
                id=finding_id,
                scan_id=scan_id,
                module=draft.module,
                kind=draft.kind,
                severity=draft.severity,
                title=draft.title,
                description=draft.description,
                secret_id=draft.secret_id,
                details=draft.details,
                status="open",
            )
        )
        session.flush()
        persisted.append((finding_id, draft))
    return persisted


def run_scan(
    firmware: Path,
    *,
    profile: str = "etsi-303-645",
    report_dir: Path | None = None,
    session_factory: sessionmaker[Session] | None = None,
    audit: AuditLogger | None = None,
    wrapper: ToolsWrapper | None = None,
    scope_note: str = "local static analysis (no network actions)",
) -> ScanOutcome:
    """Execute the complete offline scan pipeline for ``firmware``."""
    firmware = Path(firmware)
    if not firmware.is_file():
        raise FileNotFoundError(firmware)

    if session_factory is None:
        engine = create_default_engine()
        init_db(engine)
        session_factory = make_session_factory(engine)

    scan_id = str(uuid.uuid4())
    home = firmstrike_home()
    work_dir = home / "scans" / scan_id
    work_dir.mkdir(parents=True, exist_ok=True)

    with session_factory() as session:
        session.add(
            Scan(
                id=scan_id,
                firmware_path=str(firmware),
                profile=profile,
                status="running",
                options={"scope_note": scope_note},
            )
        )
        session.commit()

    outcome = ScanOutcome(scan_id=scan_id, firmware=str(firmware))

    # 1. M2 static pipeline
    artifacts = run_m2(firmware, work_dir, wrapper=wrapper)
    outcome.artifacts = artifacts
    outcome.notes.extend(artifacts.extraction.warnings)
    outcome.notes.extend(artifacts.notes)

    # 2. Persist findings
    with session_factory() as session:
        outcome.findings = _persist_findings(session, scan_id, artifacts.findings)
        session.commit()

    # 3. Compliance matrix + reports
    drafts = [draft for _, draft in outcome.findings]
    outcome.matrix = build_matrix(drafts, profile=profile)
    reports = Path(report_dir) if report_dir else home / "scans" / scan_id / "reports"
    reports.mkdir(parents=True, exist_ok=True)

    sarif_payload = sarif.build_sarif(drafts, firmware=str(firmware))
    sarif_path = reports / "report.sarif"
    sarif_path.write_text(__import__("json").dumps(sarif_payload, indent=2), encoding="utf-8")
    outcome.report_paths["sarif"] = str(sarif_path)

    stix_path = reports / "report.stix.json"
    stix_path.write_text(
        __import__("json").dumps(stix_export.build_bundle(drafts, scan_id=scan_id), indent=2),
        encoding="utf-8",
    )
    outcome.report_paths["stix"] = str(stix_path)

    # Stable-key findings.json — the regression baseline format (M13)
    from firmstrike.modules.m13_release import findings_from_scan, save_baseline

    baseline_path = reports / "findings.json"
    save_baseline(findings_from_scan(outcome.findings), baseline_path, firmware=str(firmware))
    outcome.report_paths["findings"] = str(baseline_path)

    triage = artifacts.triage
    context = ReportContext(
        firmware=str(firmware),
        scan_id=scan_id,
        generated_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        profile=profile,
        findings=drafts,
        matrix=outcome.matrix,
        methodology=[
            f"triage: {', '.join(triage.methods)}",
            f"extraction: {artifacts.extraction.method} ({len(artifacts.extraction.files)} files)",
            f"secrets: {len(artifacts.secret_hits)} hit(s) (patterns + optional tools)",
            f"checksec: {len(artifacts.protections)} binary/binaries assessed",
            f"components: {len(artifacts.components.components)} ({artifacts.components.status})",
            "licence rule: GPL/AGPL/LGPL tools invoked via subprocess only",
        ],
        scope_note=scope_note,
        triage_summary={
            "sha256": triage.sha256,
            "size": triage.size,
            "kind": triage.kind,
            "entropy": triage.entropy,
        },
    )
    html_path = write_report(context, reports)
    outcome.report_paths["html"] = str(html_path)

    # 4. Evidence: firmware + generated reports
    try:
        store = EvidenceStore(session_factory=session_factory)
        for item in (firmware, html_path, sarif_path):
            evidence_id = store.store(item, scan_id=scan_id)
            outcome.notes.append(f"evidence {evidence_id}: {item.name}")
    except Exception as exc:  # evidence must not lose the scan result
        outcome.notes.append(f"evidence store skipped: {exc}")

    # 5. Audit entry (signed when GPG is available — fail-soft for local scans)
    try:
        logger = audit or AuditLogger(session_factory)
        logger.log(
            "local.scan",
            str(firmware),
            "ALLOW",
            "offline static analysis",
            scan_id=scan_id,
        )
    except (ToolNotFoundError, SignatureError) as exc:
        outcome.notes.append(f"audit entry skipped (GPG unavailable): {exc}")

    # 6. Mark scan done
    with session_factory() as session:
        row = session.get(Scan, scan_id)
        if row is not None:
            row.status = "completed"
        session.commit()

    return outcome
