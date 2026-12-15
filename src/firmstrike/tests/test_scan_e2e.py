"""End-to-end scan acceptance test (Phase 2).

Builds the fixture firmware locally, runs the full pipeline (M2 + M9 +
persistence + evidence) and asserts the Phase 2 acceptance criteria:
at least 3 findings, HTML + SARIF reports, ETSI matrix failures, DB rows.
"""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import func, select

from firmstrike.core.db import (
    Evidence,
    Finding,
    Scan,
    create_default_engine,
    make_session_factory,
)
from firmstrike.core.orchestrator import run_scan
from firmstrike.modules.m9_reporting import sarif
from firmstrike.tests.helpers import make_firmware_cpio


def test_full_scan_pipeline_acceptance(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    firmware = make_firmware_cpio(tmp_path)
    reports = tmp_path / "reports"

    outcome = run_scan(firmware, profile="etsi-303-645", report_dir=reports)

    # --- acceptance: >= 3 findings -------------------------------------
    assert outcome.finding_count >= 3, [d.title for _, d in outcome.findings]
    kinds = {draft.kind for _, draft in outcome.findings}
    assert "secret" in kinds
    assert kinds & {"weak_config", "exposed_service"}

    # --- acceptance: report.html + report.sarif ------------------------
    html_path = Path(outcome.report_paths["html"])
    sarif_path = Path(outcome.report_paths["sarif"])
    assert html_path.is_file() and html_path.stat().st_size > 500
    assert sarif_path.is_file()
    document = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif.validate_sarif(document) == []
    html_text = html_path.read_text(encoding="utf-8")
    assert "FIRMSTRIKE" in html_text
    assert "supersecret" not in html_text  # raw secrets never reach the report

    # --- ETSI matrix fails on the planted findings ----------------------
    assert outcome.matrix is not None
    failed = {row.provision for row in outcome.matrix.results if row.status == "fail"}
    assert failed & {"5.1", "5.6"}, failed

    # --- persistence: scan row, findings, evidence ----------------------
    engine = create_default_engine()
    session_factory = make_session_factory(engine)
    with session_factory() as session:
        scan_row = session.get(Scan, outcome.scan_id)
        assert scan_row is not None and scan_row.status == "completed"
        finding_count = session.scalar(
            select(func.count()).select_from(Finding).where(Finding.scan_id == outcome.scan_id)
        )
        assert finding_count and finding_count >= 3
        evidence_count = session.scalar(select(func.count()).select_from(Evidence))
        assert evidence_count and evidence_count >= 3
        # finding rows carry redacted details only
        for row in session.scalars(select(Finding).where(Finding.scan_id == outcome.scan_id)):
            assert "supersecret" not in (json.dumps(row.details, default=str) or "")


def test_scan_is_idempotent_per_invocation(tmp_path: Path, monkeypatch) -> None:
    """Two scans of the same firmware get distinct ids and both complete."""
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path / "home"))
    firmware = make_firmware_cpio(tmp_path)
    first = run_scan(firmware, report_dir=tmp_path / "r1")
    second = run_scan(firmware, report_dir=tmp_path / "r2")
    assert first.scan_id != second.scan_id
    assert first.finding_count >= 1 and second.finding_count >= 1
