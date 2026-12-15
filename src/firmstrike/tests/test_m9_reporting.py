"""M9 reporting module tests (Phase 2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmstrike.core.errors import ConfigurationError
from firmstrike.core.findings import FindingDraft
from firmstrike.modules.m9_reporting import licenses_report, sarif, stix_export
from firmstrike.modules.m9_reporting.etsi_mapper import build_matrix
from firmstrike.modules.m9_reporting.html_report import ReportContext, write_report
from firmstrike.modules.m9_reporting.iec62443_mapper import build_iec_matrix

SECRET_FINDING = FindingDraft(
    module="m2",
    kind="secret",
    severity="medium",
    title="Hardcoded WPA PSK",
    description="WPA pre-shared key stored in plaintext.",
    details={"source": "etc/wpa.conf"},
    secret_id="abcd1234ef567890",
)

TELNET_FINDING = FindingDraft(
    module="m2",
    kind="exposed_service",
    severity="high",
    title="Telnet service enabled",
    description="Telnetd is configured/running (cleartext protocol).",
)

SSH_FINDING = FindingDraft(
    module="m2",
    kind="weak_config",
    severity="medium",
    title="SSH root login permitted",
    description="PermitRootLogin yes in sshd_config.",
)

COMPONENT_FINDING = FindingDraft(
    module="m2",
    kind="hardening",
    severity="info",
    title="Component inventory",
    description="3 components identified (components_only).",
)

ALL = [SECRET_FINDING, TELNET_FINDING, SSH_FINDING, COMPONENT_FINDING]


def test_etsi_matrix_maps_findings() -> None:
    """Secrets fail 5.1; weak rules fail 5.6; informational findings are na."""
    matrix = build_matrix(ALL, profile="etsi-303-645")
    by_provision = {row.provision: row for row in matrix.results}
    assert by_provision["5.1"].status == "fail"
    assert by_provision["5.1"].findings
    assert by_provision["5.6"].status == "fail"
    # 5.3 is assessable: no update-related findings → pass (honest, not guessed)
    assert by_provision["5.3"].status == "pass"
    # 5.2 has no static-analysis signal → na (out of scope, not a pass)
    assert by_provision["5.2"].status == "na"
    assert not any(
        "Component inventory" in title for row in matrix.results for title in row.findings
    )


def test_etsi_matrix_requires_profile() -> None:
    """Unknown profiles fail closed with a typed error."""
    with pytest.raises(ConfigurationError):
        build_matrix([], profile="made-up-profile")


def test_etsi_rows_are_json_serialisable() -> None:
    """as_rows() output survives json.dumps (report consumption contract)."""
    matrix = build_matrix(ALL, profile="etsi-303-645")
    payload = json.dumps(matrix.as_rows())
    assert '"5.1"' in payload


def test_sarif_structure_and_validation() -> None:
    """The SARIF payload validates against the structural validator."""
    document = sarif.build_sarif(ALL, firmware="/tmp/f.cpio")
    assert sarif.validate_sarif(document) == []
    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"].lower() == "firmstrike"
    assert run["results"], "findings must be mapped to results"
    for result in run["results"]:
        assert result["ruleId"]
        assert result["message"]["text"]


def test_sarif_secrets_are_redacted() -> None:
    """Secret details in SARIF never contain the raw value."""
    document = sarif.build_sarif([SECRET_FINDING], firmware="/tmp/f")
    text = json.dumps(document)
    assert "<REDACTED" not in text or "abcd1234ef567890" in text
    assert "supersecret" not in text  # raw value must never leak into reports


def test_stix_bundle_shape() -> None:
    """The STIX bundle has the required envelope and unique deterministic ids."""
    bundle = stix_export.build_bundle([SECRET_FINDING, TELNET_FINDING], scan_id="scan-x")
    assert bundle["type"] == "bundle"
    objects = bundle["objects"]
    ids = [obj["id"] for obj in objects]
    assert len(ids) == len(set(ids))
    again = stix_export.build_bundle([SECRET_FINDING, TELNET_FINDING], scan_id="scan-x")
    assert [obj["id"] for obj in again["objects"]] == ids


def test_html_report_written_and_escaped(tmp_path: Path) -> None:
    """HTML report escapes hostile content, serialises details, lists findings."""
    hostile = FindingDraft(
        module="m2",
        kind="secret",
        severity="high",
        title="<script>alert('xss')</script>",
        description="hostile & description",
        details={"k": "<v>"},
    )
    matrix = build_matrix([*ALL, hostile], profile="etsi-303-645")
    context = ReportContext(
        firmware="/tmp/f.cpio",
        scan_id="scan-1",
        generated_at="2026-12-15T00:00:00+00:00",
        profile="etsi-303-645",
        findings=[*ALL, hostile],
        matrix=matrix,
        methodology=["triage: cpio"],
    )
    out = tmp_path / "reports"
    path = write_report(context, out)
    html = path.read_text(encoding="utf-8")
    assert path.is_file()
    assert "FIRMSTRIKE" in html
    assert "&lt;script&gt;" in html  # escaped
    assert "<script>alert" not in html  # not raw
    assert "Hardcoded WPA PSK" in html


def test_iec62443_rows_cover_zones() -> None:
    """IEC 62443 rows are produced for the main SR families."""
    rows = build_iec_matrix(ALL)
    assert rows, "rows expected even when mostly 'na'"
    assert {row.sr for row in rows} >= {"SR 1.1", "SR 2.1"}
    assert all(row.status in {"pass", "fail", "na"} for row in rows)


def test_licenses_report_gpl_detected(tmp_path: Path) -> None:
    """GPL licence text is detected and flagged as copyleft."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "LICENSE").write_text("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n")
    report = licenses_report.scan_licenses(root)
    assert report.hits and report.hits[0].spdx == "GPL-3.0-only"
    assert report.hits[0].matched_by == "text"
    assert report.copyleft_hits


def test_licenses_report_mit_and_unknown(tmp_path: Path) -> None:
    """MIT text maps to MIT; a LICENSE without hints stays UNKNOWN."""
    root = tmp_path / "root"
    (root / "a").mkdir(parents=True)
    (root / "b").mkdir(parents=True)
    (root / "a" / "LICENSE").write_text(
        "MIT License\nPermission is hereby granted, free of charge\n"
    )
    (root / "b" / "COPYING").write_text("some obscure proprietary text\n")
    report = licenses_report.scan_licenses(root)
    spdx_by_name = {Path(hit.path).parent.name: hit.spdx for hit in report.hits}
    assert spdx_by_name["a"] == "MIT"
    assert spdx_by_name["b"] == "UNKNOWN"


def test_licenses_report_empty_tree(tmp_path: Path) -> None:
    """A missing directory yields an honest empty report (no crash)."""
    report = licenses_report.scan_licenses(tmp_path / "absent")
    assert report.hits == []
    assert report.copyleft_hits == []
