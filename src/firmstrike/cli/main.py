"""FIRMSTRIKE command-line interface.

Every subcommand exposed by the master plan is registered here with its
final interface from day one; implementations land in the phase that owns
them and until then they exit honestly with code 1 (never fake success).
"""

import sys
from pathlib import Path
from typing import Annotated

import typer

from firmstrike import __version__
from firmstrike.core.errors import FirmstrikeError

app = typer.Typer(
    name="firmstrike",
    help=(
        "FIRMSTRIKE — offensive analysis, exploit validation and automated "
        "remediation for firmware and embedded systems (white-hat only)."
    ),
    add_completion=False,
)

crypto_app = typer.Typer(
    help="Cryptographic analysis and key recovery (M6).",
    no_args_is_help=True,
    add_completion=False,
)
aial_app = typer.Typer(
    help="AI layer: providers, tests and budget (AIAL, local-first).",
    no_args_is_help=True,
    add_completion=False,
)
providers_app = typer.Typer(help="List and test AI providers.", no_args_is_help=True)
budget_app = typer.Typer(help="AI budget status.", no_args_is_help=True)
audit_app = typer.Typer(
    help="Tamper-evident audit log (hash chain + GPG signatures).",
    no_args_is_help=True,
    add_completion=False,
)
db_app = typer.Typer(
    help="Database initialisation and migrations.",
    no_args_is_help=True,
    add_completion=False,
)


def _pending(feature: str, phase: str) -> None:
    """Report a not-yet-implemented command honestly and exit non-zero."""
    typer.echo(f"firmstrike: '{feature}' is not implemented yet — planned for {phase}.")
    raise typer.Exit(code=1)


@app.callback(invoke_without_command=True)
def _root(
    ctx: typer.Context,
    version: Annotated[bool, typer.Option("--version", help="Show the version and exit.")] = False,
) -> None:
    """FIRMSTRIKE — white-hat firmware offensive analysis & remediation."""
    if version:
        typer.echo(f"firmstrike {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        # Bare `firmstrike` prints the full help and exits 0.
        typer.echo(ctx.get_help())
        raise typer.Exit()


@app.command()
def scan(
    firmware: Annotated[Path, typer.Option("--firmware", "-f", help="Firmware image to analyze.")],
    profile: Annotated[str, typer.Option("--profile", help="Compliance profile.")] = "etsi-303-645",
    report: Annotated[Path, typer.Option("--report", help="Report output directory.")] = Path(
        "out"
    ),
    ai: Annotated[
        str,
        typer.Option("--ai", help="AI provider/model (e.g. ollama/qwen2.5-coder:32b) or 'off'."),
    ] = "off",
) -> None:
    """Run the static analysis pipeline (M2) and generate reports (M9)."""
    from firmstrike.core.orchestrator import run_scan

    if ai != "off":
        typer.echo("firmstrike scan: --ai arrives with Phase 4 (AIAL) — running with AI off.")
    try:
        outcome = run_scan(firmware, profile=profile, report_dir=report)
    except FirmstrikeError as exc:
        typer.echo(f"firmstrike scan: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except FileNotFoundError as exc:
        typer.echo(f"firmstrike scan: firmware not found: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"scan {outcome.scan_id}: {outcome.finding_count} finding(s)")
    from firmstrike.core import lifecycle as lifecycle_mod

    for finding_id, draft in outcome.findings:
        typer.echo(f"  [{draft.severity:>8}] {finding_id}  {draft.title}")
        lifecycle_mod.record(finding_id, "detected", detail=draft.title)
    if outcome.matrix is not None:
        failed = outcome.matrix.failed
        typer.echo(
            f"ETSI EN 303 645: {len(failed)} provision(s) failing"
            + (f" ({', '.join(r.provision for r in failed)})" if failed else "")
        )
    for name, path in sorted(outcome.report_paths.items()):
        typer.echo(f"  report[{name}]: {path}")
    for note in outcome.notes:
        typer.echo(f"  note: {note}")


@app.command()
def attack(
    target: Annotated[str, typer.Option("--target", "-t", help="Target id from authorized.yaml.")],
    firmware: Annotated[
        Path, typer.Option("--firmware", "-f", help="Firmware image of the target.")
    ],
    scope: Annotated[Path, typer.Option("--scope", help="Signed scope file.")] = Path(
        "authorized.yaml"
    ),
    confirm: Annotated[
        str | None,
        typer.Option("--confirm", help="Operator confirmation token for live stages."),
    ] = None,
    windows: Annotated[
        Path | None,
        typer.Option("--windows", help="JSON test-window schedule (fail-closed)."),
    ] = None,
    out: Annotated[
        Path, typer.Option("--out", help="Output directory for the attack plan.")
    ] = Path("attack-plan"),
    threat_model_path: Annotated[
        Path | None,
        typer.Option(
            "--threat-model",
            help="STRIDE threat-model JSON (Feature 11) to embed in the plan.",
        ),
    ] = None,
) -> None:
    """Plan the offensive pipeline inside the signed scope (M12 — planning only).

    Fail-closed: an unsigned/expired scope (or missing GPG) aborts before
    anything else; exploitation stages additionally require the operator
    token. No attack step is executed by this command — it produces the
    scope-gated plan + chain the operator then executes deliberately.
    """
    import os

    from firmstrike.core.policy import Decision, PolicyEngine
    from firmstrike.core.signing import GpgSignatureProvider
    from firmstrike.modules.m12_attack_planning import chain as chain_mod
    from firmstrike.modules.m12_attack_planning import planner
    from firmstrike.modules.m12_attack_planning import timing as timing_mod

    # 1. signed scope first — fail-closed, before any planning output
    policy_path = Path(os.environ.get("FIRMSTRIKE_POLICY", "firmstrike.policy.yaml"))
    engine = PolicyEngine.load(policy_path, scope, verifier=GpgSignatureProvider())
    scope_ok, scope_reason = engine.scope_status()
    if not scope_ok:
        typer.echo(f"firmstrike attack: scope rejected — {scope_reason}", err=True)
        raise typer.Exit(code=1)

    # 2. exploitation family gate (+ operator token for REQUIRE_CONFIRMATION)
    gate = engine.check("exploitation.plan_attack", target)
    if gate.decision is Decision.REQUIRE_CONFIRMATION:
        from firmstrike.core.tokens import check_confirmation

        token = confirm or os.environ.get("FIRMSTRIKE_CONFIRM_TOKEN")
        refusal = check_confirmation(token, "attack.plan")
        if refusal:
            typer.echo(f"firmstrike attack: {refusal}", err=True)
            raise typer.Exit(code=1)
    elif gate.decision is not Decision.ALLOW:
        typer.echo(
            f"firmstrike attack: policy denied exploitation.plan_attack "
            f"on {target!r}: {gate.decision.value}: {gate.reason}",
            err=True,
        )
        raise typer.Exit(code=1)

    # 3. offline pipeline: real static scan of the firmware (when present)
    warnings: list[str] = []
    finding_pairs: list[tuple[str, str]] = []
    if firmware.is_file():
        from firmstrike.core.orchestrator import run_scan

        outcome = run_scan(firmware, report_dir=out / "scan")
        for finding_id, draft in outcome.findings:
            finding_pairs.append((finding_id, draft.kind))
    else:
        warnings.append(f"firmware not found: {firmware} — static stages skipped")

    # 4. plan + chain + timing
    threat_model_dict: dict[str, object] | None = None
    if threat_model_path is not None:
        from firmstrike.modules.m12_attack_planning.threat_model import (
            ThreatModel as _ThreatModel,
        )

        try:
            threat_model_dict = _ThreatModel.load(threat_model_path).as_dict()
        except Exception as exc:
            typer.echo(f"firmstrike attack: threat model rejected — {exc}", err=True)
            raise typer.Exit(code=1) from exc
    plan = planner.plan_attack(
        target,
        str(firmware),
        findings=[fid for fid, _ in finding_pairs],
        kinds=[kind for _, kind in finding_pairs],
        threat_model=threat_model_dict,
    )
    plan.warnings.extend(warnings)
    exploit_chain = chain_mod.build_chain(finding_pairs)

    window_note = "no window schedule supplied"
    if windows is not None:
        if windows.is_file():
            parsed = timing_mod.parse_windows(windows.read_text(encoding="utf-8"))
            upcoming = timing_mod.next_window(parsed)
            window_note = (
                f"next allowed window: {upcoming.start.isoformat()} "
                f"({upcoming.label or 'unlabelled'})"
                if upcoming
                else "no allowed window upcoming — schedule more testing time"
            )
        else:
            window_note = f"window schedule not found: {windows}"

    out.mkdir(parents=True, exist_ok=True)
    plan_path = plan.save(out / "attack-plan.json")
    chain_path = exploit_chain.save(out / "exploit-chain.json")

    # 5. honest output — planning only
    typer.echo(f"attack plan for {target} (scope: {scope})")
    typer.echo(
        f"  stages: {len(plan.stages)} ({len(plan.offline_stages)} offline-capable), "
        f"estimate {plan.estimated_minutes} min"
    )
    for stage in plan.stages:
        marker = "offline" if stage.offline_capable else "live   "
        typer.echo(f"    [{marker}] {stage.id}: {stage.title}")
    typer.echo(
        f"  chain: {len(exploit_chain.steps)} step(s), "
        + (
            "complete"
            if exploit_chain.complete
            else f"incomplete — blockers: {', '.join(exploit_chain.blockers) or 'none'}"
        )
    )
    typer.echo(f"  timing: {window_note}")
    for warning in plan.warnings:
        typer.echo(f"  warning: {warning}")
    typer.echo(f"  plan: {plan_path}")
    typer.echo(f"  chain: {chain_path}")
    typer.echo("  note: planning only — no attack step executed (white-hat: deliberate execution)")


@app.command()
def diff(
    old: Annotated[Path, typer.Option("--old", help="Older firmware image.")],
    new: Annotated[Path, typer.Option("--new", help="Newer firmware image.")],
    profile: Annotated[str, typer.Option("--profile", help="Compliance profile.")] = "etsi-303-645",
) -> None:
    """Compare two firmware versions and report security-relevant changes."""
    from firmstrike.modules.m6_crypto.flash_diff import diff_dumps

    try:
        report = diff_dumps([old, new])
    except FileNotFoundError as exc:
        typer.echo(f"firmstrike diff: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except ValueError as exc:
        typer.echo(f"firmstrike diff: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    if report.identical:
        typer.echo("diff: dumps are byte-identical")
        return
    typer.echo(f"diff: {len(report.regions)} region(s) differ")
    for region in report.regions[:50]:
        stability = "stable" if region.stable else "UNSTABLE-READ"
        typer.echo(
            f"  0x{region.offset:x} len={region.length} "
            f"values=[{', '.join(region.values)}] ({stability})"
        )
    if len(report.regions) > 50:
        typer.echo(f"  … {len(report.regions) - 50} more region(s)")
    for note in report.notes:
        typer.echo(f"  note: {note}")


@app.command()
def reverse(
    firmware: Annotated[
        Path, typer.Option("--firmware", "-f", help="Firmware image or binary to analyse.")
    ],
    ghidra: Annotated[
        bool, typer.Option("--ghidra", help="Attempt Ghidra headless analysis.")
    ] = False,
) -> None:
    """Reverse-engineering view: architecture, endpoints, flow (M3)."""
    from firmstrike.modules.m3_reverse import (
        arch_detect,
        endpoint_extract,
        flow_trace,
        ghidra_headless,
    )

    if not firmware.is_file():
        typer.echo(f"firmstrike reverse: not found: {firmware}", err=True)
        raise typer.Exit(code=1)

    arch = arch_detect.detect_arch(firmware)
    typer.echo(f"arch: {arch.arch} ({arch.bits}-bit, {arch.endianness}) via {arch.method}")
    for note in arch.notes:
        typer.echo(f"  note: {note}")

    endpoints = endpoint_extract.scan_bytes(firmware.read_bytes(), str(firmware))
    typer.echo(f"endpoints: {len(endpoints.endpoints)}")
    for endpoint in endpoints.endpoints[:20]:
        port = f":{endpoint.port}" if endpoint.port else ""
        typer.echo(f"  [{endpoint.kind}] {endpoint.value}{port}")

    ghidra_result = None
    if ghidra:
        ghidra_result = ghidra_headless.run_headless(
            firmware, firmware.parent / ".firmstrike-ghidra"
        )
        for note in ghidra_result.notes:
            typer.echo(f"  ghidra: {note}")

    flow = flow_trace.trace(firmware, ghidra=ghidra_result)
    typer.echo(f"flow: method={flow.method}, {len(flow.nodes)} node(s), {len(flow.edges)} edge(s)")
    for note in flow.notes:
        typer.echo(f"  note: {note}")


app.add_typer(crypto_app, name="crypto")


@crypto_app.command("recover")
def crypto_recover(
    firmware: Annotated[Path, typer.Option("--firmware", "-f", help="Firmware image to analyze.")],
    out: Annotated[Path, typer.Option("--out", "-o", help="Findings output directory.")] = Path(
        "findings"
    ),
) -> None:
    """Recover keys/IVs (XOR padding, KPA, KMS extraction - M6)."""
    import json as _json

    from firmstrike.modules.m3_reverse import crypto_patterns
    from firmstrike.modules.m6_crypto import container_classify, kms_extract, xor_recover

    if not firmware.exists():
        typer.echo(f"firmstrike crypto recover: not found: {firmware}", err=True)
        raise typer.Exit(code=1)

    results: dict[str, object] = {"firmware": str(firmware)}

    if firmware.is_dir():
        kms = kms_extract.scan_tree(firmware)
        results["kms"] = [key.as_dict() for key in kms.keys]
        results["patterns"] = [
            hit.as_dict() for report in crypto_patterns.scan_tree(firmware) for hit in report.hits
        ]
        typer.echo(f"kms: {kms.count} key-material hit(s)")
    else:
        classification = container_classify.classify_file(firmware)
        results["container"] = classification.as_dict()
        typer.echo(f"container: {classification.primary} (entropy {classification.entropy} b/byte)")
        pattern_report = crypto_patterns.scan_file(firmware)
        results["patterns"] = [hit.as_dict() for hit in pattern_report.hits]
        for hit in pattern_report.hits:
            typer.echo(f"  pattern {hit.pattern} @0x{hit.offset:x}: {hit.description}")
        kms = kms_extract.KmsReport(source=str(firmware))
        for material in kms_extract.scan_file(firmware):
            kms.keys.append(material)
        results["kms"] = [key.as_dict() for key in kms.keys]
        typer.echo(f"kms: {kms.count} key-material hit(s)")

    xor_blob = firmware if firmware.is_file() else None
    if xor_blob is not None:
        try:
            recovery = xor_recover.recover_file(xor_blob)
        except (xor_recover.XorRecoveryError, OSError) as exc:
            results["xor_recover"] = {"status": "not-dvar", "detail": str(exc)}
            typer.echo(f"xor_recover: not a DVAR blob ({exc})")
        else:
            results["xor_recover"] = {"status": "recovered", **recovery.as_dict()}
            password_text = recovery.password.decode("ascii", errors="replace")
            typer.echo(
                f"xor_recover: key={recovery.key.hex()} "
                f"password={password_text!r} (L={recovery.password_length})"
            )

    out.mkdir(parents=True, exist_ok=True)
    findings_path = out / "crypto-findings.json"
    findings_path.write_text(_json.dumps(results, indent=2), encoding="utf-8")
    typer.echo(f"findings: {findings_path}")


def _first_evidence_file(details: dict[str, object] | None) -> Path | None:
    """Best-effort file path from a finding's JSON details (honest None)."""
    if not details:
        return None
    for key in ("path", "file", "evidence_path", "target_path"):
        value = details.get(key)
        if isinstance(value, str) and value:
            candidate = Path(value)
            if candidate.is_file():
                return candidate
    return None


@app.command()
def remediate(
    finding: Annotated[str, typer.Option("--finding", help="Finding id, e.g. FS-2026-0001.")],
    auto: Annotated[
        bool, typer.Option("--auto", help="Generate the candidate patch automatically.")
    ] = False,
    verify: Annotated[
        bool, typer.Option("--verify", help="Replay the PoC against the patched build.")
    ] = False,
    out: Annotated[Path, typer.Option("--out", help="Output directory for patches/plans.")] = Path(
        "remediation"
    ),
) -> None:
    """Generate and verify a remediation for a finding (M11)."""
    from firmstrike.core.db import (
        Finding,
        Remediation,
        create_default_engine,
        init_db,
        make_session_factory,
    )
    from firmstrike.core.errors import PolicyDeniedError as _PDE
    from firmstrike.core.policy import Decision, PolicyEngine
    from firmstrike.modules.m11_remediation import (
        binary_patch,
        config_fix,
        crypto_migration,
        ota_checklist,
        regression_runner,
        rollback_plan,
        sandbox_build,
        strategy_selector,
    )

    # 1. policy gate — local.remediate must ALLOW (fail-closed)
    policy = PolicyEngine.default()
    gate = policy.check("local.remediate", finding)
    if gate.decision is not Decision.ALLOW:
        denied = _PDE("local.remediate", finding, f"{gate.decision.value}: {gate.reason}")
        typer.echo(f"firmstrike remediate: {denied}", err=True)
        raise typer.Exit(code=1)

    # 2. finding must exist
    engine = create_default_engine()
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        row = session.get(Finding, finding)
        if row is None:
            typer.echo(f"firmstrike remediate: finding {finding} not found", err=True)
            raise typer.Exit(code=1)
        strategy = strategy_selector.select_strategy(
            kind=row.kind,
            title=row.title,
            severity=row.severity,
            description=row.description,
        )
        notes: list[str] = []
        evidence_text = row.description or ""
        if row.details:
            evidence_text += "\n" + "\n".join(str(value) for value in row.details.values())
        evidence_file = _first_evidence_file(row.details)
        file_text = ""
        if evidence_file is not None:
            try:
                file_text = evidence_file.read_text(encoding="utf-8", errors="replace")[:65536]
                evidence_text += "\n" + file_text
            except OSError as exc:
                notes.append(f"evidence read failed: {exc}")
        # file-level generators rewrite ONLY the file's own content
        fix_text = file_text or evidence_text

        out_dir = out / finding
        out_dir.mkdir(parents=True, exist_ok=True)
        patch_path: str | None = None
        build_verified = False
        applied_fix: config_fix.ConfigFix | None = None

        for generator in strategy.generators:
            try:
                if generator == "config_fix":
                    fix = config_fix.generate_config_fix(
                        fix_text,
                        target=evidence_file.name if evidence_file else "config",
                    )
                    patch_path = str(fix.write(out_dir))
                    applied_fix = fix
                    typer.echo(
                        f"  patch: {patch_path} ({fix.changed_lines} line(s), {fix.rationale})"
                    )
                elif generator == "kms_fix":
                    rotation = config_fix.generate_key_rotation(fix_text, finding_id=finding)
                    patch_path = str(rotation.write(out_dir))
                    applied_fix = rotation
                    typer.echo(
                        f"  patch: {patch_path} ({rotation.changed_lines} secret(s) redacted)"
                    )
                elif generator == "crypto_migration":
                    plan = crypto_migration.build_migration_plan(finding, evidence_text)
                    plan_path = plan.write(out_dir)
                    typer.echo(f"  plan: {plan_path} ({', '.join(sorted(plan.primitives))})")
                elif generator == "ota_checklist":
                    checklist = ota_checklist.build_checklist(finding, components=[row.title])
                    typer.echo(f"  checklist: {checklist.write(out_dir)}")
                elif generator == "binary_patch":
                    evidence_file = _first_evidence_file(row.details)
                    if evidence_file is None:
                        notes.append("binary patch skipped: no ELF evidence path")
                    else:
                        result = binary_patch.patch_nx(evidence_file, out_dir / evidence_file.name)
                        notes.extend(result.notes)
                        if result.changed:
                            patch_path = str(out_dir / evidence_file.name)
                            typer.echo(f"  binary patch: {patch_path}")
                elif generator == "sandbox_build":
                    candidate = out_dir / "candidate.c"
                    if not candidate.is_file():
                        notes.append(
                            "sandbox build skipped: no candidate source yet (write candidate.c)"
                        )
                    else:
                        build = sandbox_build.build_source(candidate)
                        notes.append(build.note)
                        build_verified = build.verified
            except Exception as exc:  # generator must not abort the whole run
                notes.append(f"{generator}: skipped ({exc})")

        # 3. --auto: apply the first applicable file fix in place (with backup)
        rollback_path: str | None = None
        target_file = _first_evidence_file(row.details)
        if auto and applied_fix is not None and target_file is not None:
            backup = rollback_plan.backup_file(target_file, out_dir / "backup")
            target_file.write_text(applied_fix.after, encoding="utf-8")
            rb_plan = rollback_plan.RollbackPlan(
                finding_id=finding,
                steps=[
                    f"backup {target_file} -> {backup.backup}",
                    f"applied {applied_fix.changed_lines} hardened line(s)",
                    "verify with --verify, then re-run the scan",
                ],
                backups=[backup],
            )
            rollback_path = str(rb_plan.save(out_dir / "rollback.json"))
            typer.echo(f"  auto: applied fix to {target_file}")
            typer.echo(f"  rollback: {rollback_path}")
            from firmstrike.core import lifecycle as _lc

            _lc.record(
                finding,
                "patched",
                detail=f"{applied_fix.changed_lines} line(s) hardened",
                artifact=rollback_path,
            )
        elif auto:
            notes.append("auto: no in-place file fix applicable — nothing modified")

        # 4. --verify: sandbox build proof + fixed-content regression checks
        if verify:
            results: list[regression_runner.CheckResult] = []
            if applied_fix is not None:
                fixed_file = out_dir / f"{applied_fix.target.replace('/', '_')}.fixed"
                if fixed_file.is_file():
                    results.append(
                        regression_runner.run_check(
                            [
                                sys.executable,
                                "-c",
                                "import pathlib,sys;"
                                "t=pathlib.Path(sys.argv[1]).read_text();"
                                "bad=['PermitRootLogin yes','PasswordAuthentication yes'];"
                                "sys.exit(0 if not any(b in t for b in bad) else 1)",
                                str(fixed_file),
                            ],
                            name="hardened-config-check",
                        )
                    )
            candidate = out_dir / "candidate.c"
            if candidate.is_file():
                build = sandbox_build.build_source(candidate)
                notes.append(build.note)
                build_verified = build.verified
            if results:
                ok = regression_runner.all_passed(results)
                typer.echo(
                    "  verify: "
                    + ", ".join(f"{r.name}={'PASS' if r.passed else 'FAIL'}" for r in results)
                )
                if not ok:
                    typer.echo("  verify: regression FAILED", err=True)
                    raise typer.Exit(code=1)

        # 5. record the remediation (honest flags)
        session.add(
            Remediation(
                finding_id=finding,
                strategy=strategy.strategy,
                patch_path=patch_path,
                build_verified=build_verified,
                regression_verified=False,
                rollback_plan=rollback_path,
            )
        )
        session.commit()

    typer.echo(
        f"remediate {finding}: strategy={strategy.strategy} "
        f"(risk={strategy.risk}) — {strategy.rationale}"
    )
    for note in notes:
        typer.echo(f"  note: {note}")
    if not strategy.generators:
        typer.echo("  note: no automatic generator applies — manual review required")


@app.command()
def validate(
    finding: Annotated[str, typer.Option("--finding", help="Finding id, e.g. FS-2026-0001.")],
    method: Annotated[str, typer.Option("--method", help="static | emulation | material.")] = (
        "static"
    ),
    evidence: Annotated[
        Path | None, typer.Option("--evidence", help="Local evidence file to check.")
    ] = None,
    poc: Annotated[
        str | None,
        typer.Option("--poc", help="Also write a watermarked PoC scaffold (category)."),
    ] = None,
    out: Annotated[Path, typer.Option("--out", help="Validation output directory.")] = Path(
        "validation"
    ),
    confirm: Annotated[
        str | None,
        typer.Option("--confirm", help="Operator confirmation token (emulation/material)."),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Scope target for the policy check (device/ip/domain)."),
    ] = None,
    timeout: Annotated[float, typer.Option("--timeout", help="Kill-switch timeout (s).")] = 300.0,
) -> None:
    """Prove a finding with a reproducible PoC (M10)."""
    import json as _json

    from sqlalchemy import select

    from firmstrike.core.db import (
        Finding,
        create_default_engine,
        init_db,
        make_session_factory,
    )
    from firmstrike.core.errors import KillSwitchError, PolicyDeniedError
    from firmstrike.core.policy import PolicyEngine
    from firmstrike.modules.m10_validation import regression_check
    from firmstrike.modules.m10_validation.kill_switch import (
        KillSwitch,
        require_confirmation,
    )
    from firmstrike.modules.m10_validation.validator import (
        MODES,
        validate_finding,
        validate_with_poc,
    )

    if method not in MODES:
        typer.echo(
            f"firmstrike validate: unknown method {method!r} (known: {', '.join(MODES)})",
            err=True,
        )
        raise typer.Exit(code=1)

    # confirmation is fail-closed for the two dangerous modes
    if method in {"emulation", "material"}:
        import os

        expected = os.environ.get("FIRMSTRIKE_CONFIRM_TOKEN", "")
        try:
            require_confirmation(expected, confirm, action=f"validate/{method}")
        except KillSwitchError as exc:
            typer.echo(f"firmstrike validate: {exc}", err=True)
            raise typer.Exit(code=1) from exc

    # finding must exist in the local DB
    engine = create_default_engine()
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        row = session.scalar(select(Finding).where(Finding.id == finding))
    if row is None:
        typer.echo(f"firmstrike validate: finding {finding} not found", err=True)
        raise typer.Exit(code=1)

    switch = KillSwitch(timeout_s=timeout)
    try:
        # token was verified above for emulation/material
        token_ok = method in {"emulation", "material"}
        if poc is not None:
            report = validate_with_poc(
                finding,
                poc,
                mode=method,
                evidence=evidence,
                policy=PolicyEngine.default(),
                out_dir=out / "poc",
                switch=switch,
                target=target,
                confirmed=token_ok,
            )
        else:
            report = validate_finding(
                finding,
                mode=method,
                evidence=evidence,
                policy=PolicyEngine.default(),
                switch=switch,
                target=target,
                confirmed=token_ok,
            )
    except PolicyDeniedError as exc:
        typer.echo(f"firmstrike validate: policy DENIED — {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except KillSwitchError as exc:
        typer.echo(f"firmstrike validate: kill switch — {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except FirmstrikeError as exc:
        typer.echo(f"firmstrike validate: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except ValueError as exc:
        typer.echo(f"firmstrike validate: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"validate {finding} [{method}]: {report.verdict}")
    for reason in report.reasons:
        typer.echo(f"  reason: {reason}")
    for note in report.tool_notes:
        typer.echo(f"  note: {note}")
    if report.watermarked_poc:
        typer.echo(f"  poc: {report.watermarked_poc}")

    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "validation.json"
    report_path.write_text(_json.dumps(report.as_dict(), indent=2), encoding="utf-8")
    typer.echo(f"  report: {report_path}")

    # regression view vs previous baseline (honest on first run)
    baseline_path = out / "regression-baseline.json"
    baseline = regression_check.load_baseline(baseline_path)
    regression = regression_check.compare([report], baseline, baseline_path=str(baseline_path))
    if baseline:
        typer.echo(
            f"  regression: {len(regression.entries)} entry(ies), "
            f"{'REGRESSION' if regression.has_regression else 'no regression'}, "
            f"{regression.fixed_count} fixed"
        )
    regression.save(baseline_path)

    # lifecycle: validation outcomes become dossier events
    from firmstrike.core import lifecycle as _lc

    if report.confirmed:
        _lc.record(
            finding,
            "proven",
            detail=f"{method} validation confirmed",
            artifact=str(report_path),
            watermark=report.watermarked_poc,
        )
    elif report.verdict == "refuted":
        _lc.record(finding, "refuted", detail=f"{method} validation refuted")


app.add_typer(aial_app, name="aial")
aial_app.add_typer(providers_app, name="providers")
aial_app.add_typer(budget_app, name="budget")


@providers_app.command("list")
def aial_providers_list() -> None:
    """List configured AI providers and their status."""
    import httpx

    from firmstrike.aial.providers import default_configs

    for config in default_configs():
        if config.api_key_env:
            state = (
                "configured (API key present)"
                if config.api_key
                else f"cloud opt-in — set {config.api_key_env}"
            )
            typer.echo(f"  {config.name:12} {config.model:24} {state}")
            continue
        # local provider: probe reachability honestly (short timeout)
        reachable = False
        try:
            response = httpx.get(f"{config.base_url}/api/tags", timeout=2.0)
            reachable = response.status_code < 500
        except Exception:
            reachable = False
        state = "reachable" if reachable else "unreachable (local service down)"
        typer.echo(f"  {config.name:12} {config.model:24} {state}")


@aial_app.command("test")
def aial_test(
    provider_model: Annotated[
        str, typer.Argument(help="Provider/model, e.g. ollama/qwen2.5-coder:32b.")
    ],
) -> None:
    """Smoke-test one provider/model through the full router chain."""
    from firmstrike.aial.budget import Budget
    from firmstrike.aial.providers import ProviderConfig, build_provider
    from firmstrike.aial.router import AIRouter
    from firmstrike.core.errors import AIProviderError, BudgetExceededError

    if "/" in provider_model:
        name, model = provider_model.split("/", 1)
    else:
        name, model = "ollama", provider_model
    config = ProviderConfig(
        name=name,
        model=model,
        base_url=(
            __import__("os").environ.get("OLLAMA_HOST", "http://localhost:11434")
            if name == "ollama"
            else ""
        ),
        api_key_env={
            "openai": "OPENAI_API_KEY",
            "anthropic": "ANTHROPIC_API_KEY",
        }.get(name, ""),
    )
    try:
        provider = build_provider(config)
    except AIProviderError as exc:
        typer.echo(f"firmstrike aial test: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    router = AIRouter([provider], Budget())
    try:
        result = router.analyze("Reply with exactly the single word: ok", max_tokens=16)
    except BudgetExceededError as exc:
        typer.echo(f"firmstrike aial test: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except AIProviderError as exc:
        typer.echo(f"firmstrike aial test: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    finally:
        router.close()
    response = result.response
    preview = response.text.strip().replace("\n", " ")[:80]
    typer.echo(
        f"OK {response.provider}/{response.model} "
        f"{response.latency_ms}ms in={response.input_tokens} out={response.output_tokens}"
    )
    typer.echo(f"  response: {preview!r}")
    for attempt in result.attempts:
        if attempt.status != "ok":
            typer.echo(f"  attempt {attempt.provider}: {attempt.status} ({attempt.error})")


@budget_app.command("status")
def aial_budget_status() -> None:
    """Show AI spend against the configured budget."""
    from firmstrike.aial.budget import Budget

    cap = Budget()
    status = cap.status()
    typer.echo(
        f"budget: ${status['spent_usd']:.4f} spent of ${status['cap_usd']:.4f} "
        f"(${status['remaining_usd']:.4f} remaining, {status['calls']} call(s), "
        f"day {status['day']})"
    )


app.add_typer(audit_app, name="audit")


@app.command()
def attest(
    out: Annotated[Path | None, typer.Option("--out", help="Write attestation JSON here.")] = None,
) -> None:
    """Machine-readable honesty attestation of tool availability (M14)."""
    from firmstrike.core import attestation as attestation_mod

    attestations = attestation_mod.environment_attestation()
    report = attestation_mod.build_report(attestations, context="environment")
    typer.echo(f"attestation: verdict={report['verdict']}")
    for entry in report["attestations"]:
        marker = "ok " if entry["status"] == "ran" else "MISSING"
        typer.echo(f"  [{marker}] {entry['tool']}: {entry['reason']}")
    if report["missing"]:
        typer.echo(f"  impact: {', '.join(report['missing'])} absent — conclusions degraded")
    if out is not None:
        path = attestation_mod.save_report(report, out)
        typer.echo(f"  report: {path}")


@app.command()
def sbom(
    firmware: Annotated[Path, typer.Option("--firmware", "-f", help="Firmware image.")],
    kev: Annotated[Path | None, typer.Option("--kev", help="Local CISA KEV JSON snapshot.")] = None,
    out: Annotated[Path, typer.Option("--out", help="Output directory.")] = Path("out"),
) -> None:
    """Generate a CycloneDX SBOM (+ optional KEV enrichment) (M14)."""
    from firmstrike.core.errors import ConfigurationError
    from firmstrike.core.orchestrator import run_scan
    from firmstrike.modules.m2_static.sbom import build_sbom, load_kev, save_sbom

    kev_catalog = None
    if kev is not None:
        try:
            kev_catalog = load_kev(kev)
        except ConfigurationError as exc:
            typer.echo(f"firmstrike sbom: {exc}", err=True)
            raise typer.Exit(code=1) from exc
    try:
        outcome = run_scan(firmware, report_dir=out / "scan")
    except (FirmstrikeError, FileNotFoundError) as exc:
        typer.echo(f"firmstrike sbom: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    artifacts = outcome.artifacts
    if artifacts is None:
        typer.echo("firmstrike sbom: no scan artifacts — cannot build inventory", err=True)
        raise typer.Exit(code=1)
    sbom_payload = build_sbom(
        artifacts.components.components,
        firmware=str(firmware),
        cves=artifacts.components.cves,
        kev=kev_catalog,
    )
    path = save_sbom(sbom_payload, out / "sbom.json")
    typer.echo(
        f"sbom: {len(sbom_payload['components'])} component(s), "
        f"{len(sbom_payload['vulnerabilities'])} CVE record(s)"
    )
    kev_state = sbom_payload["kev"]
    if kev_state == "not_loaded":
        typer.echo("  kev: not_loaded (pass --kev catalog.json for exploited-CVE flags)")
    else:
        typer.echo(
            f"  kev: {kev_state['catalog_size']} catalogued — "
            f"{len(sbom_payload['known_exploited'])} known-exploited hit(s)"
        )
        for cve_id in sbom_payload["known_exploited"]:
            typer.echo(f"    KEV {cve_id}")
    typer.echo(f"  report: {path}")


@app.command()
def advisory(
    finding: Annotated[str, typer.Option("--finding", help="Finding id, e.g. FS-2026-0001.")],
    out: Annotated[Path, typer.Option("--out", help="Output directory.")] = Path("out"),
    kev: Annotated[bool, typer.Option("--kev", help="Flag this CVE as known-exploited.")] = False,
) -> None:
    """Draft a disclosure-ready advisory for one finding (M14)."""
    from firmstrike.core import attestation as attestation_mod
    from firmstrike.core import lifecycle as lifecycle_mod
    from firmstrike.core.db import Finding, create_default_engine, init_db, make_session_factory
    from firmstrike.core.errors import ConfigurationError
    from firmstrike.modules.m9_reporting.advisory import build_advisory
    from firmstrike.modules.m11_remediation.strategy_selector import select_strategy

    engine = create_default_engine()
    init_db(engine)
    with make_session_factory(engine)() as session:
        row = session.get(Finding, finding)
        if row is None:
            typer.echo(f"firmstrike advisory: finding {finding} not found", err=True)
            raise typer.Exit(code=1)
        row_dict: dict[str, object] = {
            "id": row.id,
            "kind": row.kind,
            "severity": row.severity,
            "title": row.title,
            "description": row.description,
            "details": row.details or {},
        }
    lifecycle = lifecycle_mod.FindingLifecycle.load(finding)
    strategy = select_strategy(
        kind=row_dict["kind"] if isinstance(row_dict["kind"], str) else "generic",
        title=str(row_dict["title"]),
        severity=str(row_dict["severity"]),
        description=str(row_dict.get("description", "")),
    )
    env_report = attestation_mod.build_report(
        attestation_mod.environment_attestation(), context=f"advisory {finding}"
    )
    try:
        draft = build_advisory(
            row_dict,
            lifecycle=lifecycle,
            strategy=strategy.strategy,
            remediation=strategy.rationale,
            kev=kev,
            attestations=list(env_report["attestations"]),
        )
    except ConfigurationError as exc:
        typer.echo(f"firmstrike advisory: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    path = draft.save(out)
    attestation_mod.save_report(env_report, out / "attestation.json")
    typer.echo(
        f"advisory {finding}: severity={draft.severity} proven={draft.proven} "
        f"strategy={draft.strategy}"
    )
    typer.echo(f"  written: {path}")
    typer.echo(f"  attestation: {out / 'attestation.json'} ({env_report['verdict']})")


@app.command()
def token(
    purpose: Annotated[str, typer.Option("--purpose", help="What the token authorises.")],
    ttl: Annotated[
        int,
        typer.Option("--ttl", help="Time-to-live in seconds (1..86400)."),
    ] = 600,
) -> None:
    """Issue a time-boxed signed confirmation token (Feature 10)."""
    from firmstrike.core.tokens import TokenError, issue_token

    try:
        value = issue_token(purpose, ttl_seconds=ttl)
    except TokenError as exc:
        typer.echo(f"firmstrike token: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(value)
    typer.echo(
        f"purpose={purpose} ttl={ttl}s — use via --confirm or FIRMSTRIKE_CONFIRM_TOKEN",
        err=True,
    )


@app.command()
def approve(
    operation: Annotated[
        str, typer.Option("--operation", help="Operation to approve (e.g. flash).")
    ] = "flash",
    target: Annotated[str, typer.Option("--target", help="Target file path or identifier.")] = "",
    by: Annotated[str, typer.Option("--by", help="Distinct approver id (recording mode).")] = "",
    check: Annotated[
        bool,
        typer.Option("--check", help="Only evaluate the gate; record nothing."),
    ] = False,
) -> None:
    """Two-person rule for hardware flash writes (Feature 8)."""
    import os

    import yaml as _yaml

    from firmstrike.core import two_person
    from firmstrike.core.errors import ConfigurationError

    if not target:
        typer.echo("firmstrike approve: --target is required", err=True)
        raise typer.Exit(code=1)
    policy_path = Path(os.environ.get("FIRMSTRIKE_POLICY", "firmstrike.policy.yaml"))
    required, allowlist = 2, None
    if policy_path.is_file():
        try:
            doc = _yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
            required, allowlist = two_person.required_from_policy(
                doc if isinstance(doc, dict) else {}
            )
        except ConfigurationError as exc:
            typer.echo(f"firmstrike approve: {exc}", err=True)
            raise typer.Exit(code=1) from exc
    if check:
        ok, reason = two_person.check_two_persons(operation, target, required=required)
        typer.echo(f"two-person gate: {'SATISFIED' if ok else 'BLOCKED'} — {reason}")
        raise typer.Exit(code=0 if ok else 1)
    if not by:
        typer.echo(
            "firmstrike approve: --by <approver-id> is required to record",
            err=True,
        )
        raise typer.Exit(code=1)
    try:
        two_person.record_approval(operation, target, by, allowed_approvers=allowlist)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike approve: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    ok, reason = two_person.check_two_persons(operation, target, required=required)
    typer.echo(f"recorded approver {by!r} — {reason}")


@app.command()
def propose_scope(
    firmware: Annotated[
        Path,
        typer.Option("--firmware", exists=True, help="Firmware image to analyse."),
    ],
    out: Annotated[
        Path,
        typer.Option("--out", help="Proposal file (never authorized.yaml)."),
    ] = Path("authorized.proposed.yaml"),
) -> None:
    """Propose authorized.yaml entries derived from firmware (Feature 9)."""
    from firmstrike.core.errors import ConfigurationError
    from firmstrike.modules.m2_static.scope_propose import (
        propose_scope as _propose,
    )
    from firmstrike.modules.m2_static.scope_propose import save_proposal

    try:
        proposal = _propose(firmware)
        path = save_proposal(proposal, out)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike propose-scope: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"proposal: {path}")
    typer.echo(
        f"  domains={len(proposal.domains)} ips={len(proposal.ips)} "
        f"hosts={len(proposal.hosts)} (files scanned: {proposal.scanned_files})"
    )
    typer.echo("  NOT ACTIVE — review, edit, then sign authorized.yaml with GPG")


@app.command()
def threat_model(
    firmware: Annotated[
        str,
        typer.Option("--firmware", help="Firmware label for the model."),
    ] = "unknown",
    out: Annotated[Path, typer.Option("--out", help="Output JSON path.")] = Path(
        "threat-model.json"
    ),
) -> None:
    """Derive an evidence-linked STRIDE threat model from findings (Feature 11)."""
    from sqlalchemy import select

    from firmstrike.core.db import (
        Finding,
        create_default_engine,
        init_db,
        make_session_factory,
    )
    from firmstrike.core.errors import ConfigurationError
    from firmstrike.modules.m12_attack_planning.threat_model import (
        derive_threat_model,
    )

    engine = create_default_engine()
    init_db(engine)
    rows: list[dict[str, object]] = []
    with make_session_factory(engine)() as session:
        for row in session.scalars(select(Finding)).all():
            details = row.details or {}
            component = details.get("component") if isinstance(details, dict) else None
            rows.append(
                {
                    "id": row.id,
                    "kind": row.kind,
                    "severity": row.severity,
                    "title": row.title,
                    "description": row.description,
                    "component": component or "",
                }
            )
    model = derive_threat_model(firmware, rows)
    try:
        model.save(out)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike threat-model: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    grouped = model.by_category()
    typer.echo(
        "threat-model: " + ", ".join(f"{cat}={len(items)}" for cat, items in grouped.items())
    )
    typer.echo(f"  threats={len(model.threats)} — {model.coverage_note}")
    typer.echo(f"  report: {out}")


@app.command()
def plugins(
    registry_path: Annotated[
        Path,
        typer.Option("--registry", help="Registry YAML (firmstrike.tools.yaml)."),
    ] = Path("firmstrike.tools.yaml"),
    run: Annotated[str | None, typer.Option("--run", help="Run one plugin by name.")] = None,
    payload: Annotated[str, typer.Option("--payload", help="JSON payload for --run.")] = "{}",
) -> None:
    """Licence-safe plugin registry: audit at load, copyleft isolated (Feature 12)."""
    import json as _json

    from firmstrike.core.errors import ConfigurationError
    from firmstrike.core.plugins import load_registry, run_plugin

    try:
        registry = load_registry(registry_path)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike plugins: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    if run is None:
        if not registry.plugins:
            typer.echo(f"no plugins declared in {registry.source}")
            return
        for spec in registry.plugins:
            typer.echo(
                f"{spec.name}: licence={spec.licence} "
                f"class={spec.licence_class} mode={spec.mode} "
                f"({spec.isolation_reason})"
            )
        return
    try:
        parsed = _json.loads(payload)
        if not isinstance(parsed, dict):
            raise ConfigurationError("--payload must be a JSON object")
        result = run_plugin(registry, run, parsed)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike plugins: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(_json.dumps(result, sort_keys=True))


@app.command()
def intake(
    image: Annotated[Path, typer.Option("--image", exists=True, help="Dump to ingest.")],
    second: Annotated[
        Path | None, typer.Option("--second", help="Second read (double-read rule).")
    ] = None,
    device: Annotated[str, typer.Option("--device", help="Declared device id.")] = "",
    source: Annotated[str, typer.Option("--source", help="Declared acquisition source.")] = "",
    out: Annotated[Path, typer.Option("--out", help="Chain-of-custody JSON path.")] = Path(
        "intake.json"
    ),
) -> None:
    """Ingest a flash dump: classify, hash, double-read check (M1)."""
    from firmstrike.core.errors import ConfigurationError
    from firmstrike.modules.m1_acquisition.intake import (
        intake_record,
        save_record,
    )

    try:
        record = intake_record(image, second=second, device=device, source=source)
        save_record(record, out)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike intake: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    info = record["file"]
    typer.echo(f"intake: format={info['format']} size={info['size']} sha256={info['sha256'][:16]}…")
    typer.echo(f"  double_read={record['double_read']} — custody: {out}")
    if record["double_read"] == "mismatch":
        typer.echo(f"  {record['double_read_detail']}", err=True)
        typer.echo("  DOUBLE-READ MISMATCH — re-read before analysis", err=True)
        raise typer.Exit(code=1)


@app.command()
def emu_plan(
    binary: Annotated[Path, typer.Option("--binary", exists=True, help="ELF to assess.")],
    out: Annotated[Path | None, typer.Option("--out", help="Readiness JSON path.")] = None,
) -> None:
    """Emulation readiness for one ELF — honest ready/blocked (M4)."""
    from firmstrike.modules.m4_emulation.readiness import assess

    report = assess(binary)
    if out is not None:
        import json as _json

        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(_json.dumps(report, indent=2) + "\n", encoding="utf-8")
    typer.echo(f"emu-plan: {report['status']} — {report['reason']}")
    if report["emulation_command"]:
        typer.echo(f"  command: {' '.join(report['emulation_command'])}")
    typer.echo("  emulated=false (plan only — no emulator started)")
    if report["status"] == "unsupported":
        raise typer.Exit(code=1)


@app.command()
def fuzz_plan(
    firmware: Annotated[Path, typer.Option("--firmware", exists=True, help="Firmware image.")],
    out: Annotated[Path, typer.Option("--out", help="Fuzz plan JSON path.")] = Path(
        "fuzz-plan.json"
    ),
) -> None:
    """Build an offline fuzzing campaign plan (M5 — never executes)."""
    import json as _json

    from firmstrike.core.errors import ConfigurationError
    from firmstrike.modules.m5_dynamic.fuzz import build_fuzz_plan

    try:
        plan = build_fuzz_plan(firmware)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike fuzz-plan: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(_json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    typer.echo(
        f"fuzz-plan: status={plan['status']} tool={plan['tool']} "
        f"(available={plan['tool_available']})"
    )
    typer.echo(
        f"  seeds={plan['seeds']['count']} targets={len(plan['targets'])} — {plan['reason']}"
    )
    typer.echo(f"  report: {out} (executed=false)")


@app.command()
def surface(
    firmware: Annotated[Path, typer.Option("--firmware", exists=True, help="Firmware image.")],
    out: Annotated[Path, typer.Option("--out", help="Surface JSON path.")] = Path("surface.json"),
) -> None:
    """Static attack-surface inventory — zero packets sent (M7)."""

    from firmstrike.core.errors import ConfigurationError
    from firmstrike.modules.m7_network.surface import collect_surface, save_surface

    try:
        report = collect_surface(firmware)
        save_surface(report, out)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike surface: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        f"surface: services={len(report['services'])} "
        f"protocols={len(report['protocols'])} files={report['files_scanned']}"
    )
    for entry in report["services"][:8]:
        typer.echo(f"  :{entry['port']} {entry['service']} ← {len(entry['evidence'])} file(s)")
    typer.echo("  packets_sent=0 — static hints only")
    typer.echo(f"  report: {out}")


@app.command()
def exploit_triage(
    binary: Annotated[Path, typer.Option("--binary", exists=True, help="ELF to triage.")],
    out: Annotated[Path | None, typer.Option("--out", help="Triage JSON path.")] = None,
) -> None:
    """ELF hardening triage (NX/PIE/RELRO/canary) — nothing executed (M8)."""

    from firmstrike.core.errors import ConfigurationError
    from firmstrike.modules.m8_exploit.triage import save_triage, triage

    try:
        report = triage(binary)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike exploit-triage: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    if out is not None:
        save_triage(report, out)
    controls = report["controls"]
    typer.echo(
        f"exploit-triage: risk={report['risk']} nx={controls['nx']} "
        f"pie={controls['pie']} canary={controls['canary']}"
    )
    if report["hardening_gaps"]:
        typer.echo(f"  gaps: {', '.join(report['hardening_gaps'])}")
    if report["unknowns"]:
        typer.echo(f"  unknowns: {', '.join(report['unknowns'])}")
    typer.echo("  static triage only — no binary executed")
    if out is not None:
        typer.echo(f"  report: {out}")


@app.command()
def regress(
    baseline: Annotated[
        Path, typer.Option("--baseline", help="Committed findings.json to compare against.")
    ],
    firmware: Annotated[Path, typer.Option("--firmware", "-f", help="Firmware to scan.")],
    report: Annotated[
        Path, typer.Option("--report", help="Report/regression output directory.")
    ] = Path("out"),
    fail_on: Annotated[
        str,
        typer.Option("--fail-on", help="Comma list: new,regressed,fixed."),
    ] = "new,regressed",
) -> None:
    """Security regression gate for CI (M13): exit 1 on regression."""
    from firmstrike.core import lifecycle as lifecycle_mod
    from firmstrike.core.errors import ConfigurationError
    from firmstrike.core.orchestrator import run_scan
    from firmstrike.modules.m13_release import (
        RegressionGate,
        compare_finding_sets,
        findings_from_scan,
        load_baseline,
    )

    try:
        base_records = load_baseline(baseline)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike regress: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    try:
        outcome = run_scan(firmware, report_dir=report / "scan")
    except (FirmstrikeError, FileNotFoundError) as exc:
        typer.echo(f"firmstrike regress: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    current = findings_from_scan(outcome.findings)
    fail_tuple = tuple(
        item.strip() for item in fail_on.split(",") if item.strip() in {"new", "regressed", "fixed"}
    )
    gate = RegressionGate(delta=compare_finding_sets(base_records, current), fail_on=fail_tuple)
    report.mkdir(parents=True, exist_ok=True)
    regression_path = report / "regression.json"
    regression_path.write_text(
        __import__("json").dumps(gate.as_dict(), indent=2) + "\n", encoding="utf-8"
    )

    # lifecycle hooks: fixes/regressions become dossier events
    for record in gate.delta.fixed:
        if record.finding_id:
            lifecycle_mod.record(record.finding_id, "fixed", detail=f"fixed in {firmware.name}")
    for base_rec, cur_rec in gate.delta.severity_up:
        if cur_rec.finding_id:
            lifecycle_mod.record(
                cur_rec.finding_id,
                "regressed",
                detail=f"severity {base_rec.severity} -> {cur_rec.severity}",
            )

    typer.echo(f"regress vs {baseline}: {gate.summary()}")
    typer.echo(f"  report: {regression_path}")
    if gate.failed:
        raise typer.Exit(code=1)


@app.command()
def delta(
    baseline: Annotated[
        Path, typer.Option("--baseline", help="findings.json of the previous release.")
    ],
    current: Annotated[Path, typer.Option("--current", help="findings.json of the new release.")],
    out: Annotated[Path, typer.Option("--out", help="Output directory.")] = Path("out"),
) -> None:
    """OTA release delta: what did this update fix or break? (M13)."""
    from firmstrike.core.errors import ConfigurationError
    from firmstrike.modules.m13_release.delta import (
        build_delta,
        load_findings_json,
        render_markdown,
    )

    try:
        base_records = load_findings_json(baseline)
        cur_records = load_findings_json(current)
    except ConfigurationError as exc:
        typer.echo(f"firmstrike delta: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    release_delta = build_delta(base_records, cur_records)
    out.mkdir(parents=True, exist_ok=True)
    json_path = release_delta.save(out / "ota-delta.json")
    md_path = out / "ota-delta.md"
    md_path.write_text(
        render_markdown(release_delta, baseline_label=str(baseline), current_label=str(current)),
        encoding="utf-8",
    )
    verdict = "IMPROVED" if release_delta.improved else "NOT IMPROVED"
    typer.echo(
        f"delta: fixed={len(release_delta.fixed)} new={len(release_delta.new)} "
        f"severity_up={len(release_delta.severity_up)} "
        f"unchanged={release_delta.unchanged_count} -> {verdict}"
    )
    for record in release_delta.new:
        typer.echo(f"  new [{record.severity}] {record.title}")
    typer.echo(f"  report: {json_path}")
    typer.echo(f"  notes: {md_path}")


@app.command()
def dossier(
    finding: Annotated[str, typer.Option("--finding", help="Finding id, e.g. FS-2026-0001.")],
    out: Annotated[
        Path | None, typer.Option("--out", help="Also write the dossier JSON here.")
    ] = None,
) -> None:
    """Security dossier: complete lifecycle of one finding (M13)."""
    from firmstrike.core import lifecycle as lifecycle_mod
    from firmstrike.core.db import Finding, create_default_engine, init_db, make_session_factory

    lifecycle = lifecycle_mod.FindingLifecycle.load(finding)
    engine = create_default_engine()
    init_db(engine)
    with make_session_factory(engine)() as session:
        row = session.get(Finding, finding)
        row_dict: dict[str, object] | None = (
            {
                "id": row.id,
                "kind": row.kind,
                "severity": row.severity,
                "title": row.title,
                "status": row.status,
            }
            if row is not None
            else None
        )
    if row_dict is None and not lifecycle.events:
        typer.echo(f"firmstrike dossier: finding {finding} not found", err=True)
        raise typer.Exit(code=1)

    payload = lifecycle.dossier(finding=row_dict)
    typer.echo(f"dossier {finding}: phase={lifecycle.current} proven={lifecycle.proven}")
    if row_dict is not None:
        typer.echo(f"  finding: [{row_dict['severity']}] {row_dict['title']} ({row_dict['kind']})")
    if not lifecycle.events:
        typer.echo("  note: no lifecycle events recorded yet")
    for event in lifecycle.events:
        extra = f" -> {event.artifact}" if event.artifact else ""
        typer.echo(f"  {event.at}  {event.phase}: {event.detail}{extra}")
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(__import__("json").dumps(payload, indent=2) + "\n", encoding="utf-8")
        typer.echo(f"  dossier: {out}")


@audit_app.command("verify")
def audit_verify() -> None:
    """Replay and verify the audit hash chain and GPG signatures."""
    from firmstrike.core.audit import AuditLogger

    try:
        report = AuditLogger.default().verify()
    except FirmstrikeError as exc:
        typer.echo(f"firmstrike audit verify: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    if report.ok:
        typer.echo(f"audit log OK — {report.checked} entries, chain and signatures valid")
        return
    for error in report.errors:
        typer.echo(f"audit log INVALID: {error}", err=True)
    raise typer.Exit(code=1)


@audit_app.command("export")
def audit_export(
    format: Annotated[str, typer.Option("--format", help="json | csv.")] = "json",
) -> None:
    """Export the audit log (default: JSON on stdout)."""
    import csv
    import json
    import sys

    from firmstrike.core.audit import AuditLogger

    try:
        rows = AuditLogger.default().export_json()
    except FirmstrikeError as exc:
        typer.echo(f"firmstrike audit export: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    if format == "json":
        json.dump(rows, sys.stdout, indent=2, sort_keys=True)
        typer.echo("")
    elif format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]) if rows else ["id"])
        writer.writeheader()
        writer.writerows(rows)
    else:
        typer.echo(f"firmstrike audit export: unsupported format {format!r}", err=True)
        raise typer.Exit(code=2)


app.add_typer(db_app, name="db")


@db_app.command("init")
def db_init() -> None:
    """Create the local database schema and stamp alembic at head."""
    from firmstrike.core import db as db_core

    try:
        engine = db_core.create_default_engine()
        db_core.init_db(engine)
        db_core.stamp_head(str(engine.url))
    except FirmstrikeError as exc:
        typer.echo(f"firmstrike db init: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"database initialised: {engine.url}")


@db_app.command("migrate")
def db_migrate() -> None:
    """Apply pending Alembic migrations (works on an empty database)."""
    from firmstrike.core import db as db_core
    from firmstrike.core.paths import default_db_url

    try:
        revision = db_core.migrate(default_db_url())
    except FirmstrikeError as exc:
        typer.echo(f"firmstrike db migrate: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"database migrated to revision {revision}")


def main() -> None:
    """Console-script entry point (``firmstrike``)."""
    app()


if __name__ == "__main__":
    main()
