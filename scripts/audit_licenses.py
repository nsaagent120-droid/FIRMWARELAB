#!/usr/bin/env python3
"""FIRMSTRIKE licence auditor — blocks copyleft violations before commit/CI.

Golden rule (see docs/licenses.md): GPL/AGPL/LGPL and friends must NEVER be
*linked* into the FIRMSTRIKE Python distribution. Copyleft external tools are
allowed only in ``mode: sub`` (subprocess) as declared in
``firmstrike.tools.yaml``; permissive tools (Apache/MIT/BSD) may be linked
(``mode: lib``) or run as subprocesses.

Checks performed:

1. **Declared dependencies** (``pyproject.toml``): every dependency must have
   a known SPDX id in ``KNOWN_LICENSES`` and must not be hard copyleft,
   unless covered by a documented waiver in ``WAIVERS``.
2. **Python imports** (``src/firmstrike/``): importing a hard-copyleft
   package is a violation, even when it is not a declared dependency.
3. **External tools** (``firmstrike.tools.yaml``): every tool must declare
   ``license`` and ``mode``; hard-copyleft tools must use ``mode: sub``.

Exit codes: 0 = clean, 1 = violations found, 2 = configuration/usage error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
TOOLS_YAML_PATH = REPO_ROOT / "firmstrike.tools.yaml"

# SPDX ids containing these markers are *hard* copyleft: linking forbidden.
_HARD_COPYLEFT_MARKERS = ("gpl", "agpl", "lgpl", "sspl", "cecill")
# Weak/file-level copyleft: permitted with review (warning, not a violation).
_WEAK_COPYLEFT_MARKERS = ("mpl-", "epl-", "cddl", "osl-")

# SPDX ids of every package FIRMSTRIKE may declare as a dependency.
# Unknown dependency names are violations: the registry must stay complete.
KNOWN_LICENSES: dict[str, str] = {
    "bandit": "Apache-2.0",  # security linter (dev-only)
    # Core runtime
    "typer": "MIT",
    "click": "BSD-3-Clause",
    "sqlalchemy": "MIT",
    "alembic": "MIT",
    "pydantic": "MIT",
    "pydantic-core": "MIT",
    "pyyaml": "MIT",
    "cryptography": "Apache-2.0",
    "httpx": "BSD-3-Clause",
    "rich": "MIT",
    # Optional extras
    "pyvisa": "MIT",
    "pyvisa-py": "MIT",
    "pyserial": "BSD-3-Clause",
    "lief": "Apache-2.0",
    "pwntools": "BSD-3-Clause",
    # Dev/CI
    "build": "MIT",
    "pytest": "MIT",
    "pytest-asyncio": "Apache-2.0",
    "pytest-cov": "MIT",
    "coverage": "Apache-2.0",
    "ruff": "MIT",
    "mypy": "MIT",
    "types-pyyaml": "Apache-2.0",
    # Known hard-copyleft packages: caught on declaration AND on import
    # (module name for `python-gnupg` is `gnupg`).
    "python-gnupg": "GPL-3.0-or-later",
    "gnupg": "GPL-3.0-or-later",
    "zigpy": "GPL-3.0-only",
    "pygpgme": "LGPL-2.1-only",
}

# Documented waivers: normalised package/module name -> justification.
# NONE currently: the list must stay reviewable (docs/licenses.md).
WAIVERS: dict[str, str] = {}


@dataclass(frozen=True)
class Violation:
    """A single licence-rule breach."""

    check: str  # "dependency" | "import" | "tool"
    subject: str
    detail: str

    def render(self) -> str:
        """Return a one-line human-readable representation."""
        return f"[{self.check}] {self.subject}: {self.detail}"


@dataclass
class AuditReport:
    """Result of a full audit run."""

    violations: list[Violation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        """True when no violation was found (warnings do not fail the audit)."""
        return not self.violations


def normalise(name: str) -> str:
    """Normalise a package name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def is_hard_copyleft(spdx: str) -> bool:
    """Return True for GPL/AGPL/LGPL/SSPL-family SPDX ids."""
    lowered = spdx.lower()
    return any(marker in lowered for marker in _HARD_COPYLEFT_MARKERS)


def is_weak_copyleft(spdx: str) -> bool:
    """Return True for file-level copyleft (MPL/EPL/CDDL/OSL) SPDX ids."""
    lowered = spdx.lower()
    return any(marker in lowered for marker in _WEAK_COPYLEFT_MARKERS)


def dependency_name(spec: str) -> str:
    """Extract the package name from a PEP 508 requirement string."""
    without_marker = spec.split(";", 1)[0].strip()
    parts = re.split(r"[\s\[<>=!~(]", without_marker, maxsplit=1)
    return parts[0]


def _load_pyproject(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        data: dict[str, Any] = tomllib.load(handle)
    return data


def declared_dependencies(pyproject: Mapping[str, Any]) -> list[str]:
    """Return every declared dependency name (core + all extras), deduplicated."""
    project = pyproject.get("project", {})
    specs: list[str] = list(project.get("dependencies", []))
    for extra_specs in project.get("optional-dependencies", {}).values():
        specs.extend(extra_specs)
    seen: set[str] = set()
    ordered: list[str] = []
    for spec in specs:
        name = normalise(dependency_name(spec))
        if name and name not in seen:
            seen.add(name)
            ordered.append(name)
    return ordered


def audit_dependencies(
    names: Iterable[str], waivers: Mapping[str, str]
) -> tuple[list[Violation], list[str]]:
    """Check declared dependencies against the SPDX registry."""
    violations: list[Violation] = []
    warnings: list[str] = []
    for name in names:
        if name in waivers:
            warnings.append(f"waived dependency {name}: {waivers[name]}")
            continue
        spdx = KNOWN_LICENSES.get(name)
        if spdx is None:
            violations.append(
                Violation(
                    check="dependency",
                    subject=name,
                    detail=(
                        "licence unknown — add its SPDX id to KNOWN_LICENSES in "
                        "scripts/audit_licenses.py (or remove the dependency)"
                    ),
                )
            )
            continue
        if is_hard_copyleft(spdx):
            violations.append(
                Violation(
                    check="dependency",
                    subject=name,
                    detail=(
                        f"hard copyleft {spdx} declared as a Python dependency — "
                        "linkage forbidden; integrate the tool as subprocess only "
                        "(mode: sub in firmstrike.tools.yaml)"
                    ),
                )
            )
        elif is_weak_copyleft(spdx):
            warnings.append(f"weak copyleft dependency {name}: {spdx} (legal review advised)")
    return violations, warnings


_IMPORT_PATTERN = re.compile(r"^\s*(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)


def _python_modules(root: Path) -> dict[str, set[str]]:
    """Map top-level imported module names to the files importing them."""
    modules: dict[str, set[str]] = {}
    src_root = root / "src" / "firmstrike"
    if not src_root.is_dir():
        return modules
    for file_path in sorted(src_root.rglob("*.py")):
        if "tests" in file_path.relative_to(src_root).parts:
            continue
        text = file_path.read_text(encoding="utf-8")
        for match in _IMPORT_PATTERN.finditer(text):
            top_level = normalise(match.group(1))
            modules.setdefault(top_level, set()).add(str(file_path.relative_to(root)))
    return modules


def audit_imports(
    modules: Mapping[str, Iterable[str]], waivers: Mapping[str, str]
) -> tuple[list[Violation], list[str]]:
    """Check imported modules against copyleft knowledge."""
    violations: list[Violation] = []
    warnings: list[str] = []
    for name in sorted(modules):
        if name in waivers:
            warnings.append(f"waived import {name}: {waivers[name]}")
            continue
        spdx = KNOWN_LICENSES.get(name)
        if spdx is None or not is_hard_copyleft(spdx):
            continue
        files = ", ".join(sorted(modules[name]))
        violations.append(
            Violation(
                check="import",
                subject=name,
                detail=(
                    f"hard copyleft {spdx} imported from {files} — "
                    "never import copyleft code; wrap the external binary via "
                    "core.tools (mode: sub)"
                ),
            )
        )
    return violations, warnings


def _load_tools(path: Path) -> dict[str, Any]:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - deps installed in CI
        raise FileNotFoundError(
            "PyYAML is required to read firmstrike.tools.yaml — pip install pyyaml"
        ) from exc
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        raise FileNotFoundError(f"{path} must contain a top-level 'tools' mapping")
    return data["tools"]


def audit_tools(tools: Mapping[str, Any]) -> tuple[list[Violation], list[str]]:
    """Check every external tool declaration against the licence rule."""
    violations: list[Violation] = []
    warnings: list[str] = []
    for name in sorted(tools):
        entry = tools[name]
        if not isinstance(entry, dict):
            violations.append(
                Violation("tool", name, "tool entry must be a mapping with license/mode/binary")
            )
            continue
        spdx = entry.get("license")
        mode = entry.get("mode")
        if not spdx:
            violations.append(Violation("tool", name, "missing 'license' (SPDX id) field"))
            continue
        if mode not in {"sub", "lib"}:
            violations.append(
                Violation("tool", name, f"invalid mode {mode!r} — must be 'sub' or 'lib'")
            )
            continue
        if spdx == "UNKNOWN":
            warnings.append(f"tool {name}: licence not yet verified (license: UNKNOWN)")
            continue
        if is_hard_copyleft(spdx):
            if mode != "sub":
                violations.append(
                    Violation(
                        "tool",
                        name,
                        f"hard copyleft {spdx} with mode: {mode} — copyleft tools must be "
                        "mode: sub (subprocess only, never linked)",
                    )
                )
        elif is_weak_copyleft(spdx) and mode == "lib":
            warnings.append(
                f"tool {name}: weak copyleft {spdx} linked as lib (legal review advised)"
            )
    return violations, warnings


def run_audits(root: Path, waivers: Mapping[str, str] | None = None) -> AuditReport:
    """Run all three checks against the repository at ``root``."""
    active_waivers = dict(WAIVERS if waivers is None else waivers)
    report = AuditReport()

    pyproject = _load_pyproject(root / "pyproject.toml")
    dep_names = declared_dependencies(pyproject)
    dep_violations, dep_warnings = audit_dependencies(dep_names, active_waivers)
    report.violations.extend(dep_violations)
    report.warnings.extend(dep_warnings)
    report.counts["dependencies"] = len(dep_names)

    modules = _python_modules(root)
    import_violations, import_warnings = audit_imports(modules, active_waivers)
    report.violations.extend(import_violations)
    report.warnings.extend(import_warnings)
    report.counts["imported_modules"] = len(modules)

    tools = _load_tools(root / "firmstrike.tools.yaml")
    tool_violations, tool_warnings = audit_tools(tools)
    report.violations.extend(tool_violations)
    report.warnings.extend(tool_warnings)
    report.counts["tools"] = len(tools)

    return report


def _print_human(report: AuditReport) -> None:
    print("FIRMSTRIKE licence audit")
    print("=" * 59)
    print(
        f"[1/3] declared dependencies (pyproject.toml) .... "
        f"{report.counts.get('dependencies', 0)} checked"
    )
    print(
        f"[2/3] python imports (src/firmstrike) ........... "
        f"{report.counts.get('imported_modules', 0)} modules"
    )
    print(
        f"[3/3] external tools (firmstrike.tools.yaml) .... {report.counts.get('tools', 0)} tools"
    )
    print()
    if report.warnings:
        print(f"warnings ({len(report.warnings)}):")
        for warning in report.warnings:
            print(f"  - {warning}")
        print()
    if report.violations:
        print(f"violations ({len(report.violations)}):")
        for violation in report.violations:
            print(f"  - {violation.render()}")
        print()
        print("RESULT: FAIL — fix the violations above before committing.")
    else:
        print("RESULT: PASS — no licence violations.")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code."""
    parser = argparse.ArgumentParser(
        prog="audit_licenses.py",
        description="FIRMSTRIKE copyleft/licence auditor (golden rule enforcement).",
    )
    parser.add_argument("--json", action="store_true", help="Emit a machine-readable JSON report.")
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root to audit (defaults to the FIRMSTRIKE checkout).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        report = run_audits(args.root)
    except FileNotFoundError as exc:
        print(f"audit_licenses: configuration error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload = {
            "result": "pass" if report.passed else "fail",
            "counts": report.counts,
            "warnings": report.warnings,
            "violations": [
                {"check": v.check, "subject": v.subject, "detail": v.detail}
                for v in report.violations
            ],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        _print_human(report)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
