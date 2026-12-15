"""Tests for scripts/audit_licenses.py (golden-rule enforcement)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "audit_licenses.py"

MINIMAL_TOOLS_YAML = """\
version: 1
tools:
  nmap:
    license: GPL-2.0-only
    mode: sub
    binary: nmap
"""


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("firmstrike_audit_licenses", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Register before exec so dataclasses can resolve string annotations.
    sys.modules["firmstrike_audit_licenses"] = module
    spec.loader.exec_module(module)
    return module


def _make_repo(
    tmp_path: Path,
    *,
    dependencies: list[str] | None = None,
    imports: str = "",
    tools_yaml: str = MINIMAL_TOOLS_YAML,
) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    deps = dependencies if dependencies is not None else ["typer>=0.12"]
    deps_literal = ", ".join(f'"{d}"' for d in deps)
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "fixture"\nversion = "0.0.0"\ndependencies = [{deps_literal}]\n',
        encoding="utf-8",
    )
    package_dir = tmp_path / "src" / "firmstrike"
    package_dir.mkdir(parents=True)
    (package_dir / "__init__.py").write_text("", encoding="utf-8")
    (package_dir / "mod.py").write_text(imports, encoding="utf-8")
    (tmp_path / "firmstrike.tools.yaml").write_text(tools_yaml, encoding="utf-8")
    return tmp_path


def test_repository_passes_the_audit() -> None:
    """The real FIRMSTRIKE checkout has zero licence violations."""
    module = _load_script()
    report = module.run_audits(REPO_ROOT)
    assert report.violations == [], [v.render() for v in report.violations]
    assert report.passed
    assert report.counts["dependencies"] >= 10
    assert report.counts["tools"] >= 30


def test_cli_script_exits_zero_on_repository() -> None:
    """`python scripts/audit_licenses.py` exits 0 in CI."""
    completed = subprocess.run(  # fixed argv, no shell
        [sys.executable, str(SCRIPT_PATH)],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(REPO_ROOT),
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "PASS" in completed.stdout


def test_cli_script_json_output_is_parseable() -> None:
    """`--json` emits a valid report with result=pass."""
    completed = subprocess.run(  # fixed argv, no shell
        [sys.executable, str(SCRIPT_PATH), "--json"],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(REPO_ROOT),
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["result"] == "pass"
    assert payload["violations"] == []
    assert payload["counts"]["tools"] >= 30


def test_gpl_dependency_is_a_violation(tmp_path: Path) -> None:
    """Declaring a hard-copyleft Python dependency fails the audit."""
    module = _load_script()
    repo = _make_repo(tmp_path, dependencies=["zigpy>=0.60"])
    report = module.run_audits(repo)
    assert not report.passed
    assert any(v.check == "dependency" and v.subject == "zigpy" for v in report.violations)


def test_unknown_dependency_licence_is_a_violation(tmp_path: Path) -> None:
    """A dependency missing from KNOWN_LICENSES fails the audit."""
    module = _load_script()
    repo = _make_repo(tmp_path, dependencies=["mystery-package>=1.0"])
    report = module.run_audits(repo)
    assert any(
        v.check == "dependency" and v.subject == "mystery-package" for v in report.violations
    )


def test_waived_dependency_is_allowed(tmp_path: Path) -> None:
    """A documented waiver downgrades the dependency violation to a warning."""
    module = _load_script()
    repo = _make_repo(tmp_path, dependencies=["zigpy>=0.60"])
    report = module.run_audits(repo, waivers={"zigpy": "fixture waiver"})
    assert report.passed
    assert any("waived dependency zigpy" in w for w in report.warnings)


def test_copyleft_import_is_a_violation(tmp_path: Path) -> None:
    """Importing a hard-copyleft module from src/ fails the audit."""
    module = _load_script()
    repo = _make_repo(tmp_path, imports="import zigpy\n")
    report = module.run_audits(repo)
    assert any(v.check == "import" and v.subject == "zigpy" for v in report.violations)


def test_python_gnupg_import_is_caught(tmp_path: Path) -> None:
    """`import gnupg` (python-gnupg, GPL-3.0) is blocked — gpg must be SUB."""
    module = _load_script()
    repo = _make_repo(tmp_path, imports="import gnupg\n")
    report = module.run_audits(repo)
    assert any(v.check == "import" and v.subject == "gnupg" for v in report.violations)


def test_copyleft_tool_must_be_sub(tmp_path: Path) -> None:
    """A GPL tool declared mode: lib fails; mode: sub passes."""
    module = _load_script()
    bad_tools = """\
version: 1
tools:
  nmap:
    license: GPL-2.0-only
    mode: lib
    binary: nmap
"""
    repo = _make_repo(tmp_path, tools_yaml=bad_tools)
    report = module.run_audits(repo)
    assert any(v.check == "tool" and v.subject == "nmap" for v in report.violations)

    good_repo = _make_repo(tmp_path / "good", tools_yaml=MINIMAL_TOOLS_YAML)
    good_report = module.run_audits(good_repo)
    assert good_report.passed


def test_tool_missing_licence_is_a_violation(tmp_path: Path) -> None:
    """Tools without a SPDX licence field fail the audit."""
    module = _load_script()
    tools = """\
version: 1
tools:
  mystery:
    mode: sub
    binary: mystery
"""
    repo = _make_repo(tmp_path, tools_yaml=tools)
    report = module.run_audits(repo)
    assert any(v.check == "tool" and v.subject == "mystery" for v in report.violations)


def test_unknown_tool_licence_is_warning_only(tmp_path: Path) -> None:
    """`license: UNKNOWN` (to be verified) warns but does not fail."""
    module = _load_script()
    tools = """\
version: 1
tools:
  firmlens:
    license: UNKNOWN
    mode: sub
    binary: firmlens
"""
    repo = _make_repo(tmp_path, tools_yaml=tools)
    report = module.run_audits(repo)
    assert report.passed
    assert any("firmlens" in w for w in report.warnings)
