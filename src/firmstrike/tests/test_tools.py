"""ToolsWrapper tests — registry, subprocess runs, licence rule."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from firmstrike.core.errors import (
    ConfigurationError,
    FirmstrikeError,
    ToolLicenseError,
    ToolNotFoundError,
)
from firmstrike.core.tools import ToolsWrapper


def _write_registry(path: Path, tools_yaml: str) -> Path:
    path.write_text(tools_yaml, encoding="utf-8")
    return path


def _make_mock_binary(tmp_path: Path, name: str, script_body: str) -> Path:
    binary = tmp_path / name
    binary.write_text(f"#!/bin/sh\n{script_body}\n", encoding="utf-8")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    return binary


def test_real_registry_loads(tmp_path: Path) -> None:
    """The shipped firmstrike.tools.yaml loads with 60+ tools."""
    wrapper = ToolsWrapper()
    tools = wrapper.tools()
    assert len(tools) >= 60
    binwalk = wrapper.spec("binwalk")
    assert binwalk.license == "MIT"
    assert binwalk.mode == "sub"
    trufflehog = wrapper.spec("trufflehog")
    assert trufflehog.copyleft  # AGPL
    assert trufflehog.mode == "sub"


def test_run_executes_mock_binary(tmp_path: Path) -> None:
    """ACCEPTANCE: ToolsWrapper.run() runs a subprocess with args."""
    binary = _make_mock_binary(tmp_path, "mocktool", 'echo "args: $@"')
    registry = _write_registry(
        tmp_path / "tools.yaml",
        f"version: 1\ntools:\n  mocktool: {{license: MIT, mode: sub, binary: {binary}}}\n",
    )
    wrapper = ToolsWrapper(registry)
    completed = wrapper.run("mocktool", ["--firmware", "gw.bin"])
    assert completed.returncode == 0
    assert b"--firmware gw.bin" in completed.stdout


def test_copyleft_tool_must_be_subprocess(tmp_path: Path) -> None:
    """ACCEPTANCE: GPL tool with mode: lib is refused (licence rule)."""
    binary = _make_mock_binary(tmp_path, "gpltool", "echo hi")
    registry = _write_registry(
        tmp_path / "tools.yaml",
        f"version: 1\ntools:\n  gpltool: {{license: GPL-3.0-only, mode: lib, binary: {binary}}}\n",
    )
    wrapper = ToolsWrapper(registry)
    with pytest.raises(ToolLicenseError, match="copyleft"):
        wrapper.run("gpltool")


def test_copyleft_tool_with_sub_mode_runs(tmp_path: Path) -> None:
    """The same GPL tool declared mode: sub runs fine (golden rule)."""
    binary = _make_mock_binary(tmp_path, "gplsub", "echo ok")
    registry = _write_registry(
        tmp_path / "tools.yaml",
        f"version: 1\ntools:\n  gplsub: {{license: GPL-3.0-only, mode: sub, binary: {binary}}}\n",
    )
    completed = ToolsWrapper(registry).run("gplsub")
    assert completed.stdout.strip() == b"ok"


def test_missing_binary_raises_with_hint(tmp_path: Path) -> None:
    """ACCEPTANCE: missing tool -> ToolNotFoundError pointing at installer."""
    registry = _write_registry(
        tmp_path / "tools.yaml",
        "version: 1\ntools:\n"
        "  binwalk: {license: MIT, mode: sub, binary: definitely-not-installed-xyz}\n",
    )
    wrapper = ToolsWrapper(registry)
    assert not wrapper.is_available("binwalk")
    with pytest.raises(ToolNotFoundError) as excinfo:
        wrapper.run("binwalk", ["-E", "fw.bin"])
    assert "install_tools.sh" in excinfo.value.hint


def test_unknown_tool_name_raises(tmp_path: Path) -> None:
    """Unknown registry names are a typed ToolNotFoundError."""
    registry = _write_registry(
        tmp_path / "tools.yaml", "version: 1\ntools:\n  a: {license: MIT, mode: sub, binary: sh}\n"
    )
    wrapper = ToolsWrapper(registry)
    with pytest.raises(ToolNotFoundError, match="not declared"):
        wrapper.spec("nope")


def test_lib_tool_without_binary_is_refused_for_run(tmp_path: Path) -> None:
    """mode: lib without an external binary cannot be 'run'."""
    registry = _write_registry(
        tmp_path / "tools.yaml",
        "version: 1\ntools:\n  pwntools: {license: BSD-3-Clause, mode: lib, binary: null}\n",
    )
    wrapper = ToolsWrapper(registry)
    with pytest.raises(ToolLicenseError, match="library"):
        wrapper.run("pwntools")


def test_build_args_renders_templates(tmp_path: Path) -> None:
    """Registry argument templates render with the given parameters."""
    registry = _write_registry(
        tmp_path / "tools.yaml",
        "version: 1\ntools:\n"
        "  binwalk: {license: MIT, mode: sub, binary: binwalk,\n"
        "    args: {extract: ['-e', '-C', '{outdir}', '{firmware}']}}\n",
    )
    wrapper = ToolsWrapper(registry)
    args = wrapper.build_args("binwalk", "extract", outdir="/tmp/x", firmware="fw.bin")
    assert args == ["-e", "-C", "/tmp/x", "fw.bin"]
    with pytest.raises(ConfigurationError, match="no operation"):
        wrapper.build_args("binwalk", "entropy")
    with pytest.raises(ConfigurationError, match="missing parameter"):
        wrapper.build_args("binwalk", "extract", outdir="/tmp/x")


def test_parse_json_and_failure(tmp_path: Path) -> None:
    """parse_json decodes stdout; invalid JSON is a typed error."""
    json_bin = _make_mock_binary(tmp_path, "jsonmock", "echo '{\"ok\": true}'")
    text_bin = _make_mock_binary(tmp_path, "textmock", "echo not-json")
    registry = _write_registry(
        tmp_path / "tools.yaml",
        "version: 1\ntools:\n"
        f"  jsonmock: {{license: MIT, mode: sub, binary: {json_bin}}}\n"
        f"  textmock: {{license: MIT, mode: sub, binary: {text_bin}}}\n",
    )
    wrapper = ToolsWrapper(registry)
    payload = ToolsWrapper.parse_json(wrapper.run("jsonmock"))
    assert payload == {"ok": True}
    with pytest.raises(FirmstrikeError, match="not valid JSON"):
        ToolsWrapper.parse_json(wrapper.run("textmock"))


def test_run_check_flag_raises_on_nonzero(tmp_path: Path) -> None:
    """check=True raises when the tool exits non-zero."""
    fail_bin = _make_mock_binary(tmp_path, "failtool", 'echo "boom" >&2; exit 3')
    registry = _write_registry(
        tmp_path / "tools.yaml",
        f"version: 1\ntools:\n  failtool: {{license: MIT, mode: sub, binary: {fail_bin}}}\n",
    )
    wrapper = ToolsWrapper(registry)
    completed = wrapper.run("failtool", check=False)
    assert completed.returncode == 3
    with pytest.raises(FirmstrikeError, match="exited 3"):
        wrapper.run("failtool", check=True)


def test_invalid_registry_rejected(tmp_path: Path) -> None:
    """Malformed registries fail with ConfigurationError."""
    missing_license = _write_registry(
        tmp_path / "bad1.yaml", "version: 1\ntools:\n  x: {mode: sub, binary: sh}\n"
    )
    with pytest.raises(ConfigurationError, match="missing 'license'"):
        ToolsWrapper(missing_license)

    bad_mode = _write_registry(
        tmp_path / "bad2.yaml",
        "version: 1\ntools:\n  x: {license: MIT, mode: sometimes, binary: sh}\n",
    )
    with pytest.raises(ConfigurationError, match="invalid mode"):
        ToolsWrapper(bad_mode)

    not_mapping = _write_registry(tmp_path / "bad3.yaml", "version: 1\ntools: []\n")
    with pytest.raises(ConfigurationError, match="mapping"):
        ToolsWrapper(not_mapping)


def test_env_var_overrides_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """FIRMSTRIKE_TOOLS_YAML takes precedence over discovery."""
    registry = _write_registry(
        tmp_path / "custom.yaml",
        "version: 1\ntools:\n  only: {license: MIT, mode: sub, binary: sh}\n",
    )
    monkeypatch.setenv("FIRMSTRIKE_TOOLS_YAML", str(registry))
    wrapper = ToolsWrapper()
    assert set(wrapper.tools()) == {"only"}
