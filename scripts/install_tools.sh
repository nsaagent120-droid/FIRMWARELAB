#!/usr/bin/env bash
# FIRMSTRIKE — external OSS tool detector / installer
#
# Usage:
#   bash scripts/install_tools.sh            # detect only (default, safe, offline)
#   bash scripts/install_tools.sh --check    # same as default
#   bash scripts/install_tools.sh --install  # install missing tools (apt/pip, needs rights)
#
# Golden rule reminder: GPL/AGPL/LGPL tools are installed as *binaries* and
# invoked via subprocess only (see firmstrike.tools.yaml). Nothing here is
# ever linked into the Python distribution.
set -euo pipefail

MODE="check"
if [[ "${1:-}" == "--install" ]]; then
  MODE="install"
elif [[ "${1:-}" == "--check" || "${1:-}" == "" ]]; then
  MODE="check"
else
  echo "usage: $0 [--check|--install]" >&2
  exit 2
fi

# tool|apt package (empty = detect only / manual install)|pip package (empty = none)
TOOL_SPECS=(
  "binwalk|binwalk|"
  "unblob||unblob"
  "unsquashfs|squashfs-tools|"
  "jefferson||jefferson"
  "ubireader_extract_images||ubi_reader"
  "trufflehog||"
  "gitleaks||"
  "checksec|checksec|"
  "cve-bin-tool||cve-bin-tool"
  "syft||"
  "grype||"
  "analyzeHeadless||"
  "r2|radare2|"
  "rizin|rizin|"
  "cwe_checker||"
  "qemu-arm-static|qemu-user-static|"
  "qemu-system-arm|qemu-system-arm|"
  "gdb-multiarch|gdb-multiarch|"
  "gdbserver|gdb-multiarch|"
  "afl-fuzz|afl++|"
  "honggfuzz|honggfuzz|"
  "nmap|nmap|"
  "masscan|masscan|"
  "mosquitto-clients|mosquitto-clients|"
  "hashcat|hashcat|"
  "openssl|openssl|"
  "pandoc|pandoc|"
  "weasyprint||weasyprint"
  "docker|docker.io|"
  "one_gadget||one_gadget"
  "ropper||ropper"
  "frida||"
)

found=0
missing=0
missing_names=()
missing_hints=()

printf "%-28s %-8s %s\n" "TOOL" "STATUS" "LOCATION / HINT"
printf "%-28s %-8s %s\n" "----" "------" "--------------"

for spec in "${TOOL_SPECS[@]}"; do
  IFS='|' read -r tool apt_pkg pip_pkg <<<"$spec"
  if command -v "$tool" >/dev/null 2>&1; then
    printf "%-28s %-8s %s\n" "$tool" "OK" "$(command -v "$tool")"
    found=$((found + 1))
    continue
  fi
  hint=""
  if [[ -n "$apt_pkg" ]]; then
    hint="apt install $apt_pkg"
  fi
  if [[ -n "$pip_pkg" ]]; then
    if [[ -n "$hint" ]]; then hint="$hint  |  "; fi
    hint="${hint}pip install --user $pip_pkg"
  fi
  if [[ -z "$hint" ]]; then
    hint="manual install (see docs/licenses.md / upstream releases)"
  fi
  printf "%-28s %-8s %s\n" "$tool" "MISSING" "$hint"
  missing=$((missing + 1))
  missing_names+=("$tool")
  missing_hints+=("$hint")
done

# Ghidra: not on PATH by convention — honour GHIDRA_INSTALL_DIR
if [[ -z "${GHIDRA_INSTALL_DIR:-}" ]]; then
  echo "note: set GHIDRA_INSTALL_DIR to your Ghidra install (analyzeHeadless)"
fi

echo
echo "summary: $found found, $missing missing (mode: $MODE)"

if [[ "$MODE" == "install" ]]; then
  if ! command -v apt-get >/dev/null 2>&1; then
    echo "error: --install currently supports apt-based systems only" >&2
    exit 1
  fi
  SUDO=""
  if [[ "$(id -u)" -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
      SUDO="sudo"
    else
      echo "error: need root or sudo to apt-install" >&2
      exit 1
    fi
  fi
  apt_pkgs=()
  for spec in "${TOOL_SPECS[@]}"; do
    IFS='|' read -r tool apt_pkg pip_pkg <<<"$spec"
    if ! command -v "$tool" >/dev/null 2>&1 && [[ -n "$apt_pkg" ]]; then
      apt_pkgs+=("$apt_pkg")
    fi
  done
  if [[ ${#apt_pkgs[@]} -gt 0 ]]; then
    echo "installing via apt: ${apt_pkgs[*]}"
    $SUDO apt-get update -qq
    $SUDO apt-get install -y "${apt_pkgs[@]}"
  fi
  pip_pkgs=()
  for spec in "${TOOL_SPECS[@]}"; do
    IFS='|' read -r tool apt_pkg pip_pkg <<<"$spec"
    if ! command -v "$tool" >/dev/null 2>&1 && [[ -n "$pip_pkg" ]]; then
      pip_pkgs+=("$pip_pkg")
    fi
  done
  if [[ ${#pip_pkgs[@]} -gt 0 ]]; then
    echo "installing via pip: ${pip_pkgs[*]}"
    python3 -m pip install --user "${pip_pkgs[@]}"
  fi
  echo "re-run 'bash scripts/install_tools.sh --check' to verify"
fi

exit 0
