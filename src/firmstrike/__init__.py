"""FIRMSTRIKE — offensive firmware & embedded systems security platform.

White-hat only: every network/hardware action passes through the PolicyEngine
and is recorded in the tamper-evident audit log. See README.md.
"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__: str = version("firmstrike")
except PackageNotFoundError:  # pragma: no cover - source tree without install
    __version__ = "0.13.0"

__all__ = ["__version__"]
