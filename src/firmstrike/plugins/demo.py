"""Demo plugin used by the registry tests and the ``firmstrike plugins`` demo.

Licence: MIT (permissive) — safe to import in-process. The registry
demonstrates copyleft isolation by pointing a GPL-declared entry at this
same callable and forcing the subprocess path.
"""

from __future__ import annotations

from typing import Any


def run(payload: dict[str, Any]) -> dict[str, Any]:
    """Echo the payload with a marker — proves in/out of process."""
    return {"plugin": "firmstrike.demo", "echo": payload}
