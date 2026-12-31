"""collectors.services - the osquery services_inventory replacement."""
from __future__ import annotations

import subprocess

from ..tools import system_binary


def collect() -> list[dict]:
    try:
        out = subprocess.run(
            [system_binary("sc"), "query", "type=", "service", "state=", "all"],
            capture_output=True, text=True, timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []

    rows, current = [], None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("SERVICE_NAME:"):
            current = {"name": line.split(":", 1)[1].strip(),
                       "path": "", "start_type": ""}
            rows.append(current)
        elif current and line.startswith("START_TYPE"):
            value = line.split(":", 1)[1].strip().lower()
            current["start_type"] = value.split()[0] if value else ""
    return rows
