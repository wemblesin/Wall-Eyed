"""collectors.processes — the osquery `processes_running` replacement."""
from __future__ import annotations

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None


def collect() -> list[dict]:
    if psutil is None:
        return []
    rows = []
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        info = proc.info
        rows.append({
            "pid": str(info.get("pid", "")),
            "name": info.get("name") or "",
            "path": info.get("exe") or "",
            "cmdline": " ".join(info.get("cmdline") or []),
        })
    return rows
