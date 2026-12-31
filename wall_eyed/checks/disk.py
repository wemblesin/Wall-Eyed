from __future__ import annotations

import shutil

from ..report import Finding


def run(cfg, state, sources) -> list[Finding]:
    drive = cfg.get("checks", {}).get("disk", {}).get("drive", "C:")
    try:
        free_gb = shutil.disk_usage(drive + "\\").free / (1024 ** 3)
    except OSError:
        return [Finding("disk", "skipped", f"{drive} not readable")]

    prev = state.get("disk_free_gb")
    state["disk_free_gb"] = free_gb
    limit = cfg["thresholds"].get("disk_delta_gb", 10)

    if prev is None:
        return [Finding("disk", "green", f"{free_gb:.1f} GB free (baseline)", drive)]

    delta = free_gb - prev
    severity = "amber" if delta < -limit else "green"
    return [Finding("disk", severity,
                    f"{free_gb:.1f} GB free ({delta:+.1f} GB since last run)", drive)]
