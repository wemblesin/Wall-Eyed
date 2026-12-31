# checks.watermarks - high-water marks: the peaks each metric has reached.
#
# The other checks report the present against the last run; this one keeps the
# all-time high-water for log sizes and the low-water for free disk, so a single
# line consolidates what has ever been seen.
from __future__ import annotations

import shutil

from ..config import resolve_path
from ..report import Finding

LOG_TARGETS = (
    ("alerts", "alerts"),
    ("sentinel_out", "sentinel_out"),
    ("snapshots", "osquery_snapshots"),
    ("snetd", "snetd_log"),
)


def run(cfg, state, sources) -> list[Finding]:
    marks = state.setdefault("watermarks", {})
    parts = []
    fresh = []

    for key, path_key in LOG_TARGETS:
        path = resolve_path(cfg, path_key)
        if not (path and path.exists()):
            continue
        kb = path.stat().st_size / 1024
        peak = marks.get(key)
        if peak is None:
            marks[key] = kb
            peak = kb
        elif kb > peak:
            marks[key] = kb
            peak = kb
            fresh.append(key)
        parts.append(key + " " + str(int(peak)) + " KB")

    drive = cfg.get("checks", {}).get("disk", {}).get("drive", "C:")
    try:
        free_gb = shutil.disk_usage(drive + chr(92)).free / (1024 ** 3)
    except OSError:
        free_gb = None

    if free_gb is not None:
        low = marks.get("disk_free_gb_low")
        if low is None or free_gb < low - 0.05:
            marks["disk_free_gb_low"] = free_gb
            low = free_gb
            fresh.append("disk")
        parts.append("disk low " + format(low, ".1f") + " GB")

    if not parts:
        return [Finding("watermarks", "skipped", "no log paths or drive configured")]

    msg = "high-water: " + ", ".join(parts)
    if fresh:
        msg = msg + " (new this run: " + ", ".join(fresh) + ")"
    return [Finding("watermarks", "green", msg)]
