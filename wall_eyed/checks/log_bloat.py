"""checks.log_bloat - size thresholds for the logs the stack writes."""
from __future__ import annotations

from ..config import resolve_path
from ..report import Finding

TARGETS = (
    ("alerts", "alerts"),
    ("sentinel_out", "sentinel_out"),
    ("snapshots", "osquery_snapshots"),
    ("snetd", "snetd_log"),
)


def run(cfg, state, sources):
    limits = cfg.get("thresholds", {}).get("log_bloat", {})
    out = []
    for key, path_key in TARGETS:
        path = resolve_path(cfg, path_key)
        if not (path and path.exists()):
            out.append(Finding("log_bloat", "skipped", key + " not found"))
            continue
        kb = path.stat().st_size / 1024
        lim = limits.get(key, {})
        amber = lim.get("amber_kb", 5120)
        rotate = lim.get("rotate_kb", amber * 4)
        if kb >= rotate:
            msg = key + " at " + str(int(kb)) + " KB - past rotate (" + str(rotate) + " KB)"
            out.append(Finding("log_bloat", "amber", msg, str(path)))
        elif kb >= amber:
            msg = key + " at " + str(int(kb)) + " KB - over " + str(amber) + " KB"
            out.append(Finding("log_bloat", "amber", msg, str(path)))
        else:
            out.append(Finding("log_bloat", "green", key + " at " + str(int(kb)) + " KB", str(path)))
    return out
