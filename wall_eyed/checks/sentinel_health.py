from __future__ import annotations

import time

from ..config import resolve_path
from ..report import Finding


def run(cfg, state, sources) -> list[Finding]:
    out = []
    sentinel_out = resolve_path(cfg, "sentinel_out")
    state_file = resolve_path(cfg, "watcher_state")

    if sentinel_out and sentinel_out.exists():
        errors = [l for l in sentinel_out.read_text(encoding="utf-8", errors="ignore").splitlines()
                  if "loop_error" in l]
        if errors:
            out.append(Finding("sentinel_health", "red",
                               f"{len(errors)} loop error line(s) in sentinel.out",
                               str(sentinel_out)))
        else:
            out.append(Finding("sentinel_health", "green", "no loop errors", str(sentinel_out)))
    else:
        out.append(Finding("sentinel_health", "skipped", "sentinel.out not found"))

    if state_file and state_file.exists():
        age = time.time() - state_file.stat().st_mtime
        limit = cfg["thresholds"].get("state_fresh_seconds", 300)
        if age > limit:
            out.append(Finding("sentinel_health", "amber",
                               f"watcher_state is {int(age)}s old (limit {limit}s)",
                               str(state_file)))
        else:
            out.append(Finding("sentinel_health", "green", "watcher_state is fresh",
                               str(state_file)))
    else:
        out.append(Finding("sentinel_health", "skipped", "watcher_state not found"))
    return out
