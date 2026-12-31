from __future__ import annotations

import time

from ..config import resolve_path
from ..report import Finding


def _current_run_lines(path):
    """Lines written by the current sentinel process.

    sentinel.out is appended across restarts; the process banner marks each run.
    Slice from the last banner so a previous run's errors do not stick forever.
    """
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    start = 0
    for i, l in enumerate(lines):
        if "SENTINEL" in l and "running" in l:
            start = i
    return lines[start:]


def _loop_error_lines(lines):
    """Lines sentinel wrote for an uncaught loop exception.

    sentinel prints "loop error (continuing): ..." to stderr.
    Older builds/tests used the underscore form, so accept both.
    """
    return [l for l in lines if "loop error" in l or "loop_error" in l]


def run(cfg, state, sources) -> list[Finding]:
    out = []
    sentinel_out = resolve_path(cfg, "sentinel_out")
    state_file = resolve_path(cfg, "watcher_state")

    if sentinel_out and sentinel_out.exists():
        errors = _loop_error_lines(_current_run_lines(sentinel_out))
        if errors:
            out.append(Finding("sentinel_health", "red",
                               str(len(errors)) + " loop error line(s) in current sentinel run",
                               str(sentinel_out)))
        else:
            out.append(Finding("sentinel_health", "green", "no loop errors in current run",
                               str(sentinel_out)))
    else:
        out.append(Finding("sentinel_health", "skipped", "sentinel.out not found"))

    if state_file and state_file.exists():
        age = time.time() - state_file.stat().st_mtime
        limit = cfg["thresholds"].get("state_fresh_seconds", 300)
        if age > limit:
            out.append(Finding("sentinel_health", "amber",
                               "watcher_state is " + str(int(age)) + "s old (limit " + str(limit) + "s)",
                               str(state_file)))
        else:
            out.append(Finding("sentinel_health", "green", "watcher_state is fresh",
                               str(state_file)))
    else:
        out.append(Finding("sentinel_health", "skipped", "watcher_state not found"))
    return out
