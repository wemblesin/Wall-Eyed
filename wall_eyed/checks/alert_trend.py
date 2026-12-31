from __future__ import annotations

from ..config import resolve_path
from ..report import Finding


def run(cfg, state, sources) -> list[Finding]:
    path = resolve_path(cfg, "alerts")
    if not (path and path.exists()):
        return [Finding("alert_trend", "skipped", "alerts.jsonl not found")]

    size_kb = path.stat().st_size / 1024
    prev = state.get("alerts_kb")
    limit = cfg["thresholds"].get("alert_growth_amber_kb", 50)

    if prev is None:
        state["alerts_kb"] = size_kb
        return [Finding("alert_trend", "skipped",
                        f"baseline established at {size_kb:.0f} KB", str(path))]

    growth = size_kb - prev
    state["alerts_kb"] = size_kb
    severity = "amber" if growth > limit else "green"
    return [Finding("alert_trend", severity,
                    f"alerts grew {growth:+.0f} KB since last run (now {size_kb:.0f} KB)",
                    str(path))]
