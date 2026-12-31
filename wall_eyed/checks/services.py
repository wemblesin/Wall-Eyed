from __future__ import annotations

from ..report import Finding


def run(cfg, state, sources) -> list[Finding]:
    watch = cfg.get("checks", {}).get("services", {}).get("watch", [])
    if not watch:
        return [Finding("services", "skipped", "no process list configured")]
    names = set(sources.processes())
    if not names:
        return [Finding("services", "skipped", "inventory source returned no processes")]

    out = []
    for wanted in watch:
        if wanted.lower() in names:
            out.append(Finding("services", "green", f"{wanted} running"))
        else:
            out.append(Finding("services", "amber", f"{wanted} NOT found in process inventory"))
    return out
