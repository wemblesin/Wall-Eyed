"""checks.bound_ports - listener inventory from native 5158 events."""
from __future__ import annotations

from ..report import Finding

EPHEMERAL_MIN = 49152


def _port(e):
    p = str(e.get("local_port") or "").strip()
    return int(p) if p.isdigit() else None


def run(cfg, state, sources):
    if not sources.available(sources.signal_for("bound_ports")):
        return [Finding("bound_ports", "skipped", "bound_ports source not configured")]
    events = sources.records("bound_ports")
    if not events:
        return [Finding("bound_ports", "skipped", "no bound_ports records")]

    listeners = set()
    ephemeral = 0
    for e in events:
        port = _port(e)
        if port is None or port == 0:
            continue
        if port >= EPHEMERAL_MIN:
            ephemeral += 1
            continue
        listeners.add((e.get("local_addr") or "") + ":" + str(port))

    prev = state.get("bound_ports")
    state["bound_ports"] = sorted(listeners)

    out = [Finding("bound_ports", "green", str(len(listeners)) + " listening port(s) in window (" + str(ephemeral) + " ephemeral ignored)")]
    if prev is None:
        out.append(Finding("bound_ports", "green", "baseline established"))
        return out

    added = sorted(listeners - set(prev))
    if added:
        for a in added[:10]:
            out.append(Finding("bound_ports", "amber", "new listener: " + a))
        if len(added) > 10:
            out.append(Finding("bound_ports", "amber", "and " + str(len(added) - 10) + " more new listener(s)"))
    else:
        out.append(Finding("bound_ports", "green", "no new listening ports since baseline"))
    return out
