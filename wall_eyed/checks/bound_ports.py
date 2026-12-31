# checks.bound_ports - listener inventory from native 5158 events.
from __future__ import annotations

import time

from ..report import Finding

EPHEMERAL_MIN = 49152
DEFAULT_TTL_HOURS = 168


def _port(e):
    p = str(e.get("local_port") or "").strip()
    return int(p) if p.isdigit() else None


def _ttl_hours(cfg):
    try:
        return float(cfg.get("thresholds", {}).get("bound_ports_ttl_hours", DEFAULT_TTL_HOURS))
    except (TypeError, ValueError):
        return DEFAULT_TTL_HOURS


# Baseline is {listener: last_seen_epoch}. v0.1 stored a plain list with no
# timestamps; those entries carry over as last-seen-now so an existing
# baseline does not re-alert on upgrade.
def _load_baseline(raw, now):
    if raw is None:
        return None
    if isinstance(raw, dict):
        out = {}
        for k, v in raw.items():
            try:
                out[str(k)] = float(v)
            except (TypeError, ValueError):
                out[str(k)] = now
        return out
    if isinstance(raw, list):
        return {str(x): now for x in raw}
    return None


def run(cfg, state, sources) -> list[Finding]:
    if not sources.available(sources.signal_for("bound_ports")):
        return [Finding("bound_ports", "skipped", "bound_ports source not configured")]
    events = sources.records("bound_ports")
    if not events:
        return [Finding("bound_ports", "skipped", "no bound_ports records")]

    now = time.time()
    ttl = _ttl_hours(cfg) * 3600.0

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

    out = [Finding("bound_ports", "green", str(len(listeners)) + " listening port(s) in window (" + str(ephemeral) + " ephemeral ignored)")]
    prev = _load_baseline(state.get("bound_ports"), now)
    if prev is None:
        state["bound_ports"] = {l: now for l in listeners}
        out.append(Finding("bound_ports", "green", "baseline established"))
        return out

    stale = [k for k, seen in prev.items() if now - seen > ttl and k not in listeners]
    # retire only entries that are stale AND gone this run; a stale entry that is still listening just gets refreshed below
    for k in stale:
        del prev[k]

    added = sorted(l for l in listeners if l not in prev)
    for l in listeners:
        prev[l] = now
    state["bound_ports"] = prev

    if added:
        for a in added[:10]:
            out.append(Finding("bound_ports", "amber", "new listener: " + a))
        if len(added) > 10:
            out.append(Finding("bound_ports", "amber", "and " + str(len(added) - 10) + " more new listener(s)"))
    else:
        out.append(Finding("bound_ports", "green", "no new listening ports since baseline"))
    if stale:
        out.append(Finding("bound_ports", "green", "retired " + str(len(stale)) + " stale listener(s) after " + str(int(ttl / 3600)) + " h TTL"))
    return out
