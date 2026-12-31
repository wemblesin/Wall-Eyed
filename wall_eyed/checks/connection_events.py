"""checks.connection_events - flag notable connections in native 5156 events."""
from __future__ import annotations

from ..report import Finding

CAP = 10

STAGING_MARKERS = ("\\appdata\\local\\temp\\", "\\downloads\\")


def _inbound(d):
    return str(d).lower() in ("inbound", "%%14592")


def _is_local(addr):
    a = (addr or "").lower()
    if not a:
        return False
    if a in ("::1", "0.0.0.0", "::"):
        return True
    if a.startswith("127.") or a.startswith("10.") or a.startswith("192.168."):
        return True
    if a.startswith("172.") or a.startswith("fe80"):
        return True
    return False


def _is_staging(path):
    return any(m in path for m in STAGING_MARKERS)


def run(cfg, state, sources):
    if not sources.available(sources.signal_for("connection_events")):
        return [Finding("connection_events", "skipped", "connection_events source not configured")]
    events = sources.records("connection_events")
    if not events:
        return [Finding("connection_events", "skipped", "no connection_events records")]

    inbound = 0
    hits = {}
    for e in events:
        d = _inbound(e.get("direction"))
        if d:
            inbound += 1
        src = e.get("src_addr") or ""
        dst = e.get("dst_addr") or ""
        name = e.get("name") or "?"
        path = (e.get("path") or "").lower()

        if d and not _is_local(src):
            key = "inbound_external: " + name + " from " + src + ":" + str(e.get("src_port") or "") + " to " + str(e.get("dst_port") or "")
        elif not d and _is_staging(path) and not _is_local(dst):
            key = "staging_outbound: " + name + " to " + dst + ":" + str(e.get("dst_port") or "")
        else:
            continue
        hits[key] = 1 + hits.get(key, 0)

    ordered = sorted(hits.items(), key=lambda kv: (-kv[1], kv[0]))
    out = [Finding("connection_events", "green", str(len(events)) + " connection event(s) in window (" + str(inbound) + " inbound)")]
    if not ordered:
        out.append(Finding("connection_events", "green", "no notable connections"))
        return out

    for key, n in ordered[:CAP]:
        suffix = " (x" + str(n) + ")" if n > 1 else ""
        out.append(Finding("connection_events", "amber", key + suffix))
    if len(ordered) > CAP:
        out.append(Finding("connection_events", "amber", "and " + str(len(ordered) - CAP) + " more distinct connection(s)"))
    return out
