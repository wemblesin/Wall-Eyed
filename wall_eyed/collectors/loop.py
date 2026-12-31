"""collectors.loop — tick loop writing snapshot records in osquery's shape."""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import binds, connections, events, powershell, processes, runkeys, services

QUERIES = {
    "processes_running": processes.collect,
    "services_inventory": services.collect,
    "registry_run_keys": runkeys.collect,
    "process_events": events.collect,
    "connection_events": connections.collect,
    "bound_ports": binds.collect,
    "scriptblock_events": powershell.collect,
}


def write_once(cfg: dict) -> None:
    out = cfg.get("collectors", {}).get("output")
    if not out:
        return
    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    enabled = cfg.get("collectors", {}).get("queries", list(QUERIES))
    with path.open("a", encoding="utf-8") as fh:
        for name in enabled:
            fn = QUERIES.get(name)
            if fn is None:
                continue
            fh.write(json.dumps({"name": name, "snapshot": fn()}) + "\n")


def run(cfg: dict) -> None:  # pragma: no cover
    interval = int(cfg.get("collectors", {}).get("interval_seconds", 1800))
    while True:
        write_once(cfg)
        time.sleep(interval)
