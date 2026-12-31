"""Source facade: checks ask for signals, never for a product by name."""
from __future__ import annotations

from pathlib import Path

from .snapshots import iter_records

NATIVE_QUERIES = (
    "process_events",
    "connection_events",
    "bound_ports",
    "scriptblock_events",
)


class Sources:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self._latest = {}

    def _snapshot_path(self):
        cfg = self.cfg
        if cfg["sources"].get("inventory", {}).get("type") == "collector":
            out = cfg.get("collectors", {}).get("output")
            return Path(out) if out else None
        value = cfg.get("paths", {}).get("osquery_snapshots")
        return Path(value) if value else None

    def _collector_path(self):
        out = self.cfg.get("collectors", {}).get("output")
        return Path(out) if out else None

    def _paths_for(self, name):
        # Inventory queries come from the osquery snapshot log (or the
        # collector file when inventory is collector). Native-event queries
        # (4688/5156/5158/4104) always come from the collector output file,
        # because osquery snapshots never carry them.
        paths = []
        main = self._snapshot_path()
        if main:
            paths.append(main)
        if name in NATIVE_QUERIES:
            extra = self._collector_path()
            if extra and extra not in paths:
                paths.append(extra)
        return paths

    def records(self, name):
        if name in self._latest:
            return self._latest[name]
        rows = []
        for path in self._paths_for(name):
            if path and path.exists():
                for rec in iter_records(path):
                    if rec.get("name") == name and isinstance(rec.get("snapshot"), list):
                        rows = rec["snapshot"]
        self._latest[name] = rows
        return rows

    def processes(self):
        rows = self.records("processes_running")
        return [str(r.get("name", "")).lower() for r in rows if isinstance(r, dict)]

    def signal_for(self, name):
        """Map a query name to its configured signal (for available())."""
        if name in ("processes_running", "services_inventory", "registry_run_keys"):
            return "inventory"
        if name in ("connection_events", "bound_ports"):
            return "network"
        if name == "scriptblock_events":
            return "powershell"
        if name == "process_events":
            return "events"
        return "none"

    def available(self, signal):
        return self.cfg.get("sources", {}).get(signal, {}).get("type", "none") != "none"
