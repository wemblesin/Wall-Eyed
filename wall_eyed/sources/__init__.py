"""Source facade: checks ask for signals, never for a product by name."""
from __future__ import annotations

from pathlib import Path

from .snapshots import iter_records


class Sources:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self._latest: dict[str, list] = {}

    def _snapshot_path(self):
        cfg = self.cfg
        if cfg["sources"].get("inventory", {}).get("type") == "collector":
            out = cfg.get("collectors", {}).get("output")
            return Path(out) if out else None
        value = cfg.get("paths", {}).get("osquery_snapshots")
        return Path(value) if value else None

    def records(self, name: str) -> list[dict]:
        if name in self._latest:
            return self._latest[name]
        path = self._snapshot_path()
        rows: list[dict] = []
        if path and path.exists():
            for rec in iter_records(path):
                if rec.get("name") == name and isinstance(rec.get("snapshot"), list):
                    rows = rec["snapshot"]
        self._latest[name] = rows
        return rows

    def processes(self) -> list[str]:
        rows = self.records("processes_running")
        return [str(r.get("name", "")).lower() for r in rows if isinstance(r, dict)]

    def available(self, signal: str) -> bool:
        return self.cfg.get("sources", {}).get(signal, {}).get("type", "none") != "none"
