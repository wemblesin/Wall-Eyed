"""Config loading, defaults, and stack-mode resolution."""
from __future__ import annotations

import json
from pathlib import Path

SCHEMA_VERSION = "0.1"

MODE_SOURCES = {
    "full": {"inventory": "osquery", "events": "sysmon",
             "network": "snetd", "powershell": "native"},
    "standalone": {"inventory": "collector", "events": "native",
                   "network": "native", "powershell": "native"},
}

DEFAULTS: dict = {
    "schema_version": SCHEMA_VERSION,
    "machine": "default",
    "stack_mode": "full",
    "paths": {
        "audit_dir": None, "alerts": None, "watcher_state": None,
        "sentinel_out": None, "osquery_log_dir": None,
        "osquery_snapshots": None, "snetd_log": None, "baseline": None, "feeds_dir": None,
    },
    "thresholds": {
        "alert_growth_amber_kb": 50,
        "state_fresh_seconds": 300,
        "bound_ports_ttl_hours": 168,
        "disk_delta_gb": 10,
        "snetd_feed_stale_hours": 13,
        "log_bloat": {
            "alerts": {"amber_kb": 5120, "rotate_kb": 20480},
            "sentinel_out": {"amber_kb": 2048, "rotate_kb": 10240},
            "snapshots": {"amber_kb": 25600, "rotate_kb": 102400},
            "snetd": {"amber_kb": 2048, "rotate_kb": 10240},
        },
    },
    "sources": {
        "inventory": {"type": "osquery"}, "events": {"type": "sysmon"},
        "network": {"type": "snetd"}, "powershell": {"type": "native"},
    },
    "native_events": {"enabled": False, "lookback_minutes": 15, "max_events": 500},
    "collectors": {
        "enabled": False, "output": None, "interval_seconds": 1800,
        "queries": ["processes_running", "services_inventory", "registry_run_keys"],
    },
    "tools": {"docker": None},
    "checks": {},
    "output": {"format": "text", "write_to": None},
}


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load(path) -> dict:
    # utf-8-sig tolerates a UTF-8 BOM (PowerShell 5.1's Set-Content -Encoding UTF8 adds one)
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    cfg = _merge(DEFAULTS, raw)
    apply_mode(cfg, raw)
    return cfg


def apply_mode(cfg: dict, raw=None) -> dict:
    mode = cfg.get("stack_mode", "full")
    explicit = set(raw.get("sources", {}).keys()) if isinstance(raw, dict) and isinstance(raw.get("sources"), dict) else set()
    if mode in MODE_SOURCES:
        for signal, source_type in MODE_SOURCES[mode].items():
            if signal not in explicit:
                cfg["sources"][signal] = {"type": source_type}
    return cfg


def resolve_path(cfg: dict, key: str):
    value = cfg.get("paths", {}).get(key)
    return Path(value) if value else None
