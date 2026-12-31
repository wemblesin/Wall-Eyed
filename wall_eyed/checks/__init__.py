"""Check registry — each module exposes run(cfg, state, sources) -> list[Finding]."""
from __future__ import annotations

from . import alert_trend, bound_ports, connection_events, disk, docker, log_bloat, network_observer, privacy_tweaks, process_events, scriptblock_events, sentinel_health, services, watermarks

CHECKS = {
    "services": services.run,
    "sentinel_health": sentinel_health.run,
    "watermarks": watermarks.run,
    "alert_trend": alert_trend.run,
    "docker": docker.run,
    "disk": disk.run,
    "process_events": process_events.run,
    "connection_events": connection_events.run,
    "bound_ports": bound_ports.run,
    "scriptblock_events": scriptblock_events.run,
    "network_observer": network_observer.run,
    "log_bloat": log_bloat.run,
    "privacy_tweaks": privacy_tweaks.run,
}


def enabled(cfg: dict, name: str) -> bool:
    """Default-on: a check runs unless the config explicitly disables it.

    This keeps unconfigured sources visible as SKIP lines, so the report
    carries a running tally of what's present versus not initialized.
    """
    block = cfg.get("checks", {}).get(name, {})
    return bool(block.get("enabled", True))
