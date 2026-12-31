from __future__ import annotations

import subprocess

from ..report import Finding
from ..tools import docker_binary


def run(cfg, state, sources) -> list[Finding]:
    watch = cfg.get("checks", {}).get("docker", {}).get("watch", [])
    if not watch:
        return [Finding("docker", "skipped", "no containers configured")]
    try:
        out = subprocess.run([docker_binary(cfg), "ps", "--format", "{{.Names}} {{.Status}}"],
                             capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return [Finding("docker", "skipped", "docker CLI unavailable")]

    status = {}
    for line in out.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            status[parts[0]] = parts[1]

    findings = []
    for name in watch:
        if name in status:
            findings.append(Finding("docker", "green", name + ": " + status[name]))
        else:
            findings.append(Finding("docker", "amber", name + " container not running"))
    return findings
