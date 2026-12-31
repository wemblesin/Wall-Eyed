# collectors.services - the osquery services_inventory replacement.
# sc query lists the services the SCM knows about; the per-service path and
# start type come from the registry Services key (no extra subprocess).
from __future__ import annotations

import subprocess

from ..tools import system_binary

try:
    import winreg
except ImportError:  # non-Windows
    winreg = None

BS = chr(92)
_SERVICES_KEY = "SYSTEM" + BS + "CurrentControlSet" + BS + "Services" + BS

_START_TYPES = {0: "boot", 1: "system", 2: "auto", 3: "demand", 4: "disabled"}


def _reg_service(name):
    if winreg is None:
        return "", ""
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _SERVICES_KEY + name)
    except OSError:
        return "", ""
    with key:
        try:
            path = str(winreg.QueryValueEx(key, "ImagePath")[0])
        except OSError:
            path = ""
        try:
            start = winreg.QueryValueEx(key, "Start")[0]
        except OSError:
            start = None
        label = _START_TYPES.get(start, "")
        if label == "auto":
            try:
                if winreg.QueryValueEx(key, "DelayedAutoStart")[0]:
                    label = "auto_delayed"
            except OSError:
                pass
    return path, label


def collect() -> list[dict]:
    try:
        out = subprocess.run(
            [system_binary("sc"), "query", "type=", "service", "state=", "all"],
            capture_output=True, text=True, timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []

    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("SERVICE_NAME:"):
            continue
        name = line.split(":", 1)[1].strip()
        path, start_type = _reg_service(name)
        rows.append({"name": name, "path": path, "start_type": start_type})
    return rows
