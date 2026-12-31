"""collectors.runkeys — the osquery `registry_run_keys` replacement."""
from __future__ import annotations

import winreg

RUN_PATHS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
]


def _enum(hive, subkey: str) -> list[dict]:
    rows = []
    try:
        with winreg.OpenKey(hive, subkey) as key:
            index = 0
            while True:
                try:
                    name, data, _type = winreg.EnumValue(key, index)
                except OSError:
                    break
                rows.append({"key": subkey, "name": name, "data": str(data)})
                index += 1
    except OSError:
        pass
    return rows


def collect() -> list[dict]:
    rows = []
    for hive, subkey in RUN_PATHS:
        rows.extend(_enum(hive, subkey))
    return rows
