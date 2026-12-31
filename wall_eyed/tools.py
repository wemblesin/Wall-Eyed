# tools - resolve the external binaries Wall-Eyed invokes to absolute paths.
#
# Every subprocess call site takes its executable from here.
# System binaries (sc, wevtutil) come from SystemRoot/System32;
# docker comes from config tools.docker or a known install location.
# A bare name is returned only when no absolute candidate exists.
from __future__ import annotations

import os


def system_binary(name):
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or ("C:" + os.sep + "Windows")
    cand = os.path.join(root, "System32", name + ".exe")
    if os.path.isfile(cand):
        return cand
    return name


def _docker_candidates():
    pf = os.environ.get("ProgramFiles")
    lad = os.environ.get("LOCALAPPDATA")
    out = []
    if pf:
        out.append(os.path.join(pf, "Docker", "Docker", "resources", "bin", "docker.exe"))
    if lad:
        out.append(os.path.join(lad, "Programs", "DockerDesktop", "resources", "bin", "docker.exe"))
    return out


def docker_binary(cfg):
    configured = ((cfg or {}).get("tools") or {}).get("docker")
    if configured:
        return configured
    for cand in _docker_candidates():
        if os.path.isfile(cand):
            return cand
    return "docker"
