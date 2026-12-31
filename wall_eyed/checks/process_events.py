"""checks.process_events - flag suspicious cmdlines in native 4688 events."""
from __future__ import annotations

from ..report import Finding

RULES = [
    ("download_cradle", ("downloadstring", "invoke-expression", "iex(", "net.webclient", "start-bitstransfer")),
    ("lolbin_download", ("certutil", "mshta", "regsvr32", "bitsadmin")),
    ("hidden_window", ("-windowstyle hidden", "-w hidden", "-w 1")),
]

ENCODED_FLAGS = ("-enc", "-ec", "-encodedcommand", "--encodedcommand", "-e")


def _tokens(cmd):
    return cmd.replace(chr(34), " ").split()


def _looks_b64(tok):
    if len(tok) < 20:
        return False
    return all(c.isalnum() or c in "+/=" for c in tok)


def _encoded_command(cmd):
    toks = _tokens(cmd)
    for i, t in enumerate(toks):
        if t in ENCODED_FLAGS and i + 1 < len(toks) and _looks_b64(toks[i + 1]):
            return True
    return False


def run(cfg, state, sources):
    events = sources.records("process_events")
    if not events:
        return [Finding("process_events", "skipped", "no process_events records")]

    out = [Finding("process_events", "green", str(len(events)) + " process creation event(s) in window")]
    flagged = 0
    for e in events:
        cmd = (e.get("cmdline") or "").lower()
        if not cmd:
            continue
        hit = None
        if _encoded_command(cmd):
            hit = "encoded_command"
        else:
            for name, needles in RULES:
                if any(n in cmd for n in needles):
                    hit = name
                    break
        if hit:
            flagged += 1
            out.append(Finding("process_events", "amber", hit + ": " + (e.get("name") or "?") + " :: " + cmd[:120]))
    if flagged == 0:
        out.append(Finding("process_events", "green", "no suspicious command lines"))
    return out
