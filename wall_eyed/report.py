"""Findings, verdict, and rendering."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Iterable

SEVERITY_RANK = {"green": 0, "amber": 1, "red": 2}


@dataclass
class Finding:
    check: str
    severity: str = "green"
    message: str = ""
    source: str = ""


def verdict(findings: Iterable[Finding]) -> str:
    worst = 0
    for f in findings:
        if f.severity == "skipped":
            continue
        worst = max(worst, SEVERITY_RANK.get(f.severity, 0))
    return {0: "GREEN", 1: "AMBER", 2: "RED"}[worst]


def render(cfg: dict, findings: list[Finding]) -> str:
    lines = [f"Wall-Eyed — {cfg.get('machine', 'default')} — {verdict(findings)}", "=" * 60]
    for f in findings:
        if f.severity == "skipped":
            continue
        mark = {"green": "OK  ", "amber": "WARN", "red": "FAIL"}.get(f.severity, "??  ")
        lines.append(f"{mark} [{f.check}] {f.message}")
        if f.source:
            lines.append(f"        source: {f.source}")
    for f in findings:
        if f.severity == "skipped":
            lines.append(f"SKIP [{f.check}] {f.message}")
    lines.append("=" * 60)
    lines.append(f"VERDICT: {verdict(findings)}")
    return "\n".join(lines)


def as_dict(findings: list[Finding]) -> list[dict]:
    return [asdict(f) for f in findings]

EXIT_CODES = {"GREEN": 0, "AMBER": 1, "RED": 2}

def exit_code(findings):
    return EXIT_CODES.get(verdict(findings), 0)
