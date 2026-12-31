"""watermarks — stub for v0.1."""
from __future__ import annotations

from ..report import Finding


def run(cfg, state, sources) -> list[Finding]:
    return [Finding("watermarks", "skipped", "watermarks check not implemented in v0.1")]
