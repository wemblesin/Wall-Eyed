"""Newline-delimited snapshot reader (osquery snapshot format and collector output)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

MAX_LINE = 4_000_000


def iter_records(path) -> Iterator[dict]:
    p = Path(path)
    if not p.exists():
        return
    with p.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if not line.strip() or len(line) > MAX_LINE:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                yield rec
