"""python -m wall_eyed --config config.json"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import config, report, state
from .checks import CHECKS, enabled
from .sources import Sources


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="wall_eyed", description="Wall-Eyed stack health verdict")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--check", action="append", help="run only this check (repeatable)")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--no-save", action="store_true", help="do not update the baseline")
    args = parser.parse_args(argv)

    if not Path(args.config).exists():
        print(f"config not found: {args.config}", file=sys.stderr)
        return 2

    cfg = config.load(args.config)
    baseline_path = config.resolve_path(cfg, "baseline")
    baseline = state.load(baseline_path)
    sources = Sources(cfg)

    names = args.check or [n for n in CHECKS if enabled(cfg, n)]
    findings = []
    for name in names:
        fn = CHECKS.get(name)
        if fn is None:
            print(f"unknown check: {name}", file=sys.stderr)
            continue
        try:
            findings.extend(fn(cfg, baseline, sources))
        except Exception as exc:
            findings.append(report.Finding(name, "amber", f"check raised: {exc!r}"))

    if not args.no_save:
        state.save(baseline_path, baseline)

    if args.json:
        print(json.dumps({"verdict": report.verdict(findings),
                          "findings": report.as_dict(findings)}, indent=2))
    else:
        print(report.render(cfg, findings))

    out_path = cfg.get("output", {}).get("write_to")
    if out_path:
        Path(out_path).write_text(report.render(cfg, findings), encoding="utf-8")
    return report.exit_code(findings)


if __name__ == "__main__":
    raise SystemExit(main())
