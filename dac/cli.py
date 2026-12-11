"""CLI: validate rules and replay telemetry. Exit non-zero on miss or FP."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .sigma import load_rules, SigmaRule
from .replay import read_events, replay, format_result


def _validate(rules: list[SigmaRule]) -> list[str]:
    errors = []
    seen_ids: dict[str, str] = {}
    for r in rules:
        if not r.id:
            errors.append(f"{r.path}: rule '{r.title}' is missing an id")
        elif r.id in seen_ids:
            errors.append(f"{r.path}: duplicate id {r.id} (also {seen_ids[r.id]})")
        else:
            seen_ids[r.id] = r.title
        try:
            r.matches({})  # condition must at least parse against an empty event
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{r.path}: bad condition — {exc}")
    return errors


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dac", description="Detection-as-code: validate and replay Sigma rules.")
    p.add_argument("--rules", type=Path, default=Path("rules"))
    p.add_argument("--positives", type=Path, help="JSONL of malicious events (with _expect)")
    p.add_argument("--benign", type=Path, help="JSONL of benign events that must not fire")
    args = p.parse_args(argv)

    rules = load_rules(args.rules)
    print(f"loaded {len(rules)} rule(s) from {args.rules}")

    errors = _validate(rules)
    if errors:
        print("VALIDATION FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 2

    positives = read_events(args.positives) if args.positives else []
    benign = read_events(args.benign) if args.benign else []
    result = replay(rules, positives, benign)
    print(format_result(result))
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
