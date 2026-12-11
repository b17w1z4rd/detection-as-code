"""Replay recorded telemetry against a rule set.

Two event streams matter in CI:

* **positive** events — malicious telemetry that a rule *should* catch. Each
  positive fixture declares which rule id it expects to fire.
* **benign** events — normal activity that must *not* fire any rule. These are
  the false-positive regression corpus; a new or edited rule that lights up on
  benign traffic fails the build.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .sigma import SigmaRule


def read_events(path: str | Path) -> list[dict]:
    path = Path(path)
    out = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


@dataclass
class ReplayResult:
    true_positives: list[tuple[str, str]] = field(default_factory=list)   # (rule, event)
    missed: list[tuple[str, str]] = field(default_factory=list)           # expected but silent
    false_positives: list[tuple[str, str]] = field(default_factory=list)  # fired on benign

    @property
    def ok(self) -> bool:
        return not self.missed and not self.false_positives


def _event_label(event: dict, idx: int) -> str:
    return event.get("_name") or event.get("EventID") or f"event#{idx}"


def replay(
    rules: Iterable[SigmaRule],
    positive_events: Iterable[dict],
    benign_events: Iterable[dict],
) -> ReplayResult:
    rules = list(rules)
    by_id = {r.id: r for r in rules if r.id}
    result = ReplayResult()

    # Positive corpus: each event names the rule it should trip via "_expect".
    for idx, event in enumerate(positive_events):
        label = _event_label(event, idx)
        expected_id = event.get("_expect")
        fired_ids = {r.id for r in rules if r.matches(event)}
        if expected_id is not None:
            if expected_id in fired_ids:
                result.true_positives.append((expected_id, label))
            else:
                result.missed.append((expected_id, label))
        # Any benign-looking rule firing on a positive is fine; we only track
        # the explicitly expected detection here.

    # Benign corpus: nothing should fire.
    for idx, event in enumerate(benign_events):
        label = _event_label(event, idx)
        for rule in rules:
            if rule.matches(event):
                result.false_positives.append((rule.id or rule.title, label))

    return result


def format_result(result: ReplayResult) -> str:
    lines = [
        f"true positives : {len(result.true_positives)}",
        f"missed         : {len(result.missed)}",
        f"false positives: {len(result.false_positives)}",
    ]
    for rid, label in result.missed:
        lines.append(f"  MISS  rule={rid} event={label}")
    for rid, label in result.false_positives:
        lines.append(f"  FP    rule={rid} event={label}")
    return "\n".join(lines)
