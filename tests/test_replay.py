from pathlib import Path

from dac.sigma import load_rules
from dac.replay import read_events, replay

ROOT = Path(__file__).resolve().parents[1]


def test_shipped_rules_catch_positives_and_stay_quiet_on_benign():
    rules = load_rules(ROOT / "rules")
    assert len(rules) >= 3

    positives = read_events(ROOT / "tests" / "fixtures" / "positives.jsonl")
    benign = read_events(ROOT / "tests" / "regression" / "benign.jsonl")

    result = replay(rules, positives, benign)

    assert result.missed == [], f"rules missed expected detections: {result.missed}"
    assert result.false_positives == [], f"false positives: {result.false_positives}"
    assert len(result.true_positives) == len(positives)
    assert result.ok


def test_every_rule_has_unique_id():
    rules = load_rules(ROOT / "rules")
    ids = [r.id for r in rules]
    assert all(ids), "every rule must have an id"
    assert len(ids) == len(set(ids)), "rule ids must be unique"
