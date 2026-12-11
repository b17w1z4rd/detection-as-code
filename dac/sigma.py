"""A compact, self-contained Sigma rule evaluator.

This is *not* a full Sigma backend. It implements the slice of the spec that
covers the large majority of real detection rules, so you can unit-test and
replay rules in CI without standing up a SIEM:

* named selections (maps and lists of maps)
* field value modifiers: ``contains``, ``startswith``, ``endswith``,
  ``re``, ``all`` (and ``cased`` to force case-sensitivity)
* list-of-values = OR, map-of-fields = AND
* a condition grammar with ``and`` / ``or`` / ``not`` / parentheses,
  ``1 of <pat>``, ``all of <pat>``, ``N of them`` and ``*`` glob patterns

If you outgrow it, the rules on disk are standard Sigma — point pySigma /
sigma-cli at the same ``rules/`` directory and nothing else changes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


# --------------------------------------------------------------------------
# Field matching
# --------------------------------------------------------------------------
def _as_list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else [v]


def _match_scalar(expected: Any, actual: Any, modifiers: list[str]) -> bool:
    if actual is None:
        return False
    cased = "cased" in modifiers
    a = str(actual)
    e = str(expected)
    if not cased:
        a, e = a.lower(), e.lower()

    if "re" in modifiers:
        flags = 0 if cased else re.IGNORECASE
        return re.search(str(expected), str(actual), flags) is not None
    if "contains" in modifiers:
        return e in a
    if "startswith" in modifiers:
        return a.startswith(e)
    if "endswith" in modifiers:
        return a.endswith(e)
    return a == e


def _match_field(expected: Any, actual: Any, modifiers: list[str]) -> bool:
    values = _as_list(expected)
    actuals = _as_list(actual)
    # "all" modifier: every expected value must match (against any actual value)
    if "all" in modifiers:
        return all(any(_match_scalar(e, a, modifiers) for a in actuals) for e in values)
    # default: any expected value matching any actual value
    return any(_match_scalar(e, a, modifiers) for e in values for a in actuals)


def _match_selection(selection: Any, event: dict) -> bool:
    # A list of maps -> OR of each map.
    if isinstance(selection, list):
        return any(_match_selection(item, event) for item in selection)
    # A map -> AND over "field|mods: value" entries.
    if isinstance(selection, dict):
        for key, expected in selection.items():
            field, *mods = key.split("|")
            if not _match_field(expected, event.get(field), mods):
                return False
        return True
    raise ValueError(f"unsupported selection node: {selection!r}")


# --------------------------------------------------------------------------
# Condition grammar
# --------------------------------------------------------------------------
_TOKEN = re.compile(r"\(|\)|\b(?:and|or|not|of|them|all)\b|[\w*]+", re.IGNORECASE)


def _tokenize(condition: str) -> list[str]:
    return _TOKEN.findall(condition)


class _Parser:
    """Recursive-descent parser → boolean. Selections resolved against event."""

    def __init__(self, tokens: list[str], selections: dict, event: dict) -> None:
        self.toks = tokens
        self.i = 0
        self.selections = selections
        self.event = event

    def _peek(self) -> str | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _next(self) -> str | None:
        t = self._peek()
        if t is not None:
            self.i += 1
        return t

    def parse(self) -> bool:
        val = self._or()
        return val

    def _or(self) -> bool:
        val = self._and()
        while (self._peek() or "").lower() == "or":
            self._next()
            rhs = self._and()
            val = val or rhs
        return val

    def _and(self) -> bool:
        val = self._not()
        while (self._peek() or "").lower() == "and":
            self._next()
            rhs = self._not()
            val = val and rhs
        return val

    def _not(self) -> bool:
        if (self._peek() or "").lower() == "not":
            self._next()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        tok = self._peek()
        if tok == "(":
            self._next()
            val = self._or()
            if self._next() != ")":
                raise ValueError("unbalanced parentheses in condition")
            return val

        low = (tok or "").lower()
        # quantifiers: "1 of sel*", "all of them", "2 of selection*"
        if low == "all" or tok.isdigit():
            self._next()
            if (self._next() or "").lower() != "of":
                raise ValueError("expected 'of' after quantifier")
            pattern = self._next()
            matches = self._resolve_pattern(pattern)
            if low == "all":
                return all(matches)
            return sum(matches) >= int(tok)

        # bare selection name
        self._next()
        return self._resolve_name(tok)

    def _resolve_name(self, name: str) -> bool:
        if name not in self.selections:
            raise ValueError(f"unknown selection '{name}' in condition")
        return _match_selection(self.selections[name], self.event)

    def _resolve_pattern(self, pattern: str) -> list[bool]:
        if pattern.lower() == "them":
            names = list(self.selections)
        elif "*" in pattern:
            rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
            names = [n for n in self.selections if rx.match(n)]
        else:
            names = [pattern]
        return [_match_selection(self.selections[n], self.event) for n in names]


# --------------------------------------------------------------------------
# Rule
# --------------------------------------------------------------------------
@dataclass
class SigmaRule:
    title: str
    id: str
    level: str
    logsource: dict
    detection: dict
    path: Path | None = None

    @property
    def condition(self) -> str:
        cond = self.detection.get("condition")
        if not cond:
            raise ValueError(f"rule '{self.title}' has no condition")
        return cond

    @property
    def selections(self) -> dict:
        return {k: v for k, v in self.detection.items() if k != "condition"}

    def matches(self, event: dict) -> bool:
        parser = _Parser(_tokenize(self.condition), self.selections, event)
        result = parser.parse()
        if parser.i != len(parser.toks):
            raise ValueError(f"trailing tokens in condition: {self.condition!r}")
        return result

    @classmethod
    def from_dict(cls, d: dict, path: Path | None = None) -> "SigmaRule":
        return cls(
            title=d.get("title", "untitled"),
            id=str(d.get("id", "")),
            level=d.get("level", "medium"),
            logsource=d.get("logsource", {}) or {},
            detection=d.get("detection", {}) or {},
            path=path,
        )


def load_rule(path: str | Path) -> SigmaRule:
    path = Path(path)
    with path.open("r", encoding="utf-8") as fh:
        return SigmaRule.from_dict(yaml.safe_load(fh), path=path)


def load_rules(directory: str | Path) -> list[SigmaRule]:
    directory = Path(directory)
    rules = [load_rule(p) for p in sorted(directory.rglob("*.yml"))]
    rules += [load_rule(p) for p in sorted(directory.rglob("*.yaml"))]
    return rules
