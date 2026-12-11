# detection-as-code

Treat detection rules like software: version them, test them, and block the
merge when a change breaks detection or lights up on normal traffic.

This repo keeps [Sigma](https://sigmahq.io/) rules under `rules/` and runs two
gates in CI on every change:

1. **Coverage** — a corpus of malicious telemetry (`tests/fixtures/positives.jsonl`),
   each event tagged with the rule id it *should* trip. A rule that stops
   catching its positive fails the build.
2. **False-positive regression** — a corpus of benign telemetry
   (`tests/regression/benign.jsonl`) that must trip **nothing**. A new or
   loosened rule that fires on normal activity fails the build.

So "I tightened the LSASS rule" can't silently stop catching dumps, and
"I added a broad PowerShell rule" can't silently bury the SOC in noise.

## The evaluator

`dac/sigma.py` is a compact, dependency-light Sigma matcher — enough of the
spec for real rules: field modifiers (`contains`, `startswith`, `endswith`,
`re`, `all`, `cased`), lists as OR / maps as AND, and a condition grammar with
`and` / `or` / `not`, parentheses, `1 of sel_*`, `all of them`, `N of them`.

The rules on disk are **standard Sigma**. When you outgrow this evaluator,
point [pySigma / sigma-cli](https://github.com/SigmaHQ/pySigma) at the same
`rules/` directory and convert to your SIEM's query language — nothing in the
rules changes.

## Install & run

```bash
pip install -e ".[dev]"

# unit tests for the evaluator
pytest -q

# the CI gate: validate + replay
dac --rules rules \
    --positives tests/fixtures/positives.jsonl \
    --benign tests/regression/benign.jsonl
```

Exit codes: `0` clean, `1` a miss or false positive, `2` a rule failed
validation (missing id, duplicate id, unparseable condition).

## Telemetry format

One JSON object per line, fields named as your log pipeline normalises them
(the shipped rules use Sysmon-style `Image`, `CommandLine`, `TargetImage`,
`GrantedAccess`, `TargetObject`).

Positive events carry two meta keys:

```json
{"_name": "encoded-ps", "_expect": "7b1a4c20-0001-...", "Image": "...powershell.exe", "CommandLine": "powershell.exe -enc SQBFAFgA"}
```

`_expect` is the rule id that event should trip; `_name` is a label for
readable failures. Benign events carry neither.

## Adding a rule

1. Drop a `.yml` Sigma rule in `rules/` with a unique `id`.
2. Add at least one positive event with `_expect` set to that id.
3. Add realistic benign events that resemble it but must not fire.
4. `pytest && dac ...` — green means the rule catches what it should and
   nothing it shouldn't.

## What's shipped

| Rule | Technique |
| --- | --- |
| Encoded PowerShell Command | T1059.001 |
| LSASS Memory Access by Unusual Process | T1003.001 |
| Registry Run Key Persistence | T1547.001 |

Pairs naturally with [purple-coverage](https://github.com/b17w1z4rd/purple-coverage):
emulate, measure coverage, write the rule that closes the gap, and let this
repo keep it honest.

## License

MIT — see [LICENSE](LICENSE).
