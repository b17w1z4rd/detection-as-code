"""detection-as-code: Sigma rules under test in CI."""
from .sigma import SigmaRule, load_rule, load_rules
from .replay import replay, ReplayResult, read_events

__all__ = ["SigmaRule", "load_rule", "load_rules", "replay", "ReplayResult", "read_events"]
__version__ = "0.1.0"
