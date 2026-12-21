"""deserguard: precision SAST for unguarded unsafe-deserialization sinks.

deserguard runs Semgrep's taint engine with a curated ruleset and a guard-aware
post-pass. HIGH is reserved for the validated taint-gated pickle class (an untrusted
source reaching an unguarded pickle-family load); reachability-blind pattern matches
(dynamic-import, yaml, torch, shelve, eval) are reported as LOW "manual review" notices.
See ``docs/VALIDATION.md`` for the out-of-sample precision measurement.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
