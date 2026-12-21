"""deserguard CLI.

Gate-aware detection of UNGUARDED, reachable unsafe-load sinks in Python AI/ML code.
deserguard runs Semgrep's taint/pattern engine with its curated ruleset and then applies
a guard-aware post-pass, so a sink protected by a recognised guard (see
docs/GUARD_CATALOG.md) is NOT reported, while a bypassable lookalike guard still is.

    deserguard scan PATH [--format text|json|sarif] [--config rules/deserguard.yaml]
                         [--semgrep /path/to/semgrep]

`--format sarif` emits SARIF 2.1.0 for GitHub code scanning (HIGH -> error, LOW -> note).
Exit status: 1 if any HIGH-confidence finding, else 0.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .runner import Result, scan as run_scan

_HOMEPAGE = "https://github.com/matthiasstralman/deserguard"
# deserguard confidence -> SARIF level
_SARIF_LEVEL = {"HIGH": "error", "LOW": "note"}


def _to_sarif(results: list[Result]) -> dict:
    """Build a SARIF 2.1.0 log for GitHub code scanning."""
    rules: dict[str, dict] = {}
    sarif_results = []
    for r in results:
        if r.check_id not in rules:
            rules[r.check_id] = {
                "id": r.check_id,
                "name": r.check_id,
                "shortDescription": {"text": r.message.split(".")[0][:120] or r.check_id},
                "fullDescription": {"text": r.message},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(r.confidence, "note")},
                "properties": {"tags": ["security", "CWE-502", "deserialization"], "sink-class": r.sink_class},
            }
        try:
            uri = os.path.relpath(r.path)
        except ValueError:
            uri = r.path
        sarif_results.append({
            "ruleId": r.check_id,
            "level": _SARIF_LEVEL.get(r.confidence, "note"),
            "message": {"text": f"{r.message}  [{r.note}]"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": max(1, r.line)},
                }
            }],
            "properties": {"confidence": r.confidence, "sink-class": r.sink_class},
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "deserguard",
                "version": __version__,
                "informationUri": _HOMEPAGE,
                "rules": list(rules.values()),
            }},
            "results": sarif_results,
        }],
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deserguard",
        description="Gate-aware detection of unguarded unsafe-load sinks in Python AI/ML code.",
    )
    parser.add_argument("--version", action="version", version=f"deserguard {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan a path for unguarded, reachable unsafe-load sinks")
    scan.add_argument("path", nargs="?", default=".", help="file or directory to scan")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text", help="output format")
    scan.add_argument("--config", default=None, help="Semgrep ruleset (default: bundled rules)")
    scan.add_argument("--semgrep", default=None, help="path to the semgrep executable")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command != "scan":
        _build_parser().print_help()
        return 0

    try:
        results = run_scan(
            args.path,
            rules=Path(args.config) if args.config else None,
            semgrep=args.semgrep,
        )
    except (FileNotFoundError, RuntimeError) as exc:
        sys.stderr.write(f"deserguard: {exc}\n")
        return 2

    n_high = sum(1 for r in results if r.confidence == "HIGH")
    n_low = len(results) - n_high

    if args.format == "json":
        print(json.dumps([r.__dict__ for r in results], indent=2))
    elif args.format == "sarif":
        print(json.dumps(_to_sarif(results), indent=2))
    else:
        if not results:
            print("deserguard: no unguarded sinks found.")
        for r in sorted(results, key=lambda r: (r.confidence != "HIGH", r.path, r.line)):
            tag = "HIGH" if r.confidence == "HIGH" else "low "
            print(f"[{tag}] {r.path}:{r.line}  ({r.sink_class})  [{r.note}]  {r.message}")
        print(
            f"\ndeserguard: {n_high} unguarded reachable sink(s) [HIGH], "
            f"{n_low} reachability-blind/heuristic notice(s) [low].",
            file=sys.stderr,
        )

    return 1 if n_high else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
