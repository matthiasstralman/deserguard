"""Run Semgrep with deserguard's ruleset and apply the guard-aware post-pass.

deserguard = Semgrep's taint/pattern engine (reachability + sink-shape guards) plus
`postpass.classify` (structural + heuristic guards Semgrep OSS cannot model). This
module is the seam both the CLI and the corpus evaluator call.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .postpass import Finding, classify, SUPPRESS

_PKG_ROOT = Path(__file__).resolve().parent
# rules/ lives at the repo root (next to src/); fall back to a packaged copy if present.
_RULES_CANDIDATES = [
    _PKG_ROOT.parent.parent / "rules" / "deserguard.yaml",
    _PKG_ROOT / "rules" / "deserguard.yaml",
]


@dataclass
class Result:
    check_id: str
    path: str
    line: int
    confidence: str          # HIGH | LOW
    message: str
    sink_class: str
    note: str = ""           # why this confidence (e.g. reachability-blind)


_TAINT_RULE = "pickle-untrusted-deser"


def _note_for(check_id: str, confidence: str) -> str:
    if confidence == "HIGH":
        return "untrusted source reaches sink (taint-gated)"
    if check_id.endswith(_TAINT_RULE):
        return "reachability heuristic: transport-isolated (G6)"
    return "reachability-blind; manual review"


def default_rules() -> Path:
    for c in _RULES_CANDIDATES:
        if c.exists():
            return c
    raise FileNotFoundError("deserguard ruleset not found (rules/deserguard.yaml)")


def find_semgrep(explicit: str | None = None) -> str:
    for cand in (
        explicit,
        os.environ.get("DESERGUARD_SEMGREP"),
        shutil.which("semgrep"),
        str(Path.home() / "sec-audit" / ".toolvenv" / "bin" / "semgrep"),
    ):
        if cand and (cand == "semgrep" or Path(cand).exists()):
            return cand
    raise FileNotFoundError(
        "semgrep not found; install it (pip install semgrep) or set DESERGUARD_SEMGREP"
    )


def scan(path: str, rules: Path | None = None, semgrep: str | None = None) -> list[Result]:
    rules = rules or default_rules()
    sg = find_semgrep(semgrep)
    cmd = [
        sg, "--config", str(rules), "--json", "--quiet",
        "--metrics", "off", "--disable-version-check", path,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"semgrep failed (rc={proc.returncode}):\n{proc.stderr}")

    sources: dict[str, str] = {}
    out: list[Result] = []
    for r in json.loads(proc.stdout)["results"]:
        p = r["path"]
        if p not in sources:
            sources[p] = Path(p).read_text(encoding="utf-8")
        conf = classify(Finding(r["check_id"], p, r["start"]["line"]), sources[p])
        if conf == SUPPRESS:
            continue
        extra = r.get("extra", {})
        out.append(
            Result(
                check_id=r["check_id"],
                path=p,
                line=r["start"]["line"],
                confidence=conf,
                message=extra.get("message", "").strip(),
                sink_class=str(extra.get("metadata", {}).get("sink-class", "")),
                note=_note_for(r["check_id"], conf),
            )
        )
    return out
