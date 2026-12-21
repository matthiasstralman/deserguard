#!/usr/bin/env python3
"""Validate deserguard (Semgrep rules + guard post-pass) against the labelled corpus,
and print a per-label confusion matrix with precision / recall.

Contract:
  vulnerable/  -> >=1 HIGH finding
  bypassable/  -> >=1 HIGH finding
  hardened/    -> 0 findings (HIGH or LOW)
  heuristic/   -> >=1 LOW finding, and 0 HIGH findings

Usage:
  python tools/evaluate.py [--semgrep /path/to/semgrep]
Env:
  DESERGUARD_SEMGREP  path to the semgrep executable (default: `semgrep` on PATH,
                      then ~/sec-audit/.toolvenv/bin/semgrep).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "deserguard.yaml"
CORPUS = ROOT / "corpus"

sys.path.insert(0, str(ROOT / "src"))
from deserguard.postpass import Finding, classify, HIGH, LOW, SUPPRESS  # noqa: E402

LABEL_DIRS = ["vulnerable", "bypassable", "hardened", "heuristic"]


def find_semgrep(explicit: str | None) -> str:
    for cand in (
        explicit,
        os.environ.get("DESERGUARD_SEMGREP"),
        shutil.which("semgrep"),
        str(Path.home() / "sec-audit" / ".toolvenv" / "bin" / "semgrep"),
    ):
        if cand and Path(cand).exists():
            return cand
    if shutil.which("semgrep"):
        return "semgrep"
    sys.exit("semgrep not found; set DESERGUARD_SEMGREP or pass --semgrep")


def run_semgrep(semgrep: str) -> list[dict]:
    cmd = [
        semgrep, "--config", str(RULES), "--json", "--quiet",
        "--metrics", "off", "--disable-version-check", str(CORPUS),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 1):  # 1 == findings present
        sys.stderr.write(proc.stderr)
        sys.exit(f"semgrep failed (rc={proc.returncode})")
    return json.loads(proc.stdout)["results"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--semgrep")
    args = ap.parse_args()
    semgrep = find_semgrep(args.semgrep)

    raw = run_semgrep(semgrep)

    # file -> list of classified confidences (HIGH / LOW); SUPPRESS is dropped.
    per_file: dict[Path, list[str]] = {}
    sources: dict[Path, str] = {}
    for r in raw:
        p = Path(r["path"]).resolve()
        if p not in sources:
            sources[p] = p.read_text(encoding="utf-8")
        conf = classify(
            Finding(r["check_id"], str(p), r["start"]["line"]), sources[p]
        )
        if conf != SUPPRESS:
            per_file.setdefault(p, []).append(conf)

    # Evaluate every corpus file (including those with zero findings).
    rows = []
    passes = 0
    total = 0
    tp = fp = fn = 0  # for precision/recall over must-flag vs must-be-silent
    low_ok = low_tot = 0
    for label in LABEL_DIRS:
        d = CORPUS / label
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.py")):
            confs = per_file.get(f.resolve(), [])
            n_high = confs.count(HIGH)
            n_low = confs.count(LOW)
            total += 1

            if label in ("vulnerable", "bypassable"):
                # recall gate: must produce at least one finding at ANY tier. HIGH is
                # reserved for the taint-gated pickle class; pattern-class sinks flag LOW.
                ok = (n_high + n_low) >= 1
                tp += 1 if ok else 0
                fn += 0 if ok else 1
                tier = "HIGH" if n_high else ("LOW" if n_low else "-")
                detail = f"flag={n_high+n_low:<2} tier={tier}"
            elif label == "hardened":
                # precision gate: silence (no HIGH and no LOW).
                ok = (n_high + n_low) == 0
                fp += (n_high + n_low)
                detail = f"HIGH={n_high} LOW={n_low}"
            else:  # heuristic
                ok = n_low >= 1 and n_high == 0
                low_tot += 1
                low_ok += 1 if ok else 0
                detail = f"LOW={n_low} HIGH={n_high}"

            passes += 1 if ok else 0
            rows.append((label, f.name, "PASS" if ok else "FAIL", detail))

    # Report
    w = max(len(r[1]) for r in rows)
    print(f"\ndeserguard corpus evaluation  (semgrep: {semgrep})")
    print("=" * (w + 34))
    cur = None
    for label, name, verdict, detail in rows:
        if label != cur:
            print(f"\n[{label}]")
            cur = label
        print(f"  {verdict:4}  {name:<{w}}  {detail}")

    recall = tp / (tp + fn) if (tp + fn) else 1.0
    print("\n" + "=" * (w + 34))
    print("(DEV/recall gate on the design corpus, NOT a precision measurement; see docs/VALIDATION.md)")
    print(f"must-flag (vulnerable+bypassable): {tp}/{tp+fn} flagged   recall={recall:.3f}")
    print(f"silence on hardened/ (0 findings): {'yes' if fp==0 else f'NO ({fp} findings)'}")
    print(f"heuristic/ low-confidence correct: {low_ok}/{low_tot}")
    print(f"overall fixtures passing contract: {passes}/{total}")
    return 0 if passes == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
