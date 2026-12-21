# Contributing to deserguard

Thanks for helping. deserguard is **precision-first**: a finding only earns HIGH if it is
genuinely precise. Please keep the bar below.

## Project layout

```
rules/deserguard.yaml        Semgrep rules: taint reachability (pickle) + sink-shape guards
src/deserguard/postpass.py   guard-aware AST layer (structural/heuristic guards Semgrep OSS can't model)
src/deserguard/runner.py     runs Semgrep, applies the post-pass, returns findings
src/deserguard/cli.py        `deserguard scan` (text / json / sarif)
docs/GUARD_CATALOG.md        the real guard patterns, each with a real-project provenance
docs/SINKS.md, SOURCES.md    sink / source taxonomy
corpus/                      labelled ground-truth fixtures (vulnerable/bypassable/hardened/heuristic)
tools/evaluate.py            the corpus contract (CI runs this)
docs/VALIDATION.md           the out-of-sample precision measurement
```

## Dev setup

```bash
pip install -e ".[dev]"      # installs Semgrep too
python tools/evaluate.py     # must print 15/15
```

## The confidence policy (important)

- **HIGH is reserved for the taint-gated pickle class**: an untrusted *source* reaching an
  unguarded pickle-family load. This is the only class validated to be precise
  (0 false positives out-of-sample; see `docs/VALIDATION.md`).
- **Every reachability-blind pattern rule is LOW** (`dynamic-import`, `yaml`, `torch`,
  `shelve`, `eval`), labelled *"reachability-blind; manual review"*. Do not promote one to
  HIGH until it is taint-gated with the (tight) sources in `docs/SOURCES.md` and shown to be
  precise out-of-sample.
- **Sources must be real untrusted-input forms**: framework request objects, request-bound
  access. A bare `.data`/`.stream` attribute is *not* a source (it over-matched
  `payload.data` and caused false positives).

## Adding a guard, sink, or fixture

1. Document the guard in `docs/GUARD_CATALOG.md` with a **real project + file + line**
   provenance (or cite a CWE). Sinks/sources go in `docs/SINKS.md` / `docs/SOURCES.md`.
2. Add corpus fixtures (both a `vulnerable/` or `bypassable/` case and a `hardened/` case):
   - **fixtures are static: never executed, and contain no payloads.** Header docstring must
     say so and state the expected outcome, sink/source/guard IDs, and provenance.
   - only cite a **CVE verified against the GitHub Advisory Database**, always as
     *"modelled on"*; otherwise cite a CWE. Never invent a CVE number.
3. Implement the detection: a sink-shape guard belongs in `rules/deserguard.yaml`; a
   structural/heuristic/cross-function guard belongs in `postpass.py`.
4. `python tools/evaluate.py` must still pass **15/15**:
   - every `vulnerable/` + `bypassable/` fixture flags (any tier);
   - every `hardened/` fixture is **silent** (0 findings), the precision gate;
   - every `heuristic/` fixture is **LOW only**.

## Validation discipline

Never report the design-corpus pass rate as deserguard's precision; the corpus defined the
rules. Precision claims come only from the out-of-sample run in `docs/VALIDATION.md`, which
must stay reproducible (pinned repos + commit hashes + command). If you change a rule, re-run
it and update the numbers honestly.

## Pull requests

CI runs the corpus contract and smoke scans on Python 3.11/3.12. Keep PRs focused; include
the `tools/evaluate.py` output and, for rule changes, a short out-of-sample note.
