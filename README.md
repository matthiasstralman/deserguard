# deserguard

**Precision SAST for Python AI/ML: it flags the unsafe-deserialization sink that untrusted
data actually reaches and nothing guards, and stays quiet on the ones that are guarded.**

Built on Semgrep's taint engine, deserguard reserves its HIGH severity for one thing it has
*validated to be precise*: an untrusted source (an HTTP request body, request-bound input)
reaching an **unguarded pickle-family load**.

> **Scope, stated up front (the HIGH claim does not generalise):** the precise signal is
> **intra-file**. deserguard runs on OSS Semgrep's taint engine, so cross-file and
> interprocedural flows are **not tracked**, and it covers only the **taint-gated
> pickle-family deserialization** class. deserguard's other sink rules (dynamic import,
> `yaml`, `torch`, `shelve`, `eval`) are **reachability-blind** and reported as **LOW**,
> never as the HIGH signal. Details below and in [`docs/VALIDATION.md`](docs/VALIDATION.md).

- **0 HIGH false positives across 1,426 files** of 8 real AI/ML projects it was never tuned
  on (skops, sentence-transformers, dvc, cleanlab, optuna, tpot, pyod, river). It recognises
  real guard patterns (role/content-type gates, module allowlists, subclass checks,
  restricted unpicklers, safe-API defaults) and does **not** flag a sink behind one, while
  still flagging a *bypassable* lookalike (an allowlist with no dotted boundary, a
  content-type parser differential, an `isinstance` check after `pickle.loads`).
  Out-of-sample, deserguard reported **no HIGH at all** on this clean code. The number is a
  precision result (it does not cry wolf), not a catch-rate. Demonstrated true positives so
  far: the design corpus plus one real case (BentoML's internal runner).
- **Honest about the rest.** The reachability-blind sink classes (dynamic imports, `yaml`,
  `torch`, `shelve`, `eval`) are reported as **LOW** `reachability-blind; manual review`
  notices, comparable to what Bandit emits, but clearly labelled so they never masquerade
  as the validated HIGH signal.

Full methodology, pinned commits, and the per-cause triage are in
**[`docs/VALIDATION.md`](docs/VALIDATION.md)**. The design-corpus pass rate (15/15) is a
regression gate, **not** a precision claim.

## Install and usage

deserguard is a Python package. Installing it pulls Semgrep as a dependency and ships the
curated ruleset inside the package, so no extra setup is needed.

```bash
pip install deserguard
```

Scan a path (a file or a directory). Text output is the default; SARIF is available for
GitHub code scanning:

```bash
deserguard scan path/to/code
deserguard scan path/to/code --format sarif > deserguard.sarif
```

Output shape. Each line is `[<tier>] file:line (sink-class) <note> message`. HIGH is the
validated taint-gated pickle class; low is a reachability-blind notice:

```
[HIGH] app/api/upload.py:42 (pickle) untrusted request body reaches pickle.loads with no guard
[low]  app/plugins/loader.py:7 (dynamic-import) reachability-blind; manual review
```

The process exits non-zero when any HIGH finding is present, so it fits a CI gate. A run
with only low notices, or no findings, exits zero.

## The problem

Generic SAST tools (Bandit, Semgrep's stock rules) flag **every** `pickle.loads`,
`yaml.load`, `torch.load`, and so on, regardless of whether the call is actually reachable
by untrusted input, and regardless of whether the surrounding code already *guards* it.
On a mature codebase this produces a wall of findings that are almost all safe-by-design,
so the real unguarded sink drowns in noise and the tool gets muted.

Our own manual audits of two widely-used ML frameworks (kedro 1.9.0, BentoML 1.4.40)
made this concrete: both contain many `pickle.loads` and dynamic-import call sites, and in
both, the maintainers had already wrapped the *reachable* ones in deliberate guards
(role/content-type gates, subclass checks, module allowlists, transport isolation). A
noisy scanner flags all of them; a useful scanner flags **none** of them, because they
are guarded, and would still flag the one that is not.

## The edge

**deserguard flags a sink only when an untrusted source can reach it AND no recognised
guard pattern protects it.** It is precision-first:

- **Taint-driven reachability**: built on top of **Semgrep's taint engine**, not a new
  engine. A sink is only interesting if tainted data from an untrusted source
  (HTTP request body, a loaded model/artifact file, deserialized metadata, a multipart
  part) flows into it.
- **Guard-aware suppression**: deserguard carries a catalogue of the *real* guard
  patterns that make a reachable sink safe (see [`docs/GUARD_CATALOG.md`](docs/GUARD_CATALOG.md)),
  each derived from hardening observed in real projects. A sink behind a catalogued guard
  is **not** reported.
- **Bypassable guards still flag**: a lookalike that only *appears* to guard the sink
  (an allowlist with no dotted boundary, a content-type gate with a parser differential,
  an `isinstance` check that runs *after* the `pickle.loads`) is recognised as **not** a
  real guard and is still reported. This is the whole point of precision: suppress real
  guards without being fooled by fake ones.

### How it is built

deserguard is **Semgrep plus a guard-aware layer**:

1. **Semgrep rules** ([`rules/deserguard.yaml`](rules/deserguard.yaml)) do taint
   reachability and the *sink-shape* guards, the ones where the safe form simply is not
   a dangerous call (`torch.load(weights_only=True)` G7, `yaml.safe_load` G8, a restricted
   `Unpickler` G9, a JSON store instead of `shelve` G10). These never produce a finding.
2. **A guard post-pass** ([`src/deserguard/postpass.py`](src/deserguard/postpass.py)) adds
   the *structural* and *heuristic* guards that OSS Semgrep's intra-file taint cannot
   express: the content-type/role gate (G1/G2, same-variable requirement), the
   cross-function allowlist plus subclass check (G3/G4), and transport isolation (G6). G6 is
   a **reachability heuristic**, so it only ever *lowers confidence* to a notice; it
   never hard-suppresses a finding.

The result a human cares about: *"here is the deserialization sink that untrusted data
reaches and that nothing is stopping"*, and silence everywhere a guard is present.

## Status

**Steps 1 and 2 are complete, and step 3 is done apart from cross-file guard tracking.**
Foundation, guard catalogue, sink/source taxonomy, a labelled test corpus (four labels:
`vulnerable/`, `bypassable/`, `hardened/`, `heuristic/`), the Semgrep ruleset, the guard
post-pass, a working `deserguard scan` CLI with text and SARIF output, a CI workflow, a
packaged distribution, and a corpus evaluator.

Build stages:
1. **Foundation plus guard catalogue plus labelled corpus**: done.
2. **Taint rules on Semgrep plus guard layer, validated against the corpus**: done.
3. SARIF output, CI, and packaging: done. Cross-file (interprocedural) guard tracking:
   next.

### How it is validated (see [`docs/VALIDATION.md`](docs/VALIDATION.md))

Two separate measurements; **only the second is a precision claim.**

- **Design corpus, a DEV / recall gate, not precision.** `python tools/evaluate.py` runs
  the rules against `corpus/` (15 fixtures): recall 1.000 on `vulnerable/` plus `bypassable/`,
  zero findings on `hardened/`, a low-confidence notice on `heuristic/`. Because the corpus
  was written to define the rules, this is only a regression gate; it is **not** reported
  as the tool's precision.
- **Out-of-sample, the honest number.** deserguard was run against 8 AI/ML projects it
  did not shape (1426 non-test files). It reported **0 HIGH false positives**: HIGH is
  reserved for the taint-gated pickle class, which correctly finds nothing to flag HIGH in
  this neutral code. The reachability-blind pattern classes surfaced **11 LOW "manual
  review" notices** (comparable in count to Bandit's 16 sink findings, but marked as not
  reachability-proven). Full per-cause triage, the pinned commit hashes and command, and the
  before/after on hardened BentoML 1.4.40 (15 to 1 HIGH) are in
  [`docs/VALIDATION.md`](docs/VALIDATION.md).

HIGH is **reserved for the validated taint-gated pickle class**; every other sink class is
reported as a LOW notice until it can be made reachability-aware.

### Known limits (honest)

- **Pattern-matched sink rules are reachability-blind, so they are LOW only.** Only the
  pickle rule is taint-gated (HIGH). The `dynamic-import`, `yaml`, `torch`, `shelve` and
  `eval` rules match regardless of whether an untrusted source reaches them, so they are
  reported as LOW *"reachability-blind; manual review"* notices, never HIGH. Making them
  taint-gated (so they can earn HIGH) is the next lever and depends on cross-file source
  tracking, which is why they are LOW today rather than gated.
- **G6 is a heuristic, not a proof.** Transport isolation lowers confidence; it never
  proves unreachability.
- **Cross-file guards are not tracked** (OSS Semgrep taint is intra-file). This is a real
  but **lower-priority** limitation; it was **not** the cause of the BentoML false positives
  (over-broad sources were). Do not build it before the pattern rules are reachability-gated.

## Scope

In scope: unsafe **deserialization** and **dynamic code/class loading** sinks reachable
from untrusted input (see [`docs/SINKS.md`](docs/SINKS.md), [`docs/SOURCES.md`](docs/SOURCES.md)).
Out of scope for now: build/config-time command injection, SSTI, path traversal, SSRF.
Those are different sink classes, deferred.

## Contributing and releasing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the confidence policy (HIGH = validated
taint-gated class only), how to add guards/sinks/fixtures, and the validation discipline.
Release is a manual, human-approved process; see [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md).

## License

MIT, copyright 2026 Matthias Strålman. See [`LICENSE`](LICENSE).

> Name note: scoped as `loadguard`, but that name collides with 26 GitHub repositories, so
> it was renamed **`deserguard`** (free on both PyPI and GitHub as of 2026-12-20). The
> repository is `github.com/matthiasstralman/deserguard`.

## Safety / provenance

All content in this repository is original. The `corpus/` files are **static fixtures
for a static analyser; they are never executed** and contain no payloads, only minimal,
clearly-labelled source/sink shapes. Where an example mirrors a historical CVE, it is
labelled *"modelled on"* and only CVE identifiers verified against the GitHub Advisory
Database are cited; general sink classes are cited by CWE, not by an invented CVE number.
