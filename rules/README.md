# rules/: curated Semgrep ruleset

[`deserguard.yaml`](deserguard.yaml) is deserguard's Semgrep ruleset. It does two things:

1. **Taint reachability**: the pickle-family rule (`deserguard-pickle-untrusted-deser`)
   is `mode: taint`: it fires only when an untrusted source (HTTP body, uploaded file,
   …; see [`../docs/SOURCES.md`](../docs/SOURCES.md)) reaches a
   `pickle`/`cloudpickle`/`dill`/`joblib` load.
2. **Sink-shape guards**: the remaining rules encode the guards where the *safe form is
   simply not a dangerous call*: `torch.load(weights_only=True)` (G7), `yaml.safe_load`
   (G8), a restricted `Unpickler` (G9, matched by call shape), and a JSON store instead
   of `shelve` (G10). These are expressed with `pattern-not`, so a guarded call never
   produces a finding.

Some guards Semgrep OSS cannot express intra-file: the content-type/role gate (G1/G2),
the cross-function allowlist + subclass check (G3/G4), and transport isolation (G6).
These *structural* and *heuristic* guards are applied by the guard post-pass in
[`../src/deserguard/postpass.py`](../src/deserguard/postpass.py), which runs after
Semgrep. See [`../docs/GUARD_CATALOG.md`](../docs/GUARD_CATALOG.md) for every guard.

Validate the whole pipeline against the labelled corpus:

```bash
python tools/evaluate.py          # needs semgrep on PATH or $DESERGUARD_SEMGREP
```

It must report recall 1.000 on `corpus/vulnerable/` + `corpus/bypassable/`, zero false
positives on `corpus/hardened/`, and a low-confidence-only notice on `corpus/heuristic/`.
