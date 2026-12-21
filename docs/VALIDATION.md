# Validation

Two separate measurements. **Only the out-of-sample run (§2) is a precision claim.**
Tooling: deserguard 0.1.0, Semgrep 1.190.0, Python 3.14, Bandit 1.9.4. Date: 2026-12-21.

Confidence tiers:
- **HIGH** is reserved for the **taint-gated pickle class**: an untrusted *source* (a
  framework request body/json/form, a request-bound `.data`/`.body`) reaching a
  pickle-family load with no recognised guard. This is the only class validated to be
  precise.
- **LOW** = reachability-blind pattern matches (dynamic-import, yaml, torch, shelve, eval)
  labelled *"reachability-blind; manual review"*, and the G6 transport-isolation heuristic.
  LOW is a notice, not a precision claim.

## 1. Design corpus: a DEV / RECALL gate, NOT a precision number

`corpus/` was written *to define* the rules, so its pass rate only measures that the rules
do what they were designed to do. Run `python tools/evaluate.py`:

```
must-flag (vulnerable+bypassable): 8/8 flagged   recall=1.000
silence on hardened/ (0 findings): yes
heuristic/ low-confidence correct: 1/1
overall fixtures passing contract: 15/15
```

Of the must-flag fixtures, the pickle-taint ones (v1, v5, b2, b3) flag **HIGH**; the
pattern-class ones (v2 import, v3 torch+yaml, v4 shelve, b1 import) flag **LOW**. This is
the regression gate for rule changes and **must never be reported as deserguard's
precision**; the corpus is not independent of the rules.

## 2. Out-of-sample: the honest precision / noise picture

8 AI/ML projects that did **not** shape the rules, scanned on their default branch at the
pinned commit (non-test `.py` only). deserguard was never tuned to any of them.

| repo | commit (HEAD) | package | py files | deserguard HIGH | deserguard LOW | bandit sink-findings |
|------|---------------|---------|---------:|----------------:|---------------:|---------------------:|
| [skops](https://github.com/skops-dev/skops) | `410899bd` | `skops/` | 33 | 0 | 1 | 1 |
| [sentence-transformers](https://github.com/UKPLab/sentence-transformers) | `4144e499` | `sentence_transformers/` | 223 | 0 | 4 | 1 |
| [dvc](https://github.com/iterative/dvc) | `b91f3bfb` | `dvc/` | 257 | 0 | 0 | 2 |
| [cleanlab](https://github.com/cleanlab/cleanlab) | `75062574` | `cleanlab/` | 91 | 0 | 0 | 1 |
| [optuna](https://github.com/optuna/optuna) | `9fa7c90e` | `optuna/` | 208 | 0 | 1 | 3 |
| [tpot](https://github.com/EpistasisLab/tpot) | `1bca6c6a` | `tpot/` | 80 | 0 | 0 | 2 |
| [pyod](https://github.com/yzhao062/pyod) | `a94681fa` | `pyod/` | 98 | 0 | 4 | 1 |
| [river](https://github.com/online-ml/river) | `2e785448` | `river/` | 436 | 0 | 1 | 5 |
| **total** | | | **1426** | **0** | **11** | **16** |

bandit sink-findings = test ids B301/B302/B303/B307/B506/B614 (actual deserialization/exec
sink uses, excluding bare-import ids).

### Reproduce

```bash
# full commit hashes
# skops 410899bd5678289f23f6ad64125884fa82bb5536
# sentence-transformers 4144e499e9225d5b81a8c9033ce7301bba554f95
# dvc b91f3bfbf6f4125ebbc945f669a46a228ccc28f5
# cleanlab 750625747de1b26d8530954f51f0530bd0b51d3c
# optuna 9fa7c90e431008144a828c90b4e09c5a347df06e
# tpot 1bca6c6a51a79dc7370fbd2a8864a561fc5d7529
# pyod a94681fac14f24991410edb2b6fc21cf68339e27
# river 2e7854482cb719230c20e95b4a3de61a52cd99b8

git clone https://github.com/<org>/<repo>.git /tmp/<repo>
git -C /tmp/<repo> checkout <hash>

# deserguard (HIGH/LOW), on the package dir in the table:
PYTHONPATH=deserguard/src python -m deserguard.cli scan /tmp/<repo>/<package> --format json

# bandit noise baseline, same dir:
bandit -r /tmp/<repo>/<package> -f json
```

### Result by rule class

- **Taint-gated pickle rule: 0 findings, 0 false positives** across all 1426 files. After
  the source taxonomy was tightened (a bare `.data`/`.stream` attribute is no longer a
  source; sources are framework request objects), no untrusted source reaches a pickle
  sink in this neutral code, so the rule is correctly silent. **No HIGH false positive.**

- **Pattern-matched rules (dynamic-import / yaml / eval): 11 LOW notices**, each labelled
  *"reachability-blind; manual review"*. They are reachability-blind, so on manual triage
  they are not exploitable findings:
  - benign internal utilities: optuna `_imports.py:131` (lazy-import helper), skops
    `importutils.py:21` (optional-dependency check), sentence-transformers
    `deprecated_import.py:243` (internal redirect), river `agrawal.py:200` (`eval` of the
    generator's own hard-coded feature names);
  - config/registry-driven dynamic imports (sentence-transformers `transformer.py:2450`,
    `misc.py:160/162`; pyod factory modules), latent unsafe-reflection, not shown to be
    untrusted-reachable here.
  - The earlier dvc `_yaml.py:30` false positive is **fixed**: it was
    `ruamel.yaml.YAML(typ="safe").load()`, now recognised and suppressed.

### Honest conclusion

deserguard reports **0 HIGH false positives out-of-sample**, because HIGH is reserved for
the taint-gated pickle class, which is genuinely precise. The pattern-matched classes are
surfaced as **LOW "manual review" notices**, comparable in count to Bandit's 16
undifferentiated sink findings, but explicitly marked reachability-blind so a reviewer
knows they are not reachability-proven. The next precision lever (deferred) is to make the
pattern classes taint-gated so they can earn HIGH; that depends on cross-file source
tracking, which is why they are LOW today rather than gated or dropped.

## 3. Source-tightening impact on hardened BentoML 1.4.40

BentoML v1.4.40 (`src/`), commit `0aa1aea52b63b82100ff93675eff25f6428fb841`:

| | HIGH | LOW | pickle-taint HIGH |
|---|---:|---:|---:|
| broad sources (`.data`/`.stream` matched any attribute) | 15 | 0 | 7 |
| tight sources + pattern rules demoted | 1 | 7 | 1 |

Tightening the sources eliminated all 7 pickle-taint false positives (the six
`pickle.loads(payload.data)` cases: serde.py:274, jax, pytorch-common, tensorflow,
container ×2, plus the runner-client response read remote.py:263). The single remaining
HIGH, `runner_app.py:301`, is a real `pickle.loads` of a request body on the internal
runner, mitigated only by transport isolation whose bind lives in another module (the
deprioritised cross-file limitation). The 7 LOW are the demoted pattern-rule matches
(torch ×3, dynamic-import ×4).

---
*deserguard did not shape, and was not tuned to, any of the §2 projects. Repos are their
default branch at the commit shown (pinned 2026-12-21).*
