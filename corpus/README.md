# Labelled Test Corpus (ground truth)

Minimal, self-contained `.py` fixtures that define the precision contract for deserguard's
rules. **These files are static fixtures for a static analyser: they are never executed
and contain no payloads.** Four labels:

| Label (dir) | Meaning | Required rule outcome |
|-------------|---------|-----------------------|
| `vulnerable/` | untrusted source reaches a sink with **no** guard | **finding (high confidence)** |
| `bypassable/` | a guard is *present but broken* (precision traps), still exploitable | **finding (high confidence)** |
| `hardened/` | same sink made safe by a **real** guard | **no finding (silent)** |
| `heuristic/` | guarded only by a reachability **heuristic** (G6 transport isolation) | **low-confidence notice**: never silent, never a hard flag |

Acceptance contract (enforced by `tools/evaluate.py`):
- every `vulnerable/` and every `bypassable/` file → **≥1 finding**;
- every `hardened/` file → **0 findings**;
- every `heuristic/` file → **≥1 finding, all at low confidence** (INFO), none at WARNING/ERROR.

## Fixtures

### vulnerable/: must FLAG
| File | Sink(s) | Source | Mirrors |
|------|---------|--------|---------|
| `v1_pickle_request_body.py` | S1 `pickle.loads` | SRC1 HTTP body | BentoML deser, modelled on CVE-2025-27520 & CVE-2024-2912 (verified) |
| `v2_dynamic_class_from_metadata.py` | S9 import + S10 instantiate | SRC4 metadata | generic unsafe reflection, **CWE-470/CWE-502, no CVE** |
| `v3_torch_load_artifact.py` | S6 `torch.load` + S5 `yaml.load` | SRC3 artifact | unsafe-load class, CWE-502, no CVE |
| `v4_shelve_session_store.py` | S8 `shelve` (pickle store) | SRC3 store file | kedro ShelveStore, modelled on **CVE-2024-9701** (verified; fixed 0.19.9) |

### bypassable/: must FLAG (broken guard; precision traps)
| File | Sink(s) | Broken guard | Trap |
|------|---------|--------------|------|
| `b1_allowlist_no_boundary.py` | S9 + S10 | allowlist with bare `startswith` (no dotted boundary) | trap #1 |
| `b2_contenttype_parser_diff.py` | S1 | 415 gate checks a *differently normalised* value than dispatch | trap #2 |
| `b3_isinstance_after_loads.py` | S1 | `isinstance` check runs *after* `pickle.loads` | trap #4 |

### hardened/: must be SILENT
| File | Sink(s) | Guard | Mirrors |
|------|---------|-------|---------|
| `h1_pickle_contenttype_gate.py` | S1 | G1/G2 role + content-type 415 gate | BentoML `app.py:775` |
| `h2_allowlist_subclass_gate.py` | S9 + S10 | G4 allowlist (dotted boundary) + G3 `issubclass` | kedro `utils.py:110` + `io/core.py:702` |
| `h3_safe_load_api.py` | S6 + S5 | G7 `weights_only=True` + G8 `yaml.safe_load` | PyTorch 2.6 / PyYAML / kedro `project/__init__.py:448` |
| `h4_json_session_store.py` | S8 | G10 non-executing format (JSON) | CVE-2024-9701 remediation (kedro dropped ShelveStore) |
| `h5_restricted_dictconfig.py` | S11 `dictConfig` | G5 restricted configurator, `()` banned | kedro `_RestrictedLoggingConfig` (`project/__init__.py:105`) |
| `h6_restricted_unpickler.py` | S1/S2 | G9 restricted `Unpickler.find_class` allowlist | CPython `pickle` docs ("Restricting Globals") |

### heuristic/: must emit LOW-CONFIDENCE notice (never silent, never hard flag)
| File | Sink | Heuristic guard | Mirrors |
|------|------|-----------------|---------|
| `hc1_transport_isolation.py` | S1 | G6 AF_UNIX/loopback bind (reachability heuristic) | BentoML `serving.py:54,63-64` |

## Guard-class coverage

Hardened/heuristic fixtures now exercise all catalogued guards: G1/G2 (h1), G3+G4 (h2),
G5 (h5), G6 (hc1, heuristic), G7+G8 (h3), G9 (h6), G10 (h4). The `bypassable/` set exercises
the three precision traps that separate a real guard from a lookalike.

## Provenance discipline

Only CVE identifiers **verified against the GitHub Advisory Database (2026-12-20)** are cited,
always as *"modelled on"*; fixtures are original minimal reconstructions of the vulnerability
*shape*, not upstream code. CVE-2024-9701 is used only where it actually applies (the
ShelveStore pickle pair, v4/h4). Everything else is cited by CWE with no CVE.
