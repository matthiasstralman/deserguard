# deserguard: Design

## Goal

Report a Python unsafe-load sink **iff** both hold:

1. **Reachable**: tainted data from an untrusted source (see `docs/SOURCES.md`) flows into
   the sink (see `docs/SINKS.md`), per Semgrep taint analysis.
2. **Unguarded**: no guard pattern from `docs/GUARD_CATALOG.md` sits on the path between
   source and sink (a guard acts as a taint *sanitiser* or a reachability cut).

Everything else is suppressed. Precision over recall: a false negative (missing an
exotic unguarded sink) is less damaging to adoption than the false-positive flood that
makes teams mute the tool. We optimise for "every finding is real."

## Why on top of Semgrep's taint engine

We do **not** build a new analysis engine. Semgrep already provides:

- `mode: taint` with `pattern-sources` / `pattern-sinks` / `pattern-sanitizers`.
- Python parsing, dataflow within a function, and cross-file via its interfile mode.
- A rule format the community can read and extend.

deserguard is therefore, at its core, a **curated Semgrep ruleset plus a thin CLI**:
- `pattern-sources` ← the untrusted sources in `docs/SOURCES.md`.
- `pattern-sinks` ← the dangerous calls in `docs/SINKS.md`.
- `pattern-sanitizers` ← the guard patterns in `docs/GUARD_CATALOG.md`. **This is the novel
  part**: encoding real guards as sanitisers is what turns a noisy "every pickle.loads"
  scan into a precise "every *unguarded* reachable pickle.loads" scan.

The CLI wraps `semgrep --config rules/` with our ruleset, sensible defaults, and output
shaping. We stay a layer on top so we inherit Semgrep's engine improvements for free.

## The guard-as-sanitiser model

A guard makes a reachable sink safe in one of a few structural ways. deserguard models
each as a Semgrep sanitiser or a reachability condition:

| Guard class | Structural effect | Modelled as |
|---|---|---|
| Role/mode gate (reject-before-sink) | Untrusted path raises/returns before the sink | `pattern-sanitizers` on the guarded branch / reachability cut |
| Content-type gate + 415 | Sink only runs for a media type an external client can't set | sanitiser keyed on the rejected content-type check |
| Subclass check before instantiation | Resolved class must be a safe base class, else raise | sanitiser on the `issubclass(...)`-guarded value |
| Module/class allowlist (correct prefix boundary) | Imported name must match an allowlist | sanitiser on the allowlist-checked name |
| Restricted configurator/resolver | No attribute walking; `()` factory banned | sink variant treated as safe |
| Transport isolation (AF_UNIX / loopback) | Sink server not network-reachable | reachability: source is not "untrusted external" |
| Safe-API default (`weights_only=True`, `safe_load`) | The call cannot execute arbitrary objects | sink pattern excludes the safe-API form |
| Restricted `Unpickler.find_class` allowlist | Deserialisation can only resolve allowlisted globals | sink pattern excludes the restricted-unpickler form |

See `docs/GUARD_CATALOG.md` for the concrete code shape and real-world provenance of each.

## Correctness bar (defined now, enforced in Step 2)

The labelled corpus is the acceptance test for the future rules:

- **Recall gate:** every file in `corpus/vulnerable/` MUST produce a finding.
- **Precision gate:** every file in `corpus/hardened/` MUST produce **zero** findings.

A rule change that breaks either gate is rejected. New real-world guard patterns enter
by adding a `hardened/` fixture first (ground truth), then the sanitiser that silences it.

## Non-goals

- Not a runtime sandbox or import hook; purely static.
- Not a general-purpose SAST; only the sink classes in `docs/SINKS.md`.
- Not a replacement for Bandit/Semgrep; a precision layer for one high-value bug class.

## Known limits (to revisit)

- Static guard recognition is pattern-based: a guard expressed in an unusual shape may be
  missed (→ false positive) until its shape is catalogued. This is the intended failure
  direction (over-report an unseen guard shape rather than under-report an unguarded sink).
- Cross-process reachability (e.g. a sink reached only via an internal socket) depends on
  transport facts Semgrep can't see; the transport-isolation guard is heuristic and
  documented as such.
