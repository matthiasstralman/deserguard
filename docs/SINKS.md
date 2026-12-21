# Sink Taxonomy

Dangerous calls that deserguard treats as sinks: a call that can execute arbitrary code or
instantiate arbitrary objects when fed attacker-controlled bytes/strings. A sink is only
*reported* when an untrusted source (`SOURCES.md`) reaches it **and** no guard
(`GUARD_CATALOG.md`) protects the path. IDs are referenced by the guard catalogue.

Severity note: CWE-502 (Deserialization of Untrusted Data) covers S1 to S8; CWE-470 (Unsafe
Reflection) covers S9 to S11; CWE-94/95 (Code Injection / `eval`) covers S12.

| ID | Sink | Vulnerable form | Why dangerous | Safe counterpart (guard) |
|----|------|-----------------|---------------|--------------------------|
| **S1** | `pickle.loads` (also `_pickle.loads`, legacy `cPickle.loads`) | `pickle.loads(data)` | `__reduce__` runs arbitrary code during unpickling | Restricted `Unpickler.find_class` allowlist (G9); reachability gates (G1/G2/G6) |
| **S2** | `pickle.load` (file object) | `pickle.load(f)` | same as S1, from a stream | G9 |
| **S3** | `dill.load` / `dill.loads` | `dill.loads(data)` | dill extends pickle; same execution primitive | restricted unpickler / avoid on untrusted input |
| **S4** | `cloudpickle.load` / `cloudpickle.loads` | `cloudpickle.loads(data)` | pickle-compatible; executes on load | same as S1 |
| **S5** | `yaml.load` (unsafe loader) / `yaml.unsafe_load` | `yaml.load(s)`, `yaml.load(s, Loader=yaml.Loader)` | `!!python/object` tags instantiate arbitrary objects | `yaml.safe_load` / `Loader=SafeLoader` (G8) |
| **S6** | `torch.load` | `torch.load(path)` / `torch.load(path, weights_only=False)` | pickle under the hood; executes globals | `weights_only=True` (G7) |
| **S7** | `joblib.load` | `joblib.load(path)` | pickle-based; executes on load | avoid on untrusted input; restricted unpickler |
| **S8** | pickle-equivalent loaders | `numpy.load(path, allow_pickle=True)`, `pandas.read_pickle(path)`, `marshal.load/loads`, `jsonpickle.decode(s)` | each can resolve/execute arbitrary objects | `numpy.load(..., allow_pickle=False)`; avoid `read_pickle`/`marshal`/`jsonpickle` on untrusted data |
| **S9** | `importlib.import_module` / `__import__` with a **dynamic (tainted) name** | `importlib.import_module(name_from_data)` | importing a module runs its top-level code; dynamic name = unsafe reflection | module allowlist with dotted boundary (G4) |
| **S10** | dynamic class instantiation from a resolved name | `cls = getattr(mod, name_from_data); cls(**kwargs)` | instantiates an arbitrary callable chosen by data | `issubclass(cls, SafeBase)` before instantiation (G3) + G4 |
| **S11** | config-driven dynamic resolution | `logging.config.dictConfig(data)`, `logging.config.fileConfig(...)`, resolver frameworks that import/call names from config | the configurator resolves and calls dotted names / `()` factories from data | restricted configurator overriding every resolution point, `()` banned (G5) |
| **S12** | `eval` / `exec` / `compile` on data | `eval(expr_from_data)` | direct code execution | do not eval data; parse with a safe grammar |

## Notes on matching (for Step 2 rules)

- **S1/S4**: match both the `.loads(bytes)` and `.load(file)` arities; treat `cloudpickle`
  as pickle-equivalent.
- **S5**: the sink is `yaml.load` *without* a safe loader; `yaml.safe_load` and an explicit
  `SafeLoader` are **not** sinks. On old PyYAML, `FullLoader` is not fully safe for objects,
  so treat implicit loader as a sink.
- **S6**: the key discriminator is the `weights_only` argument. `True` → not a sink; `False`
  or unspecified (version-dependent default) → sink.
- **S9 vs ordinary imports**: only a **dynamic** name (one that carries taint) is a sink; a
  literal `importlib.import_module("json")` is not.
- **S10**: the dangerous shape is "resolve a class by a data-controlled name, then call it."
  The guard is the subclass check *before* the call (G3). An `isinstance` check *after*
  `pickle.loads` is **not** a guard (payload already ran); see GUARD_CATALOG precision traps.
- **S11**: `dictConfig` is powerful because it resolves `class`, `()` factories, `ext://`,
  and handler-specific references; only a configurator that constrains **all** of these is
  safe (G5).
