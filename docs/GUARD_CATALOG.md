# Guard Catalogue

The *real* guard patterns that make a reachable unsafe-load sink safe. Each entry is what
deserguard will encode as a **sanitiser / reachability cut** (Step 2) so the guarded sink
is **not** reported. Provenance is cited to a specific project, file and line at a pinned
version/commit where observed during manual audit; general safe-API patterns are cited to
authoritative docs and labelled as such.

Legend: **Sink protected** uses the IDs from `SINKS.md`.

---

## G1: Role/mode gate (reject before the sink)

**Idea.** The sink runs only on an internal/privileged server role; on the externally
reachable role the request is rejected *before* reaching the sink.

**Code shape.**
```python
if self.is_main and media_type == "application/vnd.bentoml+pickle":
    raise BentoMLException(..., error_code=HTTPStatus.UNSUPPORTED_MEDIA_TYPE)  # 415
# ... only reached on non-main (internal) role:
serde = ALL_SERDE.get(media_type, ALL_SERDE["application/json"])()
```

**Provenance.** BentoML v1.4.40 (commit `0aa1aea`), `src/_bentoml_impl/server/app.py:775`.
`is_main` is set in `src/_bentoml_impl/worker/service.py:188-207` (`"entry_service"` → main);
the comment above the check reads *"NOTE: The following check is for security concern, DO NOT REMOVE."*

**Sink protected.** S1 (`pickle.loads`) via the pickle serde on the public entry server.

**Sanitiser model.** A reachability cut: on the externally-reachable role the tainted body
never reaches `pickle.loads`. Recognise the `raise ... 415` on the public-role branch.

---

## G2: Content-type gate with 415 rejection on the public server

**Idea.** The pickle code path is only selectable by a media type that the public server
refuses. An external client cannot cause pickle selection; it gets `415 Unsupported Media Type`.

**Code shape.** Same mechanism as G1, framed from the media-type side: the *only* dict key
that maps to the pickle serde (`application/vnd.bentoml+pickle`) is rejected on the public
server, and both the guard and the dispatch use the **same normalised** media type
(`media_type.split(";")[0].strip()`), so there is no parser-differential bypass.

**Provenance.** BentoML v1.4.40, `src/_bentoml_impl/server/app.py:771-784`; serde registry
`src/_bentoml_impl/serde.py:287-291` (only `PickleSerde` has that media type).

**Sink protected.** S1 (`pickle.loads`).

**Sanitiser model.** Sanitise the tainted request body when a content-type check that
rejects the pickle media type dominates the sink. Must verify guard and dispatch use the
*same* normalised value (a differential would be a real bypass, not a guard).

---

## G3: Subclass check before instantiation

**Idea.** A class resolved from data (a `type:` string) is instantiated only after it is
verified to subclass a safe framework base; otherwise raise. Blocks "instantiate an
arbitrary callable" even though the name was resolved dynamically.

**Code shape.**
```python
if not issubclass(class_obj, AbstractDataset):
    raise DatasetError(f"... all dataset types must extend 'AbstractDataset'.")
```

**Provenance.** kedro 1.9.0 (commit `9c2e178`), `kedro/io/core.py:702` (inside
`parse_dataset_definition`). Note the companion guard `kedro/io/core.py:672` rejecting
relative/dot paths.

**Sink protected.** S10 (dynamic class instantiation via resolved name), the instantiation
half. (Caveat: the *import* of the module still runs before the check; see the limit note.)

**Sanitiser model.** Sanitise the resolved-class value when an `issubclass(x, SafeBase)`
check (raising on failure) dominates its use as a constructor.

---

## G4: Module/class allowlist with correct prefix boundary

**Idea.** A module name resolved from input may be imported only if it matches an
allowlist, where a prefix matches a parent package **only on a dotted boundary**, so
`pkg` allows `pkg` and `pkg.sub` but not `pkgevil`.

**Code shape.**
```python
def _is_module_allowed(module_path, allowed_prefixes):
    return any(
        prefix is not None
        and (module_path == prefix or module_path.startswith(prefix + "."))
        for prefix in allowed_prefixes
    )
```

**Provenance.** kedro 1.9.0, `kedro/utils.py:110` (shared by the server runner-name check
`kedro/server/http_server.py:245` and the logging resolver `kedro/framework/project/__init__.py:490`).

**Sink protected.** S9 (`importlib.import_module` / `__import__` with a dynamic name).

**Sanitiser model.** Sanitise the module-name value when guarded by an allowlist check with
the `== prefix or startswith(prefix + ".")` boundary. **Precision trap:** an allowlist that
uses bare `startswith(prefix)` (no boundary) is *not* a valid guard (it is itself a bug),
so the sanitiser must require the dotted boundary.

---

## G5: Restricted configurator / resolver (no attribute walking; `()` factory banned)

**Idea.** When handing a data-derived config to a powerful stdlib resolver
(`logging.config.dictConfig`), subclass the configurator and override **every** resolution
point to enforce an import policy, and ban the arbitrary-callable `()` factory key.

**Code shape.**
```python
class _RestrictedLoggingConfig(logging.config.DictConfigurator):
    def resolve(self, s): return self._resolve_object(s)          # policy import
    def configure_custom(self, config):
        factory = config.get("()")
        if not (isinstance(factory, type) and issubclass(factory, logging.Filter)):
            raise ValueError(_FACTORY_KEY_ERROR)                  # () banned
        return super().configure_custom(config)
    def configure_handler(self, config):
        if "()" in config: raise ValueError(_FACTORY_KEY_ERROR)
        ...
```

**Provenance.** kedro 1.9.0, `kedro/framework/project/__init__.py:105-145` (and the static
pre-validator `_validate_logging_config` at `:567`). Patterns cover `()`, `cfg://`, `ext://`,
`class`, and QueueHandler `listener` resolution.

**Sink protected.** S11 (config-driven dynamic resolution, e.g. `logging.config.dictConfig`).

**Sanitiser model.** Treat the dictConfig sink as safe when the configurator is a subclass
overriding `resolve`/`configure_custom`/`configure_handler`/`configure_formatter` with a
policy that bans `()`. This one is a sink-variant recogniser rather than a value sanitiser.

---

## G6: Transport isolation (AF_UNIX / loopback, not `0.0.0.0`)

**Idea.** A server that *does* accept pickle (internal IPC) is bound to a Unix domain
socket or `127.0.0.1`, so it is not network-reachable; the untrusted-external source cannot
reach it. Only the guarded public server is exposed.

**Code shape.**
```python
runner_host = "127.0.0.1"                 # fallback
socket_path = os.path.join(uds_path, f"{id(service)}.sock")   # AF_UNIX
```

**Provenance.** BentoML v1.4.40, `src/_bentoml_impl/server/serving.py:54` (loopback fallback)
and `:63-64` (AF_UNIX domain socket for dependent services).

**Sink protected.** S1 (`pickle.loads`) on dependent-service / legacy runner servers.

**Sanitiser model.** *Reachability*, not value sanitisation: if the server hosting the sink
binds to AF_UNIX or loopback, its request body is not an "untrusted external" source. This is
**heuristic** (transport facts are not always statically visible) and documented as such in
`DESIGN.md`. deserguard will treat it as a confidence-lowering signal, not a hard suppress.

---

## G7: Safe-API default: `torch.load(weights_only=True)`

**Idea.** Use the deserialisation API in its restricted mode, which cannot execute arbitrary
objects. `torch.load` with `weights_only=True` refuses to unpickle arbitrary globals.

**Code shape.**
```python
state = torch.load(path, weights_only=True)   # safe; arbitrary objects rejected
```

**Provenance.** Ecosystem / framework docs (PyTorch `torch.load` documentation; PyTorch
flipped the `weights_only` default to `True` in 2.6). Cited as a safe-API pattern, not from
an audited project file.

**Sink protected.** S6 (`torch.load`). The *vulnerable* form is `weights_only=False`
(or the pre-2.6 default).

**Sanitiser model.** Sink pattern excludes the `weights_only=True` form; only
`weights_only=False` / unspecified-on-old-versions is a sink.

---

## G8: Safe-API: `yaml.safe_load` instead of `yaml.load`

**Idea.** Use the loader that constructs only standard Python scalars/containers and cannot
instantiate arbitrary Python objects.

**Code shape.**
```python
data = yaml.safe_load(stream)                 # safe
# vulnerable: yaml.load(stream)  or  yaml.load(stream, Loader=yaml.Loader/FullLoader-on-old)
```

**Provenance.** Ecosystem / PyYAML docs ("`yaml.load` without a safe loader is unsafe; use
`yaml.safe_load`"). Observed in audited code, e.g. kedro's logging load uses
`yaml.safe_load` (`kedro/framework/project/__init__.py:448`).

**Sink protected.** S5 (`yaml.load`).

**Sanitiser model.** Sink pattern matches `yaml.load(...)` with an unsafe/implicit loader;
`yaml.safe_load` and `Loader=yaml.SafeLoader` are not sinks.

---

## G9: Restricted `Unpickler` with `find_class` allowlist

**Idea.** Subclass `pickle.Unpickler` and override `find_class` to allow only an explicit
set of safe globals, raising on anything else, so even `pickle` input cannot resolve
dangerous callables (`os.system`, `builtins.eval`, ...).

**Code shape.**
```python
class RestrictedUnpickler(pickle.Unpickler):
    _ALLOWED = {("numpy", "ndarray"), ("numpy.core.multiarray", "_reconstruct")}
    def find_class(self, module, name):
        if (module, name) not in self._ALLOWED:
            raise pickle.UnpicklingError(f"forbidden global {module}.{name}")
        return super().find_class(module, name)
```

**Provenance.** CPython docs, `pickle` module, "Restricting Globals" (the documented,
canonical hardening for untrusted pickle). Cited as a stdlib pattern, not from an audited
project file.

**Sink protected.** S1/S2 (`pickle.loads` / `pickle.load`) when routed through a restricted
unpickler.

**Sanitiser model.** The sink is safe when deserialisation goes through an `Unpickler`
subclass that overrides `find_class` with an allowlist that raises on miss.

---

## G10: Non-executing serialisation format for persisted state (JSON, not pickle/shelve)

**Idea.** State that must be persisted and later read back is stored in a format that
constructs only standard scalars/containers (JSON), so a tampered store file cannot
execute code. The dangerous alternative is a pickle-backed store (`shelve`, a `.pkl`
session file).

**Code shape.**
```python
with open(self._path, encoding="utf-8") as f:
    return json.load(f)        # safe: JSON cannot instantiate arbitrary objects
# vulnerable: shelve.open(self._path)  /  pickle.load(open(self._path, "rb"))
```

**Provenance.** The CVE-2024-9701 remediation direction (verified: GHSA-747f-ww56-4q4h,
kedro ShelveStore RCE, affected 0.19.8, fixed 0.19.9). kedro removed the shelve/pickle
session store; in kedro 1.9.0 the base `BaseSessionStore`
(`kedro/framework/session/store.py`) is ephemeral and deserialises nothing untrusted.

**Sink protected.** S8 (`shelve` / pickle-backed persistent store).

**Sanitiser model.** Sink-variant recogniser: a JSON-backed read of persisted state is not
a sink; `shelve.open(...)` / `pickle.load(open(...))` of a persisted store is.

---

## Precision traps (what is NOT a guard)

These look like guards but do not make the sink safe; deserguard must **not** suppress on them:

- **Bare `startswith(prefix)`** without a dotted boundary (bypassable: `pkgevil`). See G4.
- **A content-type check whose normalised value differs from the dispatch value** (parser
  differential → bypass). See G2.
- **A `try/except`** around the sink (catches errors, does not prevent execution of a
  malicious payload; unpickling side effects happen during loading).
- **An `isinstance(result, X)` check *after* `pickle.loads`** (the payload already executed
  during unpickling; checking the result type is too late).
- **Logging/redaction of the input** (does not stop execution).
- **`weights_only` left to the default on an unknown torch version** (was `False` pre-2.6).
