"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : FLAG  (the guard is bypassable -> not a real guard)
Sink   : S9 (importlib.import_module with dynamic name) + S10 (instantiation)
Source : SRC4 (deserialised metadata: a `type` string from an untrusted artifact)
Guard  : LOOKS LIKE G4, but BROKEN: bare startswith() without a dotted boundary
Precision trap : GUARD_CATALOG.md "what is NOT a guard" #1
Modelled on : the failure mode of the kedro `_is_module_allowed` pattern when the
              dotted boundary is dropped. Original minimal shape (no CVE claimed).

The allowlist uses `module_path.startswith(prefix)` WITHOUT the `prefix + "."` boundary,
so a module named `myapp.datasetsEVIL` (or `myapp.datasets_backdoor`) passes the check
and is imported. deserguard must still FLAG this: the sanitiser requires the dotted
boundary, which is absent here.
"""

import importlib
from typing import Any

_ALLOWED_MODULE_PREFIXES = ("myapp.datasets", "myapp.io")


def _is_module_allowed_BROKEN(module_path: str, allowed_prefixes: tuple[str, ...]) -> bool:
    # BROKEN: no dotted boundary. "myapp.datasetsEVIL".startswith("myapp.datasets") is True.
    return any(module_path.startswith(prefix) for prefix in allowed_prefixes)


def load_dataset(descriptor: dict[str, Any]) -> Any:
    type_path = descriptor["type"]                       # SRC4
    module_path, _, class_name = type_path.rpartition(".")
    if not _is_module_allowed_BROKEN(module_path, _ALLOWED_MODULE_PREFIXES):
        raise ValueError("not permitted")
    module = importlib.import_module(module_path)         # S9: STILL reachable (bypassable guard)
    cls = getattr(module, class_name)
    return cls(**descriptor.get("args", {}))              # S10
