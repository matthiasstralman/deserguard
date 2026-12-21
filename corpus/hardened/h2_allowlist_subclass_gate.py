"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : NO FLAG (guarded)
Sink   : S9 (importlib.import_module) + S10 (dynamic class instantiation)
Source : SRC4 (deserialised metadata: a `type` string from an untrusted artifact)
Guard  : G4 (module allowlist with correct dotted prefix boundary) + G3 (issubclass check)
Modelled on : kedro `_is_module_allowed` (kedro/utils.py:110) and the
              `issubclass(class_obj, AbstractDataset)` check (kedro/io/core.py:702),
              both v1.9.0 commit 9c2e178. Original minimal reconstruction.

Same sink and source as v2, but the module name must match an allowlist whose prefix
match respects a dotted boundary ("pkg" allows "pkg.sub" but not "pkgevil"), and the
resolved class must subclass the safe base BEFORE it is instantiated, else raise.
A data-chosen arbitrary module/class cannot be imported or instantiated.
"""

import importlib
from typing import Any


class AbstractDataset:  # stand-in for the framework's safe base class
    pass


_ALLOWED_MODULE_PREFIXES = ("myapp.datasets", "myapp.io")


def _is_module_allowed(module_path: str, allowed_prefixes: tuple[str, ...]) -> bool:
    # G4: dotted-boundary match, not a bare startswith (which would allow "myapp.datasetsEVIL").
    return any(
        module_path == prefix or module_path.startswith(prefix + ".")
        for prefix in allowed_prefixes
    )


def load_dataset(descriptor: dict[str, Any]) -> Any:
    type_path = descriptor["type"]                       # SRC4: untrusted metadata
    module_path, _, class_name = type_path.rpartition(".")

    if not _is_module_allowed(module_path, _ALLOWED_MODULE_PREFIXES):
        raise ValueError(f"module '{module_path}' is not permitted")  # G4

    module = importlib.import_module(module_path)         # reachable only for allowlisted modules
    cls = getattr(module, class_name)

    if not (isinstance(cls, type) and issubclass(cls, AbstractDataset)):
        raise TypeError("type must extend AbstractDataset")           # G3: before instantiation

    return cls(**descriptor.get("args", {}))              # guarded instantiation
