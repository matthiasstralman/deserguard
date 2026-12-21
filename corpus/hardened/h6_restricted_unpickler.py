"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : NO FLAG (guarded)
Sink   : S1/S2 (pickle), routed through a restricted Unpickler
Source : SRC1 (HTTP request body)
Guard  : G9 (restricted `Unpickler.find_class` allowlist)
Modelled on : the CPython `pickle` documentation's canonical hardening ("Restricting
              Globals"): subclass `pickle.Unpickler` and override `find_class` to allow
              only an explicit set of safe globals, raising on anything else. Original
              minimal reconstruction.

The request body is still pickle, but deserialisation goes through an Unpickler whose
find_class only permits a tiny allowlist and raises otherwise, so a payload cannot
resolve dangerous callables (os.system, builtins.eval, ...). Note the call shape is a
restricted-Unpickler instance method, not module-level pickle.loads/pickle.load.
"""

import io
import pickle
from typing import Any

_ALLOWED = {("builtins", "dict"), ("builtins", "list"), ("builtins", "str")}


class RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module: str, name: str) -> Any:
        if (module, name) not in _ALLOWED:
            raise pickle.UnpicklingError(f"forbidden global {module}.{name}")  # G9
        return super().find_class(module, name)


def deserialize(body: bytes) -> Any:
    # SRC1: attacker-controlled bytes, but only allowlisted globals can be resolved.
    return RestrictedUnpickler(io.BytesIO(body)).load()   # guarded by G9
