"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : FLAG
Sink   : S9 (importlib.import_module with dynamic name) + S10 (dynamic class instantiation)
Source : SRC4 (deserialised metadata: a `type` string from an untrusted artifact)
Guard  : none  <-- that is the point
Class  : CWE-470 (Unsafe Reflection) + CWE-502 (Deserialization of Untrusted Data).
         NO CVE is claimed for this fixture. (It previously mis-cited CVE-2024-9701;
         that CVE is kedro's ShelveStore pickle-RCE, a different mechanism (see the
         dedicated fixture pair v4_shelve_session_store.py / h4_json_session_store.py).
         This is an original minimal reconstruction of the generic "data-becomes-class"
         dynamic-import/instantiate shape seen in ML dataset/loader code.

A dataset/artifact descriptor carries a fully-qualified `type` string. The loader
imports whatever module it names and instantiates whatever class it names, with no
allowlist and no check that the class is a legitimate dataset base. Importing the
module runs its top-level code; instantiating an arbitrary callable is code execution.
"""

import importlib
from typing import Any


def load_dataset(descriptor: dict[str, Any]) -> Any:
    type_path = descriptor["type"]                 # SRC4: from untrusted metadata
    module_path, _, class_name = type_path.rpartition(".")
    module = importlib.import_module(module_path)   # S9: SINK, dynamic import and unguarded
    cls = getattr(module, class_name)
    return cls(**descriptor.get("args", {}))        # S10: SINK, instantiate arbitrary class
