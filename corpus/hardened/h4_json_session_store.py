"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : NO FLAG (guarded)
Sink   : S8 (persistent store), in a non-executing form
Source : SRC3 (a persisted session-store file an attacker can tamper with)
Guard  : G10 (non-executing serialisation format for persisted state: JSON, not pickle)
Modelled on : the CVE-2024-9701 remediation direction. kedro removed the shelve/pickle
              session store; in kedro 1.9.0 the base `BaseSessionStore`
              (kedro/framework/session/store.py) is ephemeral and performs no
              deserialisation of untrusted bytes. This fixture models the safe
              alternative: persist/read session state as JSON, which constructs only
              standard scalars/containers and cannot execute code. Original shape.

Same role and source as v4 (a persisted session store an attacker could tamper with),
but the format is JSON. A tampered store file can at worst yield malformed data, never
code execution. deserguard must stay silent.
"""

import json
from typing import Any


class JsonSessionStore:
    def __init__(self, path: str) -> None:
        self._path = path  # SRC3: still an untrusted file...

    def read(self) -> dict[str, Any]:
        with open(self._path, encoding="utf-8") as f:
            return json.load(f)   # G10: JSON cannot instantiate arbitrary objects
