"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : FLAG
Sink   : S8 (shelve, a pickle-backed persistent store; see SINKS.md)
Source : SRC3 (a persisted session-store file an attacker can tamper with)
Guard  : none  <-- that is the point
Modelled on : kedro ShelveStore RCE, CVE-2024-9701 / GHSA-747f-ww56-4q4h
              (critical; affected 0.19.8, fixed in 0.19.9; verified against the
              GitHub Advisory Database, 2026-12-20). Per the advisory, ShelveStore
              used Python's `shelve` module, which serialises with pickle, so a
              malicious payload written into the shelve file executes on read.
              Original minimal reconstruction of that shape.

A session store persists data via `shelve`. `shelve` serialises values with pickle,
so reading a key from a store file that an attacker could write triggers pickle
deserialisation of attacker bytes -> arbitrary code execution. No safe format, no
restricted unpickler.
"""

import shelve
from typing import Any


class ShelveSessionStore:
    def __init__(self, path: str) -> None:
        self._path = path  # SRC3: path to a shelve file in a shared/writable location

    def read(self) -> dict[str, Any]:
        with shelve.open(self._path) as db:   # S8: SINK, shelve unpickles on access
            return dict(db)
