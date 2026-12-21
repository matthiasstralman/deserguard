"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : FLAG
Sink   : S1/S2 (a bare, UNRESTRICTED pickle.Unpickler(...).load())
Source : SRC1 (HTTP request body)
Guard  : none  <-- that is the point
Class  : CWE-502. NO CVE claimed. Original minimal reconstruction.

This is the recall case the module-level pickle.loads/pickle.load patterns miss: the same
danger expressed through the Unpickler object API with NO find_class restriction. It is
the exact opposite of h6_restricted_unpickler.py (which overrides find_class, G9); here
every global is resolvable, so a payload executes. deserguard must FLAG it.
"""

import io
import pickle
from typing import Any

from starlette.requests import Request


async def deserialize(request: Request) -> Any:
    body = await request.body()
    return pickle.Unpickler(io.BytesIO(body)).load()   # S1: SINK, no find_class allowlist
