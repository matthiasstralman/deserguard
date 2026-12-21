"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : FLAG  (the 'guard' runs too late -> not a real guard)
Sink   : S1 (pickle.loads)
Source : SRC1 (HTTP request body)
Guard  : LOOKS LIKE a type check, but BROKEN: isinstance() runs AFTER pickle.loads
Precision trap : GUARD_CATALOG.md "what is NOT a guard" #4
Modelled on : a common false-sense-of-safety pattern. Original minimal shape (no CVE).

The code validates the *result* type after deserialising. But a malicious pickle executes
its __reduce__ payload DURING pickle.loads, before the isinstance check ever runs. The
check cannot prevent the code execution; it only inspects whatever object survived. This
is not a guard, and deserguard must FLAG the pickle.loads.
"""

import pickle

from starlette.requests import Request
from starlette.responses import JSONResponse


async def predict(request: Request) -> JSONResponse:
    body = await request.body()
    obj = pickle.loads(body)              # S1: SINK, payload already executed here
    if not isinstance(obj, dict):         # too late: this runs AFTER the sink
        raise ValueError("expected a dict")
    return JSONResponse({"keys": list(obj.keys())})
