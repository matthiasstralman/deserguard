"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : FLAG
Sink   : S1  (pickle.loads)
Source : SRC1 (HTTP request body, Starlette/FastAPI)
Guard  : none  <-- that is the point
Modelled on : the BentoML runner/service insecure-deserialization class
              (CVE-2025-27520 and CVE-2024-2912, both verified against the
              GitHub Advisory Database, 2026-12-20). This is an original minimal
              reconstruction of the *shape*, not the upstream code.

An externally reachable endpoint deserialises the raw request body with pickle and
nothing stops an attacker from choosing those bytes. A malicious body whose object
defines __reduce__ runs arbitrary code during pickle.loads. No role gate, no
content-type rejection, no restricted unpickler.
"""

import pickle

from starlette.requests import Request
from starlette.responses import JSONResponse


async def predict(request: Request) -> JSONResponse:
    body = await request.body()          # SRC1: attacker-controlled bytes
    params = pickle.loads(body)          # S1: SINK, unguarded and reachable
    result = {"echo": repr(params)}
    return JSONResponse(result)
