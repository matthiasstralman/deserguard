"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : FLAG  (the guard is bypassable -> not a real guard)
Sink   : S1 (pickle.loads)
Source : SRC1 (HTTP request body)
Guard  : LOOKS LIKE G1/G2, but BROKEN: parser differential between guard and dispatch
Precision trap : GUARD_CATALOG.md "what is NOT a guard" #2
Modelled on : the failure mode of the BentoML content-type gate if the value checked by
              the 415 guard is normalised differently from the value used to select the
              deserialiser. Original minimal shape (no CVE claimed).

The 415 guard compares the RAW Content-Type header against the pickle media type, but
dispatch strips parameters and lowercases before selecting the serde. An attacker sends
`Content-Type: application/vnd.app+pickle; charset=utf-8` (or different case): it is NOT
equal to the exact string in the guard (so no 415), yet after normalisation it selects
pickle -> pickle.loads runs. The guard and the sink key off DIFFERENT values, so the
gate does not actually protect the sink. deserguard must FLAG this.
"""

import pickle
from http import HTTPStatus

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

PICKLE_MEDIA_TYPE = "application/vnd.app+pickle"


async def predict(request: Request, is_main: bool = True) -> Response:
    raw_ct = request.headers.get("content-type", "application/json")

    # BROKEN guard: checks the RAW header (exact match) ...
    if is_main and raw_ct == PICKLE_MEDIA_TYPE:
        return Response(status_code=HTTPStatus.UNSUPPORTED_MEDIA_TYPE)

    # ... but dispatch normalises differently, so a parameterised/odd-case header slips through.
    normalised = raw_ct.split(";")[0].strip().lower()
    body = await request.body()
    if normalised == PICKLE_MEDIA_TYPE:
        params = pickle.loads(body)   # S1: STILL reachable (parser-differential bypass)
    else:
        import json

        params = json.loads(body or b"{}")
    return JSONResponse({"echo": repr(params)})
