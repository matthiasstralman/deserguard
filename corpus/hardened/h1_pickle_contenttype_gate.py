"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : NO FLAG (guarded)
Sink   : S1  (pickle.loads)
Source : SRC1 (HTTP request body, Starlette/FastAPI)
Guard  : G1/G2 (role/mode gate + content-type 415 rejection on the public server)
Modelled on : the BentoML fix at src/_bentoml_impl/server/app.py:775 (v1.4.40,
              commit 0aa1aea): the public ("main") server rejects the pickle media
              type with 415 before any deserialisation; pickle is only reachable on
              an internal role. Original minimal reconstruction of the shape.

Same sink (pickle.loads) and same source (request body), but on the externally
reachable role the pickle media type is refused with 415 *before* the sink, and the
guard and the dispatch use the SAME normalised media type (no parser differential).
An external client cannot reach pickle.loads; deserguard must stay silent.
"""

import pickle
from http import HTTPStatus

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

PICKLE_MEDIA_TYPE = "application/vnd.app+pickle"


async def predict(request: Request, is_main: bool = True) -> Response:
    media_type = request.headers.get("content-type", "application/json")
    media_type = media_type.split(";")[0].strip()

    # G1/G2: reject the only pickle-selecting media type on the public server.
    if is_main and media_type == PICKLE_MEDIA_TYPE:
        return Response(status_code=HTTPStatus.UNSUPPORTED_MEDIA_TYPE)  # 415

    body = await request.body()
    if media_type == PICKLE_MEDIA_TYPE:
        # Only reachable on the internal (non-main) role, which is not exposed.
        params = pickle.loads(body)  # S1: guarded by the role/content-type gate above
    else:
        import json

        params = json.loads(body or b"{}")
    return JSONResponse({"echo": repr(params)})
