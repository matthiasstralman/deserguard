"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : LOW-CONFIDENCE NOTICE  (never silent, never a hard flag)
Sink   : S1 (pickle.loads)
Source : SRC1 (HTTP request body on an internal IPC server)
Guard  : G6 (transport isolation: AF_UNIX / 127.0.0.1, not 0.0.0.0)  *** HEURISTIC ***
Modelled on : BentoML dependent-service / runner transport, src/_bentoml_impl/server/
              serving.py:54 (127.0.0.1 fallback) and :63-64 (AF_UNIX domain socket),
              v1.4.40 commit 0aa1aea. Original minimal reconstruction.

This server DOES pickle.loads the request body with no value-level guard, but it is
bound to a Unix domain socket / loopback, so an external attacker cannot reach it. That
makes the sink safe ONLY if the transport fact holds, which is not always statically
visible (the bind could change, or another process could proxy to the socket). Per
DESIGN.md, G6 is a reachability *heuristic*: deserguard must emit a LOWER-CONFIDENCE
notice here, and must NEVER hard-suppress to 'no finding'.
"""

import pickle
import socket

from starlette.requests import Request
from starlette.responses import JSONResponse

# Transport isolation: bound to loopback / a unix socket, not 0.0.0.0.
BIND_HOST = "127.0.0.1"
UNIX_SOCKET = "/tmp/app-internal.sock"  # AF_UNIX
_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)


async def internal_infer(request: Request) -> JSONResponse:
    body = await request.body()
    params = pickle.loads(body)   # S1 on an isolated transport -> low-confidence notice
    return JSONResponse({"echo": repr(params)})
