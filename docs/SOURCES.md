# Source Taxonomy

Untrusted sources: inputs an attacker can influence. A sink from `SINKS.md` is only
reported when one of these reaches it without a guard (`GUARD_CATALOG.md`). IDs are used by
the corpus labels.

| ID | Source | Typical API shapes | Trust rationale |
|----|--------|--------------------|-----------------|
| **SRC1** | HTTP request body (ASGI/WSGI) | FastAPI/Starlette `await request.body()`, `await request.json()`, `await request.form()`; Flask `request.data`, `request.get_data()`, `request.form`, `request.get_json()`; Django `request.body`, `request.POST` | Fully attacker-controlled on any externally reachable endpoint |
| **SRC2** | HTTP multipart parts / uploaded files | Starlette `UploadFile.read()`; Flask `request.files[...]`; each multipart part's bytes **and its declared per-part content-type** | Attacker chooses filename, bytes, and part content-type; a per-part content-type must not re-select an unsafe deserialiser (see BentoML MultipartSerde) |
| **SRC3** | Loaded model / artifact files | opening/reading a `.pkl`, `.pt`/`.pth`, `.joblib`, `.npy`, `.bentomodel`, a model-store blob, or a file pulled/imported from a registry or shared bucket | A model pulled from a registry or shared store is third-party data; "data" is expected to be weights/metadata, not code. Deserialising it must not execute arbitrary objects |
| **SRC4** | Deserialised metadata | fields read from an artifact's own descriptor, e.g. a model's `model.yaml`/`info` `module`/`type` string, an embedded config dict, signatures | The metadata travels inside the untrusted artifact; a name/type field from it reaching S9/S10/S11 is "data becoming code" |
| **SRC5** | Other network-delivered bytes | message-queue payloads, cache/DB values written by another tenant, bytes fetched from a URL supplied in a request | Not authored by the operator; same trust level as a request body |

## What is NOT an untrusted source (for this tool)

Per the trust-boundary lesson from the kedro/BentoML audits, the following are treated as
**trusted** (operator-authored) and do **not**, on their own, make a sink reportable:

- The project's own local configuration files authored by the developer (e.g. a
  `catalog.yml`/`logging.yml` checked into the repo), **unless** a value in them is
  interpolated from an untrusted runtime source (SRC1/SRC5).
- Code the operator wrote or installed (custom datasets, runners, hooks, plugins). Running
  an untrusted *project*/*bento* is "running untrusted code" by design, not a sink finding.
- Internal-only IPC bytes whose transport is isolated to AF_UNIX/loopback (see G6): the
  source is not *external*. (Heuristic; see DESIGN.md.)

This exclusion is deliberate and is the main reason deserguard stays quiet where generic
scanners shout: a `pickle.loads` fed only by trusted local config or isolated IPC is not an
attacker→sink path.

## Reachability

A source and a sink in the same program are not enough; the taint must *flow* from source
to sink (Semgrep taint). A guard on that path (reject-before-sink, allowlist, subclass
check, safe-API) breaks the flow and suppresses the finding.
