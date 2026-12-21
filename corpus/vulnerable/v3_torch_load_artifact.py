"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : FLAG
Sink   : S6 (torch.load with default/weights_only=False) + S5 (yaml.load unsafe)
Source : SRC3 (a loaded model/artifact file pulled from a shared store)
Guard  : none  <-- that is the point
Modelled on : the well-known unsafe-`torch.load` / unsafe-`yaml.load` deserialisation
              class (CWE-502). No specific CVE is claimed here. Original minimal shape.

A model artifact and its sidecar config are pulled from a shared registry (third-party
data) and deserialised with code-executing loaders. torch.load defaults to
weights_only=False (pre-2.6), so a crafted checkpoint executes arbitrary code; yaml.load
without a safe loader instantiates arbitrary objects via !!python/object tags.
"""

import torch
import yaml


def load_artifact(model_path: str, config_path: str):
    # SRC3: files fetched from a shared model store (untrusted)
    model = torch.load(model_path)                 # S6: SINK, weights_only defaults False
    with open(config_path) as f:
        config = yaml.load(f, Loader=yaml.Loader)  # S5: SINK, unsafe loader
    return model, config
