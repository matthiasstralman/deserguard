"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : NO FLAG (guarded)
Sink   : S6 (torch.load) + S5 (yaml.load), in their SAFE-API forms
Source : SRC3 (a loaded model/artifact file pulled from a shared store)
Guard  : G7 (torch.load weights_only=True) + G8 (yaml.safe_load)
Modelled on : the safe-API defaults the ecosystem converged on. PyTorch flipped the
              torch.load `weights_only` default to True in 2.6; PyYAML documents
              `yaml.safe_load` as the untrusted-input loader. Also observed in audited
              code, e.g. kedro uses `yaml.safe_load` for its logging config
              (kedro/framework/project/__init__.py:448, v1.9.0). Original minimal shape.

Same artifacts, same source, but the deserialisation uses the restricted APIs that
cannot execute arbitrary objects: torch.load(weights_only=True) refuses non-tensor
globals, and yaml.safe_load builds only standard scalars/containers. No code execution
primitive remains; deserguard must stay silent.
"""

import torch
import yaml


def load_artifact(model_path: str, config_path: str):
    # SRC3: untrusted artifact files, but loaded through safe-API guards.
    model = torch.load(model_path, weights_only=True)  # G7: restricted, not a sink
    with open(config_path) as f:
        config = yaml.safe_load(f)                      # G8: safe loader, not a sink
    return model, config
