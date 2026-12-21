"""CORPUS FIXTURE: STATIC ONLY, NEVER EXECUTED. Contains no payload.

Expected deserguard outcome : NO FLAG (guarded)
Sink   : S11 (logging.config.dictConfig, config-driven dynamic resolution)
Source : SRC4 (a logging-config dict whose values could carry untrusted references)
Guard  : G5 (restricted configurator: override every resolve point; ban the '()' factory)
Modelled on : kedro `_RestrictedLoggingConfig` (kedro/framework/project/__init__.py:105-145,
              v1.9.0 commit 9c2e178), the fix for the logging-config RCE class. Original
              minimal reconstruction.

dictConfig is powerful because it resolves `class`, the `()` factory, and `ext://`
references from the config. Handing an untrusted config to the stock configurator is
S11. Here a DictConfigurator subclass overrides resolution to enforce an import policy
and bans the arbitrary-callable `()` key, so a config value cannot become code.
"""

import logging.config
from typing import Any

_FACTORY_KEY_ERROR = "'()' factory key is not permitted in logging configuration"


def _policy_resolve(name: str) -> Any:
    # Only allow fully-qualified names from a trusted module set (stand-in policy).
    if not name.startswith(("logging.", "myapp.logging.")):
        raise ValueError(f"reference '{name}' is not permitted")
    return logging.config.DictConfigurator({}).resolve(name)


class _RestrictedConfigurator(logging.config.DictConfigurator):
    def resolve(self, s: str) -> Any:
        return _policy_resolve(s)

    def configure_custom(self, config: dict) -> Any:
        factory = config.get("()")
        if not (isinstance(factory, type) and issubclass(factory, logging.Filter)):
            raise ValueError(_FACTORY_KEY_ERROR)   # G5: ban arbitrary () factories
        return super().configure_custom(config)

    def configure_handler(self, config: dict) -> Any:
        if "()" in config:
            raise ValueError(_FACTORY_KEY_ERROR)   # G5
        return super().configure_handler(config)


def apply_logging(config: dict) -> None:
    # SRC4: config potentially carries untrusted references, but resolution is policed.
    _RestrictedConfigurator(config).configure()    # S11 guarded by G5
