"""The casters and the reader of TAU_* environment values.

The worker processes read their values with this module, because they must
not import config, which loads the settings of the node.
"""
from __future__ import annotations

import math
import os
from typing import Any

from errors import ConfigurationError


def finite_float_setting(raw: str) -> float:
    """A float from an environment value; it must be a finite number."""
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError(f"not a finite number: {raw!r}")
    return value


def positive_float_setting(raw: str) -> float:
    """A float from an environment value; it must be finite and above 0."""
    value = finite_float_setting(raw)
    if value <= 0:
        raise ValueError(f"not greater than 0: {raw!r}")
    return value


def positive_int_setting(raw: str) -> int:
    """An integer from an environment value; it must be above 0."""
    value = int(raw)
    if value <= 0:
        raise ValueError(f"not greater than 0: {raw!r}")
    return value


_FLAG_TEXTS = {"true": True, "1": True, "yes": True, "false": False, "0": False, "no": False}


# The [[:space:]] set of docker/entrypoint.sh, so both read a flag alike.
_FLAG_SPACE = " \t\n\r\f\v"


def flag_setting(raw: str) -> bool:
    """A flag from an environment value; an empty value is False."""
    text = raw.strip(_FLAG_SPACE).lower()
    if not text:
        return False
    if text not in _FLAG_TEXTS:
        raise ValueError(f"not one of true, 1, yes, false, 0, no: {raw!r}")
    return _FLAG_TEXTS[text]


def _coerce_env_value(env_key: str, raw: str, caster: Any) -> Any:
    try:
        return caster(raw)
    except Exception as exc:
        raise ConfigurationError(f"Failed to coerce environment variable {env_key}: {exc}") from exc


def env_value(env_key: str, caster: Any, default: Any) -> Any:
    """Return `default` when `env_key` is unset, else the value that `caster` gives.

    Raises ConfigurationError that names `env_key` when `caster` refuses the value.
    """
    raw = os.environ.get(env_key)
    if raw is None:
        return default
    return _coerce_env_value(env_key, raw, caster)
