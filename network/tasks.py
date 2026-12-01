from __future__ import annotations

import inspect
import logging
from typing import Any, Callable

logger = logging.getLogger(__name__)


async def run_contained(label: str, fn: Callable[..., Any], *args: Any) -> None:
    """Work done for one peer or message must not end the shared service nursery."""
    try:
        result = fn(*args)
        if inspect.isawaitable(result):
            await result
    except Exception as exc:
        logger.warning("%s failed: %s: %.200s", label, type(exc).__name__, exc)
        logger.debug("%s failure detail", label, exc_info=True)
