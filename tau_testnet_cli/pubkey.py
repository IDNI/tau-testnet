"""The public key that a user types, in the one form that the node accepts."""

from __future__ import annotations

from typing import Any

from consensus.tx_signing import PUBKEY_HEX


class PubkeyError(ValueError):
    """A typed public key that is not 96 hex digits after the cleanup."""


def normalize_typed_pubkey(text: Any, field: str) -> str:
    """Strip and lowercase ``text``, then check it with the node rule.

    Raises PubkeyError that names ``field`` when the result is not 96 hex digits.
    """
    key = text.strip().lower() if isinstance(text, str) else None
    if key is None or not PUBKEY_HEX.fullmatch(key):
        raise PubkeyError(
            f"{field} must be a public key of 96 hex digits, got {text!r}"
        )
    return key
