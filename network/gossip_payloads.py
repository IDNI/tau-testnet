from __future__ import annotations

import json
from typing import Any, Optional

from commands import sendtx
from consensus.json_numbers import text_depth_error
from tau_defs import MAX_TX_JSON_DEPTH

from .protocols import TAU_GOSSIP_MAX_RAW_TX_BYTES, TAU_MAX_FRAME_JSON_DEPTH


def decode_json_object(payload: Any) -> Optional[dict]:
    if isinstance(payload, dict):
        return payload
    if not isinstance(payload, str):
        return None
    if text_depth_error(payload, TAU_MAX_FRAME_JSON_DEPTH):
        return None
    try:
        obj = json.loads(payload)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def block_announce(payload: Any) -> Optional[dict]:
    obj = decode_json_object(payload)
    if obj is None:
        return None
    headers = obj.get("headers")
    if headers is not None and not isinstance(headers, list):
        return None
    for key in ("tip_hash", "block_hash"):
        value = obj.get(key)
        if value is not None and not isinstance(value, str):
            return None
    return obj


def peer_advert(payload: Any) -> Optional[dict]:
    if not isinstance(payload, dict):
        return None
    if "dht_peers" in payload and not isinstance(payload["dht_peers"], list):
        return None
    if "dht_providers" in payload:
        entries = payload["dht_providers"]
        if not isinstance(entries, list):
            return None
        for entry in entries:
            if not isinstance(entry, dict):
                return None
            if "key" in entry and not isinstance(entry["key"], str):
                return None
            if "providers" in entry:
                providers = entry["providers"]
                if not isinstance(providers, list):
                    return None
                if any(not isinstance(p, dict) for p in providers):
                    return None
    return payload


def decode_tx_payload(payload: Any) -> Optional[tuple[str, dict]]:
    if not payload:
        return None
    if isinstance(payload, dict):
        # Admission measures this form, so a peer must measure it too.
        try:
            text = sendtx._canonicalize_transaction(payload)
        except (TypeError, ValueError, RecursionError):
            return None
    elif isinstance(payload, str):
        text = payload[len("json:"):] if payload.startswith("json:") else payload
    else:
        return None
    # A lone \ud800-style escape in the frame decodes to a str that UTF-8 cannot encode.
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        return None
    if size > TAU_GOSSIP_MAX_RAW_TX_BYTES:
        return None
    if text_depth_error(text, MAX_TX_JSON_DEPTH):
        return None
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return (text, obj) if isinstance(obj, dict) else None


def tx_type_of(obj: dict) -> Optional[str]:
    # Only the top-level key counts.
    # A user_tx operation can also have a "tx_type" key.
    tx_type = obj.get("tx_type", "user_tx")
    return tx_type if isinstance(tx_type, str) else None


def decode_tx_gossip(payload: Any) -> Optional[tuple[str, dict, str]]:
    decoded = decode_tx_payload(payload)
    if decoded is None:
        return None
    text, obj = decoded
    tx_type = tx_type_of(obj)
    return None if tx_type is None else (text, obj, tx_type)
