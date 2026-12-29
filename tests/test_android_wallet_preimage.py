"""The Android wallet must sign the same preimage that the node verifies.

The test reads the keys of `payloadNoSig` and the signature version from
MainActivity.kt. It builds the preimage with a Python copy of the canonicalJson
and txSigningPreimage functions of the app.
"""
import hashlib
import json
import re
from pathlib import Path

import pytest

from consensus.tx_signing import signed_fields_json, signing_message_bytes
from bls_keys import SK_ALICE, chain_genesis_hash, chain_verify, pubkey_hex, sign_message

MAIN_ACTIVITY = (
    Path(__file__).resolve().parent.parent
    / "android/app/src/main/java/org/tau/wallet/MainActivity.kt"
)


def _app_source() -> str:
    return MAIN_ACTIVITY.read_text(encoding="utf-8")


def _signature_version_of_app() -> str:
    m = re.search(r'^private const val TX_SIGNATURE_VERSION = "([^"]*)"$', _app_source(), re.M)
    assert m, "TX_SIGNATURE_VERSION not found in MainActivity.kt"
    return m.group(1)


def _payload_keys_of_app() -> dict:
    """Return the map of `payloadNoSig` in MainActivity.kt as {key: kotlin expression}."""
    src = MAIN_ACTIVITY.read_text(encoding="utf-8")
    m = re.search(r"val payloadNoSig = mapOf\((.*?)\n\s*\)", src, re.S)
    assert m, "payloadNoSig not found in MainActivity.kt"
    return dict(re.findall(r'"(\w+)" to ([^\n]+?),?\s*$', m.group(1), re.M))


def _kotlin_to_json(value) -> str:
    """Copy of MainActivity.toJson(value, sorted = true)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return '"' + _kotlin_escape(value) + '"'
    if isinstance(value, int):
        return str(value)
    if isinstance(value, dict):
        parts = [f'"{k}":{_kotlin_to_json(value[k])}' for k in sorted(value)]
        return "{" + ",".join(parts) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_kotlin_to_json(v) for v in value) + "]"
    raise TypeError(type(value))


_KOTLIN_ESCAPES = {
    ord("\\"): "\\\\",
    ord('"'): '\\"',
    ord("\n"): "\\n",
    ord("\r"): "\\r",
    ord("\t"): "\\t",
    ord("\b"): "\\b",
    ord("\f"): "\\f",
}


def _kotlin_escape(s: str) -> str:
    """Escape a string as toJson does, one UTF-16 unit at a time, as Kotlin iterates a String."""
    raw = s.encode("utf-16-be", "surrogatepass")
    units = [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw), 2)]
    out = []
    plain = []
    for unit in units:
        if unit in _KOTLIN_ESCAPES:
            esc = _KOTLIN_ESCAPES[unit]
        elif unit < 0x20 or unit > 0x7E:
            esc = "\\u%04x" % unit
        else:
            plain.append(unit)
            continue
        out.append(_units_to_str(plain))
        plain = []
        out.append(esc)
    out.append(_units_to_str(plain))
    return "".join(out)


def _units_to_str(units) -> str:
    return b"".join(u.to_bytes(2, "big") for u in units).decode("utf-16-be", "surrogatepass")


def _app_payload(operations: dict) -> dict:
    """The payloadNoSig of the app, with the Kotlin values replaced by test values."""
    values = {
        "sender_pubkey": pubkey_hex(SK_ALICE),
        "sequence_number": 3,
        "expiration_time": 1_900_000_000,
        "expire_at_height": 1234,
        "operations": operations,
        "fee_limit": "10",
    }
    payload = {}
    for key, expr in _payload_keys_of_app().items():
        if key in values:
            payload[key] = values[key]
        else:
            literal = re.fullmatch(r'"([^"]*)"', expr.strip())
            assert literal, f"no test value for app field {key!r} = {expr}"
            payload[key] = literal.group(1)
    return payload


def _preimage_like_app(payload: dict, genesis_hash: bytes) -> bytes:
    """Copy of MainActivity.txSigningPreimage(canonicalJson(payloadNoSig), genesisHash)."""
    return (_signature_version_of_app().encode("ascii") + b"\x00" + genesis_hash
            + _kotlin_to_json(payload).encode("utf-8"))


def _sign_like_app(payload: dict, genesis_hash: bytes) -> dict:
    signed = dict(payload)
    digest = hashlib.sha256(_preimage_like_app(payload, genesis_hash)).digest()
    signed["signature"] = sign_message(SK_ALICE, digest).hex()
    return signed


OPERATIONS = [
    pytest.param({"1": [[pubkey_hex(SK_ALICE), "b" * 96, "5"]]}, id="transfer"),
    pytest.param(
        {"0": "always (o13[t] = { #x01 }:bv[24]).", "13": "7"}, id="rule-and-custom-op"
    ),
    pytest.param({"13": "a\"b\\c\n\x01"}, id="escapes"),
    pytest.param({"0": "always (o13[t] = i13[t]). # caf\u00e9 \U0001F600 \x7f"}, id="non-ascii"),
]

@pytest.mark.parametrize("operations", OPERATIONS)
def test_app_preimage_is_the_node_preimage(operations):
    payload = _app_payload(operations)
    assert _kotlin_to_json(payload).encode("utf-8") == signed_fields_json(payload)


@pytest.mark.parametrize("operations", OPERATIONS)
def test_app_full_preimage_is_the_node_preimage(operations):
    payload = _app_payload(operations)
    genesis_hash = bytes(range(32))
    assert _preimage_like_app(payload, genesis_hash) == signing_message_bytes(payload, genesis_hash)


@pytest.mark.parametrize("operations", OPERATIONS)
def test_app_signature_passes_the_node_check(operations):
    ok, reason = chain_verify(_sign_like_app(_app_payload(operations), chain_genesis_hash()))
    assert ok, reason


def test_app_signs_the_preimage_with_the_genesis_hash_of_getnetwork():
    """The Python copy above is only right while the app code has this shape."""
    src = _app_source()
    assert "val msgHash = sha256(txSigningPreimage(signingJson, genesisHash))" in src
    assert "val genesisHash = networkGenesisHash(host, port)" in src
    assert 'rpc("getnetwork\\r\\n", host, port)' in src
    body = re.search(r"private fun txSigningPreimage\(.*?\n    \}\n", src, re.S)
    assert body, "txSigningPreimage not found in MainActivity.kt"
    assert "TX_SIGNATURE_VERSION.toByteArray(Charsets.US_ASCII) + byteArrayOf(0) +" in body.group(0)
    assert "genesisHash + signingJson.toByteArray(Charsets.UTF_8)" in body.group(0)
    assert "genesisHash.size == 32" in body.group(0)
