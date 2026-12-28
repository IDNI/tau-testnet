"""JSON depth rule: a transaction nests at most MAX_TX_JSON_DEPTH levels, a block MAX_BLOCK_JSON_DEPTH."""

from __future__ import annotations

import json
import os
import sys
from unittest.mock import MagicMock

import pytest

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import block as block_mod
from block import Block, compute_tx_hash
from consensus.json_numbers import loads_strict, text_depth_error, value_depth_error
from tau_defs import MAX_BLOCK_JSON_DEPTH, MAX_TX_JSON_DEPTH, TAU_MAX_FRAME_JSON_DEPTH

PROPOSER = "a" * 96
PREV = "b" * 64
PROOF = "c" * 192
VERY_DEEP = 100_000
DEPTH_REASON = "nests deeper than"
NON_FINITE_REASON = "is not a JSON number"


def _nested(levels: int):
    """A value of `levels` nested arrays."""
    value = 1
    for _ in range(levels):
        value = [value]
    return value


def _tx_of_depth(depth: int) -> dict:
    """A user_tx object whose arrays and objects nest exactly `depth` levels."""
    return {
        "tx_type": "user_tx",
        "sender_pubkey": PROPOSER,
        "sequence_number": 0,
        "operations": {},
        "memo": _nested(depth - 1),
    }


def _block_of_depth(depth: int) -> Block:
    # The block object and `transactions` add 2 levels to the transaction.
    return Block.create(1, PREV, [_tx_of_depth(depth - 2)], PROPOSER,
                        timestamp=1_700_000_000, consensus_proof=PROOF)


def _very_deep_text() -> str:
    return "[" * VERY_DEEP + "]" * VERY_DEEP


# --- The depth helpers -------------------------------------------------------


@pytest.mark.parametrize("text,limit,refused", [
    ("1", 0, False),
    ("[]", 0, True),
    ("[[1]]", 2, False),
    ("[[[1]]]", 2, True),
    ('{"a": {"b": []}}', 3, False),
    ('{"a": {"b": []}}', 2, True),
    ("[[], [], []]", 2, False),
])
def test_text_depth_counts_arrays_and_objects(text, limit, refused):
    assert (text_depth_error(text, limit) is not None) is refused
    assert (value_depth_error(json.loads(text), limit) is not None) is refused


def test_text_depth_skips_brackets_in_strings():
    text = json.dumps(["[[[[", {"k{": "\"[[[\\", "x": "]]]]"}])
    assert text_depth_error(text, 2) is None
    assert text_depth_error(text, 1) is not None


@pytest.mark.parametrize("text", [
    "[" * VERY_DEEP,
    _very_deep_text(),
    "{\"a\":" * VERY_DEEP + "1" + "}" * VERY_DEEP,
])
def test_very_deep_text_gives_the_depth_reason_and_no_recursion_error(text):
    with pytest.raises(ValueError, match=DEPTH_REASON):
        loads_strict(text, max_depth=MAX_TX_JSON_DEPTH)


def test_unclosed_string_scan_is_linear():
    # Each escaped quote would start a new string match in a backtracking scan.
    text = '["' + '\\"' * 200_000
    assert text_depth_error(text, 1) is None


def test_loads_strict_reads_bytes_with_a_depth_limit():
    assert loads_strict(b"[[1]]", max_depth=2) == [[1]]
    with pytest.raises(ValueError, match=DEPTH_REASON):
        loads_strict(b"[[[1]]]", max_depth=2)


def test_loads_strict_without_a_limit_keeps_its_behavior():
    assert loads_strict(json.dumps(_nested(200))) == _nested(200)


def test_value_depth_error_on_a_very_deep_value_has_no_recursion_error():
    assert DEPTH_REASON in value_depth_error(_nested(VERY_DEEP), MAX_BLOCK_JSON_DEPTH)


def test_honest_forms_are_far_below_the_limits():
    # The deepest honest transaction: a transfer list in `operations`.
    tx = {"tx_type": "user_tx", "operations": {"1": [["a", "b", "1"]]}}
    assert value_depth_error(tx, 4) is None
    assert value_depth_error(tx, 3) is not None
    blk = Block.create(1, PREV, [tx], PROPOSER, timestamp=1_700_000_000, consensus_proof=PROOF)
    assert value_depth_error(blk.to_dict(), 6) is None
    assert MAX_BLOCK_JSON_DEPTH == MAX_TX_JSON_DEPTH + 2


# --- Transactions ------------------------------------------------------------


def test_admission_accepts_a_transaction_at_the_limit_at_parse():
    from commands import sendtx

    result = sendtx.queue_transaction(json.dumps(_tx_of_depth(MAX_TX_JSON_DEPTH)), propagate=False)
    # It fails later (no signature), but not at the parse.
    assert result["ok"] is False
    assert result["code"] != "PARSE_ERROR"


@pytest.mark.parametrize("blob", [
    json.dumps(_tx_of_depth(MAX_TX_JSON_DEPTH + 1)),
    _very_deep_text(),
], ids=["one_over", "very_deep"])
def test_admission_refuses_a_deeper_transaction_at_parse(blob):
    from commands import sendtx

    result = sendtx.queue_transaction(blob, propagate=False)
    assert result["ok"] is False
    assert result["code"] == "PARSE_ERROR"
    assert DEPTH_REASON in result["message"]


ID_COMMANDS = ["getrequestid", "getretractableid", "getofferid", "getupdateid", "getapprovalpreview"]


def _id_command_error(name: str, draft_text: str) -> dict:
    import importlib

    module = importlib.import_module(f"commands.{name}")
    reply = json.loads(module.execute(f"{name} {draft_text}", MagicMock()))
    return reply.get("error") or {}


@pytest.mark.parametrize("name", ID_COMMANDS)
def test_id_command_reads_a_draft_at_the_limit(name):
    error = _id_command_error(name, json.dumps(_tx_of_depth(MAX_TX_JSON_DEPTH)))
    assert error.get("code") != "PARSE_ERROR"


@pytest.mark.parametrize("name", ID_COMMANDS)
@pytest.mark.parametrize("draft_text", [
    json.dumps(_tx_of_depth(MAX_TX_JSON_DEPTH + 1)),
    "{\"a\":" * VERY_DEEP + "1" + "}" * VERY_DEEP,
], ids=["one_over", "very_deep"])
def test_id_command_refuses_a_draft_that_sendtx_refuses(name, draft_text):
    error = _id_command_error(name, draft_text)
    assert error["code"] == "PARSE_ERROR"
    assert DEPTH_REASON in error["message"]


@pytest.mark.parametrize("name", ID_COMMANDS)
@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_id_command_refuses_a_non_finite_number(name, constant):
    draft_text = json.dumps(_tx_of_depth(2)).replace("[1]", constant)
    assert constant in draft_text
    error = _id_command_error(name, draft_text)
    assert error["code"] == "PARSE_ERROR"
    assert f"{constant} {NON_FINITE_REASON}" in error["message"]


def test_gossip_decodes_a_transaction_at_the_limit():
    from network.gossip_payloads import decode_tx_payload

    text = json.dumps(_tx_of_depth(MAX_TX_JSON_DEPTH))
    assert decode_tx_payload(text) == (text, json.loads(text))
    assert decode_tx_payload(json.loads(text)) is not None


@pytest.mark.parametrize("payload", [
    json.dumps(_tx_of_depth(MAX_TX_JSON_DEPTH + 1)),
    "json:" + json.dumps(_tx_of_depth(MAX_TX_JSON_DEPTH + 1)),
    _tx_of_depth(MAX_TX_JSON_DEPTH + 1),
    '{"a":' + _very_deep_text() + "}",
], ids=["text", "json_prefix", "dict", "very_deep"])
def test_gossip_drops_a_deeper_transaction(payload):
    from network.gossip_payloads import decode_tx_gossip, decode_tx_payload

    assert decode_tx_payload(payload) is None
    assert decode_tx_gossip(payload) is None


def test_gossip_object_payload_has_the_frame_limit():
    from network.gossip_payloads import decode_json_object
    from network.protocols import TAU_MAX_FRAME_JSON_DEPTH

    at_limit = json.dumps({"a": _nested(TAU_MAX_FRAME_JSON_DEPTH - 1)})
    over = json.dumps({"a": _nested(TAU_MAX_FRAME_JSON_DEPTH)})
    assert decode_json_object(at_limit) == json.loads(at_limit)
    assert decode_json_object(over) is None
    assert decode_json_object('{"a":' + _very_deep_text() + "}") is None


def _dht_manager():
    from network.config import NetworkConfig
    from network.dht_manager import DHTManager

    return DHTManager(MagicMock(spec=NetworkConfig, isolated=False))


@pytest.mark.parametrize("depth,accepted", [(MAX_TX_JSON_DEPTH, True), (MAX_TX_JSON_DEPTH + 1, False)])
def test_dht_tx_record_has_the_transaction_limit(depth, accepted):
    tx = _tx_of_depth(depth)
    key = f"tx:{compute_tx_hash(tx)}".encode("ascii")
    assert _dht_manager()._validate_tx_record(key, json.dumps(tx).encode("utf-8")) is accepted


def test_dht_tx_record_refuses_a_very_deep_text():
    key = f"tx:{'0' * 64}".encode("ascii")
    assert _dht_manager()._validate_tx_record(key, _very_deep_text().encode("utf-8")) is False


# --- Blocks ------------------------------------------------------------------


def test_block_at_the_limit_is_valid():
    blk = _block_of_depth(MAX_BLOCK_JSON_DEPTH)
    assert value_depth_error(blk.to_dict(), MAX_BLOCK_JSON_DEPTH) is None
    again = Block.from_dict(json.loads(json.dumps(blk.to_dict())))
    assert again.block_hash == blk.block_hash
    assert block_mod.block_validity_reason(blk) is None


def test_block_one_level_deeper_is_invalid():
    blk = _block_of_depth(MAX_BLOCK_JSON_DEPTH + 1)
    with pytest.raises(ValueError, match=DEPTH_REASON):
        Block.from_dict(json.loads(json.dumps(blk.to_dict())))
    assert DEPTH_REASON in block_mod.block_validity_reason(blk)
    assert DEPTH_REASON in block_mod.block_validity_reason(blk.to_dict())


@pytest.mark.parametrize("depth,accepted", [(MAX_BLOCK_JSON_DEPTH, True), (MAX_BLOCK_JSON_DEPTH + 1, False)])
def test_dht_block_record_has_the_block_limit(depth, accepted):
    blk = _block_of_depth(depth)
    key = f"block:{blk.block_hash}".encode("ascii")
    value = json.dumps(blk.to_dict()).encode("utf-8")
    assert _dht_manager()._validate_block_record(key, value) is accepted


def test_dht_block_record_refuses_a_very_deep_text():
    key = f"block:{'0' * 64}".encode("ascii")
    text = '{"header":' + _very_deep_text() + "}"
    assert _dht_manager()._validate_block_record(key, text.encode("utf-8")) is False


def test_admitted_transaction_fits_a_block():
    blk = Block.create(1, PREV, [_tx_of_depth(MAX_TX_JSON_DEPTH)], PROPOSER,
                       timestamp=1_700_000_000, consensus_proof=PROOF)
    assert block_mod.block_depth_reason(blk) is None


# --- Peer frames -------------------------------------------------------------


def test_peer_frame_at_the_limit_is_read():
    from network.protocols import TAU_MAX_FRAME_JSON_DEPTH
    from network.service import _frame_text

    text = json.dumps({"rpc": _nested(TAU_MAX_FRAME_JSON_DEPTH - 1)})
    assert _frame_text(text.encode()) == text


@pytest.mark.parametrize("text", [
    json.dumps({"rpc": _nested(36)}),
    '{"tx":' + _very_deep_text() + "}",
], ids=["one_over", "very_deep"])
def test_peer_frame_deeper_than_the_limit_is_refused(text):
    from network.protocols import TAU_MAX_FRAME_JSON_DEPTH
    from network.service import _frame_text

    assert TAU_MAX_FRAME_JSON_DEPTH == 36
    with pytest.raises(ValueError, match=DEPTH_REASON):
        _frame_text(text.encode())


# --- DHT state records -------------------------------------------------------


# The text of an extra key in a record, and whether the node reads the record.
RECORD_EXTRAS = pytest.mark.parametrize("extra,accepted", [
    (None, True),
    (json.dumps(_nested(35)), True),
    (json.dumps(_nested(36)), False),
    ("NaN", False),
], ids=["honest", "at_limit", "one_over", "nan"])


def _record(fields: dict, extra) -> bytes:
    text = json.dumps(fields)
    if extra is not None:
        text = f'{text[:-1]}, "extra": {extra}}}'
    return text.encode("utf-8")


def _state_record(extra) -> tuple[str, bytes]:
    block_hash = "d" * 64
    accounts = {PROPOSER: {"balance": 7, "sequence": 2}}
    return block_hash, _record({"block_hash": block_hash, "accounts": accounts}, extra)


def _tau_state_record(extra) -> tuple[str, bytes]:
    from consensus.state import compute_consensus_state_hash

    meta, accounts = b"\x01" * 32, b"\x02" * 32
    state_hash = compute_consensus_state_hash(b"cons", b"app", accounts, meta)
    return state_hash, _record({
        "consensus_rules": "cons",
        "application_rules": "app",
        "meta_hash": meta.hex(),
        "accounts_hash": accounts.hex(),
    }, extra)


def _stored_block_manager(monkeypatch, balances, sequences):
    """A manager with one stored canonical block whose state has these accounts."""
    import db
    from chain_state import compute_accounts_hash

    state_hash = "e" * 64
    blk = Block.create(1, PREV, [], PROPOSER, state_hash=state_hash,
                       timestamp=1_700_000_000, consensus_proof=PROOF)
    monkeypatch.setattr(db, "get_block_by_hash",
                        lambda h: blk.to_dict() if h == blk.block_hash else None)
    monkeypatch.setattr(db, "is_canonical_block", lambda h: h == blk.block_hash, raising=False)
    manager = _dht_manager()
    acc_hash = compute_accounts_hash(balances, sequences)
    manager.set_committed_accounts_hash_source(lambda s: acc_hash if s == state_hash else None)
    return manager, blk.block_hash


# A balance is 3 levels deep. No field of a valid record holds a nested value,
# so a record at the limit passes the depth rule and fails the account check.
@pytest.mark.parametrize("balance,accepted,read,too_deep", [
    (7, True, True, False),
    (_nested(TAU_MAX_FRAME_JSON_DEPTH - 3), False, True, False),
    (_nested(TAU_MAX_FRAME_JSON_DEPTH - 2), False, False, True),
    (float("nan"), False, False, False),
], ids=["honest", "at_limit", "one_over", "nan"])
def test_dht_state_record_has_the_frame_limit(monkeypatch, balance, accepted, read, too_deep):
    from network.dht_manager import DHTManager

    manager, block_hash = _stored_block_manager(monkeypatch, {PROPOSER: 7}, {PROPOSER: 2})
    text = json.dumps({"block_hash": block_hash,
                       "accounts": {PROPOSER: {"balance": balance, "sequence": 2}}},
                      sort_keys=True, separators=(",", ":"))
    checked = []
    check = DHTManager._accounts_fit_block
    monkeypatch.setattr(DHTManager, "_accounts_fit_block",
                        lambda self, *a: checked.append(a[0]) or check(self, *a))

    assert manager._validate_state_record(f"state:{block_hash}".encode(), text.encode()) is accepted
    assert checked == ([block_hash] if read else [])
    assert (text_depth_error(text, TAU_MAX_FRAME_JSON_DEPTH) is not None) is too_deep


@RECORD_EXTRAS
def test_dht_tau_state_record_has_the_frame_limit(extra, accepted):
    state_hash, value = _tau_state_record(extra)
    assert _dht_manager()._validate_tau_state_record(f"tau_state:{state_hash}".encode(), value) is accepted


def test_dht_state_record_refuses_the_raw_bytes_form():
    from consensus.state import compute_state_hash

    value = _very_deep_text().encode("utf-8")
    key = f"state:{compute_state_hash(value)}".encode()
    assert _dht_manager()._validate_state_record(key, value) is False


def _serve_record(monkeypatch, value: bytes):
    import chain_state

    client = MagicMock()
    client.get_record_sync.return_value = value
    monkeypatch.setattr(chain_state, "_dht_client", client)
    return chain_state


@RECORD_EXTRAS
def test_fetched_accounts_snapshot_has_the_frame_limit(monkeypatch, extra, accepted):
    block_hash, value = _state_record(extra)
    snapshot = _serve_record(monkeypatch, value).fetch_accounts_snapshot(block_hash)
    assert snapshot == (({PROPOSER: 7}, {PROPOSER: 2}) if accepted else None)


@RECORD_EXTRAS
def test_fetched_tau_state_snapshot_has_the_frame_limit(monkeypatch, extra, accepted):
    state_hash, value = _tau_state_record(extra)
    snapshot = _serve_record(monkeypatch, value).fetch_tau_state_snapshot(state_hash)
    assert snapshot == (("cons", "app", "01" * 32, "02" * 32) if accepted else None)


def test_gossip_request_holds_a_transaction_at_the_limit():
    from network.protocols import TAU_MAX_FRAME_JSON_DEPTH

    message = {"topic": "t", "payload": _tx_of_depth(MAX_TX_JSON_DEPTH)}
    frame = {"peer_id": "p", "rpc": {"messages": [message]}}
    assert value_depth_error(frame, TAU_MAX_FRAME_JSON_DEPTH) is None
    reply = {"blocks": [_block_of_depth(MAX_BLOCK_JSON_DEPTH).to_dict()]}
    assert value_depth_error(reply, TAU_MAX_FRAME_JSON_DEPTH) is None
