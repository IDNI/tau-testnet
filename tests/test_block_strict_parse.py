"""Block.from_dict refuses each non-canonical form, so one block hash has one byte count."""

from __future__ import annotations

import json
import os
import sys
import time

import pytest

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import block as block_mod
import chain_state
import db
from block import Block, block_storage_json_bytes
from bls_keys import SK_ALICE, pubkey_hex, sign_header

U64_MAX = 2**64 - 1
PREV = "b" * 64
PROPOSER = "a" * 96
PROOF = "c" * 192
BASE_TS = 1_700_000_000
GENESIS_PATH = os.path.join(project_root, "data", "genesis.json")


def _wire(number: int = 1) -> dict:
    blk = Block.create(number, PREV, [], PROPOSER, timestamp=BASE_TS, consensus_proof=PROOF)
    return json.loads(json.dumps(blk.to_dict()))


def _set_header(name, value):
    return lambda p: p["header"].__setitem__(name, value)


def _set(name, value):
    return lambda p: p.__setitem__(name, value)


def _drop_header(name):
    return lambda p: p["header"].pop(name)


def _drop(name):
    return lambda p: p.pop(name)


def _rename_block_hash(p):
    p["hash"] = p.pop("block_hash")


# (id, edit of an honest block 1, reason fragment)
NON_CANONICAL_FORMS = [
    ("previous_hash_leading_space", _set_header("previous_hash", " " + PREV), "previous_hash must be"),
    ("previous_hash_inner_whitespace", _set_header("previous_hash", "bb " * 31 + "bb"), "previous_hash must be"),
    ("previous_hash_upper_case", _set_header("previous_hash", PREV.upper()), "previous_hash must be"),
    ("state_hash_upper_case", _set_header("state_hash", "A" * 64), "state_hash must be"),
    ("state_hash_trailing_newline", _set_header("state_hash", "0" * 64 + "\n"), "state_hash must be"),
    ("merkle_root_upper_case", _set_header("merkle_root", "E3B0" + "0" * 60), "merkle_root must be"),
    ("proposer_pubkey_upper_case", _set_header("proposer_pubkey", PROPOSER.upper()), "proposer_pubkey must be"),
    ("proposer_pubkey_whitespace", _set_header("proposer_pubkey", PROPOSER + " " * 100), "proposer_pubkey must be"),
    ("proposer_pubkey_empty", _set_header("proposer_pubkey", ""), "proposer_pubkey must be"),
    ("consensus_proof_newline", _set("consensus_proof", PROOF[:96] + "\n" + PROOF[96:]), "consensus_proof must be"),
    ("consensus_proof_padding", _set("consensus_proof", PROOF + " " * 4096), "consensus_proof must be"),
    ("consensus_proof_upper_case", _set("consensus_proof", PROOF.upper()), "consensus_proof must be"),
    ("consensus_proof_object", _set("consensus_proof", {"signature": PROOF, "junk": "x"}), "consensus_proof must be"),
    ("consensus_proof_null", _set("consensus_proof", None), "consensus_proof must be"),
    ("consensus_proof_missing", _drop("consensus_proof"), "consensus_proof must be"),
    ("state_locator_text", _set_header("state_locator", "x" * 100), "block header has unknown keys"),
    ("state_locator_empty", _set_header("state_locator", ""), "block header has unknown keys"),
    ("relay_key_in_block", _set("relay_note", "r" * 100), "block has unknown keys"),
    ("relay_key_in_header", _set_header("relay_note", "h" * 100), "block header has unknown keys"),
    ("block_number_string", _set_header("block_number", "1"), "block_number must be"),
    ("block_number_true", _set_header("block_number", True), "block_number must be"),
    ("block_number_missing", _drop_header("block_number"), "block_number must be"),
    ("block_number_over_u64", _set_header("block_number", 2**64), "number at"),
    ("timestamp_string", _set_header("timestamp", str(BASE_TS)), "timestamp must be"),
    ("timestamp_true", _set_header("timestamp", True), "timestamp must be"),
    ("timestamp_missing", _drop_header("timestamp"), "timestamp must be"),
    ("timestamp_negative", _set_header("timestamp", -1), "timestamp must be"),
    ("header_missing", _drop("header"), "block header must be"),
    ("header_not_object", _set("header", []), "block header must be"),
    ("block_hash_missing", _drop("block_hash"), "block_hash must be"),
    ("block_hash_upper_case", lambda p: p.__setitem__("block_hash", p["block_hash"].upper()), "block_hash must be"),
    ("block_hash_of_another_header", _set("block_hash", "f" * 64), "hash mismatch"),
    ("block_hash_as_hash_key", _rename_block_hash, "block has unknown keys"),
    ("tx_ids_missing", _drop("tx_ids"), "no tx_ids"),
    ("transactions_missing", _drop("transactions"), "transactions must be"),
    ("transactions_not_array", _set("transactions", {}), "transactions must be"),
]


@pytest.mark.parametrize("edit,reason", [f[1:] for f in NON_CANONICAL_FORMS], ids=[f[0] for f in NON_CANONICAL_FORMS])
def test_non_canonical_form_is_refused(edit, reason):
    payload = _wire()
    edit(payload)
    with pytest.raises(ValueError, match=reason):
        Block.from_dict(payload)


@pytest.mark.parametrize("edit", [_set("k" * 2**20, 1), _set_header("k" * 2**20, 1)], ids=["block", "header"])
def test_reason_for_a_long_unknown_key_is_short(edit):
    payload = _wire()
    edit(payload)
    with pytest.raises(ValueError, match="has unknown keys") as error:
        Block.from_dict(payload)
    assert len(str(error.value)) < 100


def test_block_must_be_an_object():
    with pytest.raises(ValueError, match="block must be a JSON object"):
        Block.from_dict([])


def test_accepted_block_counts_the_received_bytes():
    payload = _wire()
    text = json.dumps(payload)
    assert block_storage_json_bytes(Block.from_dict(json.loads(text))) == len(text.encode("utf-8"))


def test_u64_bounds_are_accepted():
    payload = _wire()
    payload["header"]["timestamp"] = U64_MAX
    payload["block_hash"] = block_mod.sha256_hex(block_mod.BlockHeader(**payload["header"]).canonical_bytes())
    assert Block.from_dict(payload).header.timestamp == U64_MAX


def test_genesis_block_zero_still_parses():
    with open(GENESIS_PATH, encoding="utf-8") as f:
        block_0 = json.load(f)["block_0"]
    assert Block.from_dict(block_0).block_hash == block_0["hash"]


def test_stored_block_zero_round_trips():
    with open(GENESIS_PATH, encoding="utf-8") as f:
        genesis = Block.from_dict(json.load(f)["block_0"])
    again = Block.from_dict(json.loads(json.dumps(genesis.to_dict())))
    assert again.block_hash == genesis.block_hash


@pytest.mark.parametrize("edit,reason", [
    (_set_header("previous_hash", "0" * 63 + "A"), "previous_hash must be"),
    (_set_header("state_hash", " " + "0" * 64), "state_hash must be"),
    (_set_header("block_number", "0"), "block_number must be"),
    (_set_header("relay_note", "x"), "block header has unknown keys"),
    (_set("relay_note", "x"), "block has unknown keys"),
    (_set_header("state_locator", ""), "block header has unknown keys"),
], ids=["upper_case", "whitespace", "number_string", "header_key", "block_key", "state_locator"])
def test_block_zero_header_is_strict(edit, reason):
    with open(GENESIS_PATH, encoding="utf-8") as f:
        payload = json.load(f)["block_0"]
    edit(payload)
    with pytest.raises(ValueError, match=reason):
        Block.from_dict(payload)


def test_upper_case_previous_hash_is_refused_not_stored_as_orphan(node_state):
    from network.service import NetworkService
    from test_block_production_serialization import _mining_allowed

    blk = Block.create(
        1, db.get_genesis_hash(), [], pubkey_hex(SK_ALICE), timestamp=int(time.time()),
    )
    blk.consensus_proof = sign_header(blk.header, SK_ALICE)
    payload = json.loads(json.dumps(blk.to_dict()))
    payload["header"]["previous_hash"] = payload["header"]["previous_hash"].upper()

    with _mining_allowed():
        NetworkService._ingest_blocks([payload], "peer-under-test")
        assert db.get_block_by_hash(blk.block_hash) is None
        assert chain_state.ingest_block(Block.from_dict(blk.to_dict())).status == "added"


def test_block_from_createblock_passes_the_parse(node_state, monkeypatch):
    from commands import createblock
    from consensus.engine import TauConsensusEngine
    from test_block_byte_cap import _accept_every_tx
    from test_block_production_serialization import _mining_allowed

    tx = {"tx_type": "user_tx", "sender_pubkey": "1" * 96, "sequence_number": 0}
    tx_hash = block_mod.compute_tx_hash(tx)
    db.add_mempool_tx(json.dumps(tx), tx_hash, 1)
    built = []
    monkeypatch.setattr(chain_state, "process_new_block", lambda blk: built.append(blk) or True)
    monkeypatch.setattr(TauConsensusEngine, "apply_block", _accept_every_tx)
    with _mining_allowed():
        createblock.create_block_from_mempool()

    assert len(built) == 1
    text = json.dumps(built[0].to_dict())
    again = Block.from_dict(json.loads(text))
    assert again.block_hash == built[0].block_hash
    assert block_storage_json_bytes(again) == len(text.encode("utf-8"))
