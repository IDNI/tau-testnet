"""A block holds each transaction with sorted keys, so one hash has one executed form."""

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
import tau_session
from block import Block
from bls_keys import SK_ALICE, pubkey_hex, sign_header, sign_payload
from commands import createblock, sendtx
from network.service import _capped_block_reply
from test_block_production_serialization import _mining_allowed

PREV = "b" * 64
PROPOSER = "a" * 96
PROOF = "c" * 192
ALICE = pubkey_hex(SK_ALICE)
REASON = "transaction keys are not sorted"
BMP_KEY = ""
ASTRAL_KEY = "\U00010000"


def _wire(tx) -> dict:
    """A received block 1 that holds `tx` in the given form."""
    blk = Block.create(1, PREV, [tx], PROPOSER, timestamp=1_700_000_000, consensus_proof=PROOF)
    payload = json.loads(json.dumps(blk.to_dict()))
    payload["transactions"] = [json.loads(json.dumps(tx))]
    return payload


def _reversed_operations(tx: dict) -> dict:
    return {**tx, "operations": dict(reversed(tx["operations"].items()))}


def _unsorted_user_tx() -> dict:
    """A signed transaction with unsorted keys; in this order `026` gives the value of i26."""
    return sign_payload({
        "tx_type": "user_tx",
        "sender_pubkey": ALICE,
        "sequence_number": 0,
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": 5000,
        "operations": {"30": "3", "26": "1", "026": "2"},
        "fee_limit": "100",
    }, SK_ALICE)


@pytest.fixture
def funded_alice(node_state, monkeypatch):
    chain_state._balances = {ALICE: 1000}
    chain_state._sequence_numbers = {ALICE: 0}
    # A native worker gives this fee of the genesis consensus rule.
    evaluate = node_state.communicate_multi
    monkeypatch.setattr(node_state, "communicate_multi", lambda *a, **k: {**evaluate(*a, **k), 9: "10"})
    monkeypatch.setattr(chain_state, "_genesis_accounts_state", {ALICE: 1000})
    # node_state uses a default lifecycle, and a rebuild must start from it.
    lifecycle = chain_state._lifecycle_manager
    monkeypatch.setattr(chain_state, "_genesis_active_validators", list(lifecycle.active_validators))
    monkeypatch.setattr(chain_state, "_genesis_vote_quorum", lifecycle.quorum_policy)
    monkeypatch.setattr(chain_state, "_genesis_eligibility_mode", lifecycle.eligibility_mode)
    monkeypatch.setattr(chain_state, "_genesis_fee_beneficiary", lifecycle.fee_beneficiary)
    monkeypatch.setattr(chain_state, "_genesis_faucet_amount", lifecycle.faucet_amount)
    monkeypatch.setattr(chain_state, "_genesis_approval_slots_active", lifecycle.approval_slots_active)
    return node_state


@pytest.mark.parametrize("tx", [
    {"b": 1, "a": 2},
    {"operations": {"26": "1", "026": "2"}},
    {"a": {"b": {"d": 1, "c": 2}}},
    {"a": [1, [{"d": 1, "c": 2}]]},
    {"é": 1, "z": 2},
    {ASTRAL_KEY: 1, BMP_KEY: 2},
], ids=["top", "operations", "nested", "in_array", "non_ascii", "utf16_order"])
def test_unsorted_keys_are_refused(tx):
    with pytest.raises(ValueError, match=REASON):
        Block.from_dict(_wire(tx))


@pytest.mark.parametrize("tx", [
    {},
    {"a": 2, "b": 1},
    {"a": [3, 1, 2], "b": ["z", "a", {"c": 1, "d": 2}]},
    {"z": 1, "é": 2},
    {BMP_KEY: 1, ASTRAL_KEY: 2},
    {"026": "2", "26": "1"},
], ids=["empty", "top", "arrays", "non_ascii", "code_point_order", "numeric_text"])
def test_sorted_keys_are_accepted(tx):
    payload = _wire(tx)
    assert json.dumps(Block.from_dict(payload).to_dict()) == json.dumps(payload)


def test_reason_holds_no_peer_data():
    with pytest.raises(ValueError, match=REASON) as error:
        Block.from_dict(_wire({"k" * 2**20: 1, "a": 2}))
    assert len(str(error.value)) < 100


def test_block_zero_keeps_any_key_order():
    payload = _wire({"b": 1, "a": 2})
    payload["header"]["block_number"] = 0
    assert list(Block.from_dict(payload).transactions[0]) == ["b", "a"]


def test_sorted_transaction_gives_the_text_of_sort_keys():
    tx = {ASTRAL_KEY: 1, BMP_KEY: [{"b": "é", "a": None}], "a": {"d": 2**64 - 1, "c": -1}}
    fixed = block_mod.sorted_transaction(tx)
    assert json.dumps(fixed) == json.dumps(tx, sort_keys=True)
    assert block_mod.sorted_transaction(fixed) is fixed
    assert block_mod.compute_tx_hash(fixed) == block_mod.compute_tx_hash(tx)


def test_create_sorts_the_transactions():
    blk = Block.create(1, PREV, [{"b": 1, "a": 2}], PROPOSER)
    assert list(blk.transactions[0]) == ["a", "b"]


def test_reordered_copy_is_not_stored_and_the_honest_copy_is_added(node_state):
    tx = _unsorted_user_tx()
    honest = Block.create(1, db.get_genesis_hash(), [tx], ALICE, timestamp=int(time.time()))
    honest.consensus_proof = sign_header(honest.header, SK_ALICE)
    payload = json.loads(json.dumps(honest.to_dict()))
    payload["transactions"] = [_reversed_operations(payload["transactions"][0])]
    reordered = Block(**{**vars(honest), "transactions": payload["transactions"]})

    with _mining_allowed():
        with pytest.raises(ValueError, match=REASON):
            Block.from_dict(payload)
        assert chain_state.ingest_block(reordered).status == "invalid"
        assert chain_state.process_new_block(reordered) is False
        assert db.get_block_by_hash(honest.block_hash) is None
        assert chain_state.ingest_block(honest).status == "added"


def test_sent_unsorted_transaction_is_sealed_sorted_and_rebuilds(funded_alice):
    tx = _unsorted_user_tx()
    with _mining_allowed():
        result = sendtx.queue_transaction(json.dumps(tx), propagate=False)
        assert result.get("ok"), result
        sealed = createblock.create_block_from_mempool()
        assert sealed.get("tx_ids") == [block_mod.compute_tx_hash(tx)], sealed
        stored = db.get_block_by_hash(sealed["block_hash"])
        assert json.dumps(stored["transactions"]) == json.dumps([tx], sort_keys=True)
        assert chain_state.get_sequence_number(ALICE) == 1

        rebuilt = chain_state.rebuild_state_from_blockchain()
    assert rebuilt.ok, rebuilt
    assert chain_state._tau_engine_state_hash == sealed["header"]["state_hash"]


def test_producer_sorts_an_unsorted_mempool_row(node_state, monkeypatch):
    from consensus.engine import TauConsensusEngine
    from test_block_byte_cap import _accept_every_tx

    tx = _unsorted_user_tx()
    tx_hash = block_mod.compute_tx_hash(tx)
    db.add_mempool_tx(json.dumps(tx), tx_hash, 1)
    executed, built = [], []

    def apply(self, view, blk, *args, **kwargs):
        executed.extend(blk.transactions)
        return _accept_every_tx(self, view, blk, *args, **kwargs)

    monkeypatch.setattr(TauConsensusEngine, "apply_block", apply)
    monkeypatch.setattr(chain_state, "process_new_block", lambda blk: built.append(blk) or True)
    with _mining_allowed():
        createblock.create_block_from_mempool()

    assert json.dumps(executed) == json.dumps([{**tx, "tx_id": tx_hash}], sort_keys=True)
    assert json.dumps(built[0].transactions) == json.dumps([tx], sort_keys=True)


def test_admission_and_apply_give_the_evaluator_the_same_inputs(funded_alice, monkeypatch):
    admitted, applied = [], []

    def record(steps, inputs):
        # The clock i5 differs between the two. A step with i1 is the fee query.
        if inputs and 26 in inputs and 1 in inputs:
            steps.append([(k, str(v)) for k, v in inputs.items() if k != 5])

    admit = funded_alice.communicate_multi

    def record_admission(*args, **kwargs):
        record(admitted, kwargs.get("input_stream_values"))
        return admit(*args, **kwargs)

    for session in (tau_session.InProcessSession, tau_session.WorkerSession):
        def record_apply(self, inputs, *args, _evaluate=session.evaluate, **kwargs):
            record(applied, inputs)
            return _evaluate(self, inputs, *args, **kwargs)

        monkeypatch.setattr(session, "evaluate", record_apply)

    monkeypatch.setattr(funded_alice, "communicate_multi", record_admission)
    with _mining_allowed():
        result = sendtx.queue_transaction(json.dumps(_unsorted_user_tx()), propagate=False)
        assert result.get("ok"), result
        fee_query = admitted[-1]
        sealed = createblock.create_block_from_mempool()
        assert len(sealed.get("tx_ids", [])) == 1, sealed

    assert fee_query[-2:] == [(26, "['1']"), (30, "['3']")]
    assert fee_query in applied


def test_stored_sorted_block_keeps_its_text(node_state):
    blk = Block.create(1, db.get_genesis_hash(), [_unsorted_user_tx()], ALICE, consensus_proof=PROOF)
    db.add_block(blk)
    text = json.dumps(blk.to_dict())
    stored = db.get_block_by_hash(blk.block_hash)
    assert json.dumps(stored) == text
    # The get_blocks handler writes this list as its reply.
    assert json.dumps(_capped_block_reply([stored], 2**20)) == f"[{text}]"
