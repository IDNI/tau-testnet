"""`operations` belongs to a user_tx: admission refuses it on every other type, and the miner, ingestion, replay and the pending view read it for a user_tx only."""
import json
import time
import types
from unittest.mock import patch

import pytest

import db
from commands import createblock, getaccountstate, sendtx
from consensus.admission import TipAdmissionView
from consensus.engine import TauConsensusEngine
from consensus.lanes import classify_lane
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex, sign_payload
import chain_state

ALICE = pubkey_hex(SK_ALICE)
BOB = pubkey_hex(SK_BOB)
CAROL = pubkey_hex(SK_CAROL)
KEYS = {ALICE: SK_ALICE, BOB: SK_BOB, CAROL: SK_CAROL}
FAR = 9_999_999_999
RULE = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] )."
RULE_B = "always ( o5[t]:bv[24] = { #x000001 }:bv[24] )."


@pytest.fixture
def node(node_state):
    for pk in KEYS:
        chain_state._balances[pk] = 1_000_000
    gates = patch.multiple(
        TauConsensusEngine,
        query_eligibility=lambda *a, **k: True,
        verify_block_header=lambda *a, **k: True,
    )
    slots = patch.object(
        TipAdmissionView, "approval_slots_active",
        new_callable=lambda: property(lambda self: True),
    )
    compile_stub = patch("tau_native.compile_revisions_isolated_subprocess", return_value=None)
    with gates, slots, compile_stub:
        yield node_state


def _envelope(tx_type, sender, **fields):
    tx = {
        "tx_type": tx_type,
        "sender_pubkey": sender,
        "sequence_number": 0,
        "expiration_time": FAR,
        "expire_at_height": 5000,
        "fee_limit": "1000",
    }
    tx.update(fields)
    return tx


def _build(kind, extra=None, sender=ALICE):
    if kind == "user_tx":
        tx = _envelope(kind, sender, operations={"1": [[sender, CAROL, "10"]]})
    else:
        tx = _envelope(kind, sender, recipient_pubkey=BOB, amount=100,
                       release_at_height=6000)
        if extra is not None:
            tx["operations"] = extra
    sign_payload(tx, KEYS[sender])
    return tx


def _send(tx):
    return sendtx.queue_transaction(json.dumps(tx), propagate=False)


def _store(tx):
    tx_hash, blob = sendtx._compute_transaction_message_id(tx)
    db.add_mempool_tx(
        blob, tx_hash, int(time.time() * 1000),
        fee_limit=int(tx["fee_limit"]),
        estimated_fee=0,
        lane=classify_lane(tx),
    )
    return tx_hash


def _height():
    return db.get_canonical_head_block()["header"]["block_number"]


def _mine():
    return createblock.create_block_from_mempool()


def test_rule_candidates_helper():
    from consensus.lanes import rule_candidates

    mixed = [
        {"tx_type": "user_tx", "operations": {"0": RULE}},
        {"tx_type": "user_tx", "operations": {"1": [["a", "b", "1"]]}},
        {"tx_type": "user_tx", "operations": {"0": "   "}},
        {"operations": {"0": RULE_B}},
        {"tx_type": "user_tx", "operations": "x"},
        {"tx_type": "retractable_transfer", "operations": "x"},
        {"tx_type": "retractable_transfer", "operations": ["x"]},
        {"tx_type": "retractable_transfer", "operations": 5},
        {"tx_type": "retractable_transfer", "operations": {"0": RULE}},
        "not a dict",
        None,
    ]
    got = rule_candidates(mixed)
    assert got == [RULE, RULE_B]
    assert rule_candidates(None) == []
    assert rule_candidates([]) == []


def test_miner_control_makes_a_block(node):
    for kind, sender in (("retractable_transfer", ALICE), ("user_tx", BOB)):
        answer = _send(_build(kind, sender=sender))
        assert answer.get("ok"), (kind, answer)
    assert db.count_mempool_txs() == 2
    before = _height()
    result = _mine()
    assert "block_hash" in result, result
    assert _height() == before + 1
    assert db.count_mempool_txs() == 0


@pytest.mark.parametrize("extra", ["x", ["x"], 5, {"0": "not a rule"}])
def test_miner_with_extra_operations(node, extra):
    tx_hash = _store(_build("retractable_transfer", extra=extra))
    before = _height()

    result = _mine()
    assert "block_hash" in result, result
    assert db.get_mempool_entry(tx_hash) is None
    assert _height() == before + 1


def test_miner_with_extra_operations_and_a_good_user_tx(node):
    bad = {"tx_hash": _store(_build("retractable_transfer", extra="x", sender=ALICE))}
    good = _send(_build("user_tx", sender=BOB))
    assert good.get("ok"), good
    before = _height()

    result = _mine()
    assert "block_hash" in result, result
    assert len(result["transactions"]) == 2, result["transactions"]
    assert db.get_mempool_entry(bad["tx_hash"]) is None
    assert db.get_mempool_entry(good["tx_hash"]) is None
    assert _height() == before + 1


def _view(address):
    return db.get_mempool_txs_for_address(address)


def test_pending_view_control(node):
    assert _send(_build("user_tx", sender=BOB)).get("ok")
    assert _send(_build("retractable_transfer", sender=ALICE)).get("ok")

    carol = _view(CAROL)
    assert [(r["amount_in"], r["amount_out"]) for r in carol] == [(10, 0)]
    bob = _view(BOB)
    assert [r["amount_out"] for r in bob] == [10]
    alice = _view(ALICE)
    assert [(r["tx_type"], r["amount_out"]) for r in alice] == [("retractable_transfer", 100)]


@pytest.mark.parametrize("extra", ["x", ["x"], 5])
def test_pending_view_with_extra_operations(node, extra):
    _store(_build("retractable_transfer", extra=extra, sender=ALICE))

    assert _view(CAROL) == []
    alice = _view(ALICE)
    assert [(r["amount_out"], r["amount_in"]) for r in alice] == [(100, 0)]


def test_pending_view_ignores_transfers_of_another_type(node):
    extra = {"1": [[CAROL, BOB, "500"]]}
    _store(_build("retractable_transfer", extra=extra, sender=ALICE))

    assert _view(CAROL) == []
    assert _view(BOB) == []
    alice = _view(ALICE)
    assert [(r["amount_out"], r["amount_in"]) for r in alice] == [(100, 0)]


def test_getaccountstate_with_extra_operations(node):
    _store(_build("retractable_transfer", extra="x", sender=ALICE))
    container = types.SimpleNamespace(db=db, chain_state=chain_state)
    resp = json.loads(getaccountstate.execute(f"getaccountstate {CAROL}", container))
    assert resp["status"] == "ok", resp


OTHER_TYPES = sorted(sendtx.KNOWN_TX_TYPES - {"user_tx"})
OPERATIONS_VALUES = ["x", ["x"], 5, {}, None, {"0": "a rule"}]


@pytest.mark.parametrize("tx_type", OTHER_TYPES)
@pytest.mark.parametrize("value", OPERATIONS_VALUES)
def test_envelope_refuses_operations_on_every_other_type(tx_type, value):
    tx = _envelope(tx_type, ALICE, operations=value, signature="00")
    verdict = sendtx._check_tx_envelope(tx)
    assert verdict is not None and verdict["code"] == "INVALID_PARAMS"
    assert "operations" in verdict["message"]


@pytest.mark.parametrize("tx_type", OTHER_TYPES)
def test_envelope_without_operations_gets_no_operations_message(tx_type):
    tx = _envelope(tx_type, ALICE, signature="00")
    verdict = sendtx._check_tx_envelope(tx)
    assert verdict is None or "operations" not in verdict["message"]


def test_admission_refuses_a_signed_retractable_transfer_with_operations(node):
    answer = _send(_build("retractable_transfer", extra="x"))
    assert not answer.get("ok")
    assert answer["code"] == "INVALID_PARAMS"
    assert "operations" in answer["message"]
    assert db.count_mempool_txs() == 0

    answer = _send(_build("retractable_transfer"))
    assert answer.get("ok"), answer
    assert db.count_mempool_txs() == 1


def test_a_user_tx_is_admitted(node):
    answer = _send(_build("user_tx", sender=BOB))
    assert answer.get("ok"), answer
    assert db.count_mempool_txs() == 1


def test_readmission_restores_a_transfer_only_without_operations(node):
    other_type = _build("retractable_transfer", extra="x")
    plain = _build("retractable_transfer")
    result = sendtx.readmit_orphaned_transactions([other_type])
    assert result["restored"] == []
    assert list(result["dropped"].values()) == ["INVALID_PARAMS"]
    assert db.count_mempool_txs() == 0

    result = sendtx.readmit_orphaned_transactions([plain])
    assert len(result["restored"]) == 1 and result["dropped"] == {}
    assert db.count_mempool_txs() == 1
