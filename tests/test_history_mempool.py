"""The node command history: the queued transactions of an account."""
import json
import types

import pytest

import chain_state
import db
from commands import history

SENDER = "ab" * 48
RECIPIENT = "cd" * 48
STRANGER = "ef" * 48


def _transfer(sequence=0):
    return {
        "tx_type": "user_tx", "sender_pubkey": SENDER, "sequence_number": sequence,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": {"1": [[SENDER, RECIPIENT, "5"]]}, "fee_limit": "0",
        "signature": "00" * 48,
    }


def _history(address, container):
    resp = json.loads(history.execute(f"history {address}", container))
    assert resp["status"] == "ok", resp
    assert resp["data"]["address"] == address
    return resp["data"]["transactions"]


@pytest.fixture()
def container():
    return types.SimpleNamespace(db=db, chain_state=chain_state)


def test_history_shows_a_queued_transfer_to_sender_and_recipient(temp_database,
                                                                container):
    tx = _transfer()
    db.add_mempool_tx(json.dumps(tx), "tx1", 1_700_000_000_000)

    assert _history(SENDER, container) == [tx]
    assert _history(RECIPIENT, container) == [tx]
    assert _history(STRANGER, container) == []


def _fake_mempool(entries):
    return types.SimpleNamespace(
        db=types.SimpleNamespace(get_mempool_txs=lambda: list(entries)))


def test_history_reads_an_entry_with_the_json_prefix():
    tx = _transfer()
    container = _fake_mempool(["json:" + json.dumps(tx)])
    assert _history(SENDER, container) == [tx]
    assert _history(RECIPIENT, container) == [tx]


@pytest.mark.parametrize("entry", [
    "not json",
    "json:{broken",
    json.dumps([SENDER, RECIPIENT]),
    json.dumps(SENDER),
    pytest.param("[" * 100_000 + "]" * 100_000, id="deeper-than-recursion-limit"),
])
def test_history_skips_an_entry_that_is_not_a_json_object(entry):
    tx = _transfer()
    container = _fake_mempool([entry, json.dumps(tx)])
    assert _history(SENDER, container) == [tx]


@pytest.mark.parametrize("operations", [None, [], {"1": 5}, {"1": None}, {}])
def test_history_matches_only_the_sender_without_a_transfer_list(operations):
    tx = dict(_transfer(), operations=operations)
    container = _fake_mempool([json.dumps(tx)])
    assert _history(SENDER, container) == [tx]
    assert _history(RECIPIENT, container) == []
