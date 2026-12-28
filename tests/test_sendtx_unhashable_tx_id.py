"""A `tx_id` that is an array or an object is refused at admission and dropped by createblock."""
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from py_ecc.bls import G2Basic as bls

import block as block_mod
import db
from commands import checktx, createblock, gettxstatus, sendtx
from test_block_production_serialization import _mining_allowed, _seed_senders, _sign_tx
from test_peer_text_limits import network_service  # noqa: F401

BAD_IDS = [["x"], {"a": 1}, [], {}]
USABLE_IDS = [5, None, "x"]
REFUSAL = {
    "ok": False,
    "code": "INVALID_PARAMS",
    "message": "Invalid 'tx_id': must not be an array or an object.",
}
RECIPIENT = bls.SkToPk(bls.KeyGen(b"tx_id_recipient")).hex()
ABSENT = object()


def _signed(tag: str, **over) -> dict:
    """A funded sender's signed transfer; `tx_id` is not a signed field."""
    (sk, pk), = _seed_senders(1, tag)
    tx = json.loads(_sign_tx({
        "tx_type": "user_tx",
        "sender_pubkey": pk,
        "sequence_number": 0,
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": 5000,
        "operations": {"1": [[pk, RECIPIENT, "10"]]},
        "fee_limit": "100",
    }, sk))
    tx.update(over)
    return tx


def _mempool_hashes() -> list:
    return [row["tx_hash"] for row in db.get_mempool_entries()]


def _status(tx_hash: str) -> str:
    reply = json.loads(gettxstatus.execute(f"gettxstatus {tx_hash}", SimpleNamespace(db=db)))
    return reply["data"]["status"]


@pytest.mark.parametrize("tx_id", BAD_IDS, ids=repr)
def test_queue_transaction_refuses_the_tx_id(node_state, tx_id):
    tx = _signed("refuse", tx_id=tx_id)
    assert sendtx.queue_transaction(json.dumps(tx), propagate=False) == REFUSAL
    assert _mempool_hashes() == []


@pytest.mark.parametrize("command, module", [("sendtx", sendtx), ("checktx", checktx)])
@pytest.mark.parametrize("tx_id", BAD_IDS, ids=repr)
def test_the_command_answers_with_the_refusal(node_state, command, module, tx_id):
    tx = _signed("command", tx_id=tx_id)
    answer = json.loads(module.execute(f"{command} {json.dumps(tx)}", None))
    assert answer["error"]["code"] == "INVALID_PARAMS"
    assert answer["error"]["message"] == REFUSAL["message"]
    assert _mempool_hashes() == []


@pytest.mark.parametrize("tx_id", BAD_IDS, ids=repr)
def test_checktx_answers_a_draft_with_the_refusal(node_state, tx_id):
    draft = _signed("draft", tx_id=tx_id)
    del draft["signature"]
    answer = json.loads(checktx.execute(f"checktx {json.dumps(draft)}", None))
    assert answer["error"]["code"] == "INVALID_PARAMS"
    assert answer["error"]["message"] == REFUSAL["message"]
    assert _mempool_hashes() == []


def test_a_large_array_gets_the_short_refusal(node_state):
    tx = _signed("large", tx_id=["x" * 64] * 50_000)
    assert sendtx.queue_transaction(json.dumps(tx), propagate=False) == REFUSAL


@pytest.mark.parametrize("tx_id", [*USABLE_IDS, ABSENT], ids=[*map(repr, USABLE_IDS), "absent"])
def test_a_usable_tx_id_is_still_queued(node_state, tx_id):
    tx = _signed("usable") if tx_id is ABSENT else _signed("usable", tx_id=tx_id)
    result = sendtx.queue_transaction(json.dumps(tx), propagate=False)
    assert result["ok"] is True, result
    assert result["message"] == "Transaction queued."
    assert _mempool_hashes() == [result["tx_hash"]]


@pytest.mark.trio
@pytest.mark.parametrize("tx_id", BAD_IDS, ids=repr)
async def test_the_tx_stream_answers_with_the_refusal(node_state, network_service, tx_id):  # noqa: F811
    network_service._queue_tx = lambda payload, **kwargs: sendtx.queue_transaction(payload, **kwargs)
    request = json.dumps({"tx": json.dumps(_signed("stream", tx_id=tx_id))}).encode()
    stream = MagicMock(read=AsyncMock(return_value=request), write=AsyncMock(), close=AsyncMock())
    await network_service._handle_tx(stream)
    stream.write.assert_awaited_once()
    assert json.loads(stream.write.await_args.args[0]) == {"ok": True, "result": REFUSAL}
    assert _mempool_hashes() == []


@pytest.mark.trio
@pytest.mark.parametrize("tx_id", BAD_IDS, ids=repr)
async def test_gossip_does_not_queue_the_transaction(node_state, network_service, tx_id):  # noqa: F811
    results = []
    network_service._queue_tx = (
        lambda payload, **kwargs: results.append(sendtx.queue_transaction(payload, **kwargs)))
    await network_service._on_transaction_gossip({"payload": _signed("gossip", tx_id=tx_id)})
    assert results == [REFUSAL]
    assert _mempool_hashes() == []


@pytest.mark.parametrize("tx_id", BAD_IDS, ids=repr)
def test_reorg_restore_drops_the_transaction(node_state, tx_id):
    tx = _signed("restore", tx_id=tx_id)
    result = sendtx.readmit_orphaned_transactions([tx])
    assert result["restored"] == []
    assert list(result["dropped"].values()) == ["INVALID_PARAMS"]
    assert _mempool_hashes() == []


def _queue_raw(tx: dict, received_at: int) -> str:
    """Put `tx` into the mempool with no admission check, as an older node left it."""
    tx_hash = block_mod.compute_tx_hash(tx)
    db.add_mempool_tx(json.dumps(tx), tx_hash, received_at)
    return tx_hash


# The mempool lane reads tx_type, so only an empty array or object fits there.
@pytest.mark.parametrize("field, value", [("tx_id", ["x"]), ("tx_id", {"a": 1}),
                                          ("tx_type", []), ("tx_type", {})])
def test_createblock_drops_the_bad_row_and_mines_the_good_one(node_state, field, value):
    bad_hash = _queue_raw({**_signed("bad_row"), field: value}, 1)
    good = _signed("good_row")
    good_hash = _queue_raw(good, 2)

    with _mining_allowed():
        result = createblock.create_block_from_mempool()

    assert db.get_canonical_head_block()["tx_ids"] == [good_hash], result
    assert db.get_mempool_entry(bad_hash) is None
    assert _status(bad_hash) == "rejected"


def test_createblock_drops_a_bad_row_that_is_alone_and_runs_again(node_state):
    bad_hash = _queue_raw(_signed("alone", tx_id=["x"]), 1)
    head = db.get_canonical_head_block()["block_hash"]

    with _mining_allowed():
        first = createblock.create_block_from_mempool()
        second = createblock.create_block_from_mempool()

    assert first == {"message": "Mempool is empty (no valid pending txs); no block produced."}
    assert second == {"message": "Mempool is empty (no pending txs); no block produced."}
    assert db.get_canonical_head_block()["block_hash"] == head
    assert _status(bad_hash) == "rejected"


@pytest.mark.parametrize("tx_id", [[], {}], ids=repr)
def test_createblock_still_mines_an_empty_tx_id(node_state, tx_id):
    tx = _signed("empty_id", tx_id=tx_id)
    tx_hash = _queue_raw(tx, 1)

    with _mining_allowed():
        result = createblock.create_block_from_mempool()

    assert db.get_canonical_head_block()["tx_ids"] == [tx_hash], result
