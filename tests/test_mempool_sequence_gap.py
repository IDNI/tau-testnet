"""A sender's next sequence number is the first one that no mempool row holds.

A row above that number waits in the mempool: block building defers it, and it
takes no place in a batch. A new row at the missing number lets both mine.
"""
import hashlib
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from py_ecc.bls import G2Basic as bls

import block as block_mod
import chain_state
import db
from commands import checktx, createblock, getsequence, gettxstatus, sendtx
from consensus.lanes import LANE_FAST
from test_block_production_serialization import _mining_allowed, _seed_senders, _sign_tx
from test_peer_text_limits import network_service  # noqa: F401

RECIPIENT = bls.SkToPk(bls.KeyGen(b"sequence_gap_recipient")).hex()


def _sender(tag: str):
    (sk, pk), = _seed_senders(1, tag)
    return sk, pk


def _tx(sender, seq: int, amount: str = "10", **over) -> dict:
    sk, pk = sender
    tx = json.loads(_sign_tx({
        "tx_type": "user_tx",
        "sender_pubkey": pk,
        "sequence_number": seq,
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": 5000,
        "operations": {"1": [[pk, RECIPIENT, amount]]},
        "fee_limit": "100",
    }, sk))
    tx.update(over)
    return tx


def _queue(tx: dict) -> dict:
    return sendtx.queue_transaction(json.dumps(tx), propagate=False)


def _queued(tx: dict) -> str:
    result = _queue(tx)
    assert result["ok"] is True, result
    return result["tx_hash"]


def _with_gaps(sender, rows: int, missing) -> list:
    """Queue sequences 0..rows-1, then remove the rows at `missing`."""
    hashes = [_queued(_tx(sender, seq)) for seq in range(rows)]
    db.remove_mempool_by_hashes([hashes[seq] for seq in missing])
    return hashes


def _refusal(expected: int, received: int) -> dict:
    return {
        "ok": False,
        "code": "INVALID_SEQUENCE",
        "message": f"Invalid sequence number: expected {expected}, got {received}.",
        "details": {"expected": expected, "received": received},
    }


def _getsequence(pk: str) -> int:
    reply = json.loads(getsequence.execute(f"getsequence {pk}",
                                           SimpleNamespace(chain_state=chain_state)))
    return reply["data"]["sequence_number"]


def _mempool_hashes() -> set:
    return {row["tx_hash"] for row in db.get_mempool_entries()}


def _status(tx_hash: str) -> str:
    reply = json.loads(gettxstatus.execute(f"gettxstatus {tx_hash}", SimpleNamespace(db=db)))
    return reply["data"]["status"]


# --- admission --------------------------------------------------------------

def test_a_new_row_fills_the_gap_at_the_start(node_state):
    sender = _sender("gap_start")
    _with_gaps(sender, 3, missing=[0])
    assert _getsequence(sender[1]) == 0
    assert _queue(_tx(sender, 3)) == _refusal(0, 3)

    _queued(_tx(sender, 0, amount="11"))

    assert _getsequence(sender[1]) == 3
    _queued(_tx(sender, 3))


def test_a_new_row_fills_a_gap_in_the_middle(node_state):
    sender = _sender("gap_middle")
    _with_gaps(sender, 3, missing=[1])
    assert _queue(_tx(sender, 3)) == _refusal(1, 3)

    _queued(_tx(sender, 1, amount="11"))

    assert _getsequence(sender[1]) == 3


def test_two_gaps_are_filled_one_by_one(node_state):
    sender = _sender("two_gaps")
    _with_gaps(sender, 4, missing=[0, 2])
    assert _getsequence(sender[1]) == 0
    assert _queue(_tx(sender, 2, amount="11")) == _refusal(0, 2)

    _queued(_tx(sender, 0, amount="11"))
    assert _getsequence(sender[1]) == 2
    _queued(_tx(sender, 2, amount="11"))
    assert _getsequence(sender[1]) == 4


def test_with_no_gap_the_next_number_follows_the_last_row(node_state):
    sender = _sender("no_gap")
    _with_gaps(sender, 2, missing=[])
    assert _getsequence(sender[1]) == 2
    assert _queue(_tx(sender, 0, amount="11")) == _refusal(2, 0)
    assert _queue(_tx(sender, 3)) == _refusal(2, 3)
    _queued(_tx(sender, 2))


@pytest.mark.parametrize("seq", [3, 5, 1])
def test_a_number_above_the_gap_is_refused_with_the_missing_number(node_state, seq):
    sender = _sender("above_gap")
    _with_gaps(sender, 3, missing=[0])
    before = _mempool_hashes()

    assert _queue(_tx(sender, seq, amount="11")) == _refusal(0, seq)
    assert _mempool_hashes() == before


def test_the_gap_counts_from_the_committed_sequence(node_state):
    sender = _sender("committed")
    chain_state._sequence_numbers[sender[1]] = 4
    hashes = [_queued(_tx(sender, seq)) for seq in (4, 5, 6)]
    db.remove_mempool_by_hashes([hashes[0]])

    assert _getsequence(sender[1]) == 4
    assert _queue(_tx(sender, 7)) == _refusal(4, 7)
    _queued(_tx(sender, 4, amount="11"))
    assert _getsequence(sender[1]) == 7


def test_checktx_gives_the_answer_of_sendtx(node_state):
    sender = _sender("checktx")
    _with_gaps(sender, 3, missing=[0])
    fill = _tx(sender, 0, "11")
    refused = json.loads(checktx.execute(f"checktx {json.dumps(_tx(sender, 3))}", None))
    admitted = json.loads(checktx.execute(f"checktx {json.dumps(fill)}", None))

    assert refused["error"]["code"] == "INVALID_SEQUENCE"
    assert refused["error"]["message"] == _refusal(0, 3)["message"]
    assert "error" not in admitted, admitted
    assert admitted["data"]["tx_hash"] == block_mod.compute_tx_hash(fill)

    refused_draft = {k: v for k, v in _tx(sender, 3).items() if k != "signature"}
    fill_draft = {k: v for k, v in fill.items() if k != "signature"}
    refused = json.loads(checktx.execute(f"checktx {json.dumps(refused_draft)}", None))
    admitted = json.loads(checktx.execute(f"checktx {json.dumps(fill_draft)}", None))

    assert refused["error"]["code"] == "INVALID_SEQUENCE"
    assert refused["error"]["message"] == _refusal(0, 3)["message"]
    assert "error" not in admitted, admitted
    assert admitted["status"] == "ok"
    assert "tx_hash" not in admitted["data"]
    assert admitted["data"]["checks_skipped"] == ["tau_eval", "fee_limit", "signature"]


def test_getsequence_gives_the_number_that_sendtx_takes(node_state):
    for missing in ([0], [1], [0, 2], []):
        sender = _sender(f"agree_{missing}")
        _with_gaps(sender, 4, missing=missing)
        expected = _getsequence(sender[1])
        for seq in range(6):
            if seq != expected:
                assert _queue(_tx(sender, seq, amount="11"))["code"] == "INVALID_SEQUENCE"
        _queued(_tx(sender, expected, amount="11"))


@pytest.mark.trio
async def test_the_tx_stream_of_a_peer_fills_the_gap(node_state, network_service):  # noqa: F811
    sender = _sender("stream")
    _with_gaps(sender, 3, missing=[0])
    network_service._queue_tx = lambda payload, **kwargs: sendtx.queue_transaction(payload, **kwargs)
    fill = _tx(sender, 0, amount="11")
    request = json.dumps({"tx": json.dumps(fill)}).encode()
    stream = MagicMock(read=AsyncMock(return_value=request), write=AsyncMock(), close=AsyncMock())

    await network_service._handle_tx(stream)

    answer = json.loads(stream.write.await_args.args[0])
    assert answer["result"]["ok"] is True, answer
    assert block_mod.compute_tx_hash(fill) in _mempool_hashes()
    assert _getsequence(sender[1]) == 3


@pytest.mark.trio
async def test_gossip_of_a_peer_fills_the_gap(node_state, network_service):  # noqa: F811
    sender = _sender("gossip")
    _with_gaps(sender, 3, missing=[0])
    results = []
    network_service._queue_tx = (
        lambda payload, **kwargs: results.append(sendtx.queue_transaction(payload, **kwargs)))

    await network_service._on_transaction_gossip({"payload": _tx(sender, 0, amount="11")})

    assert [r["ok"] for r in results] == [True], results
    assert _getsequence(sender[1]) == 3


# --- block building ---------------------------------------------------------

def _raw(payload: str, received_at: int, estimated_fee: int = 0) -> str:
    """Put `payload` into the mempool with no admission check, as an older node left it."""
    tx_hash = hashlib.sha256(payload.encode()).hexdigest()
    db.add_mempool_tx(payload, tx_hash, received_at, estimated_fee=estimated_fee)
    return tx_hash


def _raw_tx(tx: dict, received_at: int, estimated_fee: int = 0) -> str:
    tx_hash = block_mod.compute_tx_hash(tx)
    db.add_mempool_tx(json.dumps(tx), tx_hash, received_at, estimated_fee=estimated_fee)
    return tx_hash


def _mine() -> dict:
    with _mining_allowed():
        return createblock.create_block_from_mempool()


def _head_tx_ids() -> list:
    return db.get_canonical_head_block()["tx_ids"]


def _malformed(tx: dict, reason: str) -> str:
    """A mempool payload of `tx` that block building drops as malformed."""
    if reason == "not json":
        return json.dumps(tx)[:-1]
    if reason == "nan":
        return json.dumps({**tx, "memo": float("nan")})
    if reason == "float":
        return json.dumps({**tx, "memo": 1.5})
    if reason == "big integer":
        return json.dumps({**tx, "memo": 1 << 70})
    if reason == "too large":
        return json.dumps({**tx, "memo": "p" * block_mod.max_transaction_json_bytes()})
    field, value = {
        "tx_id array": ("tx_id", ["x"]),
        "tx_id object": ("tx_id", {"a": 1}),
        "tx_type empty array": ("tx_type", []),
        "tx_type empty object": ("tx_type", {}),
    }[reason]
    return json.dumps({**tx, field: value})


MALFORMED = ["not json", "nan", "float", "big integer", "too large", "tx_id array",
             "tx_id object", "tx_type empty array", "tx_type empty object"]


@pytest.mark.parametrize("reason", MALFORMED)
def test_a_malformed_first_row_leaves_the_next_row_pending(node_state, reason):
    sender, other = _sender("malformed_first"), _sender("malformed_other")
    bad_hash = _raw(_malformed(_tx(sender, 0), reason), 1)
    next_hash = _raw_tx(_tx(sender, 1), 2)
    other_hash = _raw_tx(_tx(other, 0), 3)

    _mine()

    assert _head_tx_ids() == [other_hash]
    assert _mempool_hashes() == {next_hash}
    assert _status(bad_hash) == "rejected"
    assert _getsequence(sender[1]) == 0

    fill_hash = _queued(_tx(sender, 0, amount="11"))
    _mine()

    assert _head_tx_ids() == [fill_hash, next_hash]
    assert _mempool_hashes() == set()


def test_a_malformed_middle_row_leaves_the_row_above_pending(node_state):
    sender = _sender("malformed_middle")
    first_hash = _raw_tx(_tx(sender, 0), 1)
    _raw(_malformed(_tx(sender, 1), "tx_id array"), 2)
    last_hash = _raw_tx(_tx(sender, 2), 3)

    _mine()

    assert _head_tx_ids() == [first_hash]
    assert _mempool_hashes() == {last_hash}
    assert _getsequence(sender[1]) == 1

    fill_hash = _queued(_tx(sender, 1, amount="11"))
    _mine()

    assert _head_tx_ids() == [fill_hash, last_hash]


def test_a_good_row_beside_a_malformed_row_of_the_same_number_is_mined(node_state):
    sender = _sender("same_number")
    bad_hash = _raw(_malformed(_tx(sender, 0), "tx_id array"), 1)
    good_hash = _raw_tx(_tx(sender, 0, amount="11"), 2)
    next_hash = _raw_tx(_tx(sender, 1), 3)

    _mine()

    assert _head_tx_ids() == [good_hash, next_hash]
    assert _status(bad_hash) == "rejected"


def test_only_rows_above_a_gap_give_no_block_and_stay(node_state):
    sender = _sender("only_deferred")
    head = db.get_canonical_head_block()["block_hash"]
    hashes = {_raw_tx(_tx(sender, seq), seq) for seq in (1, 2)}

    first = _mine()
    second = _mine()

    assert first == second == {"message": "Mempool is empty (no pending txs); no block produced."}
    assert db.get_canonical_head_block()["block_hash"] == head
    assert _mempool_hashes() == hashes
    assert all(row["status"] == "pending" for row in db.get_mempool_entries())


def _insert_direct(rows) -> None:
    """Insert (tx_hash, payload, sender, estimated_fee) rows in one statement."""
    with db._db_lock:
        db._db_conn.executemany(
            "INSERT INTO mempool (tx_hash, payload, received_at, estimated_fee, lane, sender_pubkey)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            [(h, p, i, fee, LANE_FAST, s) for i, (h, p, s, fee) in enumerate(rows)],
        )
        db._db_conn.commit()


def _deferred_rows(sender, count: int, **over) -> list:
    """Rows of `sender` at sequences 1..count, above its missing 0, with a high fee."""
    rows = []
    for seq in range(1, count + 1):
        payload = json.dumps({"tx_type": "user_tx", "sender_pubkey": sender[1],
                              "sequence_number": seq, "expiration_time": int(time.time()) + 3600,
                              "expire_at_height": 5000, "fee_limit": "100", **over})
        rows.append((hashlib.sha256(payload.encode()).hexdigest(), payload, sender[1], 10**6))
    return rows


def test_more_rows_above_a_gap_than_a_batch_holds_do_not_block_other_senders(node_state):
    sender, other = _sender("many_deferred"), _sender("many_other")
    rows = _deferred_rows(sender, 1001)
    _insert_direct(rows)
    other_hash = _raw_tx(_tx(other, 0), 10**7)

    _mine()

    assert _head_tx_ids() == [other_hash]
    assert _mempool_hashes() == {h for h, *_ in rows}


def test_rows_above_a_gap_leave_at_their_expiry(node_state):
    sender, other = _sender("expired_deferred"), _sender("expired_other")
    rows = _deferred_rows(sender, 3, expiration_time=int(time.time()) - 1)
    _insert_direct(rows)

    other_hash = _queued(_tx(other, 0))

    for tx_hash, *_ in rows:
        assert _status(tx_hash) == "expired"
    assert _mempool_hashes() == {other_hash}


def test_the_gap_rows_are_found_in_one_query(node_state):
    sender = _sender("one_query")
    rows = _deferred_rows(sender, 5000)
    _insert_direct(rows)
    statements = []
    db._db_conn.set_trace_callback(statements.append)
    try:
        excluded = createblock._rows_above_a_sequence_gap()
    finally:
        db._db_conn.set_trace_callback(None)

    assert excluded == {h for h, *_ in rows}
    assert len(statements) == 1


def test_the_byte_cap_keeps_the_lower_sequence(node_state):
    sender = _sender("byte_cap")
    low = _tx(sender, 0, memo="p" * 2000)
    high = _tx(sender, 1)
    # The higher sequence pays more, so the reservation puts it first.
    low_hash = _raw_tx(low, 1, estimated_fee=1)
    high_hash = _raw_tx(high, 2, estimated_fee=2)
    # Room for the lower sequence alone with any header integers, not for both.
    widest = block_mod.empty_block_json_bytes(block_number=block_mod.U64_MAX,
                                              timestamp=block_mod.U64_MAX)
    room = widest + block_mod.transaction_json_bytes_in_block(low, first=True) + 10

    with patch.object(block_mod, "MAX_BLOCK_BYTES", room):
        _mine()

    assert _head_tx_ids() == [low_hash]
    assert _mempool_hashes() == {high_hash}


def test_a_row_below_the_parent_sequence_does_not_defer_the_next_row(node_state):
    sender = _sender("stale")
    chain_state._sequence_numbers[sender[1]] = 1
    stale_hash = _raw_tx(_tx(sender, 0), 1)
    with db._db_lock:
        db._db_conn.execute(
            "UPDATE mempool SET status = 'reserved', reserved_at = ? WHERE tx_hash = ?",
            (int(time.time() * 1000), stale_hash))
        db._db_conn.commit()
    next_hash = _raw_tx(_tx(sender, 1), 2)

    _mine()

    assert _head_tx_ids() == [next_hash]


def test_a_sender_with_no_record_starts_at_zero(node_state):
    sender = _sender("no_record")
    chain_state._sequence_numbers.pop(sender[1], None)
    first_hash = _raw_tx(_tx(sender, 0), 1)
    above_hash = _raw_tx(_tx(sender, 2), 2)

    _mine()

    assert _head_tx_ids() == [first_hash]
    assert _mempool_hashes() == {above_hash}
