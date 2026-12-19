"""Issue #11: gettxstatus resolution (queued/expired/confirmed/dropped/unknown)."""
import json
import time
import types

import pytest

import db
import block as block_module
from commands import gettxstatus


@pytest.fixture()
def container():
    return types.SimpleNamespace(db=db)


def _status(container, tx_hash):
    resp = json.loads(gettxstatus.execute(f"gettxstatus {tx_hash}", container))
    assert resp["status"] == "ok", resp
    return resp["data"]


def _add_mempool(tx_hash, expiration):
    payload = {
        "tx_type": "user_tx", "sender_pubkey": "a" * 96, "sequence_number": 0,
        "expiration_time": expiration, "operations": {"1": []}, "signature": "00" * 48,
        "expire_at_height": 5000,
    }
    db.add_mempool_tx(json.dumps(payload), tx_hash, int(time.time() * 1000))


def _set_canonical_head(block_hash, number):
    db.set_chain_state_value("canonical_head_hash", block_hash)
    db.set_chain_state_value("canonical_head_number", str(number))


def test_queued(temp_database, container):
    _add_mempool("aa" * 32, 9999999999)
    data = _status(container, "aa" * 32)
    assert data["status"] == "queued"


def test_reserved_is_queued(temp_database, container):
    _add_mempool("bb" * 32, 9999999999)
    with db._db_lock:
        db._db_conn.execute("UPDATE mempool SET status='reserved' WHERE tx_hash=?", ("bb" * 32,))
        db._db_conn.commit()
    assert _status(container, "bb" * 32)["status"] == "queued"


def test_expired_in_mempool(temp_database, container):
    _add_mempool("cc" * 32, int(time.time()) - 100)
    assert _status(container, "cc" * 32)["status"] == "expired"


def test_confirmed(temp_database, container):
    tx = {"tx_id": "t", "operations": {"1": [["a" * 96, "b" * 96, "1"]]}}
    genesis = block_module.Block.create(
        block_number=0, previous_hash="00" * 32, transactions=[],
        proposer_pubkey="a" * 96, timestamp=1_700_000_000)
    blk = block_module.Block.create(
        block_number=1, previous_hash=genesis.block_hash, transactions=[tx],
        proposer_pubkey="a" * 96, timestamp=1_700_000_001)
    db.add_block(genesis)
    db.add_block(blk)
    _set_canonical_head(blk.block_hash, 1)
    data = _status(container, blk.tx_ids[0])
    assert data["status"] == "confirmed"
    assert data["block_number"] == 1
    assert data["confirmations"] == 1


def test_fork_only_block_is_unknown(temp_database, container):
    # A tx that lives only in a non-canonical fork block resolves to unknown
    # (it is not in the mempool, not dropped, and not on the canonical chain).
    genesis = block_module.Block.create(
        block_number=0, previous_hash="00" * 32, transactions=[],
        proposer_pubkey="a" * 96, timestamp=1_700_000_000)
    canonical = block_module.Block.create(
        block_number=1, previous_hash=genesis.block_hash, transactions=[],
        proposer_pubkey="a" * 96, timestamp=1_700_000_001)
    fork_tx = {"tx_id": "f", "operations": {"1": [["a" * 96, "c" * 96, "9"]]}}
    fork = block_module.Block.create(
        block_number=1, previous_hash=genesis.block_hash, transactions=[fork_tx],
        proposer_pubkey="a" * 96, timestamp=1_700_000_999)
    db.add_block(genesis)
    db.add_block(canonical)
    db.add_block(fork)
    _set_canonical_head(canonical.block_hash, 1)
    assert _status(container, fork.tx_ids[0])["status"] == "unknown"


def test_dropped_reasons(temp_database, container):
    db.record_dropped_txs(["dd" * 32], "rejected")
    db.record_dropped_txs(["ee" * 32], "evicted")
    assert _status(container, "dd" * 32)["status"] == "rejected"
    assert _status(container, "ee" * 32)["status"] == "evicted"


def test_rejected_reports_the_apply_reason(temp_database, container):
    db.record_dropped_txs(
        ["cd" * 32], "rejected",
        {"cd" * 32: ("rule_not_applied", "Rule did not land in the spec")},
    )
    data = _status(container, "cd" * 32)
    assert data["status"] == "rejected"
    assert data["reason"] == "rule_not_applied"
    assert data["detail"] == "Rule did not land in the spec"


def test_rejected_without_a_recorded_reason_omits_it(temp_database, container):
    db.record_dropped_txs(["ce" * 32], "rejected")
    data = _status(container, "ce" * 32)
    assert data["status"] == "rejected"
    assert "reason" not in data and "detail" not in data


@pytest.fixture()
def restore_hold():
    """Hold hashes as the reorg restore does. Each hold ends after the test."""
    import chain_state
    worker, holds = chain_state._restore_worker, []

    def hold(*tx_hashes):
        holds.append(worker.hold([], tx_hashes))
        return holds[-1]

    yield hold
    for held in holds:
        worker.release(held)


def test_restoring_comes_after_the_mempool_and_the_chain(temp_database, container, restore_hold):
    _add_mempool("aa" * 32, 9999999999)
    genesis = block_module.Block.create(
        block_number=0, previous_hash="00" * 32, transactions=[],
        proposer_pubkey="a" * 96, timestamp=1_700_000_000)
    blk = block_module.Block.create(
        block_number=1, previous_hash=genesis.block_hash,
        transactions=[{"tx_id": "t", "operations": {"1": [["a" * 96, "b" * 96, "1"]]}}],
        proposer_pubkey="a" * 96, timestamp=1_700_000_001)
    db.add_block(genesis)
    db.add_block(blk)
    _set_canonical_head(blk.block_hash, 1)
    restore_hold("aa" * 32, blk.tx_ids[0])
    assert _status(container, "aa" * 32)["status"] == "queued"
    assert _status(container, blk.tx_ids[0])["status"] == "confirmed"


def test_restoring_comes_before_an_old_drop_record(temp_database, container, restore_hold):
    db.record_dropped_txs(["dd" * 32], "rejected", {"dd" * 32: ("TX_REJECTED", "no")})
    restore_hold("dd" * 32, "ef" * 32)
    assert _status(container, "dd" * 32) == {"tx_hash": "dd" * 32, "status": "restoring"}
    assert _status(container, "ef" * 32) == {"tx_hash": "ef" * 32, "status": "restoring"}


def test_restoring_ends_with_the_last_hold_of_the_hash(temp_database, container, restore_hold):
    import chain_state
    first, second = restore_hold("ef" * 32), restore_hold("ef" * 32)
    chain_state._restore_worker.release(first)
    assert _status(container, "ef" * 32)["status"] == "restoring"
    chain_state._restore_worker.release(second)
    chain_state._restore_worker.release(second)
    assert _status(container, "ef" * 32)["status"] == "unknown"


def _after_read(monkeypatch, name, step):
    """Run `step` once after the next read of `db.<name>`. Returns the list of
    the read counts."""
    read, calls = getattr(db, name), []

    def reading(*args, **kwargs):
        result = read(*args, **kwargs)
        calls.append(1)
        if len(calls) == 1:
            step()
        return result

    monkeypatch.setattr(db, name, reading)
    return calls


def _two_blocks():
    genesis = block_module.Block.create(
        block_number=0, previous_hash="00" * 32, transactions=[],
        proposer_pubkey="a" * 96, timestamp=1_700_000_000)
    blk = block_module.Block.create(
        block_number=1, previous_hash=genesis.block_hash,
        transactions=[{"tx_id": "t", "operations": {"1": [["a" * 96, "b" * 96, "1"]]}}],
        proposer_pubkey="a" * 96, timestamp=1_700_000_001)
    db.add_block(genesis)
    db.add_block(blk)
    return genesis, blk


def _same_counter(tx_hash):
    import chain_state
    counter = chain_state._close_counter(tx_hash)
    return next(h for h in (f"{i:064x}" for i in range(1, 1 << 20))
                if h != tx_hash and chain_state._close_counter(h) == counter)


def _other_counter(tx_hash):
    import chain_state
    counter = chain_state._close_counter(tx_hash)
    return next(h for h in (f"{i:064x}" for i in range(1, 1 << 20))
                if chain_state._close_counter(h) != counter)


@pytest.mark.parametrize("old_record", [False, True])
def test_a_restore_that_queues_after_the_mempool_read_is_restoring(
        temp_database, container, restore_hold, monkeypatch, old_record):
    import chain_state
    tx_hash = "a1" * 32
    if old_record:
        db.record_dropped_txs([tx_hash], "rejected", {tx_hash: ("TX_REJECTED", "no")})
    hold = restore_hold(tx_hash)

    def queue_and_close():
        _add_mempool(tx_hash, 9999999999)
        chain_state._restore_worker.release(hold)

    _after_read(monkeypatch, "get_mempool_entry", queue_and_close)
    assert _status(container, tx_hash) == {"tx_hash": tx_hash, "status": "restoring"}
    assert _status(container, tx_hash)["status"] == "queued"


@pytest.mark.parametrize("old_record", [False, True])
def test_a_reorg_that_commits_after_the_mempool_read_is_restoring(
        temp_database, container, restore_hold, monkeypatch, old_record):
    genesis, blk = _two_blocks()
    tx_hash = blk.tx_ids[0]
    if old_record:
        db.record_dropped_txs([tx_hash], "rejected", {tx_hash: ("TX_REJECTED", "no")})
    _set_canonical_head(blk.block_hash, 1)

    def hold_and_commit():
        restore_hold(tx_hash)
        _set_canonical_head(genesis.block_hash, 0)

    _after_read(monkeypatch, "get_mempool_entry", hold_and_commit)
    assert _status(container, tx_hash) == {"tx_hash": tx_hash, "status": "restoring"}


@pytest.mark.parametrize("old_record", [False, True])
def test_a_whole_restore_between_two_hold_reads_reads_again(
        temp_database, container, restore_hold, monkeypatch, old_record):
    import chain_state
    genesis, blk = _two_blocks()
    tx_hash = blk.tx_ids[0]
    if old_record:
        db.record_dropped_txs([tx_hash], "rejected", {tx_hash: ("TX_REJECTED", "no")})
    _set_canonical_head(blk.block_hash, 1)

    def reorg_and_restore():
        hold = restore_hold(tx_hash)
        _set_canonical_head(genesis.block_hash, 0)
        _add_mempool(tx_hash, 9999999999)
        chain_state._restore_worker.release(hold)

    reads = _after_read(monkeypatch, "get_mempool_entry", reorg_and_restore)
    assert _status(container, tx_hash)["status"] == "queued"
    assert len(reads) == 2


def test_a_hash_that_nobody_holds_reads_once(temp_database, container, monkeypatch):
    reads = _after_read(monkeypatch, "get_mempool_entry", lambda: None)
    assert _status(container, "a2" * 32)["status"] == "unknown"
    assert len(reads) == 1


@pytest.mark.parametrize("swept", [False, True])
def test_a_block_that_takes_the_restored_row_is_confirmed(
        temp_database, container, restore_hold, monkeypatch, swept):
    genesis, blk = _two_blocks()
    tx_hash = blk.tx_ids[0]
    _add_mempool(tx_hash, 9999999999)
    _set_canonical_head(genesis.block_hash, 0)

    def commit_block():
        _set_canonical_head(blk.block_hash, 1)
        if swept:
            db.remove_mempool_by_hashes([tx_hash])

    _after_read(monkeypatch, "get_mempool_entry", commit_block)
    assert _status(container, tx_hash)["status"] == "confirmed"


def test_a_restore_that_drops_after_the_mempool_read_is_restoring(
        temp_database, container, restore_hold, monkeypatch):
    import chain_state
    tx_hash = "a3" * 32
    hold = restore_hold(tx_hash)

    def drop_and_close():
        db.record_dropped_txs([tx_hash], "rejected", {tx_hash: ("INVALID_SEQUENCE", "seq")})
        chain_state._restore_worker.release(hold)

    _after_read(monkeypatch, "get_mempool_entry", drop_and_close)
    assert _status(container, tx_hash)["status"] == "restoring"
    data = _status(container, tx_hash)
    assert (data["status"], data["reason"]) == ("rejected", "INVALID_SEQUENCE")


def test_a_node_stop_between_two_hold_reads_gives_unknown(
        temp_database, container, restore_hold, monkeypatch):
    import chain_state
    tx_hash = "a4" * 32

    def hold_and_stop():
        chain_state._restore_worker.release(restore_hold(tx_hash))

    reads = _after_read(monkeypatch, "get_mempool_entry", hold_and_stop)
    assert _status(container, tx_hash)["status"] == "unknown"
    assert len(reads) == 2


def test_closed_holds_of_other_counters_read_once(
        temp_database, container, restore_hold, monkeypatch):
    import chain_state
    tx_hash = "a5" * 32
    other = _other_counter(tx_hash)
    read, reads = db.get_mempool_entry, []

    def reading(*args):
        reads.append(1)
        for _ in range(50):
            chain_state._restore_worker.release(restore_hold(other))
        return read(*args)

    monkeypatch.setattr(db, "get_mempool_entry", reading)
    assert _status(container, tx_hash)["status"] == "unknown"
    assert len(reads) == 1


def test_closes_in_the_counter_at_each_pass_stop_at_the_bound(
        temp_database, container, restore_hold, monkeypatch):
    import chain_state
    from commands import gettxstatus as module
    tx_hash = "a6" * 32
    db.record_dropped_txs([tx_hash], "evicted")
    other = _same_counter(tx_hash)
    read, reads = db.get_mempool_entry, []

    def reading(*args):
        reads.append(1)
        chain_state._restore_worker.release(restore_hold(other))
        return read(*args)

    monkeypatch.setattr(db, "get_mempool_entry", reading)
    assert _status(container, tx_hash)["status"] == "evicted"
    assert len(reads) == module.STATUS_PASSES


def test_unknown(temp_database, container):
    assert _status(container, "ab" * 32)["status"] == "unknown"


def test_malformed_hash(temp_database, container):
    resp = json.loads(gettxstatus.execute("gettxstatus not_a_hash", container))
    assert resp["status"] == "error"
    assert resp["error"]["code"] == "INVALID_PARAMS"


def test_usage(temp_database, container):
    resp = json.loads(gettxstatus.execute("gettxstatus", container))
    assert resp["status"] == "error"
