"""The mempool sweep and the drop rule of a reader read the chain of one view.

A row is settled at a view when a block of the chain of the view holds it, or
when its sequence number is below the sequence of its sender at the view.
"""
import json
import threading
import time
from unittest.mock import patch

import pytest

import chain_state
import db
from block import Block, compute_tx_hash
from bls_keys import SK_BOB, sign_payload
from consensus.admission_view import AdmissionView, ChainPath
from errors import BlockchainBug

from test_admission_view import _out_of_service_restored
from test_replay_state_isolation import (  # noqa: F401 - the engine fixture
    ALICE, BOB, CAROL, PROPOSER, _build, _commit, _fork, _pay, engine,
)

MOCK = pytest.mark.parametrize("engine", ["mock"], indirect=True)


def _queue(tx):
    tx_hash = compute_tx_hash(tx)
    db.add_mempool_tx(json.dumps(tx), tx_hash, int(time.time() * 1000))
    return tx_hash


def _queued(tx_hash):
    return db.get_mempool_entry(tx_hash) is not None


def _sweep_owed_now():
    with chain_state.admission_window():
        chain_state._sweep_owed = True
        return chain_state.settle_owed_sweep()


# -- the sweep at the current view (mock engine) -------------------------------

@MOCK
def test_a_reorg_whose_memory_publish_fails_removes_each_row_whose_sequence_the_new_head_used(
        engine):
    chain = _fork()
    # The new head n2 used sequence 0 of ALICE. The old head o1 also used 1.
    used = _queue(_pay(3, 0))
    free = _queue(_pay(9, 1))

    def fail(_state):
        raise RuntimeError("memory publish fault")

    with _out_of_service_restored(), patch.object(chain_state, "_publish_replay_state", fail):
        assert chain_state.maybe_update_canonical_head() is True
    assert chain_state.admission_view().head_hash == chain["n2"].block_hash
    assert chain_state._sequence_numbers[ALICE] == 2
    assert not _queued(used)
    assert _queued(free)


@MOCK
def test_an_owed_sweep_in_the_live_window_removes_no_row_of_block_n_plus_1(engine):
    chain_state.publish_memory_view()
    view_n = chain_state.admission_view()
    tx = _pay(5, 0)
    tx_hash = _queue(tx)
    real = chain_state._publish_block_state
    seen = []

    def publish(next_snapshot, block):
        # The block is durable: the db head is N+1, and the view is still N.
        assert db.get_canonical_head()["block_hash"] == block.block_hash
        assert chain_state.admission_view() is view_n
        seen.append((_sweep_owed_now(), _queued(tx_hash)))
        return real(next_snapshot, block)

    with patch.object(chain_state, "_publish_block_state", publish):
        _commit([tx], int(time.time()))
    assert seen == [(True, True)]
    assert not _queued(tx_hash)


@MOCK
def test_a_sweep_with_no_view_removes_nothing_and_stays_owed(engine):
    tx = _pay(5, 0)
    _commit([tx], int(time.time()))
    in_block, used = _queue(tx), _queue(_pay(4, 0))
    with patch.object(chain_state, "_admission_view", None):
        assert _sweep_owed_now() is False
        with chain_state.admission_window():
            assert chain_state._evict_settled_from_mempool([in_block]) is False
    assert chain_state._sweep_owed is True
    assert _queued(in_block) and _queued(used)
    assert _sweep_owed_now() is True
    assert not _queued(in_block) and not _queued(used)


@MOCK
def test_a_block_off_the_chain_of_the_view_removes_none_of_its_rows(engine):
    """The sweep of a block that was already committed, when the view names
    another chain."""
    # A transfer of BOB: its sequence stays free at the view.
    chain = _fork([sign_payload({
        "tx_type": "user_tx", "sender_pubkey": BOB, "sequence_number": 0,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": {"1": [[BOB, CAROL, "11"]]}, "fee_limit": "1000"}, SK_BOB)])
    off_chain = _queue(chain["n1"].transactions[0])
    with chain_state.admission_window():
        assert chain_state._sweep_settled_block(chain["n1"]) is None
    assert _queued(off_chain)
    assert chain_state._sweep_owed is False


@MOCK
def test_a_raise_in_the_memory_swap_after_the_live_publish_still_sweeps_the_block(engine):
    chain_state.publish_memory_view()
    tx = _pay(5, 0)
    tx_hash = _queue(tx)

    def fail(_next_snapshot, _block):
        raise RuntimeError("swap fault")

    with patch.object(chain_state, "_swap_in_memory_state", fail), \
            pytest.raises(BlockchainBug, match="swap fault"):
        _commit([tx], int(time.time()))
    view = chain_state.admission_view()
    assert view.head_hash == db.get_canonical_head()["block_hash"]
    assert not _queued(tx_hash)
    assert chain_state._sweep_owed is False


@MOCK
def test_when_the_swap_and_the_sweep_fail_the_swap_error_leaves_and_the_sweep_stays_owed(
        engine, caplog):
    chain_state.publish_memory_view()
    tx = _pay(5, 0)
    tx_hash = _queue(tx)

    def fail_swap(_next_snapshot, _block):
        raise RuntimeError("swap fault")

    def fail_sweep(_hashes):
        raise RuntimeError("sweep fault")

    with patch.object(chain_state, "_swap_in_memory_state", fail_swap), \
            patch.object(db, "remove_mempool_by_hashes", fail_sweep), \
            caplog.at_level("ERROR", logger=chain_state.logger.name), \
            pytest.raises(BlockchainBug, match="swap fault"):
        _commit([tx], int(time.time()))
    assert "failed after a failed memory swap" in caplog.text
    assert "sweep fault" in caplog.text
    assert chain_state._sweep_owed is True
    assert _queued(tx_hash)
    with chain_state.admission_window():
        assert chain_state.settle_owed_sweep() is True
    assert not _queued(tx_hash)


# -- settled_rows (stored blocks only) -----------------------------------------

def _tx(seq, amount=1, sender=ALICE):
    return {"tx_type": "user_tx", "sender_pubkey": sender, "sequence_number": seq,
            "expiration_time": 9999999999, "expire_at_height": 5000,
            "operations": {"1": [[sender, CAROL, str(amount)]]}, "fee_limit": "10"}


def _block(number, parent, txs):
    blk = Block.create(block_number=number, previous_hash=parent, transactions=txs,
                       proposer_pubkey=PROPOSER, timestamp=1_700_000_000 + number)
    db.add_block(blk)
    return blk


def _view(head, sequences):
    return AdmissionView.build(head.block_hash, head.header.block_number,
                               head.header.timestamp, {}, sequences, None, "", "", "")


@pytest.fixture
def stored_chain(temp_database):
    """b0 - b1 - b2 (the view head) - b3, and a fork b1 - f2.

    b1 holds `rejected`: its sequence stays free at the view."""
    rejected, above, fork = _tx(0, 7), _tx(1, 8), _tx(1, 9)
    b0 = _block(0, "0" * 64, [])
    b1 = _block(1, b0.block_hash, [rejected])
    b2 = _block(2, b1.block_hash, [])
    _block(3, b2.block_hash, [above])
    f2 = _block(2, b1.block_hash, [fork])
    view = _view(b2, {ALICE: 0, BOB: 2})
    used, free = _tx(1, sender=BOB), _tx(2, sender=BOB)
    hashes = {name: _queue(tx) for name, tx in (
        ("rejected", rejected), ("above", above), ("fork", fork), ("used", used), ("free", free))}
    return view, hashes, f2


def _canonical_head(blk):
    db.set_chain_state_value("canonical_head_hash", blk.block_hash)
    db.set_chain_state_value("canonical_head_number", str(blk.header.block_number))


def test_settled_rows_gives_a_rejected_row_and_no_row_above_the_head_or_of_a_fork(stored_chain):
    view, hashes, _ = stored_chain
    rows = db.get_mempool_entries()
    assert chain_state.settled_rows(view, rows) == {hashes["rejected"], hashes["used"]}
    by_address = db.get_mempool_txs_for_address(BOB)
    assert chain_state.settled_rows(view, by_address) == {hashes["used"]}
    assert chain_state.settled_rows(None, rows) == set()
    unreadable = [{"tx_hash": "a" * 64, "payload": "[1]"}, {"tx_hash": "b" * 64, "payload": "{"}]
    assert chain_state.settled_rows(view, unreadable) == set()


def test_the_at_forms_read_the_chain_of_at_and_no_at_reads_the_canonical_chain(stored_chain):
    view, hashes, fork_head = stored_chain
    _canonical_head(fork_head)
    at_view = {hashes["rejected"]}
    on_fork = {hashes["rejected"], hashes["fork"]}
    assert set(db.get_settled_mempool_hashes(at=view.chain_path)) == at_view
    assert set(db.get_settled_mempool_hashes(at=(view.head_hash, view.head_number))) == at_view
    assert set(db.get_settled_mempool_hashes()) == on_fork
    assert db.count_settled_pending_mempool_txs(at=view.chain_path) == 1
    assert db.count_settled_pending_mempool_txs() == 2
    assert db.settled_hashes(hashes.values(), at=view.chain_path) == at_view
    assert db.settled_hashes(hashes.values(), at=None) == on_fork
    assert db.settled_hashes([], at=view.chain_path) == set()


@pytest.mark.parametrize("chain", ["view", "canonical"])
def test_a_removed_row_is_evicted_only_when_no_block_of_the_chain_holds_it(stored_chain, chain):
    view, hashes, fork_head = stored_chain
    _canonical_head(fork_head)
    at = view.chain_path if chain == "view" else None
    assert db.remove_mempool_stale_sequences({ALICE: 2, BOB: 2}, at=at) == 4
    held = {"rejected"} if chain == "view" else {"rejected", "fork"}
    for name in ("rejected", "above", "fork", "used"):
        dropped = db.get_dropped_tx(hashes[name])
        assert (dropped is None) == (name in held), name
        assert not _queued(hashes[name])
    assert _queued(hashes["free"])


def test_the_settled_hashes_open_the_database(temp_database):
    db._db_conn.close()
    db._db_conn = None
    assert db.settled_hashes([], at=("d" * 64, 1)) == set()
    assert db._db_conn is None
    assert db.settled_hashes(["c" * 64], at=("d" * 64, 1)) == set()
    assert db._db_conn is not None


@pytest.mark.parametrize("sequence, sender_case, settled", [
    (True, str.lower, True),     # a bool is an int: True is 1, below 2
    (1.0, str.lower, False),
    ("1", str.lower, False),
    (1, str.upper, False),       # the sequences use the key as it is
    (1, str.lower, True),
])
def test_settled_rows_and_the_sweep_agree_on_odd_sequences_and_key_case(
        temp_database, sequence, sender_case, settled):
    b0 = _block(0, "0" * 64, [])
    view = _view(b0, {BOB: 2})
    tx = dict(_tx(0, sender=sender_case(BOB)), sequence_number=sequence)
    tx_hash = _queue(tx)
    assert (chain_state.settled_rows(view, db.get_mempool_entries()) == {tx_hash}) is settled
    with chain_state.admission_window(), patch.object(chain_state, "_admission_view", view):
        chain_state._sweep_owed = True
        assert chain_state.settle_owed_sweep() is True
    assert _queued(tx_hash) is not settled


def test_a_gap_in_the_block_numbers_gives_the_same_answer_at_a_view_and_on_the_canonical_chain(
        temp_database):
    """Both walks count heights down from the head, not the stored numbers."""
    old, top = _tx(0, 3), _tx(1, 4)
    b0 = _block(0, "0" * 64, [old])
    b2 = _block(2, b0.block_hash, [top])
    _canonical_head(b2)
    hashes = {_queue(old), _queue(top)}
    view = _view(b2, {})
    at_view = db.settled_hashes(hashes, at=view.chain_path)
    assert compute_tx_hash(top) in at_view
    assert at_view == set(db.get_settled_mempool_hashes())


def test_the_canonical_path_is_empty_when_the_lowest_height_is_above_the_head(stored_chain):
    _, _, fork_head = stored_chain
    _canonical_head(fork_head)
    with db._db_lock:
        cur = db._db_conn.cursor()
        assert db._canonical_path_locked(cur, 3) == {}
        assert dict(db._canonical_path_locked(cur, 2)) == {2: fork_head.block_hash}


def test_a_sweep_between_a_reader_section_and_settled_rows_changes_no_answer(stored_chain):
    view, hashes, _ = stored_chain
    with chain_state.admission_window():
        rows = db.get_mempool_entries()
    with chain_state.admission_window(), patch.object(chain_state, "_admission_view", view):
        chain_state._sweep_owed = True
        assert chain_state.settle_owed_sweep() is True
    assert not _queued(hashes["rejected"]) and not _queued(hashes["used"])
    assert chain_state.settled_rows(view, rows) == {hashes["rejected"], hashes["used"]}


class _CountedReads:
    """Counts the parent reads. The first read of the thread `first` waits for
    `release`, so a second caller comes while the walk runs."""

    def __init__(self):
        self.real = db._previous_hash_locked
        self.reads = []
        self.first_read, self.release = threading.Event(), threading.Event()

    def __call__(self, cur, block_hash):
        self.reads.append(block_hash)
        if threading.current_thread().name == "first" and not self.first_read.is_set():
            self.first_read.set()
            if not self.release.wait(10):
                raise AssertionError("the first walk ended before the second call came")
        return self.real(cur, block_hash)


class _SignalLock:
    """A lock that sets `waits` when the thread `second` tries to take it."""

    def __init__(self, real, waits):
        self.real, self.waits = real, waits

    def acquire(self, *args, **kwargs):
        if threading.current_thread().name == "second":
            self.waits.set()
        return self.real.acquire(*args, **kwargs)

    def release(self):
        self.real.release()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *_exc):
        self.release()


def _run_two_at_once(target, counted, waits):
    """Start `first`; when its walk waits, start `second` and let `first` go
    once `second` waits for the lock. Returns the failures of the threads.
    A stuck daemon thread does not block the process exit."""
    failures = []

    def body():
        try:
            target()
        except BaseException as exc:
            failures.append(exc)

    first = threading.Thread(target=body, name="first", daemon=True)
    second = threading.Thread(target=body, name="second", daemon=True)
    first.start()
    try:
        assert counted.first_read.wait(10), "the first walk did not start"
        second.start()
        assert waits.wait(10), "the second call did not wait for the lock"
    finally:
        counted.release.set()
        first.join(10)
        if second.ident is not None:
            second.join(10)
    assert not first.is_alive() and not second.is_alive()
    return failures


def test_two_settled_rows_calls_at_one_view_read_each_block_row_at_most_once(stored_chain):
    view, _, _ = stored_chain
    rows = db.get_mempool_entries()
    counted = _CountedReads()
    with patch.object(db, "_previous_hash_locked", counted):
        first = chain_state.settled_rows(view, rows)
        second = chain_state.settled_rows(view, rows)
        # A sweep at the same view walks no height again.
        with chain_state.admission_window(), patch.object(chain_state, "_admission_view", view):
            chain_state._sweep_owed = True
            assert chain_state.settle_owed_sweep() is True
    assert first == second
    assert counted.reads and len(counted.reads) == len(set(counted.reads))


def test_two_threads_that_call_settled_rows_at_once_read_each_block_row_once(stored_chain):
    view, hashes, _ = stored_chain
    rows = db.get_mempool_entries()
    counted, waits, results = _CountedReads(), threading.Event(), []

    def read():
        results.append(chain_state.settled_rows(view, rows))

    with patch.object(db, "_previous_hash_locked", counted), \
            patch.object(db, "_db_lock", _SignalLock(db._db_lock, waits)):
        failures = _run_two_at_once(read, counted, waits)
    assert failures == []
    assert results == [{hashes["rejected"], hashes["used"]}] * 2
    assert counted.reads and len(counted.reads) == len(set(counted.reads))


def test_two_threads_that_walk_one_view_at_once_read_each_block_once():
    """The lock of the view, with no db lock around the walk."""
    walk, waits = ChainPath("h3", 3), threading.Event()
    walk._lock = _SignalLock(walk._lock, waits)
    counted, paths = _CountedReads(), []
    parents = {"h3": "h2", "h2": "h1", "h1": "h0"}
    counted.real = lambda _cur, block_hash: parents.get(block_hash)

    def read():
        paths.append(dict(walk.down_to(0, lambda block_hash: counted(None, block_hash))))

    assert _run_two_at_once(read, counted, waits) == []
    assert paths == [{3: "h3", 2: "h2", 1: "h1", 0: "h0"}] * 2
    assert counted.reads == ["h3", "h2", "h1"]


# -- the walk of one chain -----------------------------------------------------

def _parents(parents):
    reads = []

    def previous_hash(block_hash):
        reads.append(block_hash)
        return parents.get(block_hash)

    return previous_hash, reads


@pytest.mark.parametrize("parents, path", [
    # A block that the store does not hold ends the walk.
    ({"h3": "h2"}, {3: "h3", 2: "h2"}),
    # A hash that the walk saw already ends it.
    ({"h3": "h2", "h2": "h3"}, {3: "h3", 2: "h2", 1: "h3"}),
    # An empty parent hash ends it.
    ({"h3": ""}, {3: "h3", 2: ""}),
])
def test_the_walk_ends_at_an_unknown_parent_and_reads_no_block_again(parents, path):
    walk = ChainPath("h3", 3)
    previous_hash, reads = _parents(parents)
    assert dict(walk.down_to(0, previous_hash)) == path
    assert dict(walk.down_to(0, previous_hash)) == path
    assert len(reads) == len(set(reads))


def test_a_view_with_no_head_walks_nothing():
    previous_hash, reads = _parents({})
    assert dict(ChainPath("", 0).down_to(0, previous_hash)) == {}
    assert reads == []
