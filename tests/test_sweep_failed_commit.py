"""The rows of a block whose mempool sweep fails do not stay queued."""
import json
import os
import random
import sqlite3
import sys
import threading
import types
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import chain_state
import db
from block import compute_tx_hash
from commands import createblock, gettxstatus, sendtx
from consensus.engine import TauConsensusEngine

from test_admission_isolation_native import (
    _native_available, _recipient, _sender, _submit, _transfer, authority,  # noqa: F401
)
from test_db_write_rollback import FlakyConnection
from test_mempool_sealed_eviction import SealedEvictionTestCase, _tau_ready
from test_reorg_mempool_restore import (
    ALICE, CAROL, MALLORY, PROPOSER_A, PROPOSER_B, SK_ALICE, SK_BOB, quiet, transfer,
)


class FailSweeps:
    """The first `count` calls fail, as a failed commit with its rollback does."""

    def __init__(self, count):
        self.count = count
        self.real = db.remove_mempool_by_hashes

    def __call__(self, hashes):
        if self.count > 0:
            self.count -= 1
            raise sqlite3.OperationalError("database is locked")
        return self.real(hashes)


def failed_sweeps(count=1):
    return patch.object(db, "remove_mempool_by_hashes", FailSweeps(count))


class TestFailedSweep(SealedEvictionTestCase):
    def setUp(self):
        super().setUp()
        self.owed = patch.object(chain_state, "_sweep_owed", False, create=True)
        self.owed.start()
        self.a0 = transfer(SK_ALICE, CAROL, 5, 0)
        self.queue(self.a0)

    def tearDown(self):
        self.owed.stop()
        super().tearDown()

    def fail_mine(self):
        with failed_sweeps():
            mined = self.mine()
        self.assertIn("database is locked", mined["error"])

    def seal_with_failed_sweep(self):
        self.fail_mine()
        self.assertIn(compute_tx_hash(self.a0), db.get_canonical_head()["tx_ids"])
        self.assertTrue(self.in_mempool(self.a0))

    def test_gettxstatus_says_confirmed(self):
        self.seal_with_failed_sweep()
        self.assertEqual(self.status(self.a0)["status"], "confirmed")

    def test_a_received_block_with_a_failed_sweep(self):
        blk = self.built_block()
        with _tau_ready(), quiet(), failed_sweeps(), self.assertRaises(Exception):
            chain_state.process_new_block(blk)
        self.assertEqual(self.head(), blk.block_hash)
        self.assertEqual(self.status(self.a0)["status"], "confirmed")

    def test_a_miner_round_seals_no_empty_block(self):
        self.seal_with_failed_sweep()
        head = self.head()
        mined = self.mine()
        self.assertIn("Mempool is empty", mined["message"])
        self.assertEqual(self.head(), head)
        self.assertFalse(self.in_mempool(self.a0))
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(self.a0)))

    def test_the_next_admission_removes_the_row(self):
        self.seal_with_failed_sweep()
        self.queue(transfer(SK_BOB, CAROL, 1, 0))
        self.assertFalse(self.in_mempool(self.a0))

    def test_a_settled_row_takes_no_place_in_a_full_mempool(self):
        self.seal_with_failed_sweep()
        with patch.object(sendtx.config, "MAX_MEMPOOL_TXS", 1):
            self.queue(transfer(SK_BOB, CAROL, 1, 0))

    def test_the_next_sweep_removes_a_row_by_its_hash(self):
        """A row with no usable sequence goes only by its hash."""
        self.seal_with_failed_sweep()
        with db._db_lock:
            db._db_conn.execute("UPDATE mempool SET payload = '{}'")
            db._db_conn.commit()
        blk = self.block(3, self.head(), [transfer(SK_BOB, CAROL, 1, 0)], PROPOSER_B)
        with chain_state.admission_window():
            self.assertIsNone(chain_state._sweep_settled_block(blk))
        self.assertFalse(self.in_mempool(self.a0))

    def test_a_second_failure_in_a_row_keeps_the_sweep_owed(self):
        self.seal_with_failed_sweep()
        head = self.head()
        with failed_sweeps():
            mined = self.mine()
        self.assertIn("sweep is still owed", mined["error"])
        self.assertEqual(self.head(), head)
        self.assertTrue(self.in_mempool(self.a0))
        with failed_sweeps():
            self.queue(transfer(SK_ALICE, CAROL, 1, 1))
        self.assertTrue(self.in_mempool(self.a0))

        mined = self.mine()
        self.assertEqual([tx["sequence_number"] for tx in mined["transactions"]], [1])
        self.assertEqual(self.mempool_keys(), set())

    def test_a_reorg_between_the_sweeps_keeps_the_transaction(self):
        self.seal_with_failed_sweep()
        self.win_with()
        self.assertEqual(chain_state.get_sequence_number(ALICE), 0)
        self.assertTrue(self.in_mempool(self.a0))
        self.assertEqual(self.status(self.a0)["status"], "queued")
        mined = self.mine()
        self.assertEqual([compute_tx_hash(tx) for tx in mined["transactions"]],
                         [compute_tx_hash(self.a0)])

    def test_a_failed_sweep_of_a_reorg_is_repeated(self):
        rival = transfer(SK_ALICE, MALLORY, 3, 0)
        blk = self.next_block([rival])
        self.ingest([blk])
        with quiet(), failed_sweeps(), self.assertRaises(sqlite3.OperationalError):
            chain_state.maybe_update_canonical_head()
        self.assertTrue(self.in_mempool(self.a0))
        self.queue(transfer(SK_ALICE, CAROL, 1, 1))
        self.assertEqual(self.status(self.a0)["status"], "evicted")

    def test_a_row_of_a_fork_block_is_not_settled(self):
        self.win_with()
        lower_fork = self.block(2, self.prefix.block_hash, [self.a0], PROPOSER_A)
        self.ingest([lower_fork])
        with db._db_lock:
            indexed = db._db_conn.execute(
                "SELECT block_hash FROM tx_index WHERE tx_hash = ?",
                (compute_tx_hash(self.a0),)).fetchall()
        self.assertEqual(indexed, [(lower_fork.block_hash,)])
        self.assertTrue(self.in_mempool(self.a0))
        self.assertEqual(db.get_settled_mempool_hashes(), [])

    def test_a_canonical_location_after_a_fork_location_is_settled(self):
        self.seal_with_failed_sweep()
        fork = self.block(2, self.prefix.block_hash, [self.a0], PROPOSER_A)
        self.ingest([fork])
        self.assertEqual(db.get_settled_mempool_hashes(), [compute_tx_hash(self.a0)])

    def test_a_broken_chain_settles_no_row_below_the_break(self):
        self.seal_with_failed_sweep()
        with db._db_lock:
            db._db_conn.execute("UPDATE chain_state SET value = 'lost' "
                                "WHERE key = 'canonical_head_hash'")
            db._db_conn.execute("UPDATE chain_state SET value = '9' "
                                "WHERE key = 'canonical_head_number'")
            db._db_conn.commit()
        self.assertEqual(db.get_settled_mempool_hashes(), [])

    def lose_to_a_rival_with_a_failed_sweep(self):
        rival = transfer(SK_ALICE, MALLORY, 3, 0)
        self.ingest([self.next_block([rival])])
        with quiet(), failed_sweeps(), self.assertRaises(sqlite3.OperationalError):
            chain_state.maybe_update_canonical_head()
        self.assertTrue(self.in_mempool(self.a0))

    def repeat(self):
        with chain_state.admission_window():
            return chain_state.settle_owed_sweep()

    def test_a_repeat_after_the_save_of_a_reorg_keeps_an_open_row(self):
        self.lose_to_a_rival_with_a_failed_sweep()
        real = chain_state._rebuild_and_commit
        repeats = []

        def at_save(*args):
            saved = real(*args)
            self.assertTrue(saved)
            repeats.append(self.repeat())
            return saved

        with patch.object(chain_state, "_rebuild_and_commit", side_effect=at_save):
            self.win_with()
        self.assertEqual(repeats, [False])
        self.assertTrue(self.in_mempool(self.a0))
        self.assertFalse(chain_state._sweep_owed)

    def test_a_repeat_after_an_aborted_reorg_uses_the_prior_head(self):
        self.lose_to_a_rival_with_a_failed_sweep()
        head = self.head()
        repeats = []

        def abort(_new_head, _new_path, old_path, old_head):
            repeats.append(self.repeat())
            chain_state._restore_prior_head(old_path, old_head)
            repeats.append(self.repeat())
            return False

        b2 = self.block(2, self.prefix.block_hash, [], PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3])
        with quiet(), patch.object(chain_state, "_rebuild_and_commit", side_effect=abort):
            self.assertFalse(chain_state.maybe_update_canonical_head())
        self.assertEqual(self.head(), head)
        self.assertEqual(repeats, [False, False])
        self.assertTrue(chain_state._sweep_owed)
        self.assertTrue(self.in_mempool(self.a0))
        self.assertTrue(self.repeat())
        self.assertFalse(self.in_mempool(self.a0))

    def test_a_rebuild_starts_after_a_sweep_that_runs(self):
        """Without the window, the replay could change the sequences of the sweep."""
        held, tried = threading.Event(), threading.Event()

        def hold():
            with chain_state._committed_state_held():
                held.set()

        worker = threading.Thread(target=hold, daemon=True)
        lock = chain_state._admission_lock

        class SeenLock:
            def __enter__(self):
                if threading.current_thread() is worker:
                    tried.set()
                lock.acquire()

            def __exit__(self, *_exc):
                lock.release()

        with patch.object(chain_state, "_admission_lock", SeenLock()):
            try:
                with chain_state.admission_window():
                    worker.start()
                    self.assertTrue(tried.wait(10), "the rebuild did not try the window")
                    self.assertFalse(held.is_set())
                    self.assertIsNone(chain_state._committed_state)
                    # The documented order takes the window before these locks.
                    self.assertFalse(chain_state._balance_lock.locked())
                    self.assertFalse(chain_state._sequence_lock.locked())
                    self.assertFalse(chain_state._rules_lock.locked())
            finally:
                worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertTrue(held.is_set())

    def test_a_start_with_blocks_and_no_stored_state_repeats_the_sweep(self):
        self.lose_to_a_rival_with_a_failed_sweep()
        chain_state._sweep_owed = False
        empty = ({}, {}, "", "", "", "", [], [], [], [])
        with quiet(), patch.object(db, "load_chain_state", return_value=empty):
            self.assertFalse(chain_state.load_state_from_db())
        with quiet():
            self.assertTrue(chain_state.rebuild_state_from_blockchain().ok)
        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)
        self.assertTrue(self.in_mempool(self.a0))
        self.queue(transfer(SK_BOB, CAROL, 1, 0))
        self.assertFalse(self.in_mempool(self.a0))

    def test_a_restart_repeats_the_sweep(self):
        self.seal_with_failed_sweep()
        head = self.head()
        db._db_conn.close()
        db._db_conn = None
        chain_state._sweep_owed = False
        self.assertTrue(chain_state.load_state_from_db())
        self.assertEqual(self.status(self.a0)["status"], "confirmed")
        self.assertIn("Mempool is empty", self.mine()["message"])
        self.assertEqual(self.head(), head)
        self.assertFalse(self.in_mempool(self.a0))


def test_settled_hashes_open_the_database(temp_database):
    db._db_conn.close()
    db._db_conn = None
    assert db.get_settled_mempool_hashes() == []


def store_chain(parents, head, number, locations):
    """Replace the stored chain. None for `head` or `number` stores no row."""
    with db._db_lock:
        conn = db._db_conn
        for table in ("blocks", "chain_state", "tx_index", "mempool"):
            conn.execute(f"DELETE FROM {table}")
        conn.executemany("INSERT INTO blocks VALUES (?, 0, ?, 0, '{}')", parents.items())
        state = (("canonical_head_hash", head), ("canonical_head_number", number))
        conn.executemany("INSERT INTO chain_state VALUES (?, ?)",
                         [row for row in state if row[1] is not None])
        conn.executemany("INSERT INTO tx_index VALUES (?, ?, ?)", locations)
        conn.executemany(
            "INSERT INTO mempool (tx_hash, payload, received_at) VALUES (?, '{}', 0)",
            [(tx,) for tx in sorted({tx for tx, _, _ in locations})])
        conn.commit()


def settled_by_location():
    return {row["tx_hash"] for row in db.get_mempool_entries()
            if db.get_canonical_tx_location(row["tx_hash"]) is not None}


@pytest.mark.parametrize("parents, head, number, location", [
    ({"g": "", "a": "g", "b": "a"}, "b", "2x", ("t", "a", 1)),
    ({"b": "b"}, "b", "4", ("t", "b", 2)),
    ({"g": ""}, "g", None, ("t", "g", 0)),
    ({"g": ""}, "", "0", ("t", "", 0)),
], ids=["malformed number", "self cycle", "missing number", "empty head"])
def test_a_malformed_chain_settles_no_row(temp_database, parents, head, number, location):
    store_chain(parents, head, number, [location])
    assert settled_by_location() == set()
    assert db.get_settled_mempool_hashes() == []


def test_the_settled_rows_equal_the_canonical_locations(temp_database):
    rng = random.Random(20261203)
    settled = refused = 0
    for _ in range(300):
        height = rng.randint(0, 6)
        parents = {f"b{i}": f"b{i - 1}" if i else "" for i in range(height + 1)}
        fork = rng.randint(0, height)
        parents["f"] = f"b{fork}"
        for block in rng.sample(sorted(parents), rng.choice([0, 0, 1])):
            parents[block] = rng.choice([*parents, "", "lost"])
        for block in rng.sample(sorted(parents), rng.choice([0, 0, 1])):
            del parents[block]
        head = rng.choice([f"b{height}"] * 8 + ["f", "lost", "", None])
        number = rng.choice([str(height)] * 6 + [
            str(height + 1), str(height + 3), str(height - 1), f" {height}", f"{height}x", "", None])
        blocks = [f"b{i}" for i in range(height + 1)] + ["f", "lost", ""]
        locations = sorted({
            (f"t{rng.randint(0, 4)}", block,
             int(block[1:]) if block[:1] == "b" and rng.random() < 0.8
             else rng.randint(0, height + 3))
            for block in (rng.choice(blocks) for _ in range(rng.randint(0, 8)))})
        # The index holds one height for a transaction in one block.
        locations = list({(tx, block): (tx, block, at) for tx, block, at in locations}.values())
        store_chain(parents, head, number, locations)
        expected = settled_by_location()
        case = (parents, head, number, locations)
        assert set(db.get_settled_mempool_hashes()) == expected, case
        settled += bool(expected)
        refused += bool(locations) and not expected
    assert settled > 50 and refused > 50


def test_an_interrupt_of_a_shrink_publication_leaves_no_row(temp_database):
    db._db_conn.close()
    db._db_conn = sqlite3.connect(temp_database, check_same_thread=False,
                                  factory=FlakyConnection)
    db._db_conn.fail_commit = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        db.publish_shrink_ids({"bv8:01": 1}, db.shrink_mapping_epoch())
    assert not db._db_conn.in_transaction
    assert db.lookup_shrink_id("bv8:01") is None


@pytest.mark.skipif(not _native_available(), reason="native tau module not built")
@pytest.mark.usefixtures("allow_history_rules")
def test_a_native_round_after_a_failed_sweep(authority):  # noqa: F811
    sk, pk = _sender("sweep_sender")
    with patch.object(chain_state, "_sweep_owed", False, create=True), \
            patch.object(TauConsensusEngine, "query_eligibility", lambda *a, **k: True), \
            patch.object(TauConsensusEngine, "verify_block_header", lambda *a, **k: True):
        sent = _submit(sk, pk, _transfer(pk, _recipient("sink"), 5), seq=0)
        assert sent.get("ok"), sent
        with failed_sweeps():
            assert "error" in createblock.create_block_from_mempool()
        head = db.get_canonical_head()
        assert sent["tx_hash"] in head["tx_ids"]
        assert db.get_mempool_entry(sent["tx_hash"]) is not None
        raw = gettxstatus.execute(f"gettxstatus {sent['tx_hash']}", types.SimpleNamespace(db=db))
        assert json.loads(raw)["data"]["status"] == "confirmed"
        assert "Mempool is empty" in createblock.create_block_from_mempool()["message"]
        assert db.get_canonical_head()["block_hash"] == head["block_hash"]
        assert db.get_mempool_entry(sent["tx_hash"]) is None
