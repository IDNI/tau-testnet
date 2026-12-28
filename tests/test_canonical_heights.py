"""The `canonical_heights` table equals the walk of the canonical chain from its head.

Each head write, the reorg swap, the genesis hash rewrite and the start fill
keep the table equal to `db._canonical_path_locked(cur, 0)`. The canonical
readers answer from the table as the walk answers. Mock engine
(TAU_FORCE_TEST=1 from conftest), header verification patched.
"""
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import config
import db
import chain_state
import tau_manager
from chain_state import GENESIS_BALANCE
from block import Block
from bls_keys import SK_ALICE, pubkey_hex
from state_hash_helpers import ChainStates

FUNDED_ACCOUNT = pubkey_hex(SK_ALICE)
BAD_HASH = "f" * 64


def canonical(head_hash, head_number):
    """The fewest canonical rows that `_write_canonical_state_rows` takes."""
    return dict(head_hash=head_hash, head_num=head_number, balances={}, sequences={},
                application_rules="", consensus_rules="", active_consensus_id="",
                pending_updates=[], votes=[], scheduled=[], archival=[])


class CanonicalHeightsTestCase(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix='.sqlite')
        os.close(fd)
        self.original_db_path = config.STRING_DB_PATH
        config.set_database_path(self.db_path)
        chain_state._balances.clear()
        chain_state._sequence_numbers.clear()
        db._db_conn = None
        db.init_db()
        db.clear_mempool()
        chain_state.load_genesis("data/genesis.json")
        chain_state._genesis_accounts_state = {FUNDED_ACCOUNT: GENESIS_BALANCE}
        chain_state._balances[FUNDED_ACCOUNT] = GENESIS_BALANCE
        self.enterContext(patch(
            'consensus.engine.TauConsensusEngine.verify_block_header', return_value=True))
        self.enterContext(patch.object(tau_manager.tau_ready, 'wait', return_value=False))
        self.genesis_hash = db.get_genesis_hash()
        self.states = ChainStates(self.genesis_hash)

    def tearDown(self):
        config.set_database_path(self.original_db_path)
        if db._db_conn is not None:
            db._db_conn.close()
            db._db_conn = None
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(self.db_path + suffix):
                os.remove(self.db_path + suffix)

    def extend(self, parent_hash, parent_number, count, proposer="a", state_hash=None,
               allow_unknown_parent=False):
        """`count` blocks on `parent_hash`, with the state hash of their replay.

        A `state_hash` goes to the last block instead.
        """
        blocks = []
        prev = parent_hash
        for n in range(parent_number + 1, parent_number + count + 1):
            last = n == parent_number + count
            extra = {"state_hash": state_hash} if state_hash and last else {}
            blk = Block.create(block_number=n, previous_hash=prev, transactions=[],
                               proposer_pubkey=proposer * 96,
                               consensus_proof="c" * 192, **extra)
            if not extra:
                self.states.seal(blk, allow_unknown_parent=allow_unknown_parent)
            blocks.append(blk)
            prev = blk.block_hash
        return blocks

    @staticmethod
    def store(blocks):
        for blk in blocks:
            db.add_block(blk)

    def heights(self):
        """The table, after a check that it equals the walk from the head."""
        with db._db_lock:
            cur = db._db_conn.cursor()
            table = dict(cur.execute(
                "SELECT height, block_hash FROM canonical_heights").fetchall())
            walk = db._canonical_path_locked(cur, 0)
        self.assertEqual(table, walk)
        return table

    def expect_chain(self, blocks):
        expected = {0: self.genesis_hash}
        expected.update({b.header.block_number: b.block_hash for b in blocks})
        self.assertEqual(self.heights(), expected)

    def reopen(self):
        db._db_conn.close()
        db._db_conn = None
        db.init_db()

    def execute(self, sql, params=()):
        with db._db_lock:
            with db._db_conn:
                db._db_conn.execute(sql, params)


class TestHeadWrites(CanonicalHeightsTestCase):
    def test_genesis_head_has_row_zero(self):
        self.expect_chain([])

    def test_chain_that_grows_adds_its_rows(self):
        chain = self.extend(self.genesis_hash, 0, 4)
        self.store(chain)
        for i, blk in enumerate(chain):
            self.assertTrue(chain_state.reorg_to(blk.block_hash))
            self.expect_chain(chain[:i + 1])

    def test_block_commit_adds_its_row(self):
        chain = self.extend(self.genesis_hash, 0, 2)
        for blk in chain:
            db.commit_block_and_canonical_state(blk, canonical(blk.block_hash, blk.header.block_number))
            self.expect_chain(chain[:blk.header.block_number])

    def test_reorg_to_longer_fork_replaces_rows_from_fork_height(self):
        main = self.extend(self.genesis_hash, 0, 3)
        self.store(main)
        self.assertTrue(chain_state.reorg_to(main[-1].block_hash))
        self.expect_chain(main)
        fork = self.extend(main[0].block_hash, 1, 4, proposer="b")
        self.store(fork)
        self.assertTrue(chain_state.reorg_to(fork[-1].block_hash))
        self.expect_chain(main[:1] + fork)

    def test_reorg_to_shorter_fork_drops_rows_above_new_head(self):
        main = self.extend(self.genesis_hash, 0, 5)
        self.store(main)
        self.assertTrue(chain_state.reorg_to(main[-1].block_hash))
        fork = self.extend(main[0].block_hash, 1, 2, proposer="b")
        self.store(fork)
        self.assertTrue(chain_state.reorg_to(fork[-1].block_hash))
        self.expect_chain(main[:1] + fork)
        self.assertEqual(max(self.heights()), 3)

    def test_failed_replay_keeps_rows(self):
        main = self.extend(self.genesis_hash, 0, 2)
        self.store(main)
        self.assertTrue(chain_state.reorg_to(main[-1].block_hash))
        bad = self.extend(self.genesis_hash, 0, 3, proposer="b", state_hash=BAD_HASH)
        self.store(bad)
        self.assertFalse(chain_state.reorg_to(bad[-1].block_hash))
        self.expect_chain(main)

    def test_failed_swap_rolls_rows_back(self):
        main = self.extend(self.genesis_hash, 0, 2)
        self.store(main)
        self.assertTrue(chain_state.reorg_to(main[-1].block_hash))
        fork = self.extend(self.genesis_hash, 0, 3, proposer="b")
        self.store(fork)
        write = db._write_canonical_heights

        def write_then_fail(*args, **kwargs):
            write(*args, **kwargs)
            raise RuntimeError("swap fails after the height rows")

        with patch.object(db, "_write_canonical_heights", side_effect=write_then_fail) as spy:
            self.assertFalse(chain_state.reorg_to(fork[-1].block_hash))
        spy.assert_called_once()
        self.assertEqual(spy.call_args.args[1:], (fork[-1].block_hash, 3))
        self.expect_chain(main)

    def test_genesis_hash_rewrite_updates_row_zero(self):
        main = self.extend(self.genesis_hash, 0, 2)
        self.store(main)
        self.assertTrue(chain_state.reorg_to(main[-1].block_hash))
        new_genesis = "ab" * 32
        payload = db.get_block_by_hash(self.genesis_hash)
        self.assertTrue(db.normalize_genesis_hash(self.genesis_hash, new_genesis, payload))
        self.assertEqual(self.heights()[0], new_genesis)
        self.assertEqual(self.heights()[2], main[-1].block_hash)

    def test_genesis_hash_rewrite_of_genesis_head(self):
        new_genesis = "cd" * 32
        payload = db.get_block_by_hash(self.genesis_hash)
        self.assertTrue(db.normalize_genesis_hash(self.genesis_hash, new_genesis, payload))
        self.assertEqual(self.heights(), {0: new_genesis})

    def test_head_with_missing_ancestor_then_found(self):
        main = self.extend(self.genesis_hash, 0, 3)
        self.store([main[0], main[2]])
        self.assertTrue(chain_state.reorg_to(main[0].block_hash))
        # A head whose parent is not stored: the rows stop at that parent.
        db.save_canonical_state_atomically(**canonical(main[2].block_hash, 3))
        self.assertEqual(self.heights(), {3: main[2].block_hash, 2: main[1].block_hash})
        self.store([main[1]])
        more = self.extend(main[2].block_hash, 3, 1)
        self.store(more)
        db.save_canonical_state_atomically(**canonical(more[0].block_hash, 4))
        self.expect_chain(main + more)

    def test_same_head_written_again_keeps_rows(self):
        main = self.extend(self.genesis_hash, 0, 2)
        self.store(main)
        self.assertTrue(chain_state.reorg_to(main[-1].block_hash))
        db.save_canonical_state_atomically(**canonical(main[-1].block_hash, 2))
        self.expect_chain(main)

    def height_writes(self, action):
        """The heights that `action` writes to the table."""
        written = []

        def trace(sql):
            if sql.startswith("INSERT OR REPLACE INTO canonical_heights"):
                written.append(sql)

        db._db_conn.set_trace_callback(trace)
        try:
            action()
        finally:
            db._db_conn.set_trace_callback(None)
        return len(written)

    def test_new_head_writes_only_its_new_rows(self):
        main = self.extend(self.genesis_hash, 0, 5)
        self.store(main)
        self.assertTrue(chain_state.reorg_to(main[2].block_hash))
        more = main[3:]
        self.assertEqual(self.height_writes(
            lambda: db.save_canonical_state_atomically(**canonical(more[-1].block_hash, 5))), 2)
        fork = self.extend(main[1].block_hash, 2, 2, proposer="b")
        self.store(fork)
        self.assertEqual(self.height_writes(
            lambda: db.save_canonical_state_atomically(**canonical(fork[-1].block_hash, 4))), 2)
        self.expect_chain(main[:2] + fork)

    def test_cycle_in_stored_blocks_ends_the_rows(self):
        x, y = "1" * 64, "2" * 64
        self.execute("INSERT INTO blocks VALUES (?, 3, ?, 0, '{}')", (x, y))
        self.execute("INSERT INTO blocks VALUES (?, 2, ?, 0, '{}')", (y, x))
        db.save_canonical_state_atomically(**canonical(x, 3))
        self.assertEqual(self.heights(), {3: x, 2: y, 1: x})

    def test_empty_head_clears_rows(self):
        db.save_canonical_state_atomically(**canonical("", 0))
        self.assertEqual(self.heights(), {})

    def test_bad_head_number_clears_rows(self):
        db.save_canonical_state_atomically(**canonical(self.genesis_hash, "x"))
        self.assertEqual(self.heights(), {})


class TestStartFill(CanonicalHeightsTestCase):
    def grown(self):
        chain = self.extend(self.genesis_hash, 0, 3)
        self.store(chain)
        self.assertTrue(chain_state.reorg_to(chain[-1].block_hash))
        return chain

    def test_old_database_without_table_is_filled(self):
        chain = self.grown()
        self.execute("DROP TABLE canonical_heights")
        self.reopen()
        self.expect_chain(chain)

    def test_empty_table_is_filled(self):
        chain = self.grown()
        self.execute("DELETE FROM canonical_heights")
        self.reopen()
        self.expect_chain(chain)

    def test_stale_top_row_is_written_again(self):
        chain = self.grown()
        self.execute("UPDATE canonical_heights SET block_hash = ? WHERE height = 3", (BAD_HASH,))
        self.reopen()
        self.expect_chain(chain)

    def test_head_written_past_the_table_is_filled(self):
        chain = self.grown()
        more = self.extend(chain[-1].block_hash, 3, 2)
        self.store(more)
        self.execute("UPDATE chain_state SET value = ? WHERE key = 'canonical_head_hash'",
                     (more[-1].block_hash,))
        self.execute("UPDATE chain_state SET value = '5' WHERE key = 'canonical_head_number'")
        self.reopen()
        self.expect_chain(chain + more)

    def test_rows_that_miss_height_zero_are_written_again(self):
        chain = self.grown()
        self.execute("DELETE FROM canonical_heights WHERE height < 2")
        self.reopen()
        self.expect_chain(chain)

    def test_rows_without_a_head_are_removed(self):
        self.grown()
        self.execute("DELETE FROM chain_state WHERE key = 'canonical_head_hash'")
        self.reopen()
        self.assertEqual(self.heights(), {})

    def test_no_head_and_no_rows_writes_nothing(self):
        self.execute("DELETE FROM chain_state WHERE key = 'canonical_head_hash'")
        self.execute("DELETE FROM canonical_heights")
        with patch.object(db, "_write_canonical_heights") as write:
            self.reopen()
        write.assert_not_called()
        self.assertEqual(self.heights(), {})

    def test_legacy_genesis_sentinel_gets_the_artifact_hash(self):
        self.execute("DELETE FROM canonical_heights")
        payload = db.get_block_by_hash(self.genesis_hash)
        self.execute("UPDATE blocks SET block_hash = 'GENESIS' WHERE block_number = 0")
        self.execute("UPDATE chain_state SET value = 'GENESIS' WHERE key = 'canonical_head_hash'")
        self.assertEqual(payload["block_hash"], self.genesis_hash)
        self.reopen()
        self.assertEqual(self.heights(), {0: self.genesis_hash})

    def test_fresh_table_is_kept(self):
        chain = self.grown()
        with patch.object(db, "_write_canonical_heights") as write:
            self.reopen()
        write.assert_not_called()
        self.expect_chain(chain)


TX = "7" * 64
MISSING = "9" * 64


class TestReaders(CanonicalHeightsTestCase):
    """Each reader answers from the table as the walk from the head answers."""

    def setUp(self):
        super().setUp()
        self.main = self.extend(self.genesis_hash, 0, 3)
        self.fork = self.extend(self.genesis_hash, 0, 4, proposer="b")
        self.store(self.main + self.fork)
        self.assertTrue(chain_state.reorg_to(self.main[-1].block_hash))

    def walk_answer(self, block_hash, number):
        with db._db_lock:
            cur = db._db_conn.cursor()
            head_hash, head_number = db._canonical_head_locked(cur)
            path = db._canonical_path_locked(cur, 0)
        return bool(head_hash) and number <= head_number and path.get(number) == block_hash

    def readers(self, block_hash, number):
        """The answers of the four readers for a transaction in `block_hash`."""
        self.execute("DELETE FROM tx_index")
        self.execute("DELETE FROM mempool")
        self.execute("INSERT INTO tx_index VALUES (?, ?, ?)", (TX, block_hash, number))
        self.execute("INSERT INTO mempool (tx_hash, payload, received_at) VALUES (?, '{}', 0)",
                     (TX,))
        stored = db.get_block_by_hash(block_hash) is not None
        return [
            db.is_canonical_block(block_hash) if stored else None,
            db.get_canonical_confirmation(block_hash, number)[0],
            db.get_canonical_tx_location(TX) is not None,
            db.get_settled_mempool_hashes() == [TX],
        ]

    def walked(self, action):
        """The walk statements that `action` runs, and its result."""
        walks = []
        db._db_conn.set_trace_callback(
            lambda sql: walks.append(sql) if "SELECT previous_hash FROM blocks" in sql else None)
        try:
            result = action()
        finally:
            db._db_conn.set_trace_callback(None)
        return walks, result

    def assert_like_the_walk(self, block_hash, number):
        expected = self.walk_answer(block_hash, number)
        walks, answers = self.walked(lambda: self.readers(block_hash, number))
        stored = db.get_block_by_hash(block_hash) is not None
        self.assertEqual(answers, [expected if stored else None, expected, expected, expected])
        self.assertEqual(walks, [])
        return expected

    def test_canonical_block(self):
        for blk in self.main:
            self.assertTrue(self.assert_like_the_walk(blk.block_hash, blk.header.block_number))
        self.assertTrue(self.assert_like_the_walk(self.genesis_hash, 0))

    def test_fork_block(self):
        for blk in self.fork[:3]:
            self.assertFalse(self.assert_like_the_walk(blk.block_hash, blk.header.block_number))

    def test_block_above_the_head(self):
        above = self.fork[3]
        self.assertFalse(self.assert_like_the_walk(above.block_hash, 4))
        child = self.extend(self.main[-1].block_hash, 3, 1)
        self.store(child)
        self.assertFalse(self.assert_like_the_walk(child[0].block_hash, 4))
        db.save_canonical_state_atomically(**canonical(child[0].block_hash, 4))
        self.assertTrue(self.assert_like_the_walk(child[0].block_hash, 4))

    def test_missing_block(self):
        self.assertFalse(self.assert_like_the_walk(MISSING, 1))
        self.assertFalse(self.assert_like_the_walk(MISSING, 9))

    def test_after_a_reorg(self):
        self.assertTrue(chain_state.reorg_to(self.fork[-1].block_hash))
        for blk in self.main:
            self.assertFalse(self.assert_like_the_walk(blk.block_hash, blk.header.block_number))
        for blk in self.fork:
            self.assertTrue(self.assert_like_the_walk(blk.block_hash, blk.header.block_number))

    def test_head_with_a_missing_ancestor(self):
        top = self.extend(MISSING, 5, 1, allow_unknown_parent=True)
        self.store(top)
        db.save_canonical_state_atomically(**canonical(top[0].block_hash, 6))
        self.assertTrue(self.assert_like_the_walk(top[0].block_hash, 6))
        self.assertTrue(self.assert_like_the_walk(MISSING, 5))
        self.assertFalse(self.assert_like_the_walk(self.main[0].block_hash, 1))

    def test_no_head(self):
        db.set_chain_state_value("canonical_head_hash", "")
        self.assertEqual(self.heights(), {})
        self.assertFalse(self.assert_like_the_walk(self.genesis_hash, 0))
        self.assertEqual(db.get_canonical_confirmation(self.genesis_hash, 0), (False, -1))

    def test_tx_location_names_the_canonical_block_and_the_head(self):
        blk = self.main[1]
        self.execute("INSERT INTO tx_index VALUES (?, ?, ?)", (TX, self.fork[0].block_hash, 1))
        self.execute("INSERT INTO tx_index VALUES (?, ?, ?)", (TX, blk.block_hash, 2))
        walks, location = self.walked(lambda: db.get_canonical_tx_location(TX))
        self.assertEqual(location,
                         {"block_hash": blk.block_hash, "block_number": 2, "head_number": 3})
        self.assertEqual(walks, [])

    def stale_head(self, head):
        """Write the head keys past the table, as a defect would."""
        self.execute("UPDATE chain_state SET value = ? WHERE key = 'canonical_head_hash'",
                     (head.block_hash,))
        self.execute("UPDATE chain_state SET value = ? WHERE key = 'canonical_head_number'",
                     (str(head.header.block_number),))

    def test_stale_table_is_written_again_with_one_error_line(self):
        reads = [
            lambda: db.is_canonical_block(self.fork[0].block_hash),
            lambda: db.get_canonical_confirmation(self.fork[0].block_hash, 1)[0],
            lambda: db.get_canonical_tx_location(TX) is not None,
            lambda: db.get_settled_mempool_hashes() == [TX],
        ]
        self.execute("INSERT INTO tx_index VALUES (?, ?, ?)", (TX, self.fork[0].block_hash, 1))
        self.execute("INSERT INTO mempool (tx_hash, payload, received_at) VALUES (?, '{}', 0)",
                     (TX,))
        for i, read in enumerate(reads):
            with self.subTest(reader=i):
                head = self.fork[-1] if i % 2 == 0 else self.main[-1]
                self.stale_head(head)
                expected = self.walk_answer(self.fork[0].block_hash, 1)
                with self.assertLogs("db", level="ERROR") as logs:
                    self.assertEqual(read(), expected)
                self.assertEqual(len(logs.records), 1)
                self.assertIn("canonical_heights", logs.output[0])
                self.heights()
                self.assertFalse(db._db_conn.in_transaction)
                with self.assertNoLogs("db", level="ERROR"):
                    self.assertEqual(read(), expected)

    def test_stale_head_number_with_the_same_head_hash_is_repaired(self):
        self.assertTrue(db.is_canonical_block(self.main[0].block_hash))
        self.execute("UPDATE chain_state SET value = '1' WHERE key = 'canonical_head_number'")
        with self.assertLogs("db", level="ERROR"):
            self.assertFalse(db.is_canonical_block(self.main[0].block_hash))
        self.assertFalse(self.walk_answer(self.main[0].block_hash, 1))
        self.heights()

    def test_repair_of_a_read_is_committed(self):
        self.stale_head(self.fork[-1])
        with self.assertLogs("db", level="ERROR"):
            db.get_canonical_confirmation(self.fork[0].block_hash, 1)
        other = sqlite3.connect(self.db_path)
        try:
            rows = dict(other.execute("SELECT height, block_hash FROM canonical_heights"))
        finally:
            other.close()
        self.assertEqual(rows, self.heights())
        self.assertEqual(rows[4], self.fork[-1].block_hash)

    def test_repair_inside_a_write_rolls_back_with_the_write(self):
        self.stale_head(self.fork[-1])
        with db._db_lock:
            db._db_conn.execute(
                "INSERT INTO mempool (tx_hash, payload, received_at) VALUES (?, '{}', 0)", (TX,))
            with self.assertLogs("db", level="ERROR"):
                db._settled_mempool_hashes_locked(db._db_conn.cursor())
            self.assertTrue(db._db_conn.in_transaction)
            db._db_conn.rollback()
        self.assertIsNone(db.get_mempool_entry(TX))
        top = dict(db._db_conn.execute("SELECT height, block_hash FROM canonical_heights"))
        self.assertEqual(max(top), 3)
        self.assertEqual(top[3], self.main[-1].block_hash)

    def test_failed_repair_keeps_the_table_and_no_transaction(self):
        self.stale_head(self.fork[-1])
        before = dict(db._db_conn.execute("SELECT height, block_hash FROM canonical_heights"))
        write = db._write_canonical_heights

        def write_then_fail(*args):
            write(*args)
            raise RuntimeError("repair fails after the rows")

        with patch.object(db, "_write_canonical_heights", side_effect=write_then_fail), \
                self.assertLogs("db", level="ERROR"), self.assertRaises(RuntimeError):
            db.get_canonical_confirmation(self.fork[0].block_hash, 1)
        self.assertFalse(db._db_conn.in_transaction)
        after = dict(db._db_conn.execute("SELECT height, block_hash FROM canonical_heights"))
        self.assertEqual(after, before)


class TestSetChainStateValue(CanonicalHeightsTestCase):
    def test_head_keys_keep_the_table_equal_to_the_walk(self):
        main = self.extend(self.genesis_hash, 0, 3)
        fork = self.extend(self.genesis_hash, 0, 2, proposer="b")
        self.store(main + fork)
        db.set_chain_state_value("canonical_head_hash", main[-1].block_hash)
        self.heights()
        db.set_chain_state_value("canonical_head_number", "3")
        self.expect_chain(main)
        db.set_chain_state_value("canonical_head_hash", fork[-1].block_hash)
        self.heights()
        db.set_chain_state_value("canonical_head_number", "2")
        self.expect_chain(fork)
        db.set_chain_state_value("canonical_head_number", "x")
        self.assertEqual(self.heights(), {})

    def test_only_head_keys_write_the_table(self):
        with patch.object(db, "_write_canonical_heights") as write:
            db.set_chain_state_value("active_consensus_id", "c")
            write.assert_not_called()
            db.set_chain_state_value("canonical_head_number", "0")
            write.assert_called_once()
        self.expect_chain([])

    def test_head_number_write_changes_the_canonical_answer(self):
        main = self.extend(self.genesis_hash, 0, 3)
        self.store(main)
        self.assertTrue(chain_state.reorg_to(main[-1].block_hash))
        self.assertTrue(db.is_canonical_block(main[0].block_hash))
        db.set_chain_state_value("canonical_head_number", "1")
        self.assertFalse(db.is_canonical_block(main[0].block_hash))
        self.heights()


if __name__ == "__main__":
    unittest.main()
