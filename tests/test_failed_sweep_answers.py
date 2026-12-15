"""A failed mempool sweep after a commit loses no orphaned transaction and
hides no committed block from its answer."""
import json
import os
import sqlite3
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import chain_state
import db
from block import compute_tx_hash
from commands import createblock, sendtx
from miner.service import SoleMiner

from test_reorg_mempool_restore import (
    ALICE, CAROL, PROPOSER_B, SK_ALICE, SK_BOB, quiet, transfer,
)
from test_sweep_failed_commit import failed_sweeps
from test_mempool_sealed_eviction import SealedEvictionTestCase, _tau_ready


class TestFailedSweepAnswers(SealedEvictionTestCase):
    def setUp(self):
        super().setUp()
        self.owed = patch.object(chain_state, "_sweep_owed", False, create=True)
        self.owed.start()

    def tearDown(self):
        self.owed.stop()
        super().tearDown()

    def lose_orphan_with_a_failed_sweep(self):
        self.lost = transfer(SK_ALICE, CAROL, 5, 0)
        self.adopt_orphan_to_be([self.lost])
        b2 = self.block(2, self.prefix.block_hash, [], PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3])
        with quiet(), failed_sweeps(), self.assertRaises(sqlite3.OperationalError):
            chain_state.maybe_update_canonical_head()
        self.assertEqual(self.head(), b3.block_hash)
        self.assertEqual(chain_state.get_sequence_number(ALICE), 0)

    def stale_row(self):
        a0 = transfer(SK_ALICE, CAROL, 5, 0)
        self.queue(a0)
        blk = self.built_block()
        with _tau_ready(), quiet(), failed_sweeps(), self.assertRaises(Exception):
            chain_state.process_new_block(blk)
        self.assertTrue(self.in_mempool(a0))
        self.assertTrue(chain_state._sweep_owed)
        return a0

    def queue_at_cap(self, tx, cap=1):
        with failed_sweeps(), patch.object(sendtx.config, "MAX_MEMPOOL_TXS", cap):
            return sendtx.queue_transaction(json.dumps(tx), propagate=False)

    def assert_settled_and_gone(self, tx):
        self.assertFalse(self.in_mempool(tx))
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(tx)))
        self.assertEqual(self.status(tx)["status"], "confirmed")

    def test_a_settled_row_takes_no_place_after_a_second_failure(self):
        a0 = self.stale_row()
        answer = self.queue_at_cap(transfer(SK_BOB, CAROL, 1, 0))
        self.assertTrue(answer["ok"], answer)
        self.assertTrue(chain_state._sweep_owed)
        self.assert_settled_and_gone(a0)

    def test_a_settled_row_goes_before_an_older_pending_row(self):
        a0 = self.stale_row()
        p0 = transfer(SK_BOB, CAROL, 1, 0)
        self.assertTrue(self.queue_at_cap(p0, cap=10)["ok"])
        with db._db_lock:
            db._db_conn.execute("UPDATE mempool SET received_at = 0 WHERE tx_hash = ?",
                                (compute_tx_hash(p0),))
            db._db_conn.commit()
        answer = self.queue_at_cap(transfer(SK_BOB, CAROL, 2, 1), cap=2)
        self.assertTrue(answer["ok"], answer)
        self.assertTrue(self.in_mempool(p0))
        self.assertEqual(self.status(p0)["status"], "queued")
        self.assert_settled_and_gone(a0)

    def test_a_full_mempool_of_pending_rows_still_refuses(self):
        self.stale_row()
        self.assertTrue(self.queue_at_cap(transfer(SK_BOB, CAROL, 1, 0), cap=10)["ok"])
        answer = self.queue_at_cap(transfer(SK_BOB, CAROL, 2, 1))
        self.assertEqual(answer["code"], "MEMPOOL_FULL", answer)

    def test_a_settled_row_takes_no_place_during_a_rebuild(self):
        a0 = self.stale_row()
        b2 = self.block(2, self.prefix.block_hash, [a0], PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3])
        answers = []
        real = chain_state._rebuild_and_commit

        def at_save(*args):
            saved = real(*args)
            with patch.object(sendtx.config, "MAX_MEMPOOL_TXS", 1):
                answers.append(sendtx.queue_transaction(
                    json.dumps(transfer(SK_BOB, CAROL, 1, 0)), propagate=False))
            return saved

        with quiet(), patch.object(chain_state, "_rebuild_and_commit", side_effect=at_save):
            self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(self.head(), b3.block_hash)
        self.assertEqual(len(answers), 1)
        self.assertTrue(answers[0]["ok"], answers)
        self.assert_settled_and_gone(a0)

    def reorg_at_cap(self, winning_txs):
        """Bob's rows 0 and 1 fill the cap 2 when the failed reorg sweep readmits."""
        self.lost = transfer(SK_ALICE, CAROL, 5, 0)
        self.adopt_orphan_to_be([self.lost])
        self.b0, self.b1 = transfer(SK_BOB, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 1)
        self.queue(self.b0)
        self.queue(self.b1)
        b2 = self.block(2, self.prefix.block_hash, winning_txs, PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3])
        with quiet(), failed_sweeps(), patch.object(sendtx.config, "MAX_MEMPOOL_TXS", 2), \
                self.assertRaises(sqlite3.OperationalError):
            chain_state.maybe_update_canonical_head()
        self.assertEqual(self.head(), b3.block_hash)

    def test_a_readmit_gives_no_place_to_a_settled_row(self):
        self.reorg_at_cap([transfer(SK_BOB, CAROL, 1, 0)])
        self.assertTrue(self.in_mempool(self.lost))
        self.assertEqual(self.status(self.lost)["status"], "queued")
        self.assertTrue(self.in_mempool(self.b1))
        self.assert_settled_and_gone(self.b0)

    def test_a_readmit_into_a_mempool_of_pending_rows_finds_no_room(self):
        self.reorg_at_cap([])
        self.assertFalse(self.in_mempool(self.lost))
        self.assertEqual(self.status(self.lost)["status"], "evicted")
        self.assertTrue(self.in_mempool(self.b0))
        self.assertTrue(self.in_mempool(self.b1))

    def test_a_reorg_with_a_failed_sweep_readmits_the_orphaned_transaction(self):
        self.lose_orphan_with_a_failed_sweep()
        self.assertTrue(self.in_mempool(self.lost))
        self.assertEqual(self.status(self.lost)["status"], "queued")
        self.assertTrue(chain_state._sweep_owed)

    def test_a_second_failure_after_a_reorg_keeps_the_readmitted_row(self):
        self.lose_orphan_with_a_failed_sweep()
        with failed_sweeps():
            self.assertIn("sweep is still owed", self.mine()["error"])
        self.assertTrue(self.in_mempool(self.lost))
        self.assertTrue(chain_state._sweep_owed)
        mined = self.mine()
        self.assertEqual([compute_tx_hash(tx) for tx in mined["transactions"]],
                         [compute_tx_hash(self.lost)])
        self.assertFalse(chain_state._sweep_owed)

    def mine_with_failed_sweep(self, tx):
        self.queue(tx)
        with failed_sweeps():
            mined = self.mine()
        self.assertIn("block_hash", mined, mined)
        self.assertEqual(self.head(), mined["block_hash"])
        self.assertEqual(mined["transactions"], [tx])
        self.assertTrue(chain_state._sweep_owed)
        self.assertFalse(self.in_mempool(tx))
        return mined

    def test_an_own_block_with_a_failed_sweep_answers_its_hash(self):
        self.mine_with_failed_sweep(transfer(SK_ALICE, CAROL, 5, 0))

    def test_a_failed_disposition_of_an_own_block_answers_its_hash(self):
        a0 = transfer(SK_ALICE, CAROL, 5, 0)
        self.queue(a0)
        failure = sqlite3.OperationalError("database is locked")
        with patch.object(createblock.db, "remove_transactions", side_effect=failure):
            mined = self.mine()
        self.assertIn("block_hash", mined, mined)
        self.assertEqual(self.head(), mined["block_hash"])
        self.assertEqual(mined["transactions"], [a0])
        self.assertEqual(self.status(a0)["status"], "confirmed")

    def test_an_error_before_the_commit_still_answers_an_error(self):
        a0 = transfer(SK_ALICE, CAROL, 5, 0)
        self.queue(a0)
        head = self.head()
        failure = sqlite3.OperationalError("disk I/O error")
        with patch.object(chain_state, "process_new_block", side_effect=failure):
            mined = self.mine()
        self.assertEqual(mined["error"], "disk I/O error")
        self.assertEqual(self.head(), head)
        self.assertEqual(self.mine()["transactions"], [a0])

    def test_a_second_failed_sweep_of_an_own_block_answers_its_hash(self):
        a0 = transfer(SK_ALICE, CAROL, 5, 0)
        self.mine_with_failed_sweep(a0)
        self.mine_with_failed_sweep(transfer(SK_BOB, CAROL, 1, 0))
        self.assertEqual(self.status(a0)["status"], "confirmed")

    def test_the_miner_announces_an_own_block_with_a_failed_sweep(self):
        mined = self.mine_with_failed_sweep(transfer(SK_ALICE, CAROL, 5, 0))
        miner = SoleMiner(threshold=1)
        network = MagicMock()
        with patch.object(miner, "_should_mine", return_value=True), \
                patch.object(createblock, "create_block_from_mempool", return_value=mined), \
                patch("miner.service.network_bus.get", return_value=network):
            miner.try_mine()
        network.broadcast_block.assert_called_once_with(mined)

    def test_the_command_answers_and_announces_an_own_block_with_a_failed_sweep(self):
        mined = self.mine_with_failed_sweep(transfer(SK_ALICE, CAROL, 5, 0))
        network = MagicMock()
        with patch.object(createblock, "create_block_from_mempool", return_value=mined), \
                patch("network.bus.get", return_value=network):
            answer = json.loads(createblock.execute("createblock", self.container))
        self.assertEqual(answer["status"], "ok", answer)
        self.assertEqual(answer["data"]["block_hash"], mined["block_hash"])
        network.broadcast_block.assert_called_once_with(mined)
