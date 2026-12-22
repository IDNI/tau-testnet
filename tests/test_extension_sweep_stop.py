"""A failed mempool sweep inside an extension of the chain does not stop the
commit of the later blocks of that extension.

The node is at block 1. Blocks 2 to 5 (N = 4) extend it. The sweep of
extension block k fails.
"""
import contextlib
import logging
import os
import sqlite3
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import chain_state
import db
import tau_authority
from bls_keys import signed_block
from consensus.state import compute_consensus_state_hash
import errors
from errors import BlockchainBug
from network.service import NetworkService

from test_mempool_sealed_eviction import SealedEvictionTestCase, _tau_ready
from test_reorg_mempool_restore import (
    BASE_TS, CAROL, PROPOSER_B, SK_BOB, _echo_multi, quiet, transfer,
)

N = 4


class FailSweepAt:
    """Fail the sweeps whose 1-based numbers are in `fail_at`."""

    def __init__(self, *fail_at):
        self.fail_at = set(fail_at)
        self.calls = 0
        self.real = db.remove_mempool_by_hashes

    def __call__(self, hashes):
        self.calls += 1
        if self.calls in self.fail_at:
            raise sqlite3.OperationalError("database is locked")
        return self.real(hashes)


class _Owner:
    enabled = True


class TestExtensionSweepStop(SealedEvictionTestCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(chain_state, "_sweep_owed", False, create=True))
        self.enterContext(patch.object(chain_state, "_refused_blocks", {}))
        # reorg_to takes the extension only with an enabled authority. The
        # blocks themselves commit on the in-process path of the mock mode.
        self.owner = _Owner()
        self.enterContext(patch.object(tau_authority, "owner", return_value=self.owner))
        real_extend = chain_state._extend_through_commit_protocol
        self.extensions = []

        def extend(suffix, head):
            self.extensions.append(len(suffix))
            self.owner.enabled = False
            try:
                return real_extend(suffix, head)
            finally:
                self.owner.enabled = True

        self.enterContext(patch.object(chain_state, "_extend_through_commit_protocol", extend))
        self.chain = self.extend_chain(self.prefix.block_hash, 2, N)
        self.ingest(self.chain)

    def state_hash(self):
        """An empty block keeps the state, so it claims the state hash of now."""
        cs = chain_state
        return compute_consensus_state_hash(
            (cs._consensus_rules_state or "").encode("utf-8"),
            (cs._application_rules_state or "").encode("utf-8"),
            cs.compute_accounts_hash(cs._balances, cs._sequence_numbers),
            cs._lifecycle_manager.consensus_meta_hash(),
        )

    def extend_chain(self, prev, first, count, bad_at=None):
        blocks = []
        for number in range(first, first + count):
            state_hash = "00" * 32 if number == bad_at else self.state_hash()
            blk = signed_block(PROPOSER_B, block_number=number, previous_hash=prev,
                               transactions=[], timestamp=BASE_TS + number,
                               state_hash=state_hash)
            blocks.append(blk)
            prev = blk.block_hash
        return blocks

    def number(self, block_hash=None):
        block_hash = block_hash or self.head()
        return db.get_block_by_hash(block_hash)["header"]["block_number"]

    def head_check(self, *fail_at):
        with _tau_ready(), quiet(), \
                patch.object(db, "remove_mempool_by_hashes", FailSweepAt(*fail_at)):
            return chain_state.maybe_update_canonical_head()

    def failed_head_check(self, *fail_at):
        with self.assertRaises(Exception) as raised:
            self.head_check(*fail_at)
        return raised.exception

    def assert_whole_extension(self):
        self.assertEqual(self.head(), self.chain[-1].block_hash)
        self.assertEqual(self.extensions, [N])

    def test_failure_at_first_block(self):
        error = self.failed_head_check(1)
        self.assert_whole_extension()
        self.assertIn("block #2", str(error))
        self.assertFalse(chain_state._sweep_owed)

    def test_a_sweep_failure_records_no_block(self):
        self.failed_head_check(1)
        self.assert_whole_extension()
        for blk in self.chain:
            self.assertNotIn(blk.block_hash, chain_state._refused_blocks)

    def test_failure_at_middle_block(self):
        error = self.failed_head_check(2)
        self.assert_whole_extension()
        self.assertIn("block #3", str(error))
        self.assertFalse(chain_state._sweep_owed)

    def test_failure_at_last_block_keeps_the_sweep_owed(self):
        error = self.failed_head_check(N)
        self.assertNotIsInstance(error, BlockchainBug)
        self.assertIn(f"block #{1 + N}", str(error))
        self.assert_whole_extension()
        self.assertTrue(chain_state._sweep_owed)
        with chain_state.admission_window():
            self.assertTrue(chain_state.settle_owed_sweep())
        self.assertFalse(chain_state._sweep_owed)

    def test_no_failure(self):
        self.assertTrue(self.head_check())
        self.assert_whole_extension()
        self.assertFalse(chain_state._sweep_owed)

    def test_second_failure_raises_the_first(self):
        error = self.failed_head_check(1, N)
        self.assert_whole_extension()
        self.assertIn("block #2", str(error))
        self.assertTrue(chain_state._sweep_owed)

    def test_the_caller_gets_the_typed_error_with_its_cause(self):
        error = self.failed_head_check(1)
        self.assertNotIsInstance(error, BlockchainBug)
        self.assertIsInstance(error, errors.MempoolSweepFailed)
        self.assertIsInstance(error.__cause__, sqlite3.OperationalError)

    def test_a_block_that_does_not_commit_still_stops_the_extension(self):
        branch = self.extend_chain(self.chain[0].block_hash, 3, N, bad_at=3)
        self.ingest(branch)
        # The extension stops at block 3. The second scan takes the honest tip.
        self.assertTrue(self.head_check())
        self.assertEqual(self.head(), self.chain[-1].block_hash)
        self.assertIn(branch[0].block_hash, chain_state._refused_blocks)
        self.assertFalse(chain_state._sweep_owed)

    def test_an_error_that_is_no_sweep_failure_still_stops_the_extension(self):
        def fail(block, snapshot):
            if block.header.block_number == 3:
                raise RuntimeError("retractable book is broken")

        with patch.object(chain_state, "_record_retractable_events", side_effect=fail), \
                self.assertRaises(BlockchainBug):
            self.head_check()
        self.assertEqual(self.number(), 3)
        self.assertFalse(chain_state._sweep_owed)

    def test_a_stop_after_a_sweep_failure_raises_the_sweep_failure(self):
        branch = self.extend_chain(self.chain[1].block_hash, 4, 3, bad_at=4)
        self.ingest(branch)
        error = self.failed_head_check(1)
        self.assertEqual(self.number(), 3)
        self.assertIn("block #2", str(error))
        self.assertFalse(chain_state._sweep_owed)

    def test_sync_batch_reaches_the_tip(self):
        with _tau_ready(), quiet(), \
                patch.object(db, "remove_mempool_by_hashes", FailSweepAt(1)):
            ingested = NetworkService._ingest_blocks([b.to_dict() for b in self.chain], "peer")
        self.assertEqual(ingested, N)
        self.assert_whole_extension()

    def sync_errors(self, *fail_at, **patches):
        """Sync the chain and return the error lines of the sync."""
        with contextlib.ExitStack() as stack:
            stack.enter_context(_tau_ready())
            stack.enter_context(quiet())
            stack.enter_context(
                patch.object(db, "remove_mempool_by_hashes", FailSweepAt(*fail_at)))
            for name, side_effect in patches.items():
                stack.enter_context(patch.object(chain_state, name, side_effect=side_effect))
            logs = stack.enter_context(self.assertLogs("network.service", "ERROR"))
            NetworkService._ingest_blocks([b.to_dict() for b in self.chain], "peer")
            # assertLogs fails on no line, so a clean sync needs this line.
            logging.getLogger("network.service").error("end of sync")
        return logs.output[:-1]

    def test_sync_logs_a_failed_sweep_on_its_own_line(self):
        lines = self.sync_errors(1)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("Canonical head moved after sync from peer", lines[0])
        self.assertIn("mempool sweep failed", lines[0])
        self.assertIn("block #2", lines[0])
        self.assertNotIn("Failed to update canonical head", lines[0])
        self.assert_whole_extension()

    def test_sync_logs_two_failed_sweeps_on_one_line(self):
        lines = self.sync_errors(1, N)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("Canonical head moved after sync", lines[0])
        self.assertIn("block #2", lines[0])
        self.assert_whole_extension()

    def test_sync_logs_another_error_on_the_generic_line(self):
        def fail(block, snapshot):
            if block.header.block_number == 3:
                raise RuntimeError("retractable book is broken")

        lines = self.sync_errors(_record_retractable_events=fail)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("Failed to update canonical head after sync", lines[0])
        self.assertNotIn("Canonical head moved", lines[0])

    def test_clean_sync_logs_no_error(self):
        self.assertEqual(self.sync_errors(), [])
        self.assert_whole_extension()

    def test_createblock_builds_on_the_extension_tip(self):
        self.failed_head_check(1)
        self.owner.enabled = False
        try:
            with patch("tau_manager.communicate_with_tau_multi", side_effect=_echo_multi):
                self.queue(transfer(SK_BOB, CAROL, 1, 0))
            mined = self.mine()
        finally:
            self.owner.enabled = True
        self.assertIn("block_hash", mined, mined)
        self.assertEqual(self.number(mined["block_hash"]), 2 + N)
        self.assertEqual(db.get_block_by_hash(mined["block_hash"])["header"]["previous_hash"],
                         self.chain[-1].block_hash)

    def test_rpc_head_after_the_call(self):
        self.failed_head_check(1)
        self.assertEqual(chain_state.get_committed_head_hash(), self.chain[-1].block_hash)
        self.assertEqual(db.get_canonical_head()["block_hash"], self.chain[-1].block_hash)
