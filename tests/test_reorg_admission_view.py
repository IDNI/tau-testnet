"""Admission during a reorg: `reorg_to` replays from genesis, so the state that
admission reads passes through every lower height until the replay ends.
"""
import json
import threading
import unittest
from unittest.mock import patch

import chain_state
import config
import db
from commands import sendtx
from tau_testnet_cli import tx as tx_mod
from test_reorg_mempool_restore import (
    ALICE, CAROL, SK_ALICE, ReorgRestoreTestCase, transfer,
)


def run_at_replay_height(height, probe, results):
    """Run `probe` when the replay published the state of block `height`."""
    real = chain_state._record_retractable_events

    def hook(block, next_snapshot):
        if block.header.block_number == height + 1 and not results:
            results.append(probe())
        return real(block, next_snapshot)

    return patch.object(chain_state, "_record_retractable_events", hook)


def chain_lock_is_free():
    """True when another thread can take the chain lock now."""
    taken = []

    def probe():
        with chain_state.chain_write_lock(timeout=0) as acquired:
            taken.append(acquired)

    worker = threading.Thread(target=probe)
    worker.start()
    worker.join()
    return taken[0]


class TestAdmissionDuringReplay(ReorgRestoreTestCase):
    def setUp(self):
        super().setUp()
        # ALICE's next sequence is 1 at the old tip and at the new tip, and 0 at height 1.
        self.spent = transfer(SK_ALICE, CAROL, 5, 0)
        self.adopt_orphan_to_be([self.spent])
        self.next_tx = transfer(SK_ALICE, CAROL, 1, 1)

    def test_replay_gives_the_verdict_of_the_committed_head(self):
        results = []
        probe = lambda: sendtx.queue_transaction(json.dumps(self.next_tx), propagate=False)
        with run_at_replay_height(1, probe, results):
            self.win_with([self.spent])

        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0]["ok"], results[0])
        self.assertTrue(self.in_mempool(self.next_tx))

    def test_admission_works_after_the_reorg(self):
        self.win_with([self.spent])
        result = sendtx.queue_transaction(json.dumps(self.next_tx), propagate=False)
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.in_mempool(self.next_tx))


class TestAdmissionChainLock(ReorgRestoreTestCase):
    """The capacity check, the insert and the sequence check run under the chain lock."""

    def setUp(self):
        super().setUp()
        self.adopt_orphan_to_be([])
        # The winning branch spends ALICE's sequence 0, which `self.tx` also uses.
        self.spent = transfer(SK_ALICE, CAROL, 5, 0)
        self.tx = transfer(SK_ALICE, CAROL, 1, 0)

    def admit_and_record_the_lock(self):
        """(verdict, [(step, lock free for another thread)]) of one admission."""
        real_count = db.count_mempool_txs
        real_add = db.add_mempool_tx
        real_sequence = chain_state.get_committed_sequence_number
        admitting = threading.get_ident()
        steps = []

        def record(step):
            if threading.get_ident() == admitting:
                steps.append((step, chain_lock_is_free()))

        def count():
            record("capacity check")
            return real_count()

        def add(*args, **kwargs):
            record("insert")
            return real_add(*args, **kwargs)

        def sequence(address):
            if any(step == "insert" for step, _ in steps):
                record("sequence check")
            return real_sequence(address)

        with patch.object(db, "count_mempool_txs", count), \
                patch.object(db, "add_mempool_tx", add), \
                patch.object(chain_state, "get_committed_sequence_number", sequence):
            verdict = sendtx.queue_transaction(json.dumps(self.tx), propagate=False)
        return verdict, steps

    def test_capacity_check_insert_and_sequence_check_hold_the_lock(self):
        result, steps = self.admit_and_record_the_lock()

        self.assertTrue(result["ok"], result)
        self.assertEqual(steps, [
            ("capacity check", False), ("insert", False), ("sequence check", False),
        ])
        self.assertTrue(chain_lock_is_free())

    def test_reorg_after_the_admission_evicts_the_spent_sequence(self):
        result, _ = self.admit_and_record_the_lock()
        self.assertTrue(result["ok"], result)
        self.win_with([self.spent])

        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)
        self.assertFalse(self.in_mempool(self.tx))

    def test_busy_chain_lock_gives_the_refusal(self):
        held, done = threading.Event(), threading.Event()

        def hold():
            with chain_state.chain_write_lock():
                held.set()
                done.wait()

        holder = threading.Thread(target=hold)
        holder.start()
        held.wait()
        try:
            with patch.object(config, "ADMISSION_CHAIN_LOCK_TIMEOUT", 0):
                result = sendtx.queue_transaction(json.dumps(self.tx), propagate=False)
        finally:
            done.set()
            holder.join()

        self.assertEqual(result.get("code"), "REORG_IN_PROGRESS", result)
        self.assertFalse(self.in_mempool(self.tx))

    def test_dry_run_takes_no_chain_lock(self):
        with patch.object(chain_state, "chain_write_lock",
                          side_effect=AssertionError("dry run took the lock")):
            result = sendtx.queue_transaction(json.dumps(self.tx), propagate=False, dry_run=True)

        self.assertTrue(result["ok"], result)


class TestCliRetriesDuringAReorg(unittest.TestCase):
    REFUSED = json.dumps({"status": "error", "error": {"code": "REORG_IN_PROGRESS", "message": "wait"}})
    QUEUED = json.dumps({"status": "ok", "data": {"tx_hash": "ab"}})
    REJECTED = json.dumps({"status": "error", "error": {"code": "INVALID_SEQUENCE", "message": "no"}})

    def submit(self, answers):
        with patch.object(tx_mod.rpc_mod, "send_command", side_effect=answers) as send, \
                patch.object(tx_mod.time, "sleep") as sleep:
            response = tx_mod.submit_tx({"a": 1}, host="h", port=1)
        return response, send, sleep

    def test_refusal_is_sent_again_with_the_same_payload(self):
        response, send, sleep = self.submit([self.REFUSED, self.QUEUED])
        self.assertEqual(response, self.QUEUED)
        self.assertEqual(send.call_args_list[0], send.call_args_list[1])
        self.assertEqual(sleep.call_count, 1)

    def test_other_error_is_not_sent_again(self):
        response, send, sleep = self.submit([self.REJECTED])
        self.assertEqual(response, self.REJECTED)
        self.assertEqual(send.call_count, 1)
        sleep.assert_not_called()

    def test_plain_text_answer_is_not_sent_again(self):
        response, send, _sleep = self.submit(["ERROR: no"])
        self.assertEqual(response, "ERROR: no")
        self.assertEqual(send.call_count, 1)

    def test_retries_stop_and_give_the_last_refusal(self):
        attempts = len(tx_mod.REORG_RETRY_DELAYS) + 1
        response, send, sleep = self.submit([self.REFUSED] * attempts)
        self.assertEqual(response, self.REFUSED)
        self.assertEqual(send.call_count, attempts)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], list(tx_mod.REORG_RETRY_DELAYS))
