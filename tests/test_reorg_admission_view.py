"""Admission during a reorg gives the verdict of the committed head. The admission
lock holds the capacity check, the mempool insert and the sequence check.
"""
import json
import threading
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import trio

import chain_state
import db
from block import compute_tx_hash
from commands import sendtx
from consensus.engine import TauConsensusEngine
from network.gossip import GossipManager
from network.service import NetworkService
from test_reorg_mempool_restore import (
    ALICE, CAROL, FUNDING, PROPOSER_A, SK_ALICE, SK_BOB, ReorgRestoreTestCase, quiet,
    transfer,
)


def run_at_replay_height(height, probe, results):
    """Run `probe` when the replay published the state of block `height`."""
    real = chain_state._record_retractable_events

    def hook(block, next_snapshot):
        if block.header.block_number == height + 1 and not results:
            results.append(probe())
        return real(block, next_snapshot)

    return patch.object(chain_state, "_record_retractable_events", hook)


def admission_lock_is_free():
    """True when another thread can take the admission lock now."""
    lock = getattr(chain_state, "_admission_lock", None)
    if lock is None:
        return True
    taken = []

    def probe():
        acquired = lock.acquire(blocking=False)
        taken.append(acquired)
        if acquired:
            lock.release()

    worker = threading.Thread(target=probe)
    worker.start()
    worker.join()
    return taken[0]


class TestAdmissionDuringReplay(ReorgRestoreTestCase):
    def setUp(self):
        super().setUp()
        # ALICE's next sequence is 1 at the old tip and at the new tip,
        # and 0 at height 1.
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


class TestAdmissionWindow(ReorgRestoreTestCase):
    """The admission lock protects the insert and the sequence check."""

    def setUp(self):
        super().setUp()
        self.assertTrue(chain_state.maybe_update_canonical_head())
        # The winning branch spends ALICE's sequence 0, which `self.tx`
        # also uses.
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
                steps.append((step, admission_lock_is_free()))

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
        self.assertTrue(admission_lock_is_free())

    def test_reorg_after_the_admission_evicts_the_spent_sequence(self):
        result, _ = self.admit_and_record_the_lock()
        self.assertTrue(result["ok"], result)
        self.win_with([self.spent])

        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)
        self.assertFalse(self.in_mempool(self.tx))

    def admit_during_chain_work(self, chain_work, submit):
        """(chain work result, admission result). The apply step holds `chain_work`
        inside its chain lock until the admission ends or 2 seconds pass."""
        held, release, finished = threading.Event(), threading.Event(), threading.Event()
        work_results, results, errors = [], [], []
        real_apply = TauConsensusEngine.apply_block

        def held_apply(engine, *args, **kwargs):
            if threading.current_thread() is holder and not held.is_set():
                held.set()
                release.wait(10)
            return real_apply(engine, *args, **kwargs)

        def work():
            try:
                work_results.append(chain_work())
            except BaseException as exc:
                errors.append(exc)

        def admit():
            try:
                results.append(submit())
            except BaseException as exc:
                errors.append(exc)
            finally:
                finished.set()

        holder = threading.Thread(target=work)
        worker = threading.Thread(target=admit)
        with patch.object(TauConsensusEngine, "apply_block", held_apply):
            holder.start()
            try:
                self.assertTrue(held.wait(10), (work_results, errors))
                with chain_state.chain_write_lock(timeout=0) as acquired:
                    self.assertFalse(acquired, "the chain work holds no chain lock")
                worker.start()
                completed = finished.wait(2)
            finally:
                release.set()
                holder.join(20)
                if worker.ident is not None:
                    worker.join(20)

        self.assertFalse(holder.is_alive())
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(completed, "admission waited for the chain work")
        return work_results[0], results[0]

    def queue_tx(self):
        return sendtx.queue_transaction(json.dumps(self.tx), propagate=False)

    def block_round(self):
        mined = self.mine()
        self.assertIn("block_hash", mined, mined)
        return mined

    def queue_block_content(self):
        tx = transfer(SK_BOB, CAROL, 1, 0)
        queued = sendtx.queue_transaction(json.dumps(tx), propagate=False)
        self.assertTrue(queued["ok"], queued)

    def test_admission_does_not_wait_for_a_block_round(self):
        self.queue_block_content()
        mined, result = self.admit_during_chain_work(self.block_round, self.queue_tx)
        self.assertEqual(self.head(), mined["block_hash"])
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.in_mempool(self.tx))

    def test_admission_does_not_wait_for_a_sync_batch(self):
        blk = self.block(2, self.head(), [], PROPOSER_A)
        ingested, result = self.admit_during_chain_work(
            lambda: NetworkService._ingest_blocks([blk.to_dict()], "peer"), self.queue_tx)
        self.assertEqual(ingested, 1)
        self.assertEqual(self.head(), blk.block_hash)
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.in_mempool(self.tx))

    def test_gossip_during_a_block_round_is_admitted(self):
        service = object.__new__(NetworkService)
        service._submit_tx = None
        service._tx_submitter = None
        self.queue_block_content()
        self.admit_during_chain_work(
            self.block_round,
            lambda: trio.run(service._on_transaction_gossip, {"payload": self.tx}))
        self.assertTrue(self.in_mempool(self.tx))

    def test_restore_and_same_sender_admission_do_not_interleave(self):
        orphan = transfer(SK_ALICE, CAROL, 2, 0)
        admitted = transfer(SK_ALICE, CAROL, 3, 0)
        self.adopt_orphan_to_be([orphan])
        reached, release, admission_started = (threading.Event() for _ in range(3))
        admitted_done = threading.Event()
        results, errors, observations = [], [], []
        restore_thread = None
        real_pending = db.get_pending_sequences
        real_count = db.count_mempool_txs

        def pending(sender):
            value = real_pending(sender)
            if threading.current_thread() is restore_thread and sender == ALICE:
                observations.append(("restore", admission_lock_is_free()))
                reached.set()
                release.wait(10)
            return value

        def count():
            if threading.current_thread() is admission_thread:
                observations.append(("admission", reached.is_set() and not release.is_set()))
            return real_count()

        def restore():
            try:
                self.win_with()
            except BaseException as exc:
                errors.append(exc)

        def admit():
            admission_started.set()
            try:
                results.append(sendtx.queue_transaction(json.dumps(admitted), propagate=False))
            finally:
                admitted_done.set()

        restore_thread = threading.Thread(target=restore)
        admission_thread = threading.Thread(target=admit)
        with patch.object(db, "get_pending_sequences", pending), \
                patch.object(db, "count_mempool_txs", count):
            restore_thread.start()
            try:
                self.assertTrue(reached.wait(10), errors)
                admission_thread.start()
                self.assertTrue(admission_started.wait(2))
                interleaved = admitted_done.wait(1)
            finally:
                release.set()
                restore_thread.join(10)
                if admission_thread.ident is not None:
                    admission_thread.join(10)

        self.assertFalse(restore_thread.is_alive())
        self.assertFalse(admission_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertFalse(interleaved)
        self.assertIn(("restore", False), observations)
        self.assertNotIn(("admission", True), observations)
        self.assertTrue(results[0]["ok"], results)
        self.assertTrue(self.in_mempool(orphan))
        self.assertTrue(self.in_mempool(admitted))

    def test_reorg_publication_and_eviction_share_the_window(self):
        observations = []
        self.adopt_orphan_to_be([])
        real = chain_state._evict_settled_from_mempool

        def evict(hashes):
            observations.append((admission_lock_is_free(),
                                 chain_state.get_committed_sequence_number(ALICE)))
            return real(hashes)

        with patch.object(chain_state, "_evict_settled_from_mempool", evict):
            self.win_with([self.spent])

        self.assertEqual(observations, [(False, 1)])
        self.assertTrue(admission_lock_is_free())

    def test_restore_evaluates_outside_the_window(self):
        from consensus import admission

        tx = transfer(SK_ALICE, CAROL, 2, 0)
        observations = []
        real_validate = admission.validate_mempool_admission
        real_add = db.add_mempool_tx

        def validate(*args, **kwargs):
            observations.append(("evaluate", admission_lock_is_free()))
            return real_validate(*args, **kwargs)

        def add(*args, **kwargs):
            observations.append(("insert", admission_lock_is_free()))
            return real_add(*args, **kwargs)

        with patch.object(admission, "validate_mempool_admission", validate), \
                patch.object(db, "add_mempool_tx", add):
            result = sendtx.readmit_orphaned_transactions([tx])

        self.assertEqual(result["dropped"], {})
        self.assertEqual(observations, [("evaluate", True), ("insert", False)])

    def test_block_publication_and_eviction_exclude_callbacks(self):
        result = sendtx.queue_transaction(json.dumps(self.tx), propagate=False)
        self.assertTrue(result["ok"], result)
        observations = []
        real_swap = chain_state._swap_in_memory_state
        real_evict = chain_state._evict_settled_from_mempool
        real_record = chain_state._record_retractable_events

        def swap(*args):
            observations.append(("publish", admission_lock_is_free()))
            return real_swap(*args)

        def evict(hashes):
            observations.append(("evict", admission_lock_is_free()))
            return real_evict(hashes)

        def record(*args):
            observations.append(("history", admission_lock_is_free()))
            return real_record(*args)

        with patch.object(chain_state, "_swap_in_memory_state", swap), \
                patch.object(chain_state, "_evict_settled_from_mempool", evict), \
                patch.object(chain_state, "_record_retractable_events", record):
            mined = self.mine()

        self.assertIn("block_hash", mined, mined)
        self.assertEqual(observations, [("publish", False), ("evict", False), ("history", True)])
        self.assertFalse(self.in_mempool(self.tx))

    def test_a_rival_row_of_the_same_sequence_does_not_refuse_a_head_change(self):
        rival = transfer(SK_ALICE, CAROL, 2, 0)

        def change():
            queued = sendtx.queue_transaction(json.dumps(rival), propagate=False)
            self.assertTrue(queued["ok"], queued)
            return self.extend([])

        result = self.admit_across(self.tx, change)
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.in_mempool(rival))
        self.assertTrue(self.in_mempool(self.tx))

    def queue_with_a_gap_at_zero(self):
        """ALICE's rows 1 and 2, with no row 0."""
        rows = [transfer(SK_ALICE, CAROL, 2, seq) for seq in range(3)]
        for row in rows:
            queued = sendtx.queue_transaction(json.dumps(row), propagate=False)
            self.assertTrue(queued["ok"], queued)
        db.remove_mempool_by_hashes([compute_tx_hash(rows[0])])
        return rows[1:]

    def test_a_row_that_fills_a_gap_across_a_block_of_another_sender_is_admitted(self):
        above = self.queue_with_a_gap_at_zero()
        other = transfer(SK_BOB, CAROL, 1, 0)

        result = self.admit_across(self.tx, lambda: self.extend([other]))

        self.assertEqual(chain_state.get_sequence_number(ALICE), 0)
        self.assertTrue(result["ok"], result)
        self.assertTrue(all(self.in_mempool(tx) for tx in [self.tx, *above]))

    def test_a_row_that_fills_a_gap_across_a_block_that_used_its_number_is_refused(self):
        above = self.queue_with_a_gap_at_zero()

        result = self.admit_across(self.tx, lambda: self.extend([self.spent]))

        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)
        self.assertEqual(result["code"], "INVALID_SEQUENCE", result)
        self.assertEqual(result["details"]["expected"], 1)
        self.assertFalse(self.in_mempool(self.tx))
        self.assertTrue(all(self.in_mempool(tx) for tx in above))

    def admit_across(self, tx, change, submit=None):
        """Admit `tx`. `change` runs when its evaluation ends and before its admission window."""
        real_id = sendtx._compute_transaction_message_id
        expected = compute_tx_hash(tx)
        pending = [change]

        def message_id(payload):
            result = real_id(payload)
            if pending and result[0] == expected:
                pending.pop()()
            return result

        with patch.object(sendtx, "_compute_transaction_message_id", message_id):
            result = (submit or (lambda: sendtx.queue_transaction(
                json.dumps(tx), propagate=False)))()
        self.assertEqual(pending, [], "the head change did not run")
        return result

    def extend(self, txs):
        """One block on the current head."""
        number = db.get_canonical_head()["header"]["block_number"] + 1
        blk = self.block(number, self.head(), txs, PROPOSER_A)
        self.ingest([blk])
        with quiet():
            self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(self.head(), blk.block_hash)

    def assert_head_change_refusal(self, result, tx):
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["code"], "ADMISSION_UNAVAILABLE")
        self.assertEqual(result["message"],
                         "The chain head changed during admission; please resubmit.")
        self.assertFalse(self.in_mempool(tx))

    def test_reorg_to_a_lower_sequence_refuses_the_row(self):
        self.adopt_orphan_to_be([self.spent])
        tx = transfer(SK_ALICE, CAROL, 1, 1)

        def reorg_without_restore():
            with patch.object(sendtx, "readmit_orphaned_transactions"):
                self.win_with()
            self.assertEqual(chain_state.get_sequence_number(ALICE), 0)

        self.assert_head_change_refusal(self.admit_across(tx, reorg_without_restore), tx)

    def test_reorg_that_restores_the_earlier_row_keeps_the_row(self):
        self.adopt_orphan_to_be([self.spent])
        tx = transfer(SK_ALICE, CAROL, 1, 1)

        result = self.admit_across(tx, self.win_with)
        self.assertEqual(chain_state.get_sequence_number(ALICE), 0)
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.in_mempool(self.spent))
        self.assertTrue(self.in_mempool(tx))

    def test_block_that_spends_the_balance_refuses_the_row(self):
        queued = sendtx.queue_transaction(
            json.dumps(transfer(SK_ALICE, CAROL, FUNDING, 0)), propagate=False)
        self.assertTrue(queued["ok"], queued)
        spend = transfer(SK_ALICE, CAROL, FUNDING, 0)
        tx = transfer(SK_ALICE, CAROL, 1, 1)

        result = self.admit_across(tx, lambda: self.extend([spend]))
        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)
        self.assert_head_change_refusal(result, tx)

    def test_rival_row_does_not_hide_a_spent_balance(self):
        spend = transfer(SK_ALICE, CAROL, FUNDING, 0)
        queued = sendtx.queue_transaction(json.dumps(spend), propagate=False)
        self.assertTrue(queued["ok"], queued)
        rival = transfer(SK_ALICE, CAROL, 2, 1)
        tx = transfer(SK_ALICE, CAROL, 1, 1)

        def change():
            result = sendtx.queue_transaction(json.dumps(rival), propagate=False)
            self.assertTrue(result["ok"], result)
            self.extend([spend])

        result = self.admit_across(tx, change)
        self.assertTrue(self.in_mempool(rival))
        self.assert_head_change_refusal(result, tx)

    def test_gossip_across_a_block_is_admitted(self):
        service = object.__new__(NetworkService)
        service._submit_tx = None
        service._tx_submitter = None
        host_manager = MagicMock()
        host_manager.host.get_connected_peers.return_value = ["peer"]
        manager = GossipManager(host_manager, MagicMock())
        manager._send_gossip = AsyncMock()
        manager.subscribe("tau/test", service._on_transaction_gossip)

        async def deliver():
            async with trio.open_nursery() as nursery:
                manager.set_nursery(nursery)
                await manager.receive(
                    {"message_id": "m", "topic": "tau/test", "payload": json.dumps(self.tx)})

        def block():
            self.queue_block_content()
            self.block_round()

        before = self.head()
        self.admit_across(self.tx, block, submit=lambda: trio.run(deliver))
        self.assertNotEqual(self.head(), before)
        self.assertTrue(self.in_mempool(self.tx))
        manager._send_gossip.assert_awaited_once()

    def test_row_across_a_block_is_relayed(self):
        service = Mock()
        with patch("commands.sendtx.network_bus.get", return_value=service):
            result = self.admit_across(
                self.tx, lambda: self.extend([transfer(SK_BOB, CAROL, 1, 0)]),
                submit=lambda: sendtx.queue_transaction(json.dumps(self.tx)))
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.in_mempool(self.tx))
        service.broadcast_transaction.assert_called_once()

    def test_block_that_takes_pending_rows_keeps_the_row(self):
        for taken in (1, 2):
            with self.subTest(taken=taken):
                base = chain_state.get_sequence_number(ALICE)
                rows = [transfer(SK_ALICE, CAROL, 1, base + i) for i in range(3)]
                for row in rows[:2]:
                    queued = sendtx.queue_transaction(json.dumps(row), propagate=False)
                    self.assertTrue(queued["ok"], queued)
                result = self.admit_across(rows[2], lambda: self.extend(rows[:taken]))
                self.assertEqual(chain_state.get_sequence_number(ALICE), base + taken)
                self.assertTrue(result["ok"], result)
                self.assertTrue(self.in_mempool(rows[2]))
                self.extend(rows[taken:])

    def test_block_that_used_the_sequence_keeps_the_answer(self):
        result = self.admit_across(self.tx, lambda: self.extend([self.spent]))
        self.assertEqual(result["code"], "INVALID_SEQUENCE", result)
        self.assertFalse(self.in_mempool(self.tx))

    def test_block_that_holds_the_row_confirms_it(self):
        result = self.admit_across(self.tx, lambda: self.extend([self.tx]))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["status"], "confirmed")
        self.assertFalse(self.in_mempool(self.tx))

    def test_block_that_holds_the_row_and_spends_the_balance_confirms_it(self):
        tx = transfer(SK_ALICE, CAROL, FUNDING, 0)
        result = self.admit_across(tx, lambda: self.extend([tx]))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["status"], "confirmed")

    def test_fee_exempt_row_needs_no_balance_after_a_head_change(self):
        with patch.object(sendtx, "FEE_BEARING_TX_TYPES", frozenset()):
            queued = transfer(SK_ALICE, CAROL, FUNDING, 0)
            tx = transfer(SK_ALICE, CAROL, 1, 1)
            self.assertTrue(sendtx.queue_transaction(json.dumps(queued), propagate=False)["ok"])
            result = self.admit_across(tx, lambda: self.extend([queued]))
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.in_mempool(tx))

    def reads_of_one_admission(self, change):
        """(balance reads, pending sequence reads) after the evaluation."""
        reads = []
        real_balance = chain_state.get_committed_spendable_balance
        real_pending = db.get_pending_sequences

        def counted(name, real):
            def read(*args, **kwargs):
                reads.append(name)
                return real(*args, **kwargs)
            return read

        def start_count():
            change()
            reads.clear()

        with patch.object(chain_state, "get_committed_spendable_balance",
                          counted("balance", real_balance)), \
                patch.object(db, "get_pending_sequences", counted("pending", real_pending)):
            result = self.admit_across(self.tx, start_count)
        self.assertTrue(result["ok"], result)
        return reads

    def test_no_head_change_reads_nothing_again(self):
        self.assertEqual(self.reads_of_one_admission(lambda: None), [])

    def test_a_head_change_reads_the_sequence_and_the_balance_again(self):
        self.assertEqual(self.reads_of_one_admission(lambda: self.extend([])),
                         ["pending", "balance"])

    def test_committed_head_is_the_old_head_during_a_replay(self):
        self.adopt_orphan_to_be([])
        old, results = self.head(), []
        with run_at_replay_height(1, chain_state.get_committed_head_hash, results):
            self.win_with()
        self.assertEqual(results, [old])
        self.assertEqual(chain_state.get_committed_head_hash(), self.head())

    def test_dry_run_takes_no_admission_lock(self):
        with patch.object(chain_state, "admission_window",
                          side_effect=AssertionError("dry run took the lock")):
            result = sendtx.queue_transaction(json.dumps(self.tx), propagate=False, dry_run=True)

        self.assertTrue(result["ok"], result)
