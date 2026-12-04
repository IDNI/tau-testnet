"""Admission and wallet reads that run while a rebuild replays the chain.

The replay starts the balances and the sequences again at genesis. Each read
here must give the state of the last committed head, not the partial replay.
"""
import json
import os
import sys
import threading
from unittest.mock import patch

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import chain_state
import db
from commands import (
    checktx, getaccountstate, getapprovalpreview, getbalance, getsequence, sendtx,
)

from test_reorg_mempool_restore import (
    ALICE, CAROL, FUNDING, MALLORY, PROPOSER_A, PROPOSER_B, SK_ALICE,
    ReorgRestoreTestCase, quiet, transfer,
)


class RebuildReadsTestCase(ReorgRestoreTestCase):
    GRANT = 0

    def setUp(self):
        super().setUp()
        if self.GRANT:
            # The replay takes the grant from the genesis value.
            self.patch(chain_state, "_genesis_faucet_amount", self.GRANT)
            self.patch(chain_state._lifecycle_manager, "faucet_amount", self.GRANT)
        self.before_first_apply()
        with quiet():
            self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(self.head(), self.prefix.block_hash)
        self.container.chain_state = chain_state

    def patch(self, target, name, value):
        p = patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)

    def before_first_apply(self):
        pass

    def commit(self, txs):
        blk = self.block(2, self.head(), txs, PROPOSER_A)
        self.ingest([blk])
        with quiet():
            self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(self.head(), blk.block_hash)

    def reorg_with_probe(self, probe, *, fail_first_replay=False):
        """(reorg result, new tip, probe result). `probe` runs once in a replay, before
        the replay records ALICE. With `fail_first_replay`, the new branch fails at its
        first block, so the probe runs while `reorg_to` restores the prior head."""
        results, errors, calls = [], [], []
        real_engine = chain_state.TauConsensusEngine

        def engine_after_probe(*args, **kwargs):
            calls.append(1)
            if fail_first_replay and len(calls) == 1:
                raise RuntimeError("forced replay failure")
            replay = chain_state._replay_state.get()
            if not results and not errors and replay is not None \
                    and ALICE not in replay.balances:
                # Another thread reads, as an admission request does.
                def read():
                    try:
                        results.append(probe())
                    except Exception as exc:
                        errors.append(exc)
                reader = threading.Thread(target=read)
                reader.start()
                reader.join(timeout=60)
            return real_engine(*args, **kwargs)

        b2 = self.block(2, self.prefix.block_hash, [], PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        c4 = self.block(4, b3.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3, c4])
        with patch.object(chain_state, "TauConsensusEngine", side_effect=engine_after_probe), \
                quiet():
            moved = chain_state.maybe_update_canonical_head()
        if errors:
            raise errors[0]
        self.assertEqual(len(results), 1, "the probe did not run inside the replay")
        return moved, c4.block_hash, results[0]

    def during_replay(self, probe):
        moved, tip, result = self.reorg_with_probe(probe)
        self.assertTrue(moved)
        self.assertEqual(self.head(), tip)
        return result

    def rpc(self, module, command):
        resp = json.loads(module.execute(command, self.container))
        self.assertEqual(resp["status"], "ok", resp)
        return resp["data"]

    def estimate_error(self, tx):
        """The error of `checktx estimate`. A busy estimate slot stops the
        estimate right after its funds check, so no Tau context starts."""
        with patch("tau_admission.enabled", return_value=True), \
                patch.object(sendtx._estimate_buckets, "admit", return_value=False):
            resp = json.loads(checktx.execute(f"checktx estimate {json.dumps(tx)}", self.container))
        self.assertEqual(resp["status"], "error", resp)
        return resp["error"]


class TestFundsCheckDuringRebuild(RebuildReadsTestCase):
    def test_funded_sender_that_the_replay_does_not_hold_is_admitted(self):
        tx = transfer(SK_ALICE, CAROL, 5, 0)
        result = self.during_replay(
            lambda: sendtx.queue_transaction(json.dumps(tx), propagate=False))
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.in_mempool(tx))

    def test_estimate_passes_the_funds_check_for_a_funded_sender(self):
        error = self.during_replay(lambda: self.estimate_error(transfer(SK_ALICE, CAROL, 5, 0)))
        self.assertEqual(error["code"], "ESTIMATE_BUSY", error)


class TestFaucetDuringRebuild(RebuildReadsTestCase):
    GRANT = 100

    def test_spent_sender_gets_no_faucet_grant_in_the_funds_check(self):
        spent = chain_state.get_balance(ALICE)
        self.assertEqual(spent, FUNDING + self.GRANT)
        self.commit([transfer(SK_ALICE, CAROL, spent, 0)])
        self.assertEqual(chain_state.get_balance(ALICE), 0)

        tx = transfer(SK_ALICE, MALLORY, 5, 1)
        result = self.during_replay(
            lambda: sendtx.queue_transaction(json.dumps(tx), propagate=False))
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["code"], "INSUFFICIENT_FUNDS")
        self.assertEqual(result["details"]["balance"], 0)
        self.assertFalse(self.in_mempool(tx))

    def test_estimate_gives_no_faucet_grant_to_a_spent_sender(self):
        spent = chain_state.get_balance(ALICE)
        self.commit([transfer(SK_ALICE, CAROL, spent, 0)])
        self.assertEqual(chain_state.get_balance(ALICE), 0)

        error = self.during_replay(lambda: self.estimate_error(transfer(SK_ALICE, MALLORY, 5, 1)))
        self.assertEqual(error["code"], "INSUFFICIENT_FUNDS", error)
        self.assertEqual((error["details"]["balance"], error["details"]["required"]), (0, 6))

    def test_balance_reads_show_no_pending_grant_for_a_recorded_account(self):
        expected = FUNDING + self.GRANT
        balance, account = self.during_replay(lambda: (
            self.rpc(getbalance, f"getbalance {ALICE}"),
            self.rpc(getaccountstate, f"getaccountstate {ALICE}"),
        ))
        self.assertEqual((balance["balance"], balance["faucet_pending"]), (str(expected), False))
        self.assertEqual(account["chain_balance"], str(expected))
        self.assertFalse(account["faucet_pending"])


class TestWalletReadsDuringRebuild(RebuildReadsTestCase):
    def test_getsequence_gives_the_committed_sequence(self):
        self.commit([transfer(SK_ALICE, CAROL, 5, 0)])
        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)

        data = self.during_replay(lambda: self.rpc(getsequence, f"getsequence {ALICE}"))
        self.assertEqual(data["sequence_number"], 1)

    def test_balance_reads_give_the_committed_balance(self):
        balance, account = self.during_replay(lambda: (
            self.rpc(getbalance, f"getbalance {ALICE}"),
            self.rpc(getaccountstate, f"getaccountstate {ALICE}"),
        ))
        self.assertEqual(balance["balance"], str(FUNDING))
        self.assertEqual(account["chain_balance"], str(FUNDING))
        self.assertEqual(account["available_balance"], str(FUNDING))


class TestPreviewDuringRebuild(RebuildReadsTestCase):
    def before_first_apply(self):
        # The replay activates the approval slots from the genesis value.
        self.patch(chain_state, "_genesis_approval_slots_active", True)
        db.set_chain_state_value("approval_slots_active", "1")
        chain_state._lifecycle_manager.activate_approval_slots()

    def test_the_preview_reads_the_committed_balance_during_a_rebuild(self):
        seen = []

        def record_i2(**kwargs):
            seen.append(str(kwargs["input_stream_values"][2]))
            return {1: str(kwargs["input_stream_values"].get(1, "0")), 5: "1"}

        def preview():
            draft = {"sender_pubkey": ALICE, "recipient_pubkey": CAROL, "amount": 5,
                     "approvers": {"18": MALLORY}}
            with patch("tau_manager.communicate_with_tau_multi", side_effect=record_i2), \
                    patch("tau_manager.tau_ready") as ready:
                ready.is_set.return_value = True
                return self.rpc(getapprovalpreview, "getapprovalpreview " + json.dumps(draft))

        data = self.during_replay(preview)
        self.assertTrue(data["available"], data)
        self.assertEqual(set(seen), {str(FUNDING)})


class TestAbortRestore(RebuildReadsTestCase):
    def test_reads_keep_the_committed_copy_while_the_prior_head_is_restored(self):
        old_head = self.head()
        moved, _, (balance, sequence) = self.reorg_with_probe(lambda: (
            self.rpc(getbalance, f"getbalance {ALICE}"),
            self.rpc(getsequence, f"getsequence {ALICE}"),
        ), fail_first_replay=True)
        self.assertFalse(moved)
        self.assertEqual(self.head(), old_head)
        self.assertEqual(balance["balance"], str(FUNDING))
        self.assertEqual(sequence["sequence_number"], 0)
        self.assertEqual(chain_state.get_balance(ALICE), FUNDING)


class TestHoldEnds(RebuildReadsTestCase):
    def test_committed_reads_follow_the_live_state_after_the_replay(self):
        self.during_replay(lambda: None)
        self.assertIsNone(chain_state._committed_accounts)
        self.assertEqual(chain_state.get_committed_spendable_balance(ALICE),
                         chain_state.get_balance(ALICE))
        self.assertEqual(chain_state.get_committed_sequence_number(ALICE),
                         chain_state.get_sequence_number(ALICE))
