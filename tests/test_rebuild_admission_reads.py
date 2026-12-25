"""Admission and wallet reads that run while a rebuild replays the chain.

The replay starts the balances and the sequences again at genesis. Each read
here must give the state of the last committed head, not the partial replay.
"""
import copy
import json
import os
import sys
import threading
from types import SimpleNamespace
from unittest.mock import patch

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import chain_state
import config
import db
import tau_manager
from commands import (
    checktx, getaccountstate, getallaccounts, getapprovalpreview, getbalance, getgovernance,
    getruleconflict, getsequence, gettaustate, sendtx,
)
from consensus import admission
from consensus.facade import TipAdmissionView
from consensus.governance import ConsensusRuleUpdate

from test_reorg_mempool_restore import (
    ALICE, CAROL, FUNDING, MALLORY, PROPOSER_A, PROPOSER_B, SK_ALICE,
    ReorgRestoreTestCase, _echo_multi, quiet, transfer,
)


class BoundedLock:
    """A state lock that raises, so that a deadlock cannot hang the suite."""

    def __init__(self):
        self._lock = threading.Lock()

    def __enter__(self):
        if not self._lock.acquire(timeout=10):
            raise RuntimeError("the state lock is still held after 10 seconds")
        return self

    def __exit__(self, *exc_info):
        self._lock.release()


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

    def reorg_with_probe(self, probe, *, fail_after_probe=False):
        """(reorg result, new tip, probe result). `probe` runs once in a replay, before
        the replay records ALICE. With `fail_after_probe`, the replay fails at the
        block after the probe."""
        results, errors = [], []
        real_engine = chain_state.TauConsensusEngine

        def engine_after_probe(*args, **kwargs):
            if fail_after_probe and (results or errors):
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

    def queue_during_replay(self, tx):
        """With isolated admission, a replay before its swap stops no Tau step."""
        context = SimpleNamespace(
            step=lambda inputs, recheck: _echo_multi(input_stream_values=inputs))
        with patch("tau_admission.enabled", return_value=True), \
                patch.object(sendtx._AdmissionTau, "_ctx", lambda _self: context):
            return self.during_replay(
                lambda: sendtx.queue_transaction(json.dumps(tx), propagate=False))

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
        result = self.queue_during_replay(tx)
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
        result = self.queue_during_replay(tx)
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

    def test_getallaccounts_gives_the_committed_accounts(self):
        committed = sorted(chain_state._balances)
        self.assertIn(ALICE, committed)
        for name in ("_balance_lock", "_sequence_lock", "_rules_lock"):
            self.patch(chain_state, name, BoundedLock())

        data = self.during_replay(lambda: self.rpc(getallaccounts, "getallaccounts"))
        self.assertEqual(sorted(data["accounts"]), committed)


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
    def test_reads_keep_the_committed_copy_in_a_replay_that_aborts(self):
        old_head = self.head()
        moved, _, (balance, sequence) = self.reorg_with_probe(lambda: (
            self.rpc(getbalance, f"getbalance {ALICE}"),
            self.rpc(getsequence, f"getsequence {ALICE}"),
        ), fail_after_probe=True)
        self.assertFalse(moved)
        self.assertEqual(self.head(), old_head)
        self.assertEqual(balance["balance"], str(FUNDING))
        self.assertEqual(sequence["sequence_number"], 0)
        self.assertEqual(chain_state.get_balance(ALICE), FUNDING)


class TestLifecycleAndRulesDuringRebuild(RebuildReadsTestCase):
    """The committed head differs from the genesis in its validator set, its
    eligibility mode, its approval slots and its rules. The replay starts each
    of them again at the genesis value."""

    VALIDATORS = {CAROL, MALLORY}
    MODE = "stake"
    APP_RULES = "always ( o5[t]:bv[24] = { #x2 }:bv[24] )."
    CONS_RULES = "always ( o6[t]:bv[24] = { #x3 }:bv[24] )."

    def setUp(self):
        super().setUp()
        lm = copy.deepcopy(chain_state._lifecycle_manager)
        lm.active_validators = set(self.VALIDATORS)
        lm.eligibility_mode = self.MODE
        lm.activate_approval_slots()
        self.patch(chain_state, "_lifecycle_manager", lm)
        self.patch(chain_state, "_application_rules_state", self.APP_RULES)
        self.patch(chain_state, "_consensus_rules_state", self.CONS_RULES)
        self.assertNotEqual(set(chain_state._genesis_active_validators), self.VALIDATORS)
        self.assertNotEqual(chain_state._genesis_eligibility_mode, self.MODE)
        self.assertFalse(chain_state._genesis_approval_slots_active)

    def test_admission_reads_the_committed_lifecycle(self):
        view = TipAdmissionView()
        validators, mode, slots = self.during_replay(
            lambda: (view.active_validators, view.eligibility_mode, view.approval_slots_active))
        self.assertEqual(validators, self.VALIDATORS)
        self.assertEqual(mode, self.MODE)
        self.assertTrue(slots)

    def test_admission_reads_the_committed_rules(self):
        current, texts = self.during_replay(lambda: (
            TipAdmissionView().current_consensus_rules,
            dict(admission._tip_effective_spec_texts()),
        ))
        self.assertEqual(current, self.APP_RULES)
        self.assertEqual(texts["application_rules"], self.APP_RULES)
        self.assertEqual(texts["consensus_rules"], self.CONS_RULES)

    def test_rpc_reads_give_the_committed_lifecycle_and_rules(self):
        governance, tau_state = self.during_replay(lambda: (
            self.rpc(getgovernance, "getgovernance"),
            self.rpc(gettaustate, "gettaustate"),
        ))
        self.assertEqual(set(governance["active_validators"]), self.VALIDATORS)
        self.assertEqual(governance["eligibility_mode"], self.MODE)
        self.assertEqual(governance["application_rules"], self.APP_RULES)
        self.assertEqual(governance["consensus_rules"], self.CONS_RULES)
        self.assertEqual(tau_state["rules_state"], self.APP_RULES)

    def test_the_getgovernance_precheck_reads_the_committed_head(self):
        for name in ("_balance_lock", "_sequence_lock", "_rules_lock"):
            self.patch(chain_state, name, BoundedLock())
        # Each patch fails against the committed head, not against the genesis.
        self.assertTrue(set(chain_state._genesis_active_validators) - self.VALIDATORS)
        self.patch(chain_state, "_consensus_rules_state", "always ( o6[t] = i18[t] ).")
        lm = chain_state._lifecycle_manager
        removal = ConsensusRuleUpdate(["always (o6[t] = 1)."], 500, host_contract_patch={
            "validator_removals": sorted(self.VALIDATORS)})
        slots = ConsensusRuleUpdate(["always (o6[t] = 1)."], 501, host_contract_patch={
            "approval_slots_active": True})
        for update in (removal, slots):
            lm.update_payloads[update.update_id] = update
            lm.scheduled_updates.append((update.activate_at_height, update.update_id))

        governance = self.during_replay(lambda: self.rpc(getgovernance, "getgovernance"))
        verdicts = {e["update_id"]: e for e in governance["scheduled_updates"]}
        self.assertEqual(verdicts[removal.update_id_hex]["precheck"], "fail")
        self.assertEqual(verdicts[removal.update_id_hex]["precheck_error"],
                         "Validator delta would leave no active validators.")
        self.assertEqual(verdicts[slots.update_id_hex]["precheck"], "fail")
        self.assertIn("consensus_rules already references approval slot(s) i18",
                      verdicts[slots.update_id_hex]["precheck_error"])

    def test_the_held_lifecycle_is_a_copy(self):
        live = chain_state._lifecycle_manager

        def change_live_then_read():
            live.eligibility_mode = "tau_validator_set"
            return chain_state.get_committed_lifecycle_manager().eligibility_mode

        self.assertEqual(self.during_replay(change_live_then_read), self.MODE)

    def test_getruleconflict_compares_widths_with_the_committed_rules(self):
        # The committed rules declare o5 at bv[24]. The genesis rules do not.
        rule = "always ( o5[t]:bv[16] = { #x0001 }:bv[16] )."
        offer_id = "ab" * 32
        offer = {"offer_id": offer_id, "recipient_pubkey": CAROL, "rule_text": rule,
                 "status": "offered"}
        container = SimpleNamespace(db=SimpleNamespace(
            load_rule_offers=lambda: [offer], load_rule_clauses=lambda: []))
        getruleconflict._CACHE.clear()
        self.addCleanup(getruleconflict._CACHE.clear)

        def conflict_report():
            with patch("consensus.sender_policy.clause_builds", return_value=(True, None)):
                resp = json.loads(getruleconflict.execute(f"getruleconflict {offer_id}", container))
            self.assertEqual(resp["status"], "ok", resp)
            return {layer["layer"]: layer for layer in resp["data"]["layers"]}

        layers = self.during_replay(conflict_report)
        self.assertEqual(layers["shape"]["status"], "ok")
        self.assertEqual(layers["bv_widths"]["status"], "conflict")
        self.assertEqual(layers["bv_widths"]["findings"],
                         [{"stream": "o5", "offered": [16], "existing": [24]}])

    def test_the_rule_baseline_of_sendtx_is_the_committed_rules(self):
        self.assertEqual(self.during_replay(sendtx._genesis_baseline), self.APP_RULES)

    def test_the_rule_compile_of_sendtx_starts_from_the_committed_rules(self):
        rule = "always ( o13[t]:bv[24] = i1[t]:bv[24] )."
        tx = transfer(SK_ALICE, CAROL, 5, 0, operations={"0": rule})
        seen = []

        def compile_rule(prior_spec, revisions, timeout):
            seen.append((prior_spec, revisions))
            return "refused by the test"

        def queue():
            # Outside the test env, sendtx compiles the rule.
            config.reload_settings(env="development")
            try:
                with patch.object(tau_manager.tau_ready, "is_set", return_value=True), \
                        patch.object(tau_manager, "tau_test_mode", False, create=True), \
                        patch("tau_native.compile_revisions_isolated_subprocess",
                              side_effect=compile_rule):
                    return sendtx.queue_transaction(json.dumps(tx), propagate=False)
            finally:
                config.reload_settings(env="test")

        result = self.during_replay(queue)
        self.assertEqual(result["code"], "TX_REJECTED", result)
        self.assertEqual(seen, [(self.APP_RULES, [rule])])


class TestHoldEnds(RebuildReadsTestCase):
    def test_committed_reads_follow_the_live_state_after_the_replay(self):
        self.during_replay(lambda: None)
        self.assertIsNone(chain_state._committed_state)
        self.assertEqual(chain_state.get_committed_spendable_balance(ALICE),
                         chain_state.get_balance(ALICE))
        self.assertEqual(chain_state.get_committed_sequence_number(ALICE),
                         chain_state.get_sequence_number(ALICE))
