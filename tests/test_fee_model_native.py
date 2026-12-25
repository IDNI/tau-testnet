"""
Fee model end-to-end on the REAL Tau interpreter (no TAU_FORCE_TEST, no
Tau mocks): consensus fee rule (o9) and user custom fee rule (o8) are
seeded into a live interpreter via i0 updates; transactions flow through
the real sendtx admission (Tau transfer validation + fee estimation),
real createblock (engine charging), and real process_new_block (state
hash invariant verified, NOT patched).

Requires the native tau module (tau-lang python bindings). Skipped when
unavailable — run with e.g.:
  PYTHONPATH=../tau-lang/build-Release/bindings/python/nanobind pytest tests/test_fee_model_native.py
"""
import json
import os
import pathlib
import shutil
import tempfile
import sys
import time
import unittest
from unittest.mock import patch

import pytest

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    import tau_native
    tau_native.load_tau_module()
    _NATIVE_TAU = True
except Exception:
    _NATIVE_TAU = False

import config
import chain_state
import db
import tau_defs
import tau_manager
import tau_session
from errors import TauEngineCrash
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex, sign_payload
from commands import sendtx, createblock

GENESIS_TAU = os.path.join(project_root, "genesis.tau")
TRANSFER_RULE_PATH = os.path.join(project_root, "rules", "04_handle_valid_transfer.tau")


RECIPIENT = pubkey_hex(SK_CAROL)


class _NativeFeeE2EBase(unittest.TestCase):
    """Shared live-interpreter harness (no test methods)."""

    def setUp(self):
        # Real PoA mining needs a miner private key. The "test" env sources the
        # throwaway identity from data_local/ (gitignored, local-only); when it
        # is absent (fresh checkout / CI) MINER_PRIVKEY is unset, so skip cleanly
        # instead of failing on a missing-key error.
        if not config.MINER_PRIVKEY:
            self.skipTest(
                "data_local/test_miner.key absent; local miner identity required "
                "for real PoA mining (see config.DATA_LOCAL_DIR)"
            )
        try:
            iface = tau_native.TauInterface(GENESIS_TAU)
        except TauEngineCrash:
            self.skipTest(
                "native interpreter unavailable in this process (polluted by an "
                "earlier in-process interpreter); run this file on its own"
            )
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "test_fee_native_db.sqlite")
        self.original_db = config.STRING_DB_PATH
        config.set_database_path(self.test_db)
        self.addCleanup(setattr, db, "_db_conn", db._db_conn)
        db._db_conn = None

        chain_state._balances.clear()
        chain_state._sequence_numbers.clear()
        db.init_db()
        chain_state.load_genesis("data/genesis.json")
        db.clear_mempool()

        self.sender = pubkey_hex(SK_ALICE)
        chain_state._balances[self.sender] = 100000
        # The local miner proposes every block here, so it must be the (sole)
        # active validator: in-set for the W1 proposer gate, and the single
        # voter that reaches a 1-of-1 governance quorum in the fee-change tests.
        chain_state._lifecycle_manager.active_validators = {config.MINER_PUBKEY.lower()}
        chain_state._lifecycle_manager.recompute_approval_threshold()

        # Live interpreter from the real genesis program; rules arrive the
        # same way they do in production: as i0 pointwise updates.
        tau_manager.tau_direct_interface = iface
        tau_manager.tau_ready.set()
        self._seed_rule(pathlib.Path(TRANSFER_RULE_PATH).read_text(), "transfer-rule")
        # The block-production worker replays the hashed genesis consensus
        # rules, so the admission interface must carry the same ones.
        self._seed_rule(
            chain_state._preprocess_tau_spec_text(
                json.loads(pathlib.Path("data/genesis.json").read_text())["consensus_rules"]
            ),
            "genesis-consensus",
        )

        # The point of this suite: NO TAU_FORCE_TEST — all Tau evaluation
        # is real (conftest defaults it to "1" for the legacy suite).
        patch.dict("os.environ", {"TAU_FORCE_TEST": "0"}).start()

        patch("commands.createblock._BLS_AVAILABLE", True).start()
        patch("block.bls_signing_available", return_value=True).start()
        patch("consensus.engine.TauConsensusEngine.verify_block_header", return_value=True).start()
        patch("consensus.engine.TauConsensusEngine.query_eligibility", return_value=True).start()

    def tearDown(self):
        patch.stopall()
        tau_manager.tau_ready.clear()
        tau_manager.tau_direct_interface = None
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)
        config.set_database_path(self.original_db)

    def _seed_rule(self, rule_text, label):
        out = tau_manager.communicate_with_tau(
            rule_text=rule_text,
            target_output_stream_index=0,
            apply_rules_update=False,
            source=f"seed-{label}",
        )
        self.assertNotIn("error", str(out).lower(), f"seeding {label} failed: {out}")

    def _custom_fee_rule(self, fee):
        # Sender-scoped, as admission requires for o8 rules.
        return (
            f"always (i12[t]:bv[384] = {{ #x{self.sender} }}:bv[384] -> "
            f"o8[t]:bv[24] = {{ #x{fee:06x} }}:bv[24])."
        )

    def _mine_rule_tx(self, rule):
        tx = json.dumps(sign_payload({
            "sender_pubkey": self.sender,
            "sequence_number": chain_state.get_sequence_number(self.sender),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "operations": {"0": rule},
            "fee_limit": "50",
        }, SK_ALICE))
        res = sendtx.queue_transaction(tx, propagate=False)
        self.assertTrue(res["ok"], f"rule tx rejected: {res}")
        block_res = createblock.create_block_from_mempool()
        self.assertEqual(len(block_res.get("transactions", [])), 1, block_res)
        # Admission reads the in-process interface, which block apply does not feed.
        self._seed_rule(rule, "mined-user-rule")

    def _tx(self, amount, fee_limit, seq=None):
        return json.dumps(sign_payload({
            "sender_pubkey": self.sender,
            "sequence_number": seq if seq is not None
            else chain_state.get_sequence_number(self.sender),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "operations": {"1": [[self.sender, RECIPIENT, str(amount)]]},
            "fee_limit": str(fee_limit),
        }, SK_ALICE))

@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestFeeModelNativeE2E(_NativeFeeE2EBase):
    """Full pipeline with a live Tau interpreter."""

    def test_consensus_fee_charged_end_to_end(self):
        """Genesis o9=10 fee, no user o9 rule: sender pays amount+10, proposer credited 10,
        state hash invariant (process_new_block re-execution) holds."""
        start = chain_state.get_balance(self.sender)

        res = sendtx.queue_transaction(self._tx(100, 50), propagate=False)
        self.assertTrue(res["ok"], f"queue failed: {res}")
        # Admission stored the real-Tau fee estimate.
        entries = db.get_mempool_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["estimated_fee"], 10)
        self.assertEqual(entries[0]["fee_limit"], 50)

        block_res = createblock.create_block_from_mempool()
        self.assertEqual(len(block_res.get("transactions", [])), 1, block_res)

        self.assertEqual(chain_state.get_balance(self.sender), start - 100 - 10)
        self.assertEqual(chain_state.get_balance(RECIPIENT), 100)
        self.assertEqual(chain_state.get_balance(config.MINER_PUBKEY), 10)
        self.assertEqual(len(db.get_mempool_txs()), 0)

    def test_fee_limit_below_real_fee_rejected_at_admission(self):
        res = sendtx.queue_transaction(self._tx(100, 5), propagate=False)
        self.assertFalse(res["ok"])
        self.assertEqual(res["code"], "FEE_LIMIT_TOO_LOW")
        self.assertEqual(res["details"]["required_fee"], 10)

    def test_custom_o8_fee_added_on_top(self):
        """User custom fee rule (o8=5) + consensus fee (o9=10) -> 15."""
        self._mine_rule_tx(self._custom_fee_rule(5))
        start = chain_state.get_balance(self.sender)
        miner_start = chain_state.get_balance(config.MINER_PUBKEY)

        res = sendtx.queue_transaction(self._tx(100, 50), propagate=False)
        self.assertTrue(res["ok"], f"queue failed: {res}")
        self.assertEqual(db.get_mempool_entries()[0]["estimated_fee"], 15)

        block_res = createblock.create_block_from_mempool()
        self.assertEqual(len(block_res.get("transactions", [])), 1, block_res)
        self.assertEqual(chain_state.get_balance(self.sender), start - 100 - 15)
        self.assertEqual(chain_state.get_balance(config.MINER_PUBKEY), miner_start + 15)

    def test_insufficient_for_amount_plus_fee_real_tau(self):
        """Balance covers the amount but not amount+fee -> rejected, state intact."""
        poor = pubkey_hex(SK_BOB)
        chain_state._balances[poor] = 100
        tx = json.dumps(sign_payload({
            "sender_pubkey": poor,
            "sequence_number": 0,
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "operations": {"1": [[poor, RECIPIENT, "100"]]},
            "fee_limit": "50",
        }, SK_BOB))
        res = sendtx.queue_transaction(tx, propagate=False)
        self.assertFalse(res["ok"])
        self.assertEqual(res["code"], "INSUFFICIENT_FUNDS")
        self.assertEqual(chain_state.get_balance(poor), 100)

    def test_balance_above_the_i2_width_passes_admission_and_apply(self):
        start = tau_defs.MAX_TRANSFER_VALUE + 1
        chain_state._balances[self.sender] = start
        in_process = tau_manager.communicate_with_tau_multi
        in_worker = tau_session.WorkerSession.evaluate
        fed = []

        def spy_in_process(*args, **kwargs):
            fed.append(kwargs["input_stream_values"])
            return in_process(*args, **kwargs)

        def spy_in_worker(session, inputs, **kwargs):
            fed.append(inputs)
            return in_worker(session, inputs, **kwargs)

        def transfer_i2():
            values = [step[2] for step in fed if str(step.get(1)) == "100"]
            fed.clear()
            return values

        with patch("tau_manager.communicate_with_tau_multi", spy_in_process), \
                patch.object(tau_session.WorkerSession, "evaluate", spy_in_worker):
            res = sendtx.queue_transaction(self._tx(100, 50), propagate=False)
            self.assertTrue(res["ok"], f"queue failed: {res}")
            admission_i2 = transfer_i2()
            block_res = createblock.create_block_from_mempool()
            apply_i2 = transfer_i2()

        self.assertEqual(len(block_res.get("transactions", [])), 1, block_res)
        self.assertEqual(set(admission_i2), {str(tau_defs.MAX_TRANSFER_VALUE)})
        self.assertEqual(set(apply_i2), {str(tau_defs.MAX_TRANSFER_VALUE)})
        self.assertEqual(chain_state.get_balance(self.sender), start - 100 - 10)
        self.assertEqual(chain_state.get_balance(RECIPIENT), 100)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestGovernanceFeeChangeE2E(_NativeFeeE2EBase):
    """Fee changed through the REAL governance pipeline: consensus_rule_update
    proposal -> validator vote -> height activation -> new o9 fee charged.
    Inherits the live-interpreter setUp; the genesis consensus rules (which
    include the o9 fee term since gen_genesis --base-fee) are seeded as one
    i0 update, exactly like the startup restore plan does."""

    def _mine(self, expect_txs):
        # expect_txs == 0 means this round is an activation-boundary filler:
        # createblock only seals an empty block when asked to.
        block_res = createblock.create_block_from_mempool(allow_empty=expect_txs == 0)
        self.assertNotIn("error", block_res, block_res)
        self.assertEqual(len(block_res.get("transactions", [])), expect_txs, block_res)
        return block_res

    def test_full_governance_fee_change(self):
        validator = next(iter(chain_state._lifecycle_manager.active_validators))
        if isinstance(validator, (bytes, bytearray)):
            validator = validator.hex()
        chain_state._balances.setdefault(validator, 0)

        genesis_consensus = json.loads(pathlib.Path("data/genesis.json").read_text())["consensus_rules"]
        self.assertIn("o9", chain_state._preprocess_tau_spec_text(genesis_consensus))

        start = chain_state.get_balance(self.sender)

        # Block 1: user tx pays the genesis fee (10).
        res = sendtx.queue_transaction(self._tx(100, 50), propagate=False)
        self.assertTrue(res["ok"], f"queue failed: {res}")
        self.assertEqual(db.get_mempool_entries()[0]["estimated_fee"], 10)
        self._mine(expect_txs=1)
        self.assertEqual(chain_state.get_balance(config.MINER_PUBKEY), 10)

        # Block 2: governance proposal — full new consensus spec, o9 doubled.
        new_spec = genesis_consensus.replace("#x00000a", "#x000014")
        self.assertNotEqual(new_spec, genesis_consensus)
        activate_at = 4
        update_tx = json.dumps(sign_payload({
            "tx_type": "consensus_rule_update",
            "sender_pubkey": validator,
            "sequence_number": chain_state.get_sequence_number(validator),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "rule_revisions": [new_spec],
            "activate_at_height": activate_at,
            "host_contract_patch": {},
            "fee_limit": "0",
        }, int(config.MINER_PRIVKEY, 16)))
        res = sendtx.queue_transaction(update_tx, propagate=False)
        self.assertTrue(res["ok"], f"proposal rejected: {res}")
        self._mine(expect_txs=1)
        pending = list(chain_state._lifecycle_manager.pending_updates)
        self.assertEqual(len(pending), 1)
        update_id_hex = pending[0][1].hex() if isinstance(pending[0], tuple) else (
            pending[0].update_id.hex() if hasattr(pending[0], "update_id") else pending[0].hex()
        )

        # Block 3: validator vote reaches threshold (1 of 1) -> scheduled.
        vote_tx = json.dumps(sign_payload({
            "tx_type": "consensus_rule_vote",
            "sender_pubkey": validator,
            "sequence_number": chain_state.get_sequence_number(validator),
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "update_id": update_id_hex,
            "approve": True,
            "fee_limit": "0",
        }, int(config.MINER_PRIVKEY, 16)))
        res = sendtx.queue_transaction(vote_tx, propagate=False)
        self.assertTrue(res["ok"], f"vote rejected: {res}")
        self._mine(expect_txs=1)
        self.assertTrue(chain_state._lifecycle_manager.scheduled_updates,
                        "vote did not schedule the update")

        # Block 4: empty block crosses the activation height — the engine
        # pushes the new spec into the LIVE interpreter via i0.
        self._mine(expect_txs=0)
        self.assertIn("#x000014", chain_state.get_committed_consensus_rules_state())

        # Block 5: user tx now pays the governance-voted fee (20).
        res = sendtx.queue_transaction(self._tx(100, 50), propagate=False)
        self.assertTrue(res["ok"], f"queue failed: {res}")
        self.assertEqual(db.get_mempool_entries()[0]["estimated_fee"], 20,
                         "admission estimate did not follow the voted fee")
        self._mine(expect_txs=1)

        self.assertEqual(chain_state.get_balance(config.MINER_PUBKEY), 30)  # 10 + 20
        self.assertEqual(chain_state.get_balance(self.sender), start - 200 - 30)
        self.assertEqual(chain_state.get_balance(RECIPIENT), 200)


@pytest.mark.skipif(not _NATIVE_TAU, reason="native tau module not available")
class TestGenesisGenO9Tests(_NativeFeeE2EBase):
    def test_gen_genesis_o9_parses_on_real_tau(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            out_json = os.path.join(tmpdir, "genesis.json")
            validator_key = "a" * 96
            # Run the generator as a SUBPROCESS: gen_genesis.main() ends in
            # os._exit(0) (native-binding segfault workaround), which would
            # terminate the pytest process if called in-process.
            import subprocess
            script_path = os.path.abspath(
                os.path.join(os.path.dirname(__file__), "..", "scripts", "gen_genesis.py")
            )
            test_argv = [
                "--validator-key", validator_key,
                "--genesis-rules-path", "genesis.tau",
                "--genesis-consensus-path", "genesis_consensus.tau",
                "--out", out_json,
                "--base-fee", "10",
            ]
            result = subprocess.run(
                [sys.executable, script_path] + test_argv,
                capture_output=True, text=True, env=os.environ,
            )
            self.assertEqual(result.returncode, 0, f"gen_genesis failed: {result.stderr}")


            self.assertTrue(os.path.exists(out_json))
            with open(out_json, "r") as f:
                genesis_data = json.load(f)
            
            consensus_rules = genesis_data.get("consensus_rules", "")
            preprocessed_rules = chain_state._preprocess_tau_spec_text(consensus_rules)
            
            self._seed_rule(preprocessed_rules, "test-gen-genesis-fee")
            
            inputs = {
                1: ["0"],
                2: ["0"],
                3: ["0"],
                4: ["0"],
                5: ["0"],
            }
            outputs = tau_manager.communicate_with_tau_multi(
                input_stream_values=inputs,
                apply_rules_update=False
            )
            
            self.assertIn(9, outputs)
            fee_val = tau_manager.parse_tau_output(outputs[9])
            self.assertEqual(fee_val, 10)


if __name__ == "__main__":
    unittest.main()
