"""Maps every queue_transaction() / sendtx.execute() return path to its
expected envelope code. Locks in the schema documented in
api_response.py + commands/sendtx.py."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import sys
import time
import unittest
from unittest.mock import patch

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import importlib

import config
import db
import chain_state
import tau_defs
from commands import sendtx


GENESIS = chain_state.GENESIS_ADDRESS

# Real signing key for the default sender (signatures are verified for real now).
from py_ecc.bls import G2Basic as _bls
import hashlib as _hashlib
SK_SENDER = _bls.KeyGen(b"mapping_sender")
SENDER = _bls.SkToPk(SK_SENDER).hex()


def _mock_tau_ok(*args, **kwargs):
    target = kwargs.get("target_output_stream_index", 1)
    if target == 0:
        return tau_defs.ACK_RULE_PROCESSED
    return tau_defs.TAU_VALUE_ONE


def _mock_tau_multi_ok(*args, **kwargs):
    return {1: tau_defs.TAU_VALUE_ONE}


class TestSendTxMapping(unittest.TestCase):
    def setUp(self):
        importlib.reload(sendtx)
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "test_tau_mapping.sqlite")
        self.old_db = config.STRING_DB_PATH
        config.set_database_path(self.test_db)
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        chain_state._balances.clear()
        chain_state._sequence_numbers.clear()
        db.init_db()
        chain_state.load_genesis("data/genesis.json")
        db.clear_mempool()
        patch("commands.sendtx.validate_bls_pubkey", return_value=None).start()
        patch("commands.sendtx.tau_manager.communicate_with_tau", _mock_tau_ok).start()
        patch("commands.sendtx.tau_manager.communicate_with_tau_multi", _mock_tau_multi_ok).start()
        # Signatures are verified for real; fund the signing sender.
        chain_state._balances[SENDER] = 1000

    def tearDown(self):
        patch.stopall()
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)
        config.set_database_path(self.old_db)

    def _base_tx(self, **overrides):
        tx = {
            "tx_type": "user_tx",
            "sender_pubkey": SENDER,
            "sequence_number": chain_state.get_sequence_number(SENDER),
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            "operations": {"1": []},
            "fee_limit": "0",
        }
        explicit_signature = "signature" in overrides
        tx.update(overrides)
        if not explicit_signature:
            msg = sendtx._get_signing_message_bytes(tx)
            tx["signature"] = _bls.Sign(SK_SENDER, _hashlib.sha256(msg).digest()).hex()
        return tx

    # 1. Success
    def test_success_returns_ok_with_tx_hash(self):
        result = sendtx.queue_transaction(json.dumps(self._base_tx()))
        self.assertTrue(result["ok"], msg=str(result))
        self.assertEqual(len(result["tx_hash"]), 64)

    # 2. Invalid signature
    def test_invalid_signature(self):
        from py_ecc.bls import G2Basic as bls
        sk = bls.KeyGen(b"mapping_seed_2")
        pk_hex = bls.SkToPk(sk).hex()
        tx = self._base_tx(sender_pubkey=pk_hex, signature="00" * 96)
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "INVALID_SIGNATURE")

    # 3. Invalid sequence
    def test_invalid_sequence(self):
        from py_ecc.bls import G2Basic as bls
        import hashlib
        sk = bls.KeyGen(b"mapping_seed_3")
        pk_hex = bls.SkToPk(sk).hex()
        seq = chain_state.get_sequence_number(pk_hex)
        tx = self._base_tx(sender_pubkey=pk_hex, sequence_number=seq + 5)
        msg = sendtx._get_signing_message_bytes(tx)
        tx["signature"] = bls.Sign(sk, hashlib.sha256(msg).digest()).hex()
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "INVALID_SEQUENCE")
        self.assertEqual(result["details"]["expected"], seq)
        self.assertEqual(result["details"]["received"], seq + 5)

    # 4. Expired
    def test_expired(self):
        expired = int(time.time()) - 1
        tx = self._base_tx(expiration_time=expired)
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "TX_EXPIRED")
        self.assertEqual(result["details"]["expires_at"], expired)

    def _drive_isolated_compile(self):
        """Route op-"0" rule validation through the isolated subprocess (its sole
        path): engine ready, not in test mode. Returns the tau_native module so the
        test can stub compile_revisions_isolated_subprocess."""
        import tau_native
        patch.object(sendtx.tau_manager.tau_ready, "is_set", lambda: True).start()
        patch.object(sendtx.tau_manager, "tau_test_mode", False, create=True).start()
        return tau_native

    # 5. Tau rejection (rule validation) via the isolated subprocess compile
    def test_tau_rejection(self):
        tau_native = self._drive_isolated_compile()
        patch.object(
            tau_native, "compile_revisions_isolated_subprocess",
            lambda *a, **k: "Error: rejected",
        ).start()
        tx = self._base_tx(operations={"0": "always ( o13[t]:bv[24] = i1[t]:bv[24] )."})
        with patch.dict(os.environ, {"TAU_FORCE_TEST": "0"}):
            result = sendtx.queue_transaction(json.dumps(tx))
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "TX_REJECTED")

    # 6. Structural (TX_INVALID)
    def test_structural_invalid_rule_type(self):
        tx = self._base_tx(operations={"0": ["not_a_string"]})
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "TX_INVALID")
        self.assertIn("operation '0'", result["message"])

    # 7. Invalid sendtx format at execute() level
    def test_execute_invalid_prefix(self):
        env = sendtx.execute("notsendtx foo", None)
        parsed = json.loads(env)
        self.assertEqual(parsed["status"], "error")
        self.assertEqual(parsed["error"]["code"], "INVALID_PARAMS")

    # 8. JSON-decode failure
    def test_parse_error(self):
        result = sendtx.queue_transaction("not-json")
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "PARSE_ERROR")


    # 10. Unexpected exception in queue_transaction (caught by outer try).
    # An unexpected (non-Native) error from the compile propagates to the outer
    # handler -> INTERNAL_ERROR (distinct from ADMISSION_UNAVAILABLE, which is
    # reserved for the "compile could not run" NativeTauUnavailable case).
    def test_internal_error_on_unexpected_exception(self):
        tau_native = self._drive_isolated_compile()

        def boom(*args, **kwargs):
            raise RuntimeError("synthetic boom")

        patch.object(tau_native, "compile_revisions_isolated_subprocess", boom).start()
        tx = self._base_tx(operations={"0": "always ( o13[t]:bv[24] = i1[t]:bv[24] )."})
        with patch.dict(os.environ, {"TAU_FORCE_TEST": "0"}):
            result = sendtx.queue_transaction(json.dumps(tx))
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "INTERNAL_ERROR")

    # 11. Admission timeout: the isolated compile overran the admission budget
    # and was SIGKILLed -> ADMISSION_TIMEOUT (bounded rejection, never a hang).
    def test_admission_timeout(self):
        tau_native = self._drive_isolated_compile()

        def timed_out(*args, **kwargs):
            raise tau_native.RuleCompileTimeout("Rule compile timed out.")

        patch.object(tau_native, "compile_revisions_isolated_subprocess", timed_out).start()
        tx = self._base_tx(operations={"0": "always ( o13[t]:bv[24] = i1[t]:bv[24] )."})
        with patch.dict(os.environ, {"TAU_FORCE_TEST": "0"}):
            result = sendtx.queue_transaction(json.dumps(tx))
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "ADMISSION_TIMEOUT")
        # The admission budget, shared with the consensus-revision path, and
        # below the timeout of the client that is waiting.
        from tau_testnet_cli import rpc
        self.assertEqual(
            result["details"]["timeout_seconds"], tau_native.admission_compile_timeout()
        )
        self.assertLess(result["details"]["timeout_seconds"], rpc.DEFAULT_TIMEOUT)

    # 12. Admission unavailable: the isolated compile could not run
    # (NativeTauUnavailable) -> ADMISSION_UNAVAILABLE. Crucially it must NOT fall
    # back to an in-process live compile or run the state-restore -- that pair was
    # the unbounded, watchdog-blind indefinite-hang vector in issue #24.
    def test_admission_unavailable_no_live_mutation(self):
        tau_native = self._drive_isolated_compile()

        def unavailable(*args, **kwargs):
            raise tau_native.NativeTauUnavailable("worker un-spawnable")

        patch.object(tau_native, "compile_revisions_isolated_subprocess", unavailable).start()

        def live_must_not_run(*args, **kwargs):
            raise AssertionError("communicate_with_tau must not run on ADMISSION_UNAVAILABLE")

        restore_calls = []
        patch("commands.sendtx.tau_manager.communicate_with_tau", live_must_not_run).start()
        patch(
            "commands.sendtx.tau_manager.restore_full_tau_spec",
            lambda *a, **k: restore_calls.append(1),
        ).start()
        tx = self._base_tx(operations={"0": "always ( o13[t]:bv[24] = i1[t]:bv[24] )."})
        with patch.dict(os.environ, {"TAU_FORCE_TEST": "0"}):
            result = sendtx.queue_transaction(json.dumps(tx))
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "ADMISSION_UNAVAILABLE")
        self.assertEqual(restore_calls, [])

    # --- The answers of the evaluation steps that no other test reaches ----

    def _real_tau_steps(self):
        """Run the in-process Tau steps: engine ready, TAU_FORCE_TEST off."""
        patch.object(sendtx.tau_manager.tau_ready, "is_set", lambda: True).start()
        patch.dict(os.environ, {"TAU_FORCE_TEST": "0"}).start()

    def _transfer_tx(self):
        return self._base_tx(operations={"1": [[SENDER, GENESIS, "10"]]}, fee_limit="100")

    def test_custom_stream_list_item_of_a_wrong_type(self):
        tx = self._base_tx(operations={"13": ["7", {"x": 1}]})
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertEqual(result["code"], "TX_INVALID", result)
        self.assertEqual(
            result["message"],
            "Invalid value type for stream 13. List items must be str or int.",
        )
        self.assertEqual(result["details"], {"stream": 13})

    def test_custom_stream_value_of_a_wrong_type(self):
        tx = self._base_tx(operations={"13": {"x": 1}})
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertEqual(result["code"], "TX_INVALID", result)
        self.assertEqual(result["message"], "Invalid value type for stream 13. Must be str, int.")
        self.assertEqual(result["details"], {"stream": 13})

    def test_a_failed_admission_candidate_is_an_internal_error(self):
        patch("commands.sendtx._admission_candidate",
              side_effect=RuntimeError("synthetic candidate failure")).start()
        result = sendtx.queue_transaction(json.dumps(self._base_tx()))
        self.assertEqual(result["code"], "INTERNAL_ERROR", result)
        self.assertEqual(result["message"], "An unexpected server error occurred.")

    def test_in_process_custom_input_step_refuses(self):
        self._real_tau_steps()
        patch("commands.sendtx.tau_manager.communicate_with_tau",
              return_value="Error: custom stream refused").start()
        tx = self._base_tx(operations={"13": "7"})
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertEqual(result["code"], "TX_REJECTED", result)
        self.assertEqual(
            result["message"],
            "Transaction rejected by Tau (custom input validation). "
            "Output: Error: custom stream refused",
        )

    def test_o1_refuses_a_transfer(self):
        self._real_tau_steps()
        patch("commands.sendtx.tau_manager.communicate_with_tau_multi",
              return_value={1: tau_defs.TAU_VALUE_ZERO}).start()
        result = sendtx.queue_transaction(json.dumps(self._transfer_tx()))
        self.assertEqual(result["code"], "TX_REJECTED", result)
        self.assertTrue(
            result["message"].startswith("Transaction rejected by Tau logic for transfer #1 "),
            result,
        )
        self.assertEqual(result["details"], {"transfer_index": 1})

    def test_a_garbage_fee_of_a_transfer_step(self):
        self._real_tau_steps()
        patch("commands.sendtx.tau_manager.communicate_with_tau_multi",
              return_value={1: tau_defs.TAU_VALUE_ONE, 9: "garbage"}).start()
        result = sendtx.queue_transaction(json.dumps(self._transfer_tx()))
        self.assertEqual(result["code"], "FEE_RULE_ERROR", result)
        self.assertTrue(result["message"].startswith("Consensus fee rule failure: "), result)

    def test_a_value_error_in_the_steps_is_invalid_params(self):
        self._real_tau_steps()
        patch("commands.sendtx._admission_i2",
              side_effect=ValueError("synthetic balance read")).start()
        result = sendtx.queue_transaction(json.dumps(self._transfer_tx()))
        self.assertEqual(result["code"], "INVALID_PARAMS", result)
        self.assertEqual(
            result["message"], "Could not process transaction. synthetic balance read",
        )

    def test_an_in_process_fee_query_failure_keeps_the_estimate(self):
        self._real_tau_steps()
        patch("commands.sendtx.tau_manager.communicate_with_tau_multi",
              side_effect=RuntimeError("synthetic fee query failure")).start()
        tx = self._base_tx()
        result = sendtx.queue_transaction(json.dumps(tx), dry_run=True)
        self.assertTrue(result["ok"], result)
        self.assertNotIn("estimated_fee", result)
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertTrue(result["ok"], result)
        self.assertEqual(db.get_mempool_entry(result["tx_hash"])["estimated_fee"], 0)

    # --- Issue #23 part 2: admission codes survive to the envelope ---------

    def test_admission_code_and_details_reach_the_client(self):
        """A structured admission rejection is forwarded verbatim, not flattened
        into the blanket TX_REJECTED that every admission failure used to get."""
        from consensus.admission import AdmissionResult

        rejection = AdmissionResult(
            False,
            error="update_id abc already exists in lifecycle state: pending",
            code="DUPLICATE_UPDATE",
            details={"update_id": "d" * 64, "lifecycle_state": "pending"},
        )
        patch("consensus.admission.validate_mempool_admission",
              lambda *a, **k: rejection).start()

        result = sendtx.queue_transaction(json.dumps(self._base_tx()))

        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "DUPLICATE_UPDATE")
        self.assertEqual(result["details"]["update_id"], "d" * 64)
        self.assertEqual(result["details"]["lifecycle_state"], "pending")

    def test_unmarked_admission_rejection_still_maps_to_tx_rejected(self):
        from consensus.admission import AdmissionResult

        patch("consensus.admission.validate_mempool_admission",
              lambda *a, **k: AdmissionResult(False, error="nope")).start()

        result = sendtx.queue_transaction(json.dumps(self._base_tx()))

        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "TX_REJECTED")
        self.assertNotIn("details", result)

    # --- Issue #23 part 3: update_id in the success envelope ----------------
    # Admission already derives it (the same compute_update_id getupdateid uses)
    # and returns it on the result; sendtx was discarding it, so a wallet had to
    # make a second round trip to learn what it had just proposed.

    def _update_tx(self, revisions=None, activate_at=100000):
        tx = {
            "tx_type": "consensus_rule_update",
            "sender_pubkey": SENDER,
            "sequence_number": chain_state.get_sequence_number(SENDER),
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            "rule_revisions": revisions or ["always (o9[t]:bv[24] = {#x000005}:bv[24])."],
            "activate_at_height": activate_at,
            "fee_limit": "0",
        }
        msg = sendtx._get_signing_message_bytes(tx)
        tx["signature"] = _bls.Sign(SK_SENDER, _hashlib.sha256(msg).digest()).hex()
        return tx

    def test_update_id_returned_and_matches_canonical_derivation(self):
        from consensus.serialization import compute_update_id
        patch("consensus.admission._open_governance_admission", lambda: True).start()

        tx = self._update_tx()
        result = sendtx.queue_transaction(json.dumps(tx))
        self.assertTrue(result["ok"], msg=str(result))

        expected = compute_update_id(tx["rule_revisions"], tx["activate_at_height"], None).hex()
        self.assertEqual(result["update_id"], expected)

    def test_update_id_reaches_the_wire_envelope(self):
        patch("consensus.admission._open_governance_admission", lambda: True).start()
        tx = self._update_tx()

        raw = sendtx.execute(f"sendtx {json.dumps(tx)}", None)
        envelope = json.loads(raw)

        self.assertEqual(envelope["status"], "ok", msg=raw)
        self.assertEqual(len(envelope["data"]["update_id"]), 64)
        self.assertEqual(len(envelope["data"]["tx_hash"]), 64)

    def test_user_tx_success_has_no_update_id(self):
        result = sendtx.queue_transaction(json.dumps(self._base_tx()))
        self.assertTrue(result["ok"], msg=str(result))
        self.assertNotIn("update_id", result)

    def test_user_tx_envelope_has_no_update_id(self):
        # Separate test rather than a second submission in the one above: the
        # sequence number is already consumed by then, so a resubmit would fail
        # on INVALID_SEQUENCE and assert nothing about update_id.
        raw = sendtx.execute(f"sendtx {json.dumps(self._base_tx())}", None)
        envelope = json.loads(raw)
        self.assertEqual(envelope["status"], "ok", msg=raw)
        self.assertNotIn("update_id", envelope["data"])


if __name__ == "__main__":
    unittest.main()
