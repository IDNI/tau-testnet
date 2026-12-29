import shutil, tempfile
import unittest, os, sys, json, time
from unittest.mock import patch, MagicMock

# Add project root
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import config
from commands import sendtx, createblock
from consensus.engine import TauConsensusEngine
import chain_state, db, block, tau_defs
from bls_keys import SK_ALICE, SK_BOB, pubkey_hex, sign_payload, sign_tx
from stream_text import bare

SENDER = pubkey_hex(SK_ALICE)


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


_needs_native = unittest.skipUnless(_native_available(), "native tau module not built")

class TestConsensusTime(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "test_consensus_time_db.sqlite")
        self.original_db = config.STRING_DB_PATH
        config.set_database_path(self.test_db)
        self.addCleanup(setattr, db, "_db_conn", db._db_conn)
        db._db_conn = None
        
        chain_state._balances.clear()
        chain_state._sequence_numbers.clear()
        db.init_db()
        chain_state.load_genesis("data/genesis.json")
        db.clear_mempool()
        patch('commands.sendtx.validate_bls_pubkey', return_value=None).start()
        patch('commands.createblock._BLS_AVAILABLE', True).start()
        patch('block.bls_signing_available', return_value=True).start()
        patch('consensus.engine.TauConsensusEngine.verify_block_header', return_value=True).start()

    def tearDown(self):
        patch.stopall()
        if db._db_conn:
            db._db_conn.close(); db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)
        config.set_database_path(self.original_db)

    def test_mempool_rejects_reserved_streams(self):
        """Test that sendtx rejects transactions attempting to use reserved stream 5."""
        tx = {
            "sender_pubkey": SENDER,
            "sequence_number": 0,
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            "operations": {
                "5": "1234567890"  # Attempting to inject consensus time!
            },
            "fee_limit": "0",
        }
        res = sendtx.queue_transaction(json.dumps(sign_payload(tx, SK_ALICE)))
        self.assertFalse(res["ok"], f"Got: {res}")
        self.assertEqual(res["code"], "TX_INVALID")
        self.assertIn("operation key '5'", res["message"])
        self.assertEqual(len(db.get_mempool_txs()), 0)

    @patch('tau_manager.is_force_test_enabled', return_value=False)
    @patch('tau_manager.communicate_with_tau_multi')
    @patch('tau_manager.tau_ready')
    def test_admission_injects_advisory_i5(self, mock_ready, mock_multi, mock_force):
        """queue_transaction feeds the advisory next-block timestamp on i5 per transfer
        so time-lock o5 rules can pre-check at admission (apply is authoritative)."""
        mock_ready.is_set.return_value = True
        mock_multi.return_value = {1: "1", 5: "1"}  # o1 success flag, o5 allow
        chain_state._balances[SENDER] = 100000

        tip = db.get_canonical_head_block()["header"]["timestamp"]
        clock = tip + 1000
        recipient = pubkey_hex(SK_BOB)
        tx = {
            "sender_pubkey": SENDER,
            "sequence_number": chain_state.get_sequence_number(SENDER),
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            "operations": {"1": [[SENDER, recipient, "1"]]},
            "fee_limit": "1000",
        }
        with patch("consensus.facade.time", MagicMock(time=MagicMock(return_value=clock))):
            res = sendtx.queue_transaction(json.dumps(sign_payload(tx, SK_ALICE)))
        self.assertTrue(res["ok"], f"queue failed: {res}")

        transfer_inputs = [
            c.kwargs.get("input_stream_values", {})
            for c in mock_multi.call_args_list
            if 1 in c.kwargs.get("input_stream_values", {})
        ]
        self.assertTrue(transfer_inputs, "no per-transfer Tau call captured")
        self.assertIn(5, transfer_inputs[0], "i5 not injected at admission")
        self.assertEqual(transfer_inputs[0][5], str(max(tip, clock)))

    def _queue_transfer_less_tx_at(self, clock):
        chain_state._balances[SENDER] = 100000
        tx = {
            "sender_pubkey": SENDER,
            "sequence_number": chain_state.get_sequence_number(SENDER),
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            "operations": {"20": "custom_data"},
            "fee_limit": "1000",
        }
        with patch("consensus.facade.time", MagicMock(time=MagicMock(return_value=clock))):
            res = sendtx.queue_transaction(json.dumps(sign_payload(tx, SK_ALICE)))
        self.assertTrue(res["ok"], f"queue failed: {res}")

    @patch('tau_manager.is_force_test_enabled', return_value=False)
    @patch('tau_manager.communicate_with_tau_multi', return_value={9: "0"})
    @patch('tau_manager.communicate_with_tau', return_value="ok")
    @patch('tau_manager.tau_ready')
    def test_fee_estimate_i5_takes_admission_clock(self, mock_ready, mock_tau, mock_multi, mock_force):
        mock_ready.is_set.return_value = True
        tip = db.get_canonical_head_block()["header"]["timestamp"]
        clock = tip + 1000
        self._queue_transfer_less_tx_at(clock)

        fee_inputs = [
            c.kwargs.get("input_stream_values", {})
            for c in mock_multi.call_args_list
            if 12 in c.kwargs.get("input_stream_values", {})
        ]
        self.assertEqual(len(fee_inputs), 1, "no fee-query Tau call captured")
        self.assertEqual(fee_inputs[0][5], str(clock))

    @patch('tau_manager.is_force_test_enabled', return_value=False)
    @patch('tau_admission.open_context')
    @patch('tau_admission.enabled', return_value=True)
    def test_unified_context_i5_takes_admission_clock(self, mock_enabled, mock_open, mock_force):
        context = mock_open.return_value
        context.step.return_value = {9: "0"}
        tip = db.get_canonical_head_block()["header"]["timestamp"]
        clock = tip + 1000
        self._queue_transfer_less_tx_at(clock)

        unified_inputs = [
            c.args[0] for c in context.step.call_args_list if 12 not in c.args[0]
        ]
        self.assertEqual(len(unified_inputs), 1, "no unified custom step captured")
        self.assertIn(20, unified_inputs[0])
        self.assertEqual(unified_inputs[0][5], str(clock))

    @patch('tau_manager.communicate_with_tau_multi')
    @patch('tau_manager.communicate_with_tau')
    @patch('tau_manager.tau_ready')
    @patch('chain_state.get_rules_state', return_value="rules")
    def test_createblock_injects_timestamp(self, mock_get_rules, mock_ready, mock_tau, mock_tau_multi):
        """Test that createblock.execute_batch dynamically injects the block_timestamp into the Tau evaluation maps."""
        mock_ready.is_set.return_value = True
        mock_tau.return_value = "1" # Success output for transfers
        mock_tau_multi.return_value = {1: "1"} # Success output for transfers multi
        
        sender = pubkey_hex(SK_ALICE)
        tx = sign_payload({
            "sender_pubkey": sender,
            "sequence_number": chain_state.get_sequence_number(sender),
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            "operations": {
                "1": [[sender, pubkey_hex(SK_BOB), "1"]],
                "20": "custom_data"
            },
            "fee_limit": "0",
        }, SK_ALICE)
        
        # Give the sender some funds
        chain_state._balances[sender] = 100
        
        block_timestamp = int(time.time())
        final_txs, final_reserved_ids, final_rules, final_balances, final_sequences = createblock.execute_batch([tx], [1], block_timestamp)
        
        self.assertEqual(len(final_txs), 1)
        # Verify the call to tau_manager.communicate_with_tau_multi
        # It should have been called with input_stream_values containing i5
        mock_tau_multi.assert_called()
        call_kwargs = mock_tau_multi.call_args.kwargs
        input_args = call_kwargs.get("input_stream_values", {})
        
        # Verify custom payload (stream 7) was injected
        self.assertIn(20, input_args)
        self.assertEqual(input_args[20], ["custom_data"])
        
        # Verify unified injection of block timestamp (stream 5)
        self.assertIn(5, input_args)
        self.assertEqual(input_args[5], str(block_timestamp))
        
    @patch('tau_manager.communicate_with_tau')
    @patch('tau_manager.tau_ready')
    def test_poa_engine_injects_timestamp(self, mock_ready, mock_tau):
        """Test that consensus.engine.apply dynamically injects the block.header.timestamp exactly like mining."""
        mock_ready.is_set.return_value = True
        mock_tau.return_value = "1"
        
        engine = TauConsensusEngine()
        timestamp = 1700000000
        
        sender = pubkey_hex(SK_ALICE)
        tx = sign_tx({
            "sender_pubkey": sender,
            "sequence_number": chain_state.get_sequence_number(sender),
            "operations": {
                "1": [[sender, pubkey_hex(SK_BOB), "1"]],
                "20": "custom_data"
            },
        }, SK_ALICE)
        
        snap = chain_state.TauStateSnapshot(
            state_hash="0"*64,
            tau_bytes=b"rules",
            metadata={}
        )
        
        chain_state._balances[sender] = 100
        chain_state._sequence_numbers[sender] = 0
        
        # Apply replay transaction
        engine.apply(snap, [tx], timestamp, target_sequences={sender: 0})
        
        # Verify communicate_with_tau was called to validate semantic parity
        mock_tau.assert_called()
        call_kwargs = mock_tau.call_args.kwargs
        input_args = call_kwargs.get("input_stream_values", {})
        
        self.assertIn(20, input_args)
        self.assertEqual(input_args[20], ["custom_data"])
        
        # Replay must exactly use the passed-in block timestamp
        self.assertIn(5, input_args)
        self.assertEqual(input_args[5], str(timestamp))

    @_needs_native
    def test_complex_rule_temporary_spending_limit(self):
        """Test the 'Temporary Spending Limit' example from app.js."""
        import tempfile
        import os
        from tau_native import TauInterface
        
        i1, i3, i5 = (bare(k) for k in
                      ("transfer.amount", "transfer.sender", "transfer.time"))
        o5 = bare("policy")
        rule = f"""always (
  ({i3} = {{#x1111}}:bv[16]) ->
  (
    ({i5} < {{1800000000}}:bv[64] && {i1} > {{5000}}:bv[24] ? {o5} = {{0}}:bv[16] :
      (!({i5} < {{1800000000}}:bv[64]) && {i1} > {{500}}:bv[24] ? {o5} = {{0}}:bv[16] : {o5} = {{1}}:bv[16]))
  )
)."""
        
        fd, path = tempfile.mkstemp(suffix=".tau")
        with os.fdopen(fd, 'w') as f:
            f.write(rule)
            
        try:
            interface = TauInterface(path)
            
            # Phase 1: timestamp < 1800000000, amt = 4000 (Should Pass)
            res = interface.communicate(
                target_output_stream_index=5,
                input_stream_values={3: ["#x1111"], 5: ["1700000000"], 1: ["4000"]}
            )
            self.assertNotIn("0", res.split())
            
            # Phase 1: timestamp < 1800000000, amt = 6000 (Should Block)
            res = interface.communicate(
                target_output_stream_index=5,
                input_stream_values={3: ["#x1111"], 5: ["1700000000"], 1: ["6000"]}
            )
            self.assertIn("0", res.split())
    
            # Phase 2: timestamp >= 1800000000, amt = 600 (Should Block)
            res = interface.communicate(
                target_output_stream_index=5,
                input_stream_values={3: ["#x1111"], 5: ["1900000000"], 1: ["600"]}
            )
            self.assertIn("0", res.split())
    
            # Phase 2: timestamp >= 1800000000, amt = 400 (Should Pass)
            res = interface.communicate(
                target_output_stream_index=5,
                input_stream_values={3: ["#x1111"], 5: ["1900000000"], 1: ["400"]}
            )
            self.assertNotIn("0", res.split())
        finally:
            os.remove(path)

    @_needs_native
    def test_complex_rule_time_decaying_multisig(self):
        """Test the 'Time-Decaying Multi-Signature Vault' example from app.js."""
        import tempfile
        import os
        from tau_native import TauInterface
        
        i3, i5, i6 = (bare(k) for k in
                      ("transfer.sender", "transfer.time", "block.height"))
        o5 = bare("policy")
        rule = f"""always (
  ({i3} = {{#x1111}}:bv[16]\x20
   && {i5} < {{1800000000}}:bv[64]
   && !({i6} = {{#x2222}}:bv[16]))\x20
  ? {o5} = {{0}}:bv[16] : {o5} = {{1}}:bv[16]
)."""
        # Note: Using :bv[16] for 3 and 6 to fit quick test compilation instead of 384
        
        fd, path = tempfile.mkstemp(suffix=".tau")
        with os.fdopen(fd, 'w') as f:
            f.write(rule)
            
        try:
            interface = TauInterface(path)
            
            # Phase 1: Before expiration, lacking cosigner (Should Block)
            res = interface.communicate(
                target_output_stream_index=5,
                input_stream_values={3: ["#x1111"], 5: ["1700000000"], 6: ["#x3333"]} # Wrong cosigner
            )
            self.assertIn("0", res.split())
            
            # Phase 1: Before expiration, WITH cosigner (Should Pass)
            res = interface.communicate(
                target_output_stream_index=5,
                input_stream_values={3: ["#x1111"], 5: ["1700000000"], 6: ["#x2222"]} # Correct cosigner
            )
            self.assertNotIn("0", res.split())
            
            # Phase 2: AFTER expiration, lacking cosigner (Should Pass)
            res = interface.communicate(
                target_output_stream_index=5,
                input_stream_values={3: ["#x1111"], 5: ["1900000000"], 6: ["#x0000"]} # No cosigner
            )
            self.assertNotIn("0", res.split())
        finally:
            os.remove(path)

if __name__ == '__main__':
    unittest.main()
