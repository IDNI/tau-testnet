import unittest
import os
import shutil
import tempfile
import json
import time
import sys

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
import db
from bls_keys import SK_ALICE, SK_BOB, pubkey_hex, sign_tx

# Mock blake3 if missing (for test environment)
# try:
import blake3
# except ImportError:
#     from unittest.mock import MagicMock
#     mock_blake3 = MagicMock()
#     mock_hasher = MagicMock()
#     mock_hasher.digest.return_value = b'\x00' * 32
#     mock_hasher.hexdigest.return_value = "0" * 64
#     # mock blake3.blake3(data).digest()
#     mock_blake3.blake3.return_value = mock_hasher
#     sys.modules["blake3"] = mock_blake3
#     print("[TEST] Mocked blake3 module")

class TestGhostTx(unittest.TestCase):
    def setUp(self):
        # Use a temporary DB
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "test_ghost_tx.db")
        config.STRING_DB_PATH = self.test_db
        db._db_conn = None # Force re-init
        db.init_db()

    def tearDown(self):
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_mempool_reservation_isolation(self):
        print("\n[TEST] Verifying Mempool Reservation Isolation (Ghost TX Fix)...")
        
        # 1. Add Initial Transaction (TX A)
        payload_a = json.dumps({"id": "tx_a", "sender": "Alice"})
        db.add_mempool_tx(payload_a, "hash_a", 1000)
        print("[TEST] Added TX A")

        # 2. Miner: Reserve Transactions (Snapshot)
        reserved = db.reserve_mempool_txs(limit=10)
        print(f"[TEST] Miner reserved {len(reserved)} transactions")
        
        self.assertEqual(len(reserved), 1, "Should have reserved 1 transaction")
        self.assertEqual(reserved[0]['tx_hash'], "hash_a", "Reserved TX should be A")
        
        # 3. Simulate "Ghost Transaction" Arrival (TX B)
        # This occurs while Miner is "working" (has reserved A)
        payload_b = json.dumps({"id": "tx_b", "sender": "Bob"})
        db.add_mempool_tx(payload_b, "hash_b", 2000)
        print("[TEST] Added TX B (Ghost Candidate) during mining window")

        # 4. Verify TX B is Pending (Not Reserved)
        cur = db._db_conn.cursor()
        cur.execute("SELECT status FROM mempool WHERE tx_hash='hash_b'")
        status_b = cur.fetchone()[0]
        self.assertEqual(status_b, "pending", "TX B must remain 'pending' and not be affected by current mining batch")
        
        # 5. Simulate Miner Cleanup (Atomic Commit)
        # Miner deletes ONLY what it processed (TX A)
        ids_to_remove = [r['id'] for r in reserved]
        db.remove_transactions(ids_to_remove)
        print(f"[TEST] Miner removed processed IDs: {ids_to_remove}")

        # 6. Verify State Safety
        # TX A should be gone (mined)
        cur.execute("SELECT count(*) FROM mempool WHERE tx_hash='hash_a'")
        count_a = cur.fetchone()[0]
        self.assertEqual(count_a, 0, "TX A should be removed after mining")
        
        # TX B should REMAIN (Safe from data loss)
        cur.execute("SELECT count(*) FROM mempool WHERE tx_hash='hash_b'")
        count_b = cur.fetchone()[0]
        self.assertEqual(count_b, 1, "TX B must survive the mining process")
        
        print("[TEST] SUCCESS: Ghost TX B was preserved!")



from unittest.mock import MagicMock, patch
from commands import createblock

class TestGhostTxIntegration(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "test_ghost_integration.db")
        config.DB_PATH = self.test_db
        config.STRING_DB_PATH = self.test_db # Ensure db.py uses this
        
        # Reset DB connection
        db._db_conn = None
        db.init_db()
        
        # Set dummy miner key for block creation
        self.original_privkey = config.MINER_PRIVKEY
        config.MINER_PRIVKEY = "0" * 63 + "1"
        
        # Reset Chain State (Important for isolation)
        import chain_state
        from consensus.governance import ConsensusLifecycleManager
        chain_state._balances = {}
        chain_state._sequence_numbers = {}
        chain_state._application_rules_state = ""
        # A prior test that loaded genesis leaves active_validators populated on
        # the module-global lifecycle manager; create_block_from_mempool's PoA
        # gate would then refuse to propose (our dummy miner isn't in the set)
        # and return {"message": ...} with no 'transactions'. Reset to a fresh
        # empty manager, matching the module-load default.
        chain_state._lifecycle_manager = ConsensusLifecycleManager()
        
    def tearDown(self):
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)
        config.MINER_PRIVKEY = self.original_privkey

    @patch('commands.createblock.tau_manager')
    def test_rule_change_and_rejection(self, mock_tau):
        # Mock Tau Manager
        mock_tau.tau_ready.is_set.return_value = True
        # Side effect to simulate Tau returning a spec update or createblock capturing it
        def tau_side_effect(**kwargs):
            if kwargs.get('rule_text'):
                # Simulate Tau accepting the rule
                return "Success"
            return "Success"
        mock_tau.communicate_with_tau.side_effect = tau_side_effect
        
        # We also need to mock chain_state.get_rules_state() to return "rule X" 
        # AFTER it's supposedly updated. 
        # But `createblock` sets `temp_rules` by calling `chain_state.get_rules_state()` 
        # if `communicate_with_tau` succeeds (assuming it emits "Updated spec" or we fetch it).
        
        # In createblock.py:
        # res = tau_manager.communicate_with_tau(rule_text=rule_op...)
        # if "error" not in res:
        #      temp_rules = chain_state.get_rules_state()
        
        # So we need to patch chain_state.get_rules_state to return "rule X" when called inside execution.
        # However, chain_state is imported both in test and in createblock.
        
        with patch('chain_state.get_rules_state', return_value="always ( o13[t]:bv[24] = i1[t]:bv[24] )."), \
             patch('chain_state.get_application_rules_state', return_value="always ( o13[t]:bv[24] = i1[t]:bv[24] )."), \
             patch('consensus.engine.TauConsensusEngine.query_eligibility', return_value=True), \
             patch('consensus.engine.TauConsensusEngine.verify_block_header', return_value=True), \
             patch('consensus.engine.tau_manager.tau_ready.is_set', return_value=True), \
             patch('consensus.engine.tau_manager.communicate_with_tau', side_effect=tau_side_effect), \
             patch('consensus.engine.tau_manager.communicate_with_tau_multi', return_value={}), \
             patch('chain_state.tau_manager.tau_ready.wait', return_value=True):
             
             print("\n[TEST] Verifying Rule Changes & Rejection Logic (Integration)...")
            
             # 1. Test Rule Application
             # Insert TX with Rule
             payload_rule = json.dumps(sign_tx({
                 "sender_pubkey": pubkey_hex(SK_ALICE),
                 "sequence_number": 0,
                 "expiration_time": int(time.time() + 3600),
                 "expire_at_height": 5000,
                 "operations": {"0": "always ( o13[t]:bv[24] = i1[t]:bv[24] )."}
             }, SK_ALICE))
             db.add_mempool_tx(payload_rule, "hash_rule", 1000)
             
             # Run Mining
             block_res = createblock.create_block_from_mempool()
        
        # Verify Block
        self.assertEqual(len(block_res['transactions']), 1)
        self.assertNotEqual(block_res['header']['state_hash'], "", "State hash must be set")
        
        # Verify Global State (simulating next block effect)
        import chain_state
        self.assertEqual(chain_state._application_rules_state, "always ( o13[t]:bv[24] = i1[t]:bv[24] ).")
        
        print("[TEST] Rule correctly applied and state hash updated.")
        
        # 2. Test Rejection (No Balance)
        # Insert TX with the expected sequence from a sender that has no coins
        bad_sender = pubkey_hex(SK_BOB)
        payload_bad = json.dumps(sign_tx({
            "sender_pubkey": bad_sender,
            "sequence_number": 0,
            "expiration_time": int(time.time() + 3600),
            "expire_at_height": 5000,
            "operations": {"1": [[bad_sender, pubkey_hex(SK_ALICE), "10"]]}
        }, SK_BOB))
        db.add_mempool_tx(payload_bad, "hash_bad", 2000)

        # Run Mining. This must stay inside the patch context: a tx rejected at
        # apply is only disposed of once the block carrying that verdict is
        # actually persisted. If the block does not land, the verdict belongs to
        # a parent state the chain never adopted, so the mempool is left intact.
        with patch('consensus.engine.TauConsensusEngine.query_eligibility', return_value=True), \
             patch('consensus.engine.TauConsensusEngine.verify_block_header', return_value=True), \
             patch('consensus.engine.tau_manager.tau_ready.is_set', return_value=True), \
             patch('consensus.engine.tau_manager.communicate_with_tau', side_effect=tau_side_effect), \
             patch('consensus.engine.tau_manager.communicate_with_tau_multi', return_value={}), \
             patch('chain_state.tau_manager.tau_ready.wait', return_value=True):
            block_res = createblock.create_block_from_mempool()

        # Verify Block (Should be empty or contain message)
        # Our logic returns dict with "message" if empty block is created/skipped
        if "transactions" in block_res:
             self.assertEqual(len(block_res['transactions']), 0, "Bad TX should be rejected")
        else:
             self.assertIn("message", block_res)

        # Verify Mempool is clean (Rejected TX should be removed)
        cur = db._db_conn.cursor()
        cur.execute("SELECT count(*) FROM mempool")
        count = cur.fetchone()[0]
        self.assertEqual(count, 0, "Rejected TX should be removed from mempool")
        self.assertEqual(
            (db.get_dropped_tx("hash_bad") or {}).get("reason"), "rejected",
            "a tx disposed with a persisted block must be recorded as rejected",
        )
        self.assertIn(
            "Transfer balance state failed (insufficient)",
            db.get_dropped_tx("hash_bad")["reject_detail"] or "",
        )

        print("[TEST] Rejected TX was correctly removed.")

if __name__ == '__main__':
    unittest.main()
