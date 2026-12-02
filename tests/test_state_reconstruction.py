import contextlib
import unittest
import unittest.mock
from unittest.mock import patch
import os
import json
import tempfile
import sys

import tau_manager
import tau_defs
import random

# Ensure project root is on sys.path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from chain_state import rebuild_state_from_blockchain, get_balance, get_sequence_number, GENESIS_BALANCE
from block import Block
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex, sign_payload
from conftest import stop_tau_manager_thread
from state_hash_helpers import ChainStates
from db import init_db, add_block, clear_mempool
import config
import chain_state
import db

# Above the fee of the genesis fee rule, so the real engine accepts each tx.
FEE_LIMIT = "1000"
PROPOSER = "a" * 96


class TestStateReconstruction(unittest.TestCase):
    
    def start_tau(self, force_native=False):
        """Start Tau process via tau_manager in a background thread and wait until it's ready."""
        self._prev_tau_force_test = os.environ.get("TAU_FORCE_TEST", "1")
        if force_native:
            os.environ["TAU_FORCE_TEST"] = "0"
        # The node registers this handler at start, so a rule step lands.
        self._prev_rules_handler = tau_manager._rules_handler
        tau_manager.set_rules_handler(chain_state.save_effective_tau_spec)
        tau_manager.tau_ready.clear()
        self.tau_thread = tau_manager.start_manager_thread()
        ready = tau_manager.tau_ready.wait(timeout=60)
        if not ready:
            self.stop_tau()
            self.fail("Tau process failed to become ready within 60 seconds.")

    def stop_tau(self):
        """Request Tau shutdown and wait for the background thread to exit."""
        try:
            if hasattr(self, 'tau_thread'):
                if not stop_tau_manager_thread(self.tau_thread):
                    raise AssertionError("the Tau manager thread did not stop")
            else:
                tau_manager.request_shutdown()
        finally:
            # start_and_manage_tau_process leaves tau_test_mode=True after a
            # TAU_FORCE_TEST run; reset it so later tests (e.g. sendtx's isolated
            # compile path) don't see stale test-mode state.
            tau_manager.tau_test_mode = False
            tau_manager.set_rules_handler(getattr(self, "_prev_rules_handler", None))
            os.environ["TAU_FORCE_TEST"] = getattr(self, "_prev_tau_force_test", "1")
    def setUp(self):
        """Set up a temporary database for testing state reconstruction."""
        # Rebuilds start from a fresh manager; nine rules need more room than the defaults give.
        from dataclasses import replace
        from consensus.governance import DEFAULT_SHARED_RULE_LIMITS
        roomy = replace(DEFAULT_SHARED_RULE_LIMITS, occurrences=100, total_nodes=1000)
        limits_patch = unittest.mock.patch("consensus.governance.DEFAULT_SHARED_RULE_LIMITS", roomy)
        limits_patch.start()
        self.addCleanup(limits_patch.stop)
        # Create a temporary database file
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix='.sqlite')
        os.close(self.temp_db_fd)  # Close the file descriptor, but keep the path
        
        # Configure the database path for testing
        self.original_db_path = config.STRING_DB_PATH
        config.set_database_path(self.temp_db_path)
        
        # Clear any existing module state
        if hasattr(chain_state, '_balances'):
            chain_state._balances.clear()
        if hasattr(chain_state, '_sequence_numbers'):
            chain_state._sequence_numbers.clear()
        
        # Initialize fresh database
        import db
        db._db_conn = None  # Force reconnect
        init_db()
        clear_mempool()
        chain_state.load_genesis("data/genesis.json")

        # Sample accounts for testing; every sender signs its transactions for real.
        self.addr1 = pubkey_hex(SK_ALICE)
        self.addr2 = pubkey_hex(SK_BOB)
        self.addr3 = pubkey_hex(SK_CAROL)
        self._sk = {self.addr1: SK_ALICE, self.addr2: SK_BOB, self.addr3: SK_CAROL}

        # These tests build synthetic histories on a single funded baseline
        # account; pin the rebuild seed accordingly (rebuild seeds from the
        # loaded genesis artifact by default).
        chain_state._genesis_accounts_state = {self.addr1: GENESIS_BALANCE}
        chain_state._balances[self.addr1] = GENESIS_BALANCE
        self.states = ChainStates(db.get_genesis_hash())

        from unittest.mock import patch
        self.verify_patch = patch('consensus.engine.TauConsensusEngine.verify_block_header', return_value=True)
        self.verify_patch.start()
    
    def tearDown(self):
        """Clean up the temporary database."""
        self.verify_patch.stop()

        # A live manager thread reads the database that this tearDown closes.
        if hasattr(self, 'tau_thread'):
            self.stop_tau()
        elif tau_manager.tau_ready.is_set():
            try:
                tau_manager.request_shutdown()
            except Exception:
                pass
        tau_manager.tau_test_mode = False
        # Restore original database path
        config.set_database_path(self.original_db_path)
        
        # Close database connections if they exist
        import db
        if hasattr(db, '_db_conn') and db._db_conn is not None:
            db._db_conn.close()
            db._db_conn = None
        
        # Remove temporary database file
        if os.path.exists(self.temp_db_path):
            os.remove(self.temp_db_path)
    
    def add_block_and_set_head(self, block):
        """Adds a block and sets it as the canonical head in the DB, allowing rebuild state to find it."""
        from db import _db_conn, _db_lock
        with self.rule_landed_patch():
            self.states.seal(block)
        add_block(block)
        with _db_lock:
            _db_conn.execute('INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)', ('canonical_head_hash', block.block_hash))
            _db_conn.execute('INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)', ('canonical_head_number', str(block.header.block_number)))
            _db_conn.commit()
        chain_state._canonical_head_hash = block.block_hash
    
    def create_test_transaction(self, sender_pubkey, sequence_number, transfers=None, rules=None,
                                fee_limit=FEE_LIMIT):
        """Helper to create a test transaction."""
        operations = {}
        if rules:
            operations["0"] = rules
        if transfers:
            operations["1"] = transfers
        
        return sign_payload({
            "sender_pubkey": sender_pubkey,
            "sequence_number": sequence_number,
            "expiration_time": 9999999999,  # Far in the future
            "operations": operations,
            "fee_limit": fee_limit,
        }, self._sk[sender_pubkey])

    def fund(self, address, amount):
        """Give an extra account a genesis balance, so that it can pay its fees."""
        chain_state._genesis_accounts_state[address] = amount
        chain_state._balances[address] = amount

    def rule_landed_patch(self):
        """The mock evaluator runs no rules handler, so no rule lands there.

        The seal of a stored block and the rebuild use the same patch, so they give the same state hash.
        """
        if tau_manager.tau_test_mode:
            return patch("consensus.engine._application_rule_landed", return_value=True)
        return contextlib.nullcontext()

    def rebuild_and_read_receipts(self):
        """Rebuild the state. Give the fee of each sender and the receipt of each rejected transaction."""
        from consensus import engine as consensus_engine

        real_apply = consensus_engine.TauConsensusEngine.apply
        fees = {}
        rejected = {}

        def apply_and_read_receipts(engine, snapshot, transactions, *args, **kwargs):
            result = real_apply(engine, snapshot, transactions, *args, **kwargs)
            for index, tx in enumerate(transactions):
                receipt = result.receipts.get(consensus_engine.tx_receipt_key(tx, index), {})
                sender = tx["sender_pubkey"]
                if any(tx is r for r in result.rejected_transactions):
                    rejected[(sender, tx["sequence_number"])] = receipt
                else:
                    fees[sender] = fees.get(sender, 0) + receipt.get("fee_charged", 0)
            return result

        with self.rule_landed_patch(), patch.object(
            consensus_engine.TauConsensusEngine, "apply", apply_and_read_receipts
        ):
            result = rebuild_state_from_blockchain()
        self.assertTrue(result.ok, result)
        self.assertEqual(get_balance(PROPOSER), sum(fees.values()))
        return fees, rejected

    def rebuild_and_read_fees(self):
        """Rebuild the state, require that each transaction is accepted, and give the fee of each sender."""
        fees, rejected = self.rebuild_and_read_receipts()
        self.assertEqual(rejected, {})
        self.assert_fee_of_each_sender(fees)
        return fees

    def assert_fee_of_each_sender(self, fees):
        """The real engine takes a fee from each sender. The mock takes none."""
        self.assertTrue(fees)
        for sender, fee in fees.items():
            if tau_manager.tau_test_mode:
                self.assertEqual(fee, 0, sender[:10])
            else:
                self.assertGreater(fee, 0, sender[:10])

    def test_a_failed_start_leaves_no_manager_thread(self):
        with patch.object(tau_manager.tau_ready, "wait", return_value=False):
            with self.assertRaises(self.failureException):
                self.start_tau()
        self.assertFalse(self.tau_thread.is_alive())

    def test_a_thread_that_does_not_stop_restores_the_handler(self):
        def known_handler(rule_text):
            pass

        self.addCleanup(tau_manager.set_rules_handler, tau_manager._rules_handler)
        tau_manager.set_rules_handler(known_handler)
        self.start_tau()
        thread = self.tau_thread
        try:
            self.assertIs(tau_manager._rules_handler, chain_state.save_effective_tau_spec)
            with patch.object(thread, "join"), patch.object(thread, "is_alive", return_value=True):
                with self.assertRaisesRegex(AssertionError, "did not stop"):
                    self.stop_tau()
            self.assertIs(tau_manager._rules_handler, known_handler)
            self.assertFalse(tau_manager.tau_test_mode)
        finally:
            thread.join(30)
        self.assertFalse(thread.is_alive())

    def test_reconstruction_empty_blockchain(self):
        """Test state reconstruction when no blocks exist."""
        print("\n=== Testing state reconstruction with empty blockchain ===")
        
        # Rebuild state (should only have genesis)
        rebuild_state_from_blockchain()
        
        # Verify genesis state
        self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE)
        self.assertEqual(get_sequence_number(self.addr1), 0)
        
        # Verify no other balances
        self.assertEqual(get_balance(self.addr2), 0)
        self.assertEqual(get_balance(self.addr3), 0)
    
    def test_reconstruction_single_block(self):
        """Test state reconstruction with a single block containing transfers."""
        print("\n=== Testing state reconstruction with single block ===")
        
        # Create a block with one transaction containing transfers
        tx1 = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=0,
            transfers=[
                [self.addr1, self.addr2, "5"],
                [self.addr1, self.addr3, "3"]
            ]
        )
        
        block_1 = Block.create(
            block_number=1,
            previous_hash=db.get_genesis_hash(),
            transactions=[tx1], proposer_pubkey="a"*96,
            consensus_proof="c"*192,
        )
        self.add_block_and_set_head(block_1)
        
        # Rebuild state
        rebuild_state_from_blockchain()
        
        # Verify final balances
        self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE - 5 - 3)  # 15 - 8 = 7
        self.assertEqual(get_balance(self.addr2), 5)
        self.assertEqual(get_balance(self.addr3), 3)
        
        # Verify sequence numbers
        self.assertEqual(get_sequence_number(self.addr1), 1)  # Incremented after tx
        self.assertEqual(get_sequence_number(self.addr2), 0)
        self.assertEqual(get_sequence_number(self.addr3), 0)
    
    def test_reconstruction_multiple_blocks(self):
        """Test state reconstruction with multiple blocks, each tx has a rule + transfer
        and **every rule is actively confirmed by Tau before reconstruction**."""
        print("\n=== Testing state reconstruction with multiple blocks + Tau confirmations ===")

        # --- Start Tau once for the whole test ---
        self.start_tau()
        try:
            self.fund(self.addr2, 100)
            self.fund(self.addr3, 100)
            BASE_PATTERNS = [
                "{ 3 }:bv[24]",
                "{ 7 }:bv[24]",
                "{ 15 }:bv[24]",
            ]
            random.seed(42)

            def random_pattern() -> str:
                """Return a random pattern from BASE_PATTERNS."""
                return random.choice(BASE_PATTERNS)
            all_rules = []  # keep track for Tau confirmations

            # Simple helper to build a unique rule for index i
            def rule_for(i: int) -> str:
                pat = random_pattern()
                return f"always ((i1[t]:bv[24] = {pat})? o12[t]:bv[24] = {{ 0 }}:bv[24] : o12[t]:bv[24] = i1[t]:bv[24])."

            # -------- Block 0  (sender = addr1) --------
            tx1 = self.create_test_transaction(
                sender_pubkey=self.addr1,
                sequence_number=0,
                transfers=[[self.addr1, self.addr2, "4"]],
                rules=rule_for(0)
            ); all_rules.append(tx1["operations"]["0"])
            tx2 = self.create_test_transaction(
                sender_pubkey=self.addr1,
                sequence_number=1,
                transfers=[[self.addr1, self.addr3, "3"]],
                rules=rule_for(1)
            ); all_rules.append(tx2["operations"]["0"])
            tx3 = self.create_test_transaction(
                sender_pubkey=self.addr1,
                sequence_number=2,
                transfers=[[self.addr1, self.addr2, "3"]],
                rules=rule_for(2)
            ); all_rules.append(tx3["operations"]["0"])
            block_1 = Block.create(
                block_number=1,
                previous_hash=db.get_genesis_hash(),
                transactions=[tx1, tx2, tx3], proposer_pubkey="a"*96,
                consensus_proof="c"*192,
            )
            self.add_block_and_set_head(block_1)

            # -------- Block 1  (sender = addr2) --------
            tx4 = self.create_test_transaction(
                sender_pubkey=self.addr2,
                sequence_number=0,
                transfers=[[self.addr2, self.addr3, "2"]],
                rules=rule_for(3)
            ); all_rules.append(tx4["operations"]["0"])
            tx5 = self.create_test_transaction(
                sender_pubkey=self.addr2,
                sequence_number=1,
                transfers=[[self.addr2, self.addr1, "1"]],
                rules=rule_for(4)
            ); all_rules.append(tx5["operations"]["0"])
            tx6 = self.create_test_transaction(
                sender_pubkey=self.addr2,
                sequence_number=2,
                transfers=[[self.addr2, self.addr3, "3"]],
                rules=rule_for(5)
            ); all_rules.append(tx6["operations"]["0"])
            block_2 = Block.create(
                block_number=2,
                previous_hash=block_1.block_hash,
                transactions=[tx4, tx5, tx6], proposer_pubkey="a"*96,
                consensus_proof="c"*192,
            )
            self.add_block_and_set_head(block_2)

            # -------- Block 2  (sender = addr3) --------
            tx7 = self.create_test_transaction(
                sender_pubkey=self.addr3,
                sequence_number=0,
                transfers=[[self.addr3, self.addr1, "2"]],
                rules=rule_for(6)
            ); all_rules.append(tx7["operations"]["0"])
            tx8 = self.create_test_transaction(
                sender_pubkey=self.addr3,
                sequence_number=1,
                transfers=[[self.addr3, self.addr2, "2"]],
                rules=rule_for(7)
            ); all_rules.append(tx8["operations"]["0"])
            tx9 = self.create_test_transaction(
                sender_pubkey=self.addr3,
                sequence_number=2,
                transfers=[[self.addr3, self.addr1, "1"]],
                rules=rule_for(8)
            ); all_rules.append(tx9["operations"]["0"])
            block_3 = Block.create(
                block_number=3,
                previous_hash=block_2.block_hash,
                transactions=[tx7, tx8, tx9], proposer_pubkey="a"*96,
                consensus_proof="c"*192,
            )
            self.add_block_and_set_head(block_3)

            # --- Send EVERY rule to Tau and expect non‑zero confirmations ---
            for idx, rule in enumerate(all_rules, start=1):
                confirmation = tau_manager.communicate_with_tau(rule, target_output_stream_index=0)
                self.assertNotEqual(
                    confirmation, tau_defs.TAU_VALUE_ZERO,
                    f"Tau confirmation for rule #{idx} should not be logical zero. Got: {confirmation}"
                )

            # -------- Rebuild & Assertions --------
            fees = self.rebuild_and_read_fees()

            # Net change: -6 for addr1, +3 for the others, minus the fees.
            self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE - 6 - fees[self.addr1])
            self.assertEqual(get_balance(self.addr2), 100 + 3 - fees[self.addr2])
            self.assertEqual(get_balance(self.addr3), 100 + 3 - fees[self.addr3])

            # Each address sent exactly 3 tx, so sequence # should be 3
            self.assertEqual(get_sequence_number(self.addr1), 3)
            self.assertEqual(get_sequence_number(self.addr2), 3)
            self.assertEqual(get_sequence_number(self.addr3), 3)
        finally:
            # Ensure Tau is shut down even if assertions fail
            self.stop_tau()
    
    def test_reconstruction_with_invalid_transactions(self):
        """Test state reconstruction handles invalid transactions gracefully."""
        print("\n=== Testing state reconstruction with invalid transactions ===")
        
        # Create a block with valid and invalid transactions
        valid_tx = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=0,
            transfers=[[self.addr1, self.addr2, "5"]]
        )
        
        # Invalid transaction: insufficient funds (amount exceeds remaining balance)
        invalid_tx = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=1,
            transfers=[[self.addr1, self.addr3, str(GENESIS_BALANCE + 100)]]
        )
        
        # Transaction with invalid amount format
        invalid_amount_tx = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=1,
            transfers=[[self.addr1, self.addr3, "invalid_amount"]]
        )
        
        block_1 = Block.create(
            block_number=1,
            previous_hash=db.get_genesis_hash(),
            transactions=[valid_tx, invalid_tx, invalid_amount_tx], proposer_pubkey="a"*96,
            consensus_proof="c"*192,
        )
        self.add_block_and_set_head(block_1)
        
        # Rebuild state
        rebuild_state_from_blockchain()
        
        # Only the valid transaction should have been processed
        self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE - 5)
        self.assertEqual(get_balance(self.addr2), 5)
        self.assertEqual(get_balance(self.addr3), 0)  # Invalid transfers should be ignored
        
        # A rejected transaction uses no sequence number.
        self.assertEqual(get_sequence_number(self.addr1), 1)
    
    def test_reconstruction_preserves_state_consistency(self):
        """Test that reconstruction produces the same state as live processing."""
        print("\n=== Testing state consistency between live and reconstructed state ===")
        
        # Set up initial state manually (simulating live processing)
        chain_state._balances[self.addr1] = GENESIS_BALANCE - 7
        chain_state._balances[self.addr2] = 4
        chain_state._balances[self.addr3] = 3
        chain_state._sequence_numbers[self.addr1] = 2
        chain_state._sequence_numbers[self.addr2] = 1
        
        # Store expected state
        expected_balances = dict(chain_state._balances)
        expected_sequences = dict(chain_state._sequence_numbers)
        
        # Create blocks that would result in this state
        tx1 = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=0,
            transfers=[[self.addr1, self.addr2, "4"]]
        )
        tx2 = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=1,
            transfers=[[self.addr1, self.addr3, "3"]]
        )
        tx3 = self.create_test_transaction(
            sender_pubkey=self.addr2,
            sequence_number=0,
            transfers=[]  # Empty transfer list
        )
        
        block_1 = Block.create(
            block_number=1,
            previous_hash=db.get_genesis_hash(),
            transactions=[tx1, tx2, tx3], proposer_pubkey="a"*96,
            consensus_proof="c"*192,
        )
        self.add_block_and_set_head(block_1)
        
        # Rebuild state from blockchain
        rebuild_state_from_blockchain()
        
        # Verify reconstructed state matches expected state
        self.assertEqual(get_balance(self.addr1), expected_balances[self.addr1])
        self.assertEqual(get_balance(self.addr2), expected_balances[self.addr2])
        self.assertEqual(get_balance(self.addr3), expected_balances[self.addr3])
        self.assertEqual(get_sequence_number(self.addr1), expected_sequences[self.addr1])
        self.assertEqual(get_sequence_number(self.addr2), expected_sequences[self.addr2])
    
    def test_reconstruction_with_rules_and_transfers(self):
        """Test state reconstruction with both rules and transfers in the same transaction."""
        print("\n=== Testing state reconstruction with rules and transfers (Tau integration) ===")

        # --- Start Tau ---
        self.start_tau()
        try:
            # start_tau loads no builtin rules, so an untyped i1 here would be typed :tau before rule 02.
            rule_text = "always ( o12[t]:bv[24] = i1[t]:bv[24] )."

            # Create a transaction containing both the rule and a transfer
            tx1 = self.create_test_transaction(
                sender_pubkey=self.addr1,
                sequence_number=0,
                transfers=[[self.addr1, self.addr2, "8"]],
                rules=rule_text
            )

            # Build and add the block to the chain DB
            block_1 = Block.create(
                block_number=1,
                previous_hash=db.get_genesis_hash(),
                transactions=[tx1], proposer_pubkey="a"*96,
                consensus_proof="c"*192,
            )
            self.add_block_and_set_head(block_1)

            # --- Send rule to Tau and expect a non‑zero confirmation ---
            confirmation = tau_manager.communicate_with_tau(rule_text, target_output_stream_index=0)
            self.assertNotEqual(
                confirmation, tau_defs.TAU_VALUE_ZERO,
                f"Tau confirmation should not be logical zero. Got: {confirmation}"
            )

            # --- Rebuild state from blockchain ---
            fees = self.rebuild_and_read_fees()

            # Verify balances (transfer must be applied)
            self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE - 8 - fees[self.addr1])
            self.assertEqual(get_balance(self.addr2), 8)

            # Verify sequence number
            self.assertEqual(get_sequence_number(self.addr1), 1)
        finally:
            # Ensure Tau is shut down even if assertions fail
            self.stop_tau()
    
    def test_reconstruction_rule_processing_without_tau(self):
        """Test that rule processing fails gracefully when Tau is not available."""
        print("\n=== Testing rule processing without Tau available ===")
        
        # Create a transaction with only rules (no transfers)
        tx1 = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=0,
            rules="always ( o13[t]:bv[24] = i1[t]:bv[24] )."
        )
        
        block_1 = Block.create(
            block_number=1,
            previous_hash=db.get_genesis_hash(),
            transactions=[tx1], proposer_pubkey="a"*96,
            consensus_proof="c"*192,
        )
        self.add_block_and_set_head(block_1)
        
        # Rebuild state - this should handle Tau not being available gracefully
        try:
            rebuild_state_from_blockchain()
            
            # Even if rule processing fails, sequence number should still be updated
            self.assertEqual(get_sequence_number(self.addr1), 1)
            # Balance should remain unchanged (no transfers)
            self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE)
            
        except Exception as e:
            self.fail(f"State reconstruction should not fail due to Tau unavailability: {e}")
    
    def test_reconstruction_with_unknown_operations(self):
        """Test state reconstruction handles unknown operation types gracefully."""
        print("\n=== Testing state reconstruction with unknown operations ===")
        
        self.start_tau()
        try:
            # Create a transaction with unknown operation types
            tx1 = self.create_test_transaction(
                sender_pubkey=self.addr1,
                sequence_number=0,
                transfers=[
                    [self.addr1, self.addr2, "3"]
                ]
            )
            # Add unknown operations manually
            tx1["operations"]["99"] = "123" # Must be valid Tau syntax or entire tx is rejected
            tx1["operations"]["custom"] = {"some": "data"}
            sign_payload(tx1, SK_ALICE)
            
            block_1 = Block.create(
                block_number=1,
                previous_hash=db.get_genesis_hash(),
                transactions=[tx1], proposer_pubkey="a"*96,
                consensus_proof="c"*192,
            )
            self.add_block_and_set_head(block_1)
            
            # Rebuild state (should process known operations and skip unknown ones)
            fees = self.rebuild_and_read_fees()

            # Verify that known operations (transfers) were still processed
            self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE - 3 - fees[self.addr1])
            self.assertEqual(get_balance(self.addr2), 3)
            self.assertEqual(get_sequence_number(self.addr1), 1)
        finally:
            self.stop_tau()

    def test_reconstruction_rejects_fee_over_limit(self):
        """A transaction whose fee_limit is below the fee is rejected in the replay too."""
        self.start_tau()
        try:
            paid = self.create_test_transaction(
                sender_pubkey=self.addr1, sequence_number=0,
                transfers=[[self.addr1, self.addr2, "5"]],
            )
            over_limit = self.create_test_transaction(
                sender_pubkey=self.addr1, sequence_number=1,
                transfers=[[self.addr1, self.addr2, "4"]], fee_limit="0",
            )
            block_1 = Block.create(
                block_number=1,
                previous_hash=db.get_genesis_hash(),
                transactions=[paid, over_limit], proposer_pubkey=PROPOSER,
                consensus_proof="c"*192,
            )
            self.add_block_and_set_head(block_1)

            fees, rejected = self.rebuild_and_read_receipts()

            self.assert_fee_of_each_sender(fees)
            fee = fees[self.addr1]
            if not tau_manager.tau_test_mode:
                self.assertEqual(
                    [(key, receipt.get("reason")) for key, receipt in rejected.items()],
                    [((self.addr1, 1), "fee_limit_exceeded")],
                )
                self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE - 5 - fee)
                self.assertEqual(get_balance(self.addr2), 5)
                self.assertEqual(get_sequence_number(self.addr1), 1)
            else:
                self.assertEqual(rejected, {})
                self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE - 9)
                self.assertEqual(get_balance(self.addr2), 9)
                self.assertEqual(get_sequence_number(self.addr1), 2)
        finally:
            self.stop_tau()

    def test_reconstruction_empty_operations(self):
        """Test state reconstruction with transactions that have empty operations."""
        print("\n=== Testing state reconstruction with empty operations ===")
        
        # Create transactions with various empty operation scenarios
        tx1 = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=0,
            transfers=[],  # Empty transfer list
            rules=""       # Empty rule
        )
        
        tx2 = self.create_test_transaction(
            sender_pubkey=self.addr1,
            sequence_number=1
            # No operations at all
        )
        
        block_1 = Block.create(
            block_number=1,
            previous_hash=db.get_genesis_hash(),
            transactions=[tx1, tx2], proposer_pubkey="a"*96,
            consensus_proof="c"*192,
        )
        self.add_block_and_set_head(block_1)
        
        # Rebuild state
        rebuild_state_from_blockchain()
        
        # Verify state: no transfers should have occurred, but sequence numbers should be incremented
        self.assertEqual(get_balance(self.addr1), GENESIS_BALANCE)  # No change
        self.assertEqual(get_balance(self.addr2), 0)
        self.assertEqual(get_sequence_number(self.addr1), 2)  # Both transactions processed


class TestStateHashInvariant(TestStateReconstruction):
    @patch('consensus.engine.TauConsensusEngine.verify_block_header', return_value=True)
    @patch('tau_manager.tau_ready.wait', return_value=True)
    def test_process_new_block_rejects_mismatched_state_hash(self, mock_tau_wait, mock_verify):
        from unittest.mock import patch
        genesis_hash = db.get_genesis_hash()
        
        # Create a structurally valid Block extending genesis
        block = Block.create(
            block_number=1,
            previous_hash=genesis_hash,
            transactions=[],
            proposer_pubkey="a"*96
        )
        
        # Deliberately set state_hash to wrong value after creation
        block.header.state_hash = "f" * 64
        
        # Ensure we patch db.get_canonical_head to return genesis block metadata
        with patch('db.get_canonical_head', return_value={"block_hash": genesis_hash, "block_number": 0}):
            # Call process_new_block and assert it returns False
            res = chain_state.process_new_block(block)
            self.assertFalse(res)
            
            # Verify the block was NOT added to DB
            self.assertIsNone(db.get_block_by_hash(block.block_hash))
            
            self.assertEqual(chain_state._canonical_head_hash, genesis_hash)


if __name__ == '__main__':
    unittest.main()
