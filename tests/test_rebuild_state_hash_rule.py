"""The rebuild compares the stored state hash of each block after block 0.

A state hash of 64 zeros is a claim like each other value. process_new_block
refuses such a block, so a reorg must not adopt it through the rebuild.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)
tests_dir = os.path.dirname(__file__)
if tests_dir not in sys.path:
    sys.path.insert(0, tests_dir)

import config
import db
import chain_state
import tau_commit
from block import Block, EMPTY_STATE_HASH
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex, sign_header, sign_payload
from chain_state import GENESIS_BALANCE
from state_hash_helpers import ChainStates, genesis_snapshot, next_snapshot, seal

VALIDATOR_SK = SK_ALICE
VALIDATOR = pubkey_hex(VALIDATOR_SK)
ADDR2 = pubkey_hex(SK_BOB)
ADDR3 = pubkey_hex(SK_CAROL)
BASE_TS = 1_700_000_000


def _transfer(seq, receiver, amount):
    return sign_payload({
        "sender_pubkey": VALIDATOR,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "operations": {"1": [[VALIDATOR, receiver, str(amount)]]},
        "fee_limit": "0",
    }, VALIDATOR_SK)


class RebuildStateHashRuleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.genesis_dir = tempfile.TemporaryDirectory()
        cls.genesis_path = os.path.join(cls.genesis_dir.name, "genesis.json")
        subprocess.run(
            [sys.executable, os.path.join(project_root, "scripts", "gen_genesis.py"),
             "--validator-privkey", f"{VALIDATOR_SK:064x}",
             "--genesis-address", VALIDATOR, "--genesis-balance", str(GENESIS_BALANCE),
             "--out", cls.genesis_path],
            check=True, capture_output=True, cwd=project_root,
        )

    @classmethod
    def tearDownClass(cls):
        cls.genesis_dir.cleanup()

    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix='.sqlite')
        os.close(fd)
        self.original_db_path = config.STRING_DB_PATH
        config.set_database_path(self.db_path)
        chain_state._balances.clear()
        chain_state._sequence_numbers.clear()
        chain_state._last_transfer_ts.clear()
        db._db_conn = None
        db.init_db()
        db.clear_mempool()
        chain_state.load_genesis(self.genesis_path)
        self.original_auto_faucet = getattr(config, "TESTNET_AUTO_FAUCET", False)
        config.TESTNET_AUTO_FAUCET = False
        # ingest_block checks the BLS proof. Only the Tau verdict is fixed.
        self.patches = [
            patch('consensus.engine.TauConsensusEngine.verify_block_header', return_value=True),
        ]
        for p in self.patches:
            p.start()
        self.genesis_hash = db.get_genesis_hash()
        self.genesis_state = genesis_snapshot()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        config.TESTNET_AUTO_FAUCET = self.original_auto_faucet
        config.set_database_path(self.original_db_path)
        if getattr(db, '_db_conn', None) is not None:
            db._db_conn.close()
            db._db_conn = None
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def _block(self, number, previous_hash, transactions, offset=0):
        return Block.create(
            block_number=number, previous_hash=previous_hash,
            transactions=transactions, proposer_pubkey=VALIDATOR,
            timestamp=BASE_TS + number + offset,
        )

    @staticmethod
    def _sign(blk):
        blk.consensus_proof = sign_header(blk.header, VALIDATOR_SK)
        return blk

    def _balances(self):
        return {a: chain_state.get_balance(a) for a in (VALIDATOR, ADDR2, ADDR3)}

    def _zero_hash_fork(self):
        """genesis -> B1 (64 zeros, the rest valid) -> B2 (its real state hash)."""
        b1 = self._block(1, self.genesis_hash, [_transfer(0, ADDR3, 7)], offset=7)
        self.assertEqual(b1.header.state_hash, EMPTY_STATE_HASH)
        b1_state = next_snapshot(b1, self.genesis_state)
        self.assertNotEqual(b1_state.state_hash, EMPTY_STATE_HASH)
        self._sign(b1)
        b2 = self._block(2, b1.block_hash, [], offset=7)
        seal(b2, b1_state)
        self._sign(b2)
        return b1, b2

    def test_a_reorg_does_not_adopt_a_fork_with_a_zero_state_hash(self):
        a1 = self._block(1, self.genesis_hash, [_transfer(0, ADDR2, 5)])
        seal(a1, self.genesis_state)
        self._sign(a1)
        self.assertEqual(chain_state.ingest_block(a1).status, 'added')
        self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(db.get_canonical_head()['block_hash'], a1.block_hash)
        balances_a1 = self._balances()
        self.assertEqual(balances_a1[ADDR2], 5)

        b1, b2 = self._zero_hash_fork()
        for blk in (b1, b2):
            self.assertEqual(chain_state.ingest_block(blk).status, 'added')
        self.assertFalse(chain_state.reorg_to(b2.block_hash))

        self.assertEqual(db.get_canonical_head()['block_hash'], a1.block_hash)
        self.assertEqual(chain_state._canonical_head_hash, a1.block_hash)
        self.assertEqual(self._balances(), balances_a1)

    def test_the_rebuild_replays_blocks_with_their_real_state_hash(self):
        b1 = self._block(1, self.genesis_hash, [_transfer(0, ADDR3, 7)])
        b1_state = seal(b1, self.genesis_state)
        b2 = self._block(2, b1.block_hash, [])
        seal(b2, b1_state)
        for blk in (b1, b2):
            self.assertEqual(chain_state.ingest_block(self._sign(blk)).status, 'added')
        self.assertTrue(chain_state.reorg_to(b2.block_hash))
        self.assertEqual(db.get_canonical_head()['block_hash'], b2.block_hash)
        self.assertEqual(chain_state._tau_engine_state_hash, b2.header.state_hash)
        self.assertEqual(chain_state.get_balance(ADDR3), 7)

    def test_the_rebuild_stops_at_a_block_with_a_zero_state_hash(self):
        b1, b2 = self._zero_hash_fork()
        db.add_block(b1)
        db.add_block(b2)
        result = chain_state._rebuild_state_from_blockchain_internal(
            0, path_hashes=[b1.block_hash, b2.block_hash])
        self.assertFalse(result.ok)
        self.assertEqual(result.stopped_at_block, 1)
        self.assertEqual(result.stored_hash, EMPTY_STATE_HASH)
        self.assertEqual(result.reason, "state_hash invariant mismatch")

    def _empty_hash_block(self):
        b1 = self._sign(self._block(1, self.genesis_hash, []))
        b1.header.state_hash = ""
        return b1

    def _assert_not_adopted(self, blk):
        self.assertFalse(chain_state.process_new_block(blk))
        self.assertEqual(db.get_canonical_head()['block_hash'], self.genesis_hash)
        self.assertEqual(chain_state._canonical_head_hash, self.genesis_hash)

    def test_a_block_with_an_empty_state_hash_is_not_adopted(self):
        self._assert_not_adopted(self._empty_hash_block())

    def test_an_artifact_is_not_reused_for_an_empty_state_hash(self):
        blk = self._empty_hash_block()
        prepared, proposal = MagicMock(), MagicMock()
        prepared.next_snapshot = next_snapshot(blk, self.genesis_state)
        with patch.object(tau_commit.registry(), "claim", return_value=(prepared, proposal)), \
                self.assertLogs('chain_state', level='WARNING') as logs:
            self._assert_not_adopted(blk)
        self.assertIn("commit artifact for block #1 rejected", logs.output[0])
        proposal.dispose.assert_called_once()

    def test_an_engine_without_apply_block_gives_the_computed_state_hash(self):
        class ApplyOnlyEngine:
            def verify_block_header(self, *args):
                return True

            def apply(self, snapshot, transactions, timestamp, target_balances, target_sequences):
                return SimpleNamespace(snapshot=snapshot)

        good = self._block(1, self.genesis_hash, [])
        good.header.state_hash = self.genesis_state.state_hash
        wrong = self._empty_hash_block()
        wrong.header.state_hash = "ab" * 32
        with patch("chain_state.TauConsensusEngine", ApplyOnlyEngine):
            self._assert_not_adopted(wrong)
            self._assert_not_adopted(self._empty_hash_block())
            self.assertTrue(chain_state.process_new_block(good))
        self.assertEqual(chain_state._tau_engine_state_hash, self.genesis_state.state_hash)

    def _canonical_chain(self):
        """genesis -> B1 -> B2, adopted."""
        b1 = self._block(1, self.genesis_hash, [_transfer(0, ADDR2, 5)])
        b1_state = seal(b1, self.genesis_state)
        b2 = self._block(2, b1.block_hash, [])
        seal(b2, b1_state)
        for blk in (b1, b2):
            self.assertEqual(chain_state.ingest_block(self._sign(blk)).status, 'added')
        self.assertTrue(chain_state.reorg_to(b2.block_hash))
        return b1, b2

    @staticmethod
    def _edit_stored(block_hash, data):
        with db._db_lock, db._db_conn:
            db._db_conn.execute(
                "UPDATE blocks SET block_data = ? WHERE block_hash = ?",
                (json.dumps(data), block_hash))

    def test_the_rebuild_refuses_a_later_row_with_number_0(self):
        b1, b2 = self._canonical_chain()
        zero = b1.to_dict()
        zero["header"]["block_number"] = 0
        rows = {
            "the hash of the row": zero,
            "the genesis hash": {**zero, "block_hash": self.genesis_hash},
            "a copy of genesis": db.get_block_by_hash(self.genesis_hash),
        }
        for name, data in rows.items():
            self._edit_stored(b1.block_hash, data)
            for start, path in ((0, None), (1, None), (0, [b1.block_hash, b2.block_hash]),
                                (0, [self.genesis_hash, b1.block_hash, b2.block_hash])):
                with self.subTest(data=name, start=start, path=path):
                    result = chain_state._rebuild_state_from_blockchain_internal(
                        start, path_hashes=path)
                    self.assertFalse(result.ok)
                    self.assertEqual(result.stopped_at_block, 0)
                    self.assertEqual(result.reason, "row with number 0 is not the genesis block")

    def test_the_rebuild_refuses_a_first_row_that_takes_the_place_of_an_unreadable_genesis(self):
        b1, _b2 = self._canonical_chain()
        zero = {**b1.to_dict(), "block_hash": self.genesis_hash}
        zero["header"]["block_number"] = 0
        self._edit_stored(b1.block_hash, zero)
        with db._db_lock, db._db_conn:
            db._db_conn.execute("UPDATE blocks SET block_data = '{' WHERE block_hash = ?",
                                (self.genesis_hash,))
        result = chain_state.rebuild_state_from_blockchain()
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "row with number 0 is not the genesis block")

    def test_the_rebuild_accepts_the_genesis_row(self):
        b1, b2 = self._canonical_chain()
        hashes = [self.genesis_hash, b1.block_hash, b2.block_hash]
        for path in (None, hashes, hashes[1:]):
            with self.subTest(path=path):
                result = chain_state._rebuild_state_from_blockchain_internal(0, path_hashes=path)
                self.assertTrue(result.ok, result.reason)
                self.assertEqual(chain_state._tau_engine_state_hash, b2.header.state_hash)

    def test_the_rebuild_accepts_a_genesis_row_with_the_old_hash_form(self):
        genesis = db.get_block_by_hash(self.genesis_hash)
        with db._db_lock, db._db_conn:
            db._db_conn.execute(
                "UPDATE blocks SET block_hash = 'GENESIS', block_data = ? WHERE block_hash = ?",
                (json.dumps({**genesis, "block_hash": "GENESIS"}), self.genesis_hash))
        result = chain_state._rebuild_state_from_blockchain_internal(0, path_hashes=["GENESIS"])
        self.assertTrue(result.ok, result.reason)
        self.assertTrue(db.normalize_genesis_hash(
            "GENESIS", self.genesis_hash, db.get_block_by_hash("GENESIS")))
        result = chain_state.rebuild_state_from_blockchain()
        self.assertTrue(result.ok, result.reason)
        self.assertEqual(chain_state._canonical_head_hash, self.genesis_hash)

    def test_chain_states_refuse_an_unknown_parent(self):
        states = ChainStates(self.genesis_hash)
        blk = self._block(1, "e" * 64, [])
        with self.assertRaisesRegex(ValueError, "no state for the parent"):
            states.seal(blk)
        self.assertIs(states.seal(blk, allow_unknown_parent=True), blk)
        self.assertEqual(blk.header.state_hash, EMPTY_STATE_HASH)


if __name__ == '__main__':
    unittest.main()
