"""The rebuild compares the stored state hash of each block after block 0.

A state hash of 64 zeros is a claim like each other value. process_new_block
refuses such a block, so a reorg must not adopt it through the rebuild.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)
tests_dir = os.path.dirname(__file__)
if tests_dir not in sys.path:
    sys.path.insert(0, tests_dir)

import config
import db
import chain_state
from block import Block, EMPTY_STATE_HASH
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex, sign_header, sign_payload
from chain_state import GENESIS_BALANCE
from state_hash_helpers import genesis_snapshot, next_snapshot, seal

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


if __name__ == '__main__':
    unittest.main()
