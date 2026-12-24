"""Block production and rebuild run the real apply against a real SQLite file;
only Tau and the header proof are mocked."""
import json
import os
import sys
import time

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import chain_state
import db
from block import compute_tx_hash

from test_reorg_mempool_restore import ALICE, SK_ALICE, ReorgRestoreTestCase, quiet, sign

REVISION = "always (o6[t]:bv[16] = { 1 }:bv[16] && o9[t]:bv[24] = { 7 }:bv[24])."
OVER_LIMIT = 2**63
AT_LIMIT = 2**63 - 1


def update_tx(height, seq):
    return sign({
        "tx_type": "consensus_rule_update",
        "sender_pubkey": ALICE,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "fee_limit": "0",
        "rule_revisions": [REVISION],
        "activate_at_height": height,
    }, SK_ALICE)


def stored_update_heights():
    rows = db._db_conn.execute("SELECT activate_at_height FROM consensus_updates_v2").fetchall()
    return sorted(int(r[0]) for r in rows)


class ActivationHeightBoundTestCase(ReorgRestoreTestCase):
    def setUp(self):
        super().setUp()
        with quiet():
            self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(self.head(), self.prefix.block_hash)

    def mine_update(self, height, seq):
        tx = update_tx(height, seq)
        db.add_mempool_tx(json.dumps(tx), compute_tx_hash(tx), int(time.time() * 1000))
        before = self.head()
        self.mine()
        self.assertNotEqual(self.head(), before, "the head did not advance")
        return tx

    def position(self):
        lm = chain_state._lifecycle_manager
        return {
            "state_hash": chain_state._tau_engine_state_hash,
            "head_state_hash": db.get_canonical_head_block()["header"]["state_hash"],
            "meta": lm.consensus_meta_hash(),
            "pending": sorted(lm.pending_updates),
            "sequences": dict(chain_state._sequence_numbers),
        }

    def test_height_above_limit_is_stored_without_recording_the_update(self):
        tx = self.mine_update(OVER_LIMIT, 0)

        head = db.get_canonical_head_block()
        self.assertEqual(head["header"]["block_number"], 2)
        self.assertIn(compute_tx_hash(tx), head["tx_ids"])
        self.assertIsNone(db.get_mempool_entry(compute_tx_hash(tx)))
        lm = chain_state._lifecycle_manager
        self.assertEqual(lm.pending_updates, set())
        self.assertEqual(lm.update_payloads, {})
        self.assertEqual(stored_update_heights(), [])
        self.assertEqual(chain_state._sequence_numbers[ALICE], 1)

    def test_height_at_limit_is_stored_and_reloaded(self):
        tx = self.mine_update(AT_LIMIT, 0)

        self.assertIsNone(db.get_mempool_entry(compute_tx_hash(tx)))
        self.assertEqual(stored_update_heights(), [AT_LIMIT])
        self.assertTrue(chain_state.load_state_from_db())
        lm = chain_state._lifecycle_manager
        self.assertEqual(len(lm.pending_updates), 1)
        (uid,) = lm.pending_updates
        self.assertEqual(lm.update_payloads[uid].activate_at_height, AT_LIMIT)

    def test_rebuild_reproduces_the_hashes(self):
        self.mine_update(OVER_LIMIT, 0)
        self.mine_update(AT_LIMIT, 1)
        before = self.position()
        self.assertEqual(len(before["pending"]), 1)

        with quiet():
            result = chain_state.rebuild_state_from_blockchain(0)

        self.assertTrue(result.ok, result.reason)
        self.assertEqual(self.position(), before)
