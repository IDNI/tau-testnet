"""Rule views are anchored to the chain selected by the node."""

import json

import pytest

import db
import server
from app.container import ServiceContainer
from test_reorg_mempool_restore import ALICE, CAROL, SK_ALICE, ReorgRestoreTestCase, transfer


@pytest.mark.usefixtures("mock_policy_evaluators")
class TestRuleViewAcrossReorg(ReorgRestoreTestCase):
    def test_rule_view_and_receipt_follow_selected_chain(self):
        self.container = ServiceContainer.build()
        policy = "always ( o5[t]:bv[24] = {0}:bv[24] )."
        tx = transfer(SK_ALICE, CAROL, 0, 0, operations={"0": policy})
        self.adopt_orphan_to_be([tx])
        tx_hash = self.orphan.tx_ids[0]

        data = self.read_view(f"--rule-tx {tx_hash}")["data"]
        self.assertEqual(data["genesis_hash"], self.genesis_hash)
        self.assertEqual(data["block_hash"], self.orphan.block_hash)
        self.assertEqual(data["policy"]["stream"], 5)
        self.assertEqual(data["rule"]["outcome"]["effect"], "registered")
        self.assertEqual(data["rule"]["effect"]["status"], "matches_current_policy")
        self.assertEqual(self.read_view(f"--at-block {self.prefix.block_hash}")["data"]["policy"], None)
        receipt = self.read_status(tx_hash)
        self.assertEqual(receipt["status"], "confirmed")
        self.assertEqual(receipt["rule_outcome"]["status"], "applied")
        self.assertEqual(receipt["rule_outcome"]["position"], 0)

        db._db_conn.close()
        db._db_conn = None
        self.assertEqual(self.read_status(tx_hash)["rule_outcome"], receipt["rule_outcome"])

        self.win_with()
        current = self.read_view()["data"]
        self.assertIsNone(current["policy"])
        removed = self.read_view(f"--at-block {self.orphan.block_hash}")
        self.assertEqual(removed["error"]["code"], "BLOCK_NOT_CANONICAL")
        self.assertNotIn("rule_outcome", self.read_status(tx_hash))

    def read_view(self, arguments=""):
        _, response = server.process_command(f"getaccountrules {ALICE} {arguments}", self.container, "test")
        return json.loads(response)

    def read_status(self, tx_hash):
        _, response = server.process_command(f"gettxstatus {tx_hash}", self.container, "test")
        return json.loads(response)["data"]
