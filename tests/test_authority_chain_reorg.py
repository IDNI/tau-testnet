"""Authority levels across a real reorg and a restart.

Two branches share a prefix that installs R1. One installs R2, replaces R1 under
R2's judgement and leaves an R3 creation open; the other replaces R1 another
way. The winner's state must be what a node that only followed the winner has:
every authority clause, the request book, both roots and the meta hash, in
memory and after a reload from disk.

Mock engine, replayed without Tau (see test_reorg_deep_chain.py).
"""
import copy

import chain_state
import db
from block import compute_tx_hash
from bls_keys import SK_BOB, SK_CAROL
from consensus import sender_policy
from consensus.approvals import STATUS_EXECUTED, STATUS_OPEN

from test_authority_chain_apply import (
    BOB,
    CAROL,
    SET,
    SLOT,
    Wired,
    _body,
    _key,
    _req,
    _tx,
)
from test_reorg_deep_chain import FUNDED_ACCOUNT, quiet
from test_retractable_reorg import RetractableReorgTestCase
from test_rule_change_release import _vote
from test_rule_change_requests import _request

ALICE = FUNDED_ACCOUNT


def _vote_tx(req, sk, pk):
    return _vote(req.request_id, sk=sk, voter=pk)


class TestAuthorityReorg(RetractableReorgTestCase):
    def setUp(self):
        super().setUp()
        self.wired = Wired()
        self.enable_slots()
        self.addCleanup(self.clear_evaluators)

    def clear_evaluators(self):
        for pool in self.wired.evs:
            sender_policy.set_evaluator(pool, None)

    @staticmethod
    def enable_slots():
        chain_state._genesis_approval_slots_active = True
        chain_state._lifecycle_manager.activate_approval_slots()

    def fresh_node(self):
        super().fresh_node()
        self.enable_slots()

    # -- the two histories ---------------------------------------------------

    def build(self):
        install_r1 = _req(SET[1], 1, 0, seq=0)
        common = self.blocks(self.genesis_hash, [(1, [_tx(install_r1)])])

        r2 = _req(SET[2], 2, 0, seq=1, approvers={SLOT[1]: BOB})
        r1_replace = _req(SET[1], 1, 1, seq=2, approvers={SLOT[2]: CAROL})
        r3_open = _req(SET[3], 3, 0, seq=3, approvers={SLOT[2]: CAROL})
        a_txs = [
            _tx(r2), _vote_tx(r2, SK_BOB, BOB),
            _tx(r1_replace), _vote_tx(r1_replace, SK_CAROL, CAROL),
            _tx(r3_open),
        ]
        fork_a = self.blocks(common[-1], [(2 + i, [t]) for i, t in enumerate(a_txs)])

        b_replace = _req(SET[1], 1, 2, seq=1, approvers={SLOT[1]: BOB})
        b_txs = [_tx(b_replace), _vote_tx(b_replace, SK_BOB, BOB)]
        fork_b = self.blocks(
            common[-1], [(2 + i, [t]) for i, t in enumerate(b_txs)]
            + [(10 + i, []) for i in range(5)])
        reqs = {"install_r1": install_r1, "r2": r2, "r1_replace": r1_replace,
                "r3_open": r3_open, "b_replace": b_replace}
        return common, fork_a, fork_b, a_txs, reqs

    # -- observable state ----------------------------------------------------

    @staticmethod
    def state():
        lm = chain_state._lifecycle_manager
        return {
            "clauses": dict(lm.rule_offers.accepted_clauses.items()),
            "clauses_root": lm.rule_offers.clauses_root(),
            "requests": copy.deepcopy(lm.approval_requests.rule_change_requests),
            "requests_root": lm.approval_requests.requests_root(),
            "meta": lm.consensus_meta_hash(),
            "sequences": {k: v for k, v in chain_state._sequence_numbers.items() if v},
        }

    def authority(self, state):
        return [state["clauses"].get(_key(n)) for n in range(1, 5)]

    @staticmethod
    def disk_clauses():
        return {(r["acceptor_pubkey"], r["target_stream"]): r["clause_body"]
                for r in db.load_rule_clauses()}

    def reorg_to(self, blocks):
        for blk in blocks:
            self.assertIn(chain_state.ingest_block(blk).status, ("added", "known"))
        with quiet():
            assert chain_state.maybe_update_canonical_head()
        self.assertEqual(self.head(), blocks[-1].block_hash)

    def assertFollowsOnly(self, expected):
        """Memory, then disk after a restart, equal the reference state."""
        self.assertEqual(self.state(), expected)
        self.assertEqual(self.disk_clauses(), expected["clauses"])
        self.restart()
        self.enable_slots_flag_only()
        self.assertEqual(self.state(), expected)

    @staticmethod
    def enable_slots_flag_only():
        chain_state._genesis_approval_slots_active = True

    # -- tests -----------------------------------------------------------------

    def test_branch_a_applies_every_level_before_the_reorg(self):
        common, fork_a, _fork_b, _txs, reqs = self.build()
        self.adopt(common + fork_a)
        state = self.state()
        self.assertEqual(self.authority(state), [_body(1, 1), _body(2, 0), None, None])
        book = state["requests"]
        self.assertEqual(book[reqs["r1_replace"].request_id].status, STATUS_EXECUTED)
        self.assertEqual(book[reqs["r2"].request_id].status, STATUS_EXECUTED)
        r3 = book[reqs["r3_open"].request_id]
        self.assertEqual(r3.status, STATUS_OPEN)
        self.assertFalse(r3.ready)

    def test_reorg_to_the_heavier_branch_equals_a_node_that_followed_it(self):
        common, fork_a, fork_b, a_txs, reqs = self.build()
        self.adopt(common + fork_a)
        self.reorg_to(fork_b)
        after = self.state()
        self.assertEqual(self.authority(after), [_body(1, 2), None, None, None])
        self.assertNotIn(reqs["r3_open"].request_id, after["requests"])
        self.assertNotIn(reqs["r2"].request_id, after["requests"])
        self.assertNotIn(reqs["r1_replace"].request_id, after["requests"])
        self.assertEqual(
            after["requests"][reqs["b_replace"].request_id].status, STATUS_EXECUTED)

        self.assertFollowsOnly(after)
        self.fresh_node()
        self.adopt(common + fork_b)
        self.assertEqual(self.state(), after)

    def test_orphaned_rule_change_txs_are_handled_by_readmission(self):
        common, fork_a, fork_b, a_txs, _reqs = self.build()
        self.adopt(common + fork_a)
        self.reorg_to(fork_b)
        readmitted = [db.get_mempool_entry(compute_tx_hash(t)) is not None for t in a_txs]
        # Only the R1 replacement still fits B: its sequence is next for the
        # sender. The R2 request reuses B's sequence, the R3 request needs an R2
        # that B lacks, and a vote has no request to land on.
        self.assertEqual(readmitted, [False, False, True, False, False])

    def test_reorg_back_to_a_equals_a_node_that_followed_only_a(self):
        common, fork_a, fork_b, _txs, _reqs = self.build()
        self.adopt(common + fork_a)
        self.reorg_to(fork_b)
        longer_a = fork_a + self.blocks(fork_a[-1], [(20 + i, []) for i in range(4)])
        self.reorg_to(longer_a)
        back = self.state()
        self.assertEqual(self.authority(back), [_body(1, 1), _body(2, 0), None, None])

        self.assertFollowsOnly(back)
        self.fresh_node()
        self.adopt(common + longer_a)
        self.assertEqual(self.state(), back)

    def test_a_part_two_write_is_undone_by_a_reorg(self):
        install_r1 = _req(SET[1], 1, 0, seq=0)
        common = self.blocks(self.genesis_hash, [(1, [_tx(install_r1)])])
        part_two = _request(part=2, approvers={SLOT[1]: BOB}, seq=1, expire=3000)
        a_txs = [_tx(part_two), _vote_tx(part_two, SK_BOB, BOB)]
        fork_a = self.blocks(common[-1], [(2 + i, [t]) for i, t in enumerate(a_txs)])
        fork_b = self.blocks(common[-1], [(10 + i, []) for i in range(5)])
        part_key = (ALICE, 0xFFFF0002)

        self.adopt(common + fork_a)
        written = self.state()
        self.assertEqual(written["clauses"].get(part_key), part_two.body)
        self.assertIsNone(written["clauses"].get((ALICE, 5)))
        self.assertEqual(
            written["requests"][part_two.request_id].status, STATUS_EXECUTED)
        self.assertEqual(written["requests"][part_two.request_id].part, 2)

        self.reorg_to(fork_b)
        after = self.state()
        self.assertNotIn(part_key, after["clauses"])
        self.assertNotIn(part_two.request_id, after["requests"])
        self.assertEqual(self.authority(after), [_body(1, 0), None, None, None])
        self.assertFollowsOnly(after)
        self.fresh_node()
        self.adopt(common + fork_b)
        self.assertEqual(self.state(), after)
