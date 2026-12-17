"""A scheduled update whose host_contract_patch raises at activation is skipped.

Each update passes its patch check when it is sent. An earlier activation then
changes the validator set, so the later patch would leave no validator. The
block at that height must stay valid on each node.
"""
import copy

import test_approval_apply as ap
from consensus.governance import (
    ConsensusLifecycleManager,
    ConsensusRuleUpdate,
    ConsensusRuleVote,
)

A, B = ap.ALICE, ap.AUTH
SK = {A: ap.SK_ALICE, B: ap.SK_AUTH}
REV_1 = "always (o6[t]:bv[16] = i10[t]:bv[16])."
REV_2 = "always (o6[t]:bv[16] = { 2 }:bv[16])."
REMOVE_A = {"validator_removals": [A]}
REMOVE_B = {"validator_removals": [B]}


def _update_tx(tx_id, rev, patch, activate, seq):
    tx = {
        "tx_id": tx_id, "tx_type": "consensus_rule_update", "sender_pubkey": A,
        "sequence_number": seq, "expiration_time": 9999999999,
        "expire_at_height": 5000, "fee_limit": "0",
        "rule_revisions": [rev], "activate_at_height": activate,
        "host_contract_patch": patch,
    }
    return ap._sign(tx, SK[A])


def _vote_tx(tx_id, voter, uid_hex, seq):
    tx = {
        "tx_id": tx_id, "tx_type": "consensus_rule_vote", "sender_pubkey": voter,
        "sequence_number": seq, "expiration_time": 9999999999,
        "expire_at_height": 5000, "fee_limit": "0",
        "update_id": uid_hex, "approve": True,
    }
    return ap._sign(tx, SK[voter])


def _schedule(at_1, at_2):
    """Block 20 sends U1 (remove A) and U2 (remove B), and both validators vote."""
    u1 = ConsensusRuleUpdate([REV_1], at_1, REMOVE_A)
    u2 = ConsensusRuleUpdate([REV_2], at_2, REMOVE_B)
    lm = ConsensusLifecycleManager(active_validators=[A, B])
    lm.activate_approval_slots()
    txs = [
        _update_tx("u1", REV_1, REMOVE_A, at_1, 0),
        _update_tx("u2", REV_2, REMOVE_B, at_2, 1),
        _vote_tx("v1a", A, u1.update_id_hex, 2),
        _vote_tx("v1b", B, u1.update_id_hex, 0),
        _vote_tx("v2a", A, u2.update_id_hex, 3),
        _vote_tx("v2b", B, u2.update_id_hex, 1),
    ]
    result, lm, _ = ap._apply(txs, lm=lm, height=20)
    assert len(lm.scheduled_updates) == 2
    return result, lm, u1, u2


def _activations(result):
    return result.governance_changes["activated_updates"]


def _run_chain():
    """Blocks 20, 30 and 40. Return the results and the lifecycle after each."""
    r20, lm, u1, u2 = _schedule(30, 40)
    r30, lm30, _ = ap._apply([], lm=lm, height=30)
    r40, lm40, _ = ap._apply([], lm=copy.deepcopy(lm30), height=40)
    return (r20, r30, r40), lm30, lm40, u1, u2


def test_the_activation_that_empties_the_set_is_skipped_and_the_block_stays_valid():
    (_, r30, r40), _, lm40, u1, u2 = _run_chain()

    assert _activations(r30) == [u1.update_id_hex]
    assert _activations(r40) == []
    assert lm40.active_validators == {B}
    assert lm40.scheduled_updates == []
    assert u2.update_id in lm40.archival_updates
    assert u2.update_id not in lm40.votes


def test_the_rule_revisions_of_a_skipped_update_do_not_activate():
    _, lm30, _, u1, u2 = _run_chain()
    result, _, _ = ap._apply([], lm=lm30, height=40)
    sources = [c.get("source") for c in ap._apply.single_calls]
    assert not any(str(s).startswith("governance_activation") for s in sources)
    assert result.next_snapshot.metadata["consensus_rules_state"] != REV_2


def test_the_blocks_after_the_skip_stay_valid():
    _, _, lm40, _, _ = _run_chain()
    r41, lm41, _ = ap._apply([], lm=lm40, height=41)
    assert _activations(r41) == []
    assert lm41.active_validators == {B}


def test_a_second_apply_of_the_same_blocks_gives_the_same_state_hashes():
    first, _, _, _, _ = _run_chain()
    second, lm30, _, _, _ = _run_chain()
    assert [r.next_snapshot.state_hash for r in first] == \
        [r.next_snapshot.state_hash for r in second]
    again, _, _ = ap._apply([], lm=copy.deepcopy(lm30), height=40)
    assert again.next_snapshot.state_hash == first[2].next_snapshot.state_hash


def test_at_the_same_height_the_lower_update_id_applies_and_the_other_is_skipped():
    # scheduled_updates is sorted by (height, update_id), and the update id
    # is a hash of the update, so each node applies them in the same order.
    _, lm, u1, u2 = _schedule(30, 30)
    first, second = sorted((u1, u2), key=lambda u: u.update_id)
    result, lm30, _ = ap._apply([], lm=lm, height=30)

    assert _activations(result) == [first.update_id_hex]
    remaining = {A, B} - set(first.host_contract_patch["validator_removals"])
    assert lm30.active_validators == remaining
    assert {first.update_id, second.update_id} <= lm30.archival_updates
    assert lm30.scheduled_updates == []
    assert result.next_snapshot.metadata["consensus_rules_state"] == \
        first.rule_revisions[0]
    sources = [c.get("source") for c in ap._apply.single_calls]
    assert sources.count(f"governance_activation:{first.update_id_hex[:16]}") == 1
    assert f"governance_activation:{second.update_id_hex[:16]}" not in sources
