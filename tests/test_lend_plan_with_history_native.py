"""A node that lends its Tau worker and a node that starts a new one, on one chain.

Both must give the same verdict, the same outputs and the same state. A lent
worker keeps the plan that it runs under. A new worker gets a plan over the
history and the new rules.
"""
import contextlib
import json
import os
import random
import re
import sqlite3
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import chain_state
import config
import db
import tau_admission
import tau_allocator
import tau_authority as auth
import tau_commit
import tau_journal
import tau_proposal
import tau_reconstruction
import tau_session
import tau_shrink
import tau_speculation
from block import Block, compute_tx_hash
from commands import createblock, sendtx
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager, ConsensusRuleUpdate
from consensus.rule_fragment import one_spelling, parse_rule_unit
from consensus.state import TauStateSnapshot
from scripts import audit_authority_cutover as audit
from test_incomplete_rule_native import (  # noqa: F401
    I12_EQUAL,
    I12_IS_I3,
    I3_ORDER,
    NARROW,
    REPO,
    _commit_block,
    _env,
    _native_available,
    _recipient,
    _sender,
    _signed,
    authority,
    mining,
)
from test_shrink_bare_ref_native import no_guard

pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

LENT, OWN = "lent", "own"


class NodesDiffer(AssertionError):
    """Two nodes with the same chain give two results."""


def _rule(condition, out):
    return f"always ( {condition} -> o{out}[t]:bv[24] = {{ #x000001 }}:bv[24] )."


KEY_40 = "a1" * 48
I40_EQUAL = _rule("i40[t]:bv[384] = { #x" + KEY_40 + " }:bv[384]", 36)
I40_IS_I41 = _rule("i40[t]:bv[384] = i41[t]:bv[384]", 38)
I40_AT_256 = _rule("i40[t]:bv[256] = { #x" + "b2" * 32 + " }:bv[256]", 37)
I12_IS_I4 = _rule("i12[t]:bv[384] = i4[t]:bv[384]", 39)
I40_IS_TYPED_ZERO = _rule("i40[t]:bv[384] = 0:bv[384]", 38)
I40_WITH_SPACED_TYPE = _rule("i41[t]:bv[384] = i40[t]:bv [384]", 38)
KEY_WITH_SPACED_STREAM = _rule("{ #x" + KEY_40 + " }:bv[384] = i40[t]:bv [ 384 ]", 38)
I40_IS_ZERO_AT_256 = _rule("i40[t]:bv[384] = { 0 }:bv[256]", 38)
I40_IS_BARE_ZERO_AT_256 = _rule("i40[t]:bv[384] = 0:bv[256]", 38)

# name: the rule on the chain first, the rule that a peer adds, the rule that
# waits, and the worker that takes the waiting rule.
CASES = {
    # Only both older rules together make i12 a full-width stream.
    "ordered_partner": (I12_EQUAL, I3_ORDER, I12_IS_I3, OWN),
    # The plan of the chain does not name i41, so i40 cannot stay short.
    "new_partner": (None, I40_EQUAL, I40_IS_I41, OWN),
    # The engine refuses a second width, but as short ids both look equal.
    "second_width": (None, I40_EQUAL, I40_AT_256, LENT),
    # The text for a short i40 keeps a part of the old type.
    "typed_zero": (None, NARROW, I40_IS_TYPED_ZERO, LENT),
    "spaced_type": (None, NARROW, I40_WITH_SPACED_TYPE, LENT),
    # The engine refuses two widths, but the text for a short i40 has one.
    "zero_at_another_width": (I40_EQUAL, NARROW, I40_IS_ZERO_AT_256, OWN),
}
# The engine refuses these rules at full width, so no worker may take them.
REFUSED = ("second_width", "zero_at_another_width")
# The node applies the chain again with loans, so its plan does not name i40.
APPLIED_AGAIN = ("zero_at_another_width",)


TAGS = ("lend_first", "lend_later", "lend_waiting", "lend_quote", "lend_fee")
_KEYS = {}


@pytest.fixture
def node(authority, mining, monkeypatch):  # noqa: F811
    # A rebuild seeds these from genesis. The fixture has an empty manager.
    empty = ConsensusLifecycleManager()
    monkeypatch.setattr(chain_state, "_genesis_active_validators", [])
    for name in ("eligibility_mode", "fee_beneficiary", "faucet_amount"):
        monkeypatch.setattr(chain_state, f"_genesis_{name}", getattr(empty, name))
    monkeypatch.setattr(chain_state, "_genesis_vote_quorum", empty.quorum_policy)
    monkeypatch.setattr(chain_state, "_genesis_approval_slots_active", False)
    # _sender sets a balance, so a call after the first block changes the state.
    _KEYS.update((tag, _sender(tag)) for tag in TAGS)
    return authority


def _use(owner, worker):
    """Put the node in the state where the next block gets this kind of worker."""
    if worker == LENT:
        owner.reconstruct_from_committed()
        assert owner.active
    else:
        owner.mark_unavailable("test: as after a lent worker was dropped")


def _send(tag, ops):
    sk, pk = _KEYS[tag]
    sent = sendtx.queue_transaction(json.dumps(_signed(sk, pk, ops, 0)), propagate=False)
    assert sent["ok"], sent


def _mine():
    made = createblock.create_block_from_mempool()
    assert "error" not in made, made
    return db.get_canonical_head_block()


def _make(owner, worker, *, allow_empty=False):
    """The block that a node with this worker makes now, or None. The chain does not change."""
    held = []

    def hold(block):
        held.append(block)
        return False

    _use(owner, worker)
    with patch.object(chain_state, "process_new_block", hold):
        createblock.create_block_from_mempool(allow_empty=allow_empty)
    tau_commit.registry().discard()
    return held[0] if held else None


def _wait_for_block(owner, case):
    """The rule of `case` waits in the mempool, and the chain then gets the older rule.

    A new worker takes each older rule, so its plan keeps the stream of the rule short."""
    first, later, waiting, _ = CASES[case]
    if first is not None:
        _send("lend_first", {"0": first})
        _use(owner, OWN)
        _mine()
    _send("lend_later", {"0": later})
    block = _make(owner, OWN)
    db.clear_mempool()
    _use(owner, LENT)
    sk, pk = _KEYS["lend_waiting"]
    tx = _signed(sk, pk, {"0": waiting}, 0)
    sent = sendtx.queue_transaction(json.dumps(tx), propagate=False)
    if not sent["ok"]:
        # sendtx is right here. The miners must refuse the rule too.
        assert case in REFUSED, sent
        db.add_mempool_tx(json.dumps(tx), compute_tx_hash(tx), int(time.time() * 1000),
                          fee_limit=int(tx["fee_limit"]))
    _use(owner, OWN)
    assert chain_state.process_new_block(block)
    if case in APPLIED_AGAIN:
        _rebuild()
    assert db.count_mempool_txs() == 1


def _put_on_chain(owner, case):
    """A chain with the block that only one kind of worker makes with the rule."""
    _wait_for_block(owner, case)
    takes = CASES[case][3]
    block = _make(owner, takes)
    assert block.transactions or case in REFUSED
    _use(owner, takes)
    assert chain_state.process_new_block(block)
    db.clear_mempool()
    return block


def _rebuild():
    result = chain_state.rebuild_state_from_blockchain(start_block=0)
    if not result.ok and result.reason == "state_hash invariant mismatch":
        raise NodesDiffer(f"the rebuild stops at block {result.stopped_at_block}: "
                          f"{result.reason}")
    assert result.ok, result


ALL_CASES = pytest.mark.parametrize("case", list(CASES))


@pytest.mark.parametrize("rule", [I40_IS_TYPED_ZERO, I40_WITH_SPACED_TYPE, KEY_WITH_SPACED_STREAM])
def test_the_text_with_short_ids_is_a_rule(temp_database, rule):
    parse_rule_unit(rule)
    prepared = tau_shrink.prepare_rule(rule)
    parse_rule_unit(prepared.runtime_text)
    # The one spelling keeps the speed of short ids for these spellings.
    assert 40 in prepared.shrunk_streams


@pytest.mark.parametrize("condition", [
    "i40[t]:bv[384] = { 0 }:bv[256]",
    "i40[t]:bv[384] != { #x00 }:bv[8]",
    "i40[t]:bv[384] = 0:bv[256]",
    "{ 0 }:bv[256] = i41[t]:bv[384]",
])
def test_the_text_keeps_two_widths_in_one_comparison(temp_database, condition):
    rule = _rule(condition, 38)
    parse_rule_unit(rule)
    assert tau_shrink.prepare_rule(rule).runtime_text == rule


@ALL_CASES
def test_both_miners_put_the_same_transactions_in_a_block(node, case):
    _wait_for_block(node, case)
    made = {w: len(_make(node, w).transactions) for w in (LENT, OWN)}
    if made[LENT] != made[OWN]:
        raise NodesDiffer(made)
    assert made[LENT] == (0 if case in REFUSED else 1)


@ALL_CASES
def test_a_block_with_the_rule_gets_one_verdict(node, case):
    _wait_for_block(node, case)
    takes = CASES[case][3]
    block = _make(node, takes)
    assert block.transactions or case in REFUSED
    _use(node, OWN if takes == LENT else LENT)
    first = chain_state.process_new_block(block)
    if not first:
        # The refusal drops the worker, so the second try gets a new one.
        state = node.state
        raise NodesDiffer({"first": first, "state": state,
                           "second": chain_state.process_new_block(block)})


@ALL_CASES
def test_the_block_of_the_other_miner_is_valid_on_both_nodes(node, case):
    """The miner that refuses the rule leaves it out. No node can refuse that block."""
    _wait_for_block(node, case)
    takes = CASES[case][3]
    block = _make(node, OWN if takes == LENT else LENT)
    _use(node, takes)
    assert chain_state.process_new_block(block)


@pytest.mark.parametrize("case", [
    "ordered_partner",
    # The rebuild lends from genesis on, so its plan never names i40.
    "new_partner",
    "second_width",
    # The rebuild lends, as the author did.
    "typed_zero",
    "spaced_type",
    "zero_at_another_width",
])
def test_a_full_rebuild_accepts_the_chain(node, case):
    _put_on_chain(node, case)
    _rebuild()


@ALL_CASES
def test_a_restart_serves_the_chain(node, case):
    block = _put_on_chain(node, case)
    node.dispose()
    owner = auth.AuthoritativeTauOwner(ready=threading.Event(), program_baseline=node._baseline)
    auth.reset(owner)
    owner.initialize(cwd=REPO, env=_env())
    assert owner.active
    assert db.get_canonical_head()["block_hash"] == block.block_hash


def _quote(tag, ops, seq=0):
    sk, pk = _KEYS[tag]
    out = sendtx.queue_transaction(json.dumps(_signed(sk, pk, ops, seq)), propagate=False,
                                   dry_run=True)
    return out["ok"], out.get("code"), out.get("estimated_fee")


def test_sendtx_takes_a_rule_that_a_new_worker_takes(node):
    """The built-in transfer rules compare i3 with i4, so genesis alone shows it."""
    proposal = node.build_proposal(candidate_rules=[I12_IS_I4], cwd=REPO, env=_env(), lend=False)
    try:
        proposal.session.apply_rule(I12_IS_I4)
        takes = proposal.session.last_receipt()["accepted"]
    finally:
        proposal.dispose()
    sent = _quote("lend_quote", {"0": I12_IS_I4})
    if sent[0] != takes:
        raise NodesDiffer({"new worker": takes, "sendtx": sent})


@pytest.mark.parametrize("rule", [I40_IS_ZERO_AT_256, I40_IS_BARE_ZERO_AT_256],
                         ids=["braced", "bare"])
def test_sendtx_gives_one_verdict_for_a_zero_at_another_width(node, rule):
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    sent = {}
    for history in (LENT, OWN):
        _apply_chain_again(node, history)
        sent[history] = _quote("lend_quote", {"0": rule})[:2]
    if sent[LENT] != sent[OWN]:
        raise NodesDiffer(sent)
    assert sent[LENT] == (False, "TX_REJECTED")


@ALL_CASES
def test_a_ready_context_answers_as_a_new_context(node, case):
    first, later, waiting, _ = CASES[case]
    _commit_block(node, rules=[r for r in (first, later) if r])
    tau_admission.reset()
    new = _quote("lend_quote", {"0": waiting})

    def ready():
        # Also before the end, so no build runs into the next test.
        deadline = time.time() + 60
        while tau_admission._standby._ready is None and time.time() < deadline:
            time.sleep(0.05)
        return tau_admission._standby._ready is not None

    try:
        tau_admission.enable_standby(True, cwd=REPO, env=_env())
        assert ready()
        assert _quote("lend_quote", {"0": waiting}) == new
        assert ready()
    finally:
        tau_admission.reset()


def _fee_rule(pk):
    """5 for a transfer whose sender i12 is the account i3 that pays, else 7."""
    return ("always ( (i12[t]:bv[384] = { #x" + pk + " }:bv[384]) -> "
            "( (i12[t]:bv[384] = i3[t]:bv[384]) ? (o8[t]:bv[24] = { #x000005 }:bv[24])"
            " : (o8[t]:bv[24] = { #x000007 }:bv[24]) ) ).")


def _chain_with_a_refused_rule():
    """The miner refuses I12_EQUAL in its batch, but its plan keeps i12 short."""
    for tag, rule in (("lend_first", NARROW), ("lend_later", I12_EQUAL),
                      ("lend_waiting", I3_ORDER)):
        _send(tag, {"0": rule})
    assert len(_mine()["transactions"]) == 2


def _mine_fee_rule():
    _send("lend_fee", {"0": _fee_rule(_KEYS["lend_fee"][1])})
    assert len(_mine()["transactions"]) == 1


def test_the_miner_and_a_node_that_got_its_block_charge_the_same_fee(node):
    _chain_with_a_refused_rule()
    ops = {"0": _fee_rule(_KEYS["lend_fee"][1])}
    miner = _quote("lend_fee", ops)
    # The rebuild applies the stored blocks, as a node that received them.
    assert chain_state.rebuild_state_from_blockchain(start_block=0).ok
    receiver = _quote("lend_fee", ops)
    assert miner[0] and receiver[0], (miner, receiver)
    if miner != receiver:
        raise NodesDiffer({"miner": miner, "receiver": receiver})


def test_a_rebuild_accepts_the_fee_of_the_miner(node):
    _chain_with_a_refused_rule()
    _mine_fee_rule()
    _rebuild()


def test_a_new_worker_can_replay_the_journal_of_the_miner(node):
    _chain_with_a_refused_rule()
    _mine_fee_rule()
    try:
        node.build_proposal(cwd=REPO, env=_env(), lend=False).dispose()
    except tau_journal.DivergenceError as exc:
        raise NodesDiffer(str(exc)) from exc


def test_both_workers_give_the_same_output_after_a_reset(node):
    units = [(e.rule_text, True) for e in tau_journal.journal_from_rows(
        db.committed_journal_entries()).entries() if e.rule_text]
    _commit_block(node, rules=[I12_EQUAL, I3_ORDER])
    _commit_block(node, reset=[*units, (I3_ORDER, True)])
    key, to = _recipient("block_from"), _recipient("block_to")
    rule = _fee_rule(key)
    fees = {}
    for worker in (LENT, OWN):
        _use(node, worker)
        proposal = node.build_proposal(candidate_rules=[rule], cwd=REPO, env=_env())
        try:
            proposal.session.apply_rule(rule)
            assert proposal.session.last_receipt()["accepted"]
            out = proposal.session.evaluate({
                1: "7", 2: "1000000", 3: "{ #x" + key + " }:bv[384]",
                4: "{ #x" + to + " }:bv[384]", 12: "{ #x" + key + " }:bv[384]",
                5: "1790000100"}, multi=True)
            fees[worker] = out.get(8)
        finally:
            proposal.dispose()
    if fees[LENT] != fees[OWN]:
        raise NodesDiffer(fees)


def _apply_chain_again(owner, history):
    """The same chain on a node that applied each block with this kind of worker."""
    # The rebuild runs on an owner of its own, so the patch is on the class.
    no_loan = patch.object(type(owner), "_try_lend", lambda *a, **k: None)
    with no_loan if history == OWN else contextlib.nullcontext():
        _rebuild()


def _node_before_activation(owner, history):
    """The next block activates a revision that links i40 to i41."""
    _apply_chain_again(owner, history)
    height = db.get_canonical_head_block()["header"]["block_number"] + 1
    update = ConsensusRuleUpdate(rule_revisions=[I40_IS_I41], activate_at_height=height,
                                 proposer_pubkey="d4" * 48)
    manager = chain_state._lifecycle_manager
    manager.update_payloads[update.update_id] = update
    manager.scheduled_updates = [(height, update.update_id)]


def test_each_node_can_make_the_activation_block(node):
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    made = {}
    for history in (LENT, OWN):
        _node_before_activation(node, history)
        for worker in (LENT, OWN):
            made[history, worker] = _make(node, worker, allow_empty=True) is not None
    if len(set(made.values())) > 1:
        raise NodesDiffer(made)
    assert all(made.values())


def test_each_node_accepts_the_activation_block(node):
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    _node_before_activation(node, LENT)
    block = _make(node, LENT, allow_empty=True)
    assert block is not None
    _node_before_activation(node, OWN)
    for worker in (LENT, OWN):
        _use(node, worker)
        if chain_state.process_new_block(block):
            break
        # The chain of this node stays at the height before the activation.
        assert db.get_canonical_head()["block_hash"] != block.block_hash
    else:
        raise NodesDiffer("the node refuses the block with each kind of worker")


I40_ORDER = _rule("i40[t]:bv[384] > { #x" + KEY_40 + " }:bv[384]", 35)
I42_IS_I43 = _rule("i42[t]:bv[384] = i43[t]:bv[384]", 34)
BOTH = [(history, worker) for history in (LENT, OWN) for worker in (LENT, OWN)]


@pytest.fixture
def activates(monkeypatch):
    """Each apply of the block at the next height activates these updates, also a rebuild."""
    process = ConsensusLifecycleManager.process_height_transitions

    def schedule(*revisions):
        height = db.get_canonical_head_block()["header"]["block_number"] + 1
        updates = [ConsensusRuleUpdate(rule_revisions=[text], activate_at_height=height,
                                       proposer_pubkey="d4" * 48) for text in revisions]

        def scheduled(manager, current_height, **kw):
            if current_height == height:
                manager.update_payloads.update((u.update_id, u) for u in updates)
                manager.scheduled_updates = [(height, u.update_id) for u in updates]
            return process(manager, current_height, **kw)

        monkeypatch.setattr(ConsensusLifecycleManager, "process_height_transitions", scheduled)

    return schedule


def _chain_before_activation(activates, *revisions):
    """i40 is short on a node with own workers, and a user rule waits for the next block."""
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    activates(*revisions)
    _send("lend_later", {"0": NARROW})


def _activation_blocks(owner):
    made = {}
    for history, worker in BOTH:
        _apply_chain_again(owner, history)
        block = _make(owner, worker)
        made[history, worker] = block and (len(block.transactions), block.header.state_hash)
    return made


@pytest.mark.parametrize("revisions", [
    (I40_IS_I41,),
    # The collapse holds only the last update. Only the first one names i40.
    (I40_IS_I41, I42_IS_I43),
], ids=["one_update", "two_updates"])
def test_each_node_makes_the_same_activation_block_after_a_user_rule(node, activates, revisions):
    _chain_before_activation(activates, *revisions)
    made = _activation_blocks(node)
    assert len(set(made.values())) == 1, made
    assert made[LENT, LENT][0] == 1


def test_each_node_refuses_an_activation_with_a_second_width(node, activates, capsys):
    _chain_before_activation(activates, I40_AT_256)
    made = _activation_blocks(node)
    assert set(made.values()) == {None}, made
    refusal = "revision rejected by the proposal evaluator: REJECTED_RULE"
    assert capsys.readouterr().out.count(refusal) == len(BOTH)


@pytest.mark.parametrize("history,worker", BOTH)
def test_a_rebuild_over_an_activation_gives_the_same_head(node, activates, history, worker):
    _chain_before_activation(activates, I40_IS_I41)
    _apply_chain_again(node, LENT)
    block = _make(node, LENT)
    _apply_chain_again(node, history)
    _use(node, worker)
    assert chain_state.process_new_block(block)
    for again in (LENT, OWN):
        _apply_chain_again(node, again)
        assert db.get_canonical_head()["block_hash"] == block.block_hash
        assert node.active


@pytest.mark.parametrize("history,workers", [(LENT, 1), (OWN, 2)])
def test_an_activation_starts_a_second_worker_only_for_a_new_plan(node, activates, history,
                                                                   workers):
    """The collapse always starts one worker."""
    _chain_before_activation(activates, I40_IS_I41)
    _apply_chain_again(node, history)
    spawn = tau_session.WorkerSession.spawn.__func__
    spawned = []

    def count(cls, *a, **k):
        spawned.append(k["plan"])
        return spawn(cls, *a, **k)

    _use(node, LENT)
    proposal = node.build_proposal(cwd=REPO, env=_env())
    block = _make_with(proposal, count)
    assert len(block.transactions) == 1
    assert len(spawned) == workers


# A refused transaction gives o30 a width of 16 bits, and each revision here
# gives it 24. A worker that still holds the refused rule refuses the revision.
AFTER_A_REFUSED_RULE = {
    "each_plan_serves": "always (o30[t]:bv[24] = { #x000001 }:bv[24]).",
    # The plan of a node with own workers keeps i40 short and does not name i41.
    "one_plan_does_not_serve": _rule("i40[t]:bv[384] = i41[t]:bv[384]", 30),
    # The built-in rules make i3 short in each plan.
    "no_plan_serves": _rule("i3[t]:bv[384] > { #x" + KEY_40 + " }:bv[384]", 30),
}


def _refused_after_its_rule():
    """The rule steps the worker, and then the transfer has no funds."""
    sk, pk = _KEYS["lend_waiting"]
    return _signed(sk, pk, {"0": NARROW, "1": [[pk, _recipient("no_funds_to"), "2000000"]]}, 0)


def _wait_in_mempool(tx):
    db.add_mempool_tx(json.dumps(tx), compute_tx_hash(tx), int(time.time() * 1000),
                      fee_limit=int(tx["fee_limit"]))


STEPPED = "rejected after stepping the evaluator"


@pytest.mark.parametrize("history,worker", BOTH)
@pytest.mark.parametrize("revision", list(AFTER_A_REFUSED_RULE))
def test_a_refused_last_transaction_has_no_effect_on_a_received_activation(
        node, activates, caplog, revision, history, worker):
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    activates(AFTER_A_REFUSED_RULE[revision])
    _send("lend_later", {"0": I42_IS_I43})
    _apply_chain_again(node, OWN)
    # No refused transaction, so a clean worker gives this verdict and state.
    clean = _make(node, OWN)
    assert len(clean.transactions) == 1
    db.clear_mempool()
    head = clean.header
    block = Block.create(
        block_number=head.block_number, previous_hash=head.previous_hash,
        transactions=[*clean.transactions, _refused_after_its_rule()],
        proposer_pubkey=head.proposer_pubkey, timestamp=head.timestamp,
        state_hash=head.state_hash)
    _apply_chain_again(node, history)
    plan = node.current().plan
    assert tau_reconstruction.serves(plan, [AFTER_A_REFUSED_RULE[revision]]) == (
        revision == "each_plan_serves"
        or (revision == "one_plan_does_not_serve" and history == LENT))
    _use(node, worker)
    with caplog.at_level("INFO", logger="tau_proposal"):
        assert chain_state.process_new_block(block)
    assert STEPPED in caplog.text
    assert db.get_canonical_head()["block_hash"] == block.block_hash


@pytest.mark.parametrize("revision", [*AFTER_A_REFUSED_RULE, "each_node_refuses"])
def test_a_refused_transaction_in_the_mempool_has_no_effect_on_the_activation_block(
        node, activates, caplog, revision):
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    activates(AFTER_A_REFUSED_RULE.get(revision, I40_AT_256))
    refused, made = _refused_after_its_rule(), {}
    for history, worker in BOTH:
        _apply_chain_again(node, history)
        for waiting in ([], [refused]):
            db.clear_mempool()
            for tx in waiting:
                _wait_in_mempool(tx)
            caplog.clear()
            with caplog.at_level("INFO", logger="tau_proposal"):
                block = _make(node, worker, allow_empty=True)
            assert (STEPPED in caplog.text) == bool(waiting)
            made[history, worker, len(waiting)] = block and (
                len(block.transactions), block.header.state_hash)
    assert len(set(made.values())) == 1, made
    assert (made[LENT, LENT, 0] is None) == (revision == "each_node_refuses")


@pytest.mark.parametrize("history", [LENT, OWN])
def test_a_refused_last_transaction_costs_one_replay_at_an_activation(node, activates, history):
    """One worker for the replay before the activation, and one for the collapse."""
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    activates(I42_IS_I43)
    _apply_chain_again(node, history)
    _wait_in_mempool(_refused_after_its_rule())
    spawn = tau_session.WorkerSession.spawn.__func__
    spawned = []

    def count(cls, *a, **k):
        spawned.append(k["plan"])
        return spawn(cls, *a, **k)

    _use(node, LENT)
    proposal = node.build_proposal(cwd=REPO, env=_env())
    assert _make_with(proposal, count).transactions == []
    assert len(spawned) == 2


def _make_with(proposal, spawn):
    held = []
    with patch.object(createblock, "_speculative_proposal", lambda **k: proposal), \
            patch.object(tau_session.WorkerSession, "spawn", classmethod(spawn)), \
            patch.object(chain_state, "process_new_block", lambda b: held.append(b) or False):
        createblock.create_block_from_mempool()
    tau_commit.registry().discard()
    return held[0]


def _fails_once(name, when):
    """The first call of this method of a worker that `when` picks meets a fault of the node."""
    real = getattr(tau_session.WorkerSession, name)
    real = getattr(real, "__func__", real)
    failed = []

    def fail(self, *a, **k):
        if not failed and when(k):
            failed.append(name)
            raise tau_speculation.SpeculationError("a fault of this node")
        return real(self, *a, **k)

    wrapped = classmethod(fail) if name == "spawn" else fail
    return patch.object(tau_session.WorkerSession, name, wrapped), failed


@pytest.mark.parametrize("history,method,when", [
    # The plan serves the activation, so only the collapse records no rule.
    (LENT, "apply_rule", lambda k: k.get("record") is False),
    # The first new worker of a lent block is the one of the new plan.
    (OWN, "spawn", lambda k: True),
], ids=["collapse", "replay_under_the_new_plan"])
def test_a_fault_of_the_node_at_an_activation_gives_no_verdict(node, activates, history,
                                                                method, when, caplog):
    _chain_before_activation(activates, I40_IS_I41)
    _apply_chain_again(node, LENT)
    block = _make(node, LENT)
    _apply_chain_again(node, history)
    head = db.get_canonical_head()["block_hash"]
    _use(node, LENT)
    broken, failed = _fails_once(method, when)
    with broken:
        assert not chain_state.process_new_block(block)
    assert failed
    assert "a fault of this node" in caplog.text
    assert "Fee rule failure" not in caplog.text
    assert db.get_canonical_head()["block_hash"] == head
    _use(node, LENT)
    assert chain_state.process_new_block(block)


@contextlib.contextmanager
def _fallback_proposal(history, candidates):
    """The proposal of a miner whose authority is no worker."""
    units = [{"text": text} for text in history]
    with patch.object(auth, "owner", lambda: SimpleNamespace(enabled=False)), \
            patch("tau_manager.tau_test_mode", False), \
            patch("tau_manager.tau_direct_interface", object()), \
            patch.object(chain_state, "get_tau_restore_plan", lambda: units):
        proposal = createblock._speculative_proposal(candidate_rules=candidates)
    assert proposal is not None
    try:
        yield proposal
    finally:
        proposal.dispose()


@contextlib.contextmanager
def _owner_proposal(owner, history, candidates):
    _commit_block(owner, rules=history)
    proposal = owner.build_proposal(candidate_rules=candidates, cwd=REPO, env=_env(), lend=False)
    try:
        yield proposal
    finally:
        proposal.dispose()


@pytest.mark.parametrize("kind", ["owner", "fallback"])
def test_a_value_keeps_its_id_under_the_new_plan(node, kind):
    """i40 leaves the plan, so a replay that gave new ids would move the id of the other key."""
    other = "c3" * 48
    prefix = [_rule("i40[t]:bv[384] = { #x" + "b2" * 48 + " }:bv[384]", 33),
              _rule("i12[t]:bv[384] = { #x" + other + " }:bv[384]", 32)]
    opened = (_owner_proposal(node, [I40_EQUAL], prefix) if kind == "owner"
              else _fallback_proposal([I40_EQUAL], prefix))
    step = {12: "{ #x" + other + " }:bv[384]", 40: "{ #x" + "b2" * 48 + " }:bv[384]"}
    with opened as proposal:
        branch = proposal.transaction("prefix")
        for rule in prefix:
            proposal.session.apply_rule(rule)
            assert proposal.session.last_receipt()["accepted"]
        before = proposal.session.evaluate(step, multi=True)
        branch.accept()
        assert (before[32], before[33]) == ("1", "1")
        ids = proposal.allocator.delta()
        assert 40 in proposal.plan.interned
        proposal.serve([I40_ORDER])
        assert 40 not in proposal.plan.interned and 12 in proposal.plan.interned
        assert ids.items() <= proposal.allocator.delta().items()
        after = proposal.session.evaluate(step, multi=True)
        assert (after[32], after[33]) == ("1", "1")


def test_the_fallback_proposal_of_the_miner_takes_an_activation(node, activates):
    activates(I40_IS_I41)
    sk, pk = _KEYS["lend_later"]
    height = db.get_canonical_head_block()["header"]["block_number"] + 1
    tx = _signed(sk, pk, {"0": NARROW}, 0)
    parent = TauStateSnapshot(state_hash="0" * 64, tau_bytes=I40_EQUAL.encode(), metadata={
        "balances": {pk: 1_000_000}, "sequence_numbers": {}, "last_transfer_ts": {},
        "lifecycle_manager": ConsensusLifecycleManager(), "active_consensus_id": ""})
    view = ActiveConsensusView(target_height=height, consensus_rules="", active_validators=[])
    block = Block.create(block_number=height, previous_hash="0" * 64, transactions=[tx],
                         proposer_pubkey="d4" * 48, timestamp=1_790_000_100)
    with _fallback_proposal([I40_EQUAL], [NARROW]) as proposal:
        assert not tau_reconstruction.serves(proposal.plan, [I40_IS_I41])
        result = TauConsensusEngine().apply_block(view, block, parent,
                                                  session=proposal.session, proposal=proposal)
        assert len(result.accepted_tx_ids) == 1, result.outcomes
        assert proposal.journal.entries()[-1].kind == tau_journal.RESET
        assert tau_reconstruction.serves(proposal.plan, [I40_IS_I41, I40_EQUAL])


def test_a_type_after_an_operand_keeps_the_stream_in_a_text_that_the_screen_refuses(
        temp_database):
    """A genesis rule can read an earlier step, so the screen cannot read it."""
    rule = _rule("i41[t-1]:bv[384] = i41[t]:bv[384] && i40[t]:bv[384] = 0:bv[256]", 38)
    with pytest.raises(ValueError):
        parse_rule_unit(rule)
    assert 40 not in tau_shrink.prepare_rule(rule).shrunk_streams


@pytest.mark.parametrize("condition", [
    # A comparison of two widths leaves the other streams short.
    f"i40[t]:bv[384] = {{ #x{KEY_40} }}:bv[384] && i41[t]:bv[384] = {{ 0 }}:bv[256]",
    # The bare zero has no width of its own.
    "i40[t]:bv[384] = 0",
])
def test_the_streams_of_one_width_stay_short(temp_database, condition):
    assert tau_shrink.prepare_rule(_rule(condition, 38)).shrunk_streams == {40}


def test_the_audit_refuses_a_rewrite_that_joins_two_widths(temp_database):
    """The second line behind the width test of the planner."""
    one = _rule("i40[t]:bv[384] = { 0 }:bv[384]", 38)
    two = _rule("i40[t]:bv[384] = { 0 }:bv[256]", 38)
    plan = tau_shrink._plan(one)
    assert plan.shrunk == {40}
    zeros = {tok.start: 0 for tok, _kind in plan.lit_edits}
    width = tau_shrink.current_shrink_width()
    runtime = tau_shrink.prepare_rule(one).runtime_text
    tau_shrink._audit(one, runtime, plan, width, zeros)
    # Both texts have the same tokens at the same places. Only a width differs.
    with pytest.raises(tau_shrink.ShrinkAuditFailure, match="two widths"):
        tau_shrink._audit(two, runtime, plan, width, zeros)


def test_the_audit_refuses_a_text_that_the_screen_reads_in_another_way(temp_database):
    rule = one_spelling(_rule("i40[t]:bv[384] = { #x00 }:bv[384]", 38))
    plan = tau_shrink._plan(rule)
    zeros = {tok.start: 0 for tok, _kind in plan.lit_edits}
    width = tau_shrink.current_shrink_width()
    runtime = tau_shrink.prepare_rule(rule).runtime_text
    tau_shrink._audit(rule, runtime, plan, width, zeros)
    # The scanner reads the same tokens in both texts. Only the screen differs.
    wrong = runtime.replace(f"i40[t]:bv[{width}]", f"i40[t] :bv[{width}]")
    assert wrong != runtime
    with pytest.raises(tau_shrink.ShrinkAuditFailure, match="screen reads other operands"):
        tau_shrink._audit(rule, wrong, plan, width, zeros)


# Random rules against a worker that runs each stream at full width. A lent
# worker runs under a plan that never saw the streams of the rule, a new worker
# under a plan over the rule.
LENT_PLAN = tau_reconstruction.RepresentationPlan(
    width=8, interned=frozenset({3, 4}), widths=((3, 384), (4, 384)))
SPACES = ["", "", "", " ", "  ", "\n", "\t", " \n "]
EQUALITY = ["=", "=", "=", "!=", "!="]
ORDER = ["<", "<=", ">", ">=", "!<", "!<=", "!>", "!>="]
KEYS = ["a1" * 48, "B2" * 48, "0c" * 48]


def _typed(width):
    return [":", "bv", "[", str(width), "]"]


def _unit(rng, cond):
    """The tokens of `cond` in a rule for o36, with random spaces between all tokens."""
    out = ["o36[t]", *_typed(24), "="]
    toks = (["always", "(", "("] + cond + [")", "?", "("] + out + ["{#x000001}", *_typed(24)]
            + [")", ":", "("] + out + ["{#x000000}", *_typed(24)] + [")", ")"])
    return "".join(tok + rng.choice(SPACES) for tok in toks) + "."


def _spelled_operand(rng, first):
    if first or rng.random() < 0.35:
        toks = [f"i{rng.choice([40, 41, 42])}[t]", *_typed(384)]
    else:
        pick = rng.random()
        if pick < 0.45:
            key = rng.choice(KEYS)
            key = rng.choice([key, key.upper(), key.lower()])
            pad = rng.choice(["", " ", "  "])
            toks = ["{" + pad + "#x" + key + pad + "}", *_typed(384)]
        elif pick < 0.60:
            toks = ["0"]
        elif pick < 0.75:
            toks = ["0", *_typed(384)]
        elif pick < 0.82:
            toks = ["1"]
        elif pick < 0.89:
            toks = ["1", *_typed(384)]
        else:
            body = rng.choice(["0", "5", "#b0", "#b101", "#x00", "#x0"])
            toks = ["{" + body + "}", *_typed(384)]
    if rng.random() < 0.06:
        toks = ["(", *toks, ")"]
    if rng.random() < 0.05:
        toks = [*toks, "'"]
    return toks


def _spelled_comparison(rng):
    a, b = _spelled_operand(rng, True), _spelled_operand(rng, False)
    op = rng.choice(ORDER) if rng.random() < 0.08 else rng.choice(EQUALITY)
    if rng.random() < 0.4:
        a, b = b, a
    toks = a + [op] + b
    return ["!", "(", *toks, ")"] if rng.random() < 0.2 else toks


def _spelled_rule(rng):
    """Each stream at 384 bits, each token in a form that the screen admits."""
    parts = [_spelled_comparison(rng) for _ in range(rng.choice([1, 1, 1, 2, 2]))]
    if len(parts) == 2:
        parts = [["(", *parts[0], ")", rng.choice(["&&", "||", "->"]), "(", *parts[1], ")"]]
    return _unit(rng, parts[0]), {}


def _sized_key(rng, width):
    digits = rng.choice(["a1", "B2", "0c"]) * (width // 8)
    return rng.choice([digits, digits.upper(), digits.lower()])


def _partner_width(rng, width):
    # Half of the partners have the width of the stream, so the engine takes
    # enough rules.
    return width if rng.random() < 0.5 else rng.choice([8, 24, 64, 256, 384])


def _sized_constant(rng, width):
    pad = rng.choice(["", " ", "  "])
    w = _partner_width(rng, width)
    value = rng.choice(["zero", "zero", "one", "key"])
    if value == "key":
        key = _sized_key(rng, w)
        body = rng.choice(["#x" + key, "#b" + format(int(key, 16), "b")] if w <= 64
                          else ["#x" + key])
    else:
        written = rng.choice(["bare", "bare typed", "braced", "#x", "#b"])
        digit = "0" if value == "zero" else "1"
        if written == "bare":
            return [digit]
        if written == "bare typed":
            return [digit, *_typed(w)]
        zeros = "0" * rng.choice([0, 1, 5])
        body = {"braced": digit, "#x": "#x" + zeros + digit, "#b": "#b" + zeros + digit}[written]
    return ["{" + pad + body + pad + "}", *_typed(w)]


def _sized_operand(rng, width, streams):
    pick = rng.random()
    if pick < 0.72:
        return _sized_constant(rng, width)
    if pick < 0.92:
        s = rng.choice([41, 42])
        return [f"i{s}[t]", *_typed(streams.setdefault(s, _partner_width(rng, width)))]
    return ["o37[t]", *_typed(streams.setdefault("o37", _partner_width(rng, width)))]


def _sized_comparison(rng, streams):
    s = rng.choice([40, 40, 41])
    width = streams.setdefault(s, rng.choice([384, 384, 384, 256, 256, 64, 24, 8]))
    left, right = [f"i{s}[t]", *_typed(width)], _sized_operand(rng, width, streams)
    if rng.random() < 0.05:
        right = ["(", *right, ")"]
    op = rng.choice(ORDER) if rng.random() < 0.05 else rng.choice(EQUALITY)
    if rng.random() < 0.5:
        left, right = right, left
    toks = left + [op] + right
    return ["!", "(", *toks, ")"] if rng.random() < 0.15 else toks


def _sized_rule(rng):
    """Each stream and each constant at its own width, so many rules hold two widths."""
    streams = {}
    parts = [_sized_comparison(rng, streams) for _ in range(rng.choice([1, 1, 1, 2]))]
    if len(parts) == 2:
        parts = [["(", *parts[0], ")", rng.choice(["&&", "||", "->"]), "(", *parts[1], ")"]]
    return _unit(rng, parts[0]), streams


def _steps(streams):
    """Values of i40 to i42 at the width of each stream. In the last step, i40
    cannot hold its value."""
    def at(stream, digits):
        width = streams.get(stream, 384)
        return f"{{ #x{(digits * (width // 8))[-(width // 4):]} }}:bv[{width}]"

    steps = [{40: at(40, a), 41: at(41, b), 42: at(42, c)} for a, b, c in (
        ("a1", "a1", "b2"), ("00", "b2", "a1"), ("b2", "00", "00"), ("0c", "0c", "0c"))]
    ones = {s: f"{{ 1 }}:bv[{streams.get(s, 384)}]" for s in (40, 41, 42)}
    return [*steps, ones, {**ones, 40: str(2 ** streams.get(40, 384))}]


def _scratch_ids():
    return tau_allocator.Allocator(tau_allocator.DbMappingSnapshot(),
                                   width=tau_shrink.current_shrink_width(), label="test")


def _outputs(base, plan, text, steps):
    """["refused"], or o36 of each step, on a fork of `base` that runs under `plan`."""
    session = tau_session.WorkerSession(base._spec.fork(), allocation=_scratch_ids(), plan=plan)
    try:
        session.apply_rule(text, record=False)
        if not session.last_receipt()["accepted"]:
            return ["refused"]
        out = []
        for step in steps:
            try:
                out.append(session.evaluate(step, multi=True, record=False).get(36))
            except tau_session.StepRefused:
                out.append("step refused")
        return out
    finally:
        session.dispose()


@pytest.fixture
def full_width(temp_database):
    with open(os.path.join(REPO, "genesis.tau")) as fh:
        baseline = "always ( " + fh.read().strip() + " )."
    worker = tau_session.WorkerSession.spawn(
        baseline, cwd=REPO, env=_env(),
        plan=tau_reconstruction.RepresentationPlan.no_shrink(8))
    yield worker
    worker.dispose()


@pytest.mark.parametrize("make, seed, count", [
    pytest.param(_spelled_rule, 20261221, 400, id="spellings"),
    pytest.param(_sized_rule, 20261223, 1200, id="widths"),
])
def test_random_rules_give_the_result_of_a_full_width_worker(full_width, make, seed, count):
    rng = random.Random(seed)
    differ, short = [], 0
    for _ in range(count):
        text, streams = make(rng)
        parse_rule_unit(text)
        steps = _steps(streams)
        full = _outputs(full_width, full_width.plan, text, steps)
        plan = tau_reconstruction.plan_representation(candidate_rules=[text])
        short += bool(plan.interned)
        got = {"lent": _outputs(full_width, LENT_PLAN, text, steps),
               "new": _outputs(full_width, plan, text, steps) if plan.interned else full}
        differ += [(worker, text, full, out) for worker, out in got.items() if out != full]
    assert not differ, f"{len(differ)} results differ, the first: {differ[:3]}"
    assert short > count // 4


# No value makes this condition true, so the engine needs no value of i40.
I40_NEVER = _rule("i40[t]:bv[256] = { 1 }:bv[256] && i40[t]:bv[256] = { 0 }:bv[256]", 36)
I40_IS_I40 = _rule("i40[t]:bv[256] = i40[t]:bv[256]", 36)
TOO_WIDE = str(2 ** 256)


def test_sendtx_gives_one_verdict_for_a_value_that_does_not_fit(node):
    _send("lend_first", {"0": I40_NEVER})
    _mine()
    sent = {}
    for history in (LENT, OWN):
        _apply_chain_again(node, history)
        assert _quote("lend_quote", {"40": str(2 ** 256 - 1)})[0]
        sent[history] = _quote("lend_quote", {"40": TOO_WIDE})[:2]
    if sent[LENT] != sent[OWN]:
        raise NodesDiffer(sent)
    assert sent[LENT] == (False, "TX_REJECTED")


@pytest.mark.parametrize("condition", ["i5[t]:bv[8] = i5[t]:bv[8]", "i12[t]:bv[8] = i12[t]:bv[8]"])
def test_sendtx_refuses_a_rule_whose_stream_cannot_hold_the_value_of_the_node(node, condition):
    assert _quote("lend_quote", {"0": _rule(condition, 38)})[:2] == (False, "TX_REJECTED")


def test_each_text_of_a_value_gives_one_fee_on_two_nodes(node):
    pk = _KEYS["lend_fee"][1]
    _send("lend_fee", {"0": (
        "always ( (i12[t]:bv[384] = { #x" + pk + " }:bv[384]) -> "
        "( (i40[t]:bv[384] = { 8 }:bv[384]) ? (o8[t]:bv[24] = { #x000005 }:bv[24])"
        " : (o8[t]:bv[24] = { #x000007 }:bv[24]) ) ).")})
    _mine()
    read_as = {"8": "8", "1": "1", "{ 8 }:bv[384": "8", "{ 1 }:bv[384": "1", "0x8": "8",
               "{ 8 }:bv[384] x": "8", "{ 8 }:bv[n]": "8", "{ 8 }:bv[384] { 9 }:bv[384]": "8"}
    fees = {}
    for history in (LENT, OWN):
        _apply_chain_again(node, history)
        for text in read_as:
            ok, _code, fee = _quote("lend_fee", {"40": text}, seq=1)
            fees.setdefault(text, set()).add(fee if ok else "refused")
    if any(len(both) > 1 for both in fees.values()):
        raise NodesDiffer(fees)
    assert fees["8"] != fees["1"]
    assert {text: fees[text] for text in read_as} == {t: fees[n] for t, n in read_as.items()}


def _no_value_check():
    """A miner and a node that give the engine each value as it is."""
    return patch.object(tau_session.WorkerSession, "_read_value",
                        lambda self, key, value: value, create=True)


def _block_with_a_value_that_does_not_fit(owner):
    _send("lend_first", {"0": I40_IS_I40})
    _mine()
    with _no_value_check():
        _send("lend_later", {"40": TOO_WIDE})
        block = _make(owner, LENT)
    db.clear_mempool()
    assert len(block.transactions) == 1
    return block


def test_each_worker_refuses_a_block_with_a_value_that_does_not_fit(node):
    block = _block_with_a_value_that_does_not_fit(node)
    for worker in (LENT, OWN):
        _use(node, worker)
        assert not chain_state.process_new_block(block), worker


def _start_again(owner, rebuild=None):
    owner.dispose()
    again = auth.AuthoritativeTauOwner(ready=threading.Event(), program_baseline=owner._baseline)
    auth.reset(again)
    again.initialize(cwd=REPO, env=_env(), rebuild=rebuild)


def test_a_journal_with_a_refused_value_names_discard_and_discard_names_the_block(node):
    block = _block_with_a_value_that_does_not_fit(node)
    with _no_value_check():
        _use(node, LENT)
        assert chain_state.process_new_block(block)
    with pytest.raises(auth.AuthorityMismatch) as start:
        _start_again(node)
    for part in ("the replay refused a recorded step, entry ",
                 "the value of i40 is no bv[256] constant", "TAU_REBUILD_JOURNAL=discard"):
        assert part in str(start.value)
    with pytest.raises(auth.AuthorityMismatch,
                       match="rebuild stopped at block 2: state_hash invariant mismatch"):
        _start_again(node, rebuild=auth.REBUILD_DISCARD)


def test_an_engine_that_stops_in_the_replay_keeps_the_journal(node):
    _send("lend_first", {"0": NARROW})
    _mine()
    head = db.committed_journal_head()
    limit = {"ok": False, "outputs": None, "diagnostics": "(Error) time limit reached"}
    with patch.object(tau_speculation.SpeculationSession, "step", lambda *a, **k: dict(limit)), \
            pytest.raises(tau_session.StepRefusedLocally,
                          match="did not repeat the step of entry .*time limit reached") as start:
        _start_again(node, rebuild=auth.REBUILD_DISCARD)
    assert "discard" not in str(start.value)
    assert db.committed_journal_head() == head
    _start_again(node)
    assert auth.owner().active


def _loan_check_of_the_new_rules_alone(plan, rules):
    needs = tau_reconstruction.plan_representation(candidate_rules=list(rules))
    return not needs.plain & plan.interned


@contextlib.contextmanager
def _node_with_the_loan_check_of_the_new_rules_alone():
    """A node that keeps the plan of its worker for a rule that the plan does not serve.

    With no guard, its worker runs the rule in a wrong form."""
    with patch.object(tau_reconstruction, "serves", _loan_check_of_the_new_rules_alone), \
            patch.object(tau_proposal.ProposalContext, "serve", lambda self, rules: None), \
            no_guard():
        yield


def _o36_rule():
    """The fee rule, with an output that no block holds."""
    return _fee_rule(_KEYS["lend_fee"][1]).replace("o8[t]", "o36[t]")


def _mine_empty():
    made = createblock.create_block_from_mempool(allow_empty=True)
    assert "error" not in made, made


def _write_an_unserved_rule(activates, entry):
    """The plan keeps i12 short, and the rule needs it at full width. The chain is good."""
    _chain_with_a_refused_rule()
    with _node_with_the_loan_check_of_the_new_rules_alone():
        if entry == "reset":
            activates(_o36_rule())
            _mine_empty()
        else:
            _send("lend_fee", {"0": _o36_rule()})
            assert len(_mine()["transactions"]) == 1


def _write_a_block_with_a_wrong_fee():
    """The output of the unserved rule is the fee, so block 2 has a wrong result."""
    _chain_with_a_refused_rule()
    with _node_with_the_loan_check_of_the_new_rules_alone():
        _mine_fee_rule()


def _committed_kinds():
    return [e.kind for e in tau_journal.journal_from_rows(db.committed_journal_entries()).entries()]


def _start_refuses_the_journal(owner, rebuild=None):
    journal = db.committed_journal_head()
    with pytest.raises(auth.AuthorityMismatch) as start:
        _start_again(owner, rebuild=rebuild)
    text = str(start.value)
    for part in ("the stored plan does not serve the rule of entry ", "input streams [12]",
                 "A rebuild of the journal checks each stored block and stops at a block "
                 "with a wrong result. Make a copy of the database first. ",
                 "start once with TAU_REBUILD_JOURNAL=discard"):
        assert part in text
    assert not re.search(r"[a-z][A-Z]", text)
    assert not auth.owner().active and not auth.owner()._ready.is_set()
    assert db.committed_journal_head() == journal


@pytest.mark.parametrize("entry", ["rule", "reset"])
def test_a_journal_with_an_unserved_rule_refuses_to_serve_and_discard_rebuilds_it(
        node, activates, entry):
    _write_an_unserved_rule(activates, entry)
    assert (_committed_kinds()[-1] == tau_journal.RESET) == (entry == "reset")
    head = db.get_canonical_head_block()
    for mode in (None, auth.REBUILD_MISSING):
        _start_refuses_the_journal(node, rebuild=mode)
    _start_again(node, rebuild=auth.REBUILD_DISCARD)
    assert auth.owner().active
    assert db.get_canonical_head_block() == head
    assert chain_state._tau_engine_state_hash == head["header"]["state_hash"]
    with patch.object(auth.AuthoritativeTauOwner, "_rebuild_journal", side_effect=AssertionError):
        _start_again(node)
    assert auth.owner().active


def test_a_rebuild_names_the_block_with_a_wrong_result_and_no_later_start_serves(node):
    _write_a_block_with_a_wrong_fee()
    assert db.get_canonical_head_block()["header"]["block_number"] == 2
    journal = db.committed_journal_head()
    _start_refuses_the_journal(node)
    for _ in range(2):
        with pytest.raises(auth.AuthorityMismatch,
                           match="rebuild stopped at block 2: state_hash invariant"):
            _start_again(node, rebuild=auth.REBUILD_DISCARD)
        assert not auth.owner().active
        # A failed rebuild writes nothing, so the old journal stays.
        assert db.committed_journal_head() == journal
        _start_refuses_the_journal(node)


def test_a_later_reset_drops_the_unserved_rule_from_the_check(node, activates):
    _write_an_unserved_rule(activates, "reset")
    activates(I42_IS_I43)
    with _node_with_the_loan_check_of_the_new_rules_alone():
        _mine_empty()
    assert _committed_kinds().count(tau_journal.RESET) == 2
    _start_again(node)
    assert auth.owner().active


@pytest.mark.parametrize("chain", ["genesis", "rules", "reset"])
def test_a_good_journal_starts_with_one_worker_and_no_rebuild(node, activates, chain):
    if chain != "genesis":
        _send("lend_first", {"0": I40_EQUAL})
        _mine()
    if chain == "reset":
        activates(I40_IS_I41)
        _mine_empty()
        _send("lend_later", {"0": NARROW})
        _mine()
    journal, spawned, reads = db.committed_journal_head(), [], []
    spawn, epoch = tau_session.WorkerSession.spawn.__func__, db.shrink_mapping_epoch

    def count(cls, *a, **k):
        spawned.append(k["plan"])
        return spawn(cls, *a, **k)

    with patch.object(tau_session.WorkerSession, "spawn", classmethod(count)), \
            patch.object(db, "shrink_mapping_epoch", lambda: reads.append(1) or epoch()), \
            patch.object(auth.AuthoritativeTauOwner, "_rebuild_journal",
                         side_effect=AssertionError):
        _start_again(node, rebuild=auth.REBUILD_DISCARD)
    assert auth.owner().active
    assert (len(spawned), len(reads)) == (1, 1)
    assert db.committed_journal_head() == journal


CHECK_STOPPED = "the check of the committed journal stopped: "


@pytest.mark.parametrize("module, name, fault, reason", [
    (db, "committed_journal_entries", sqlite3.OperationalError("database is locked"), None),
    (tau_shrink, "prepare_rule", MemoryError("no memory"), CHECK_STOPPED + "no memory"),
    (tau_shrink, "prepare_rule", tau_shrink.ShrinkAuditFailure("a wrong edit"),
     CHECK_STOPPED + "a wrong edit"),
], ids=["locked_database", "no_memory", "audit"])
def test_a_fault_of_the_node_in_the_check_keeps_the_journal(node, module, name, fault, reason):
    """It is no contradiction, so the start does not offer to discard the journal."""
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    journal = db.committed_journal_head()
    with patch.object(module, name, side_effect=fault), \
            patch.object(tau_session.WorkerSession, "reconstruct", side_effect=AssertionError), \
            pytest.raises(type(fault)) as start:
        _start_again(node, rebuild=auth.REBUILD_DISCARD)
    assert start.value is fault
    assert auth.owner().reason == reason
    assert not auth.owner().active
    assert db.committed_journal_head() == journal
    _start_again(node)
    assert auth.owner().active


# --- the guard of the worker --------------------------------------------------

def _chain_with_a_plan_that_does_not_serve(owner, case):
    """The rule that the plan of the committed head does not serve."""
    if case == "typed_by_no_rule":
        _chain_with_a_refused_rule()
        return _fee_rule(_KEYS["lend_fee"][1])
    first, later, rule, _ = CASES[case]
    for tag, older in (("lend_first", first), ("lend_later", later)):
        if older is not None:
            _send(tag, {"0": older})
            _use(owner, OWN)
            _mine()
    return rule


@contextlib.contextmanager
def _wrong_loans():
    """Each check says that the plan serves the rules. Only the guard is left."""
    with patch.object(tau_reconstruction, "serves", lambda plan, rules: True), \
            patch.object(tau_proposal.ProposalContext, "serve", lambda self, rules: None):
        yield


@pytest.mark.parametrize("case", ["ordered_partner", "new_partner", "typed_by_no_rule", *REFUSED])
def test_a_lent_worker_with_a_wrong_plan_stops_and_the_next_one_is_clean(node, case):
    rule = _chain_with_a_plan_that_does_not_serve(node, case)
    _use(node, LENT)
    with _wrong_loans():
        proposal = node.build_proposal(candidate_rules=[rule], cwd=REPO, env=_env())
    assert node.state == auth.LENT
    try:
        with patch.object(proposal.session._spec, "revise", side_effect=AssertionError), \
                pytest.raises(tau_reconstruction.RepresentationConflict):
            proposal.session.apply_rule(rule)
        # The collapse of an activation starts a worker under the same plan.
        with pytest.raises(tau_reconstruction.RepresentationConflict):
            proposal.reset([(rule, True)])
        assert len(proposal.journal) == 0
    finally:
        proposal.dispose()
    assert not node.active
    node.reconstruct_from_committed()
    proposal = node.build_proposal(candidate_rules=[rule], cwd=REPO, env=_env())
    try:
        proposal.session.apply_rule(rule)
        assert proposal.session.last_receipt()["accepted"] == (case not in REFUSED)
    finally:
        proposal.dispose()


NO_VERDICT = "Node-local error in the rule step"


def test_a_received_block_that_meets_a_wrong_plan_gets_no_verdict(node, caplog):
    _wait_for_block(node, "ordered_partner")
    block = _make(node, OWN)
    assert len(block.transactions) == 1
    head = db.get_canonical_head_block()
    _use(node, LENT)
    with _wrong_loans():
        assert not chain_state.process_new_block(block)
    assert NO_VERDICT in caplog.text and "RepresentationConflict" in caplog.text
    assert db.get_canonical_head_block() == head and not node.active
    # The refusal dropped the lent worker, so the block now gets a clean one.
    assert chain_state.process_new_block(block)
    assert db.get_canonical_head()["block_hash"] == block.block_hash


def test_a_miner_that_meets_a_wrong_plan_keeps_the_transaction(node, caplog):
    _wait_for_block(node, "ordered_partner")
    head = db.get_canonical_head_block()
    _use(node, LENT)
    with _wrong_loans():
        assert "in another form than the rule reads" in (
            createblock.create_block_from_mempool()["error"])
    assert NO_VERDICT in caplog.text
    assert db.get_canonical_head_block() == head and db.count_mempool_txs() == 1
    # The transaction waits DEFER_BASE_SECONDS (60 seconds) before the next try.
    assert len(createblock._deferred) == 1
    createblock._deferred.clear()
    assert len(_make(node, LENT).transactions) == 1


def test_an_activation_that_meets_a_wrong_plan_gets_no_verdict(node, activates, caplog):
    _chain_before_activation(activates, I40_IS_I41)
    _apply_chain_again(node, LENT)
    block = _make(node, LENT)
    _apply_chain_again(node, OWN)
    _use(node, LENT)
    with _wrong_loans():
        assert not chain_state.process_new_block(block)
    assert "could not evaluate block" in caplog.text
    assert "in another form than the rule reads" in caplog.text
    assert "Fee rule failure" not in caplog.text
    assert chain_state.process_new_block(block)


def test_sendtx_gives_no_verdict_under_a_wrong_plan(node):
    rule = _chain_with_a_plan_that_does_not_serve(node, "ordered_partner")
    with _wrong_loans():
        assert _quote("lend_quote", {"0": rule})[:2] == (False, "ADMISSION_UNAVAILABLE")
    assert _quote("lend_quote", {"0": rule})[0]


def test_a_restore_tries_again_after_a_locked_id_table(node):
    """The worker stops at the rule, and this says nothing about the transaction."""
    _send("lend_first", {"0": I40_EQUAL})
    _use(node, OWN)
    _mine()
    _use(node, LENT)
    sk, pk = _KEYS["lend_waiting"]
    rule = _rule("i40[t]:bv[384] = { #x" + "c3" * 48 + " }:bv[384]", 38)
    revise = tau_admission.AdmissionContext.revise

    def locked(context, text):
        with patch.object(db, "lookup_shrink_id",
                          side_effect=sqlite3.OperationalError("database is locked")):
            return revise(context, text)

    with patch.object(tau_admission.AdmissionContext, "revise", locked):
        out = sendtx.readmit_orphaned_transactions([_signed(sk, pk, {"0": rule}, 0)])
    assert (out["restored"], out["dropped"]) == ([], {})
    (entry,) = out["deferred"]
    assert (entry.last[0], entry.tries) == ("ADMISSION_UNAVAILABLE", 1)
    entry.due = 0
    assert sendtx.readmit_orphaned_transactions([entry])["restored"] == [entry.tx_hash]


def test_a_locked_id_table_in_the_replay_stops_the_start_and_keeps_the_journal(node):
    """With the text at full width, the rule would never see the short id of the key."""
    _send("lend_first", {"0": I40_EQUAL})
    _use(node, OWN)
    _mine()
    journal = db.committed_journal_head()
    with patch.object(db, "lookup_shrink_id",
                      side_effect=sqlite3.OperationalError("database is locked")), \
            pytest.raises(tau_reconstruction.RepresentationConflict) as start:
        _start_again(node, rebuild=auth.REBUILD_DISCARD)
    for text in (str(start.value), auth.owner().reason):
        assert "in another form than the rule reads" in text and "discard" not in text
    assert not auth.owner().active and db.committed_journal_head() == journal
    _start_again(node)
    session = auth.owner().current()
    out = session.evaluate({40: "{ #x" + KEY_40 + " }:bv[384]", 5: "1790000900"},
                           multi=True, record=False)
    assert out[36] == "1"


# --- the replay tool on a stored chain ----------------------------------------

def _genesis_file(path):
    with open(os.path.join(REPO, "data", "genesis.json")) as fh:
        genesis = json.load(fh)
    genesis["accounts_state"] = dict(chain_state._genesis_accounts_state)
    meta = genesis["consensus_meta"]
    meta["active_validators"] = []
    meta["mechanism_specific_metadata"].update(
        vote_quorum=chain_state._genesis_vote_quorum,
        eligibility_mode=chain_state._genesis_eligibility_mode,
        fee_beneficiary=chain_state._genesis_fee_beneficiary,
        faucet_amount=chain_state._genesis_faucet_amount)
    path.write_text(json.dumps(genesis))
    return path


@pytest.mark.parametrize("chain, tip, stop", [
    ("unserved_rule", None, None),
    ("wrong_fee", None, 2),
    ("refused_value", None, 2),
    ("refused_value", 2, 2),
    # The chain is good through the tip of the audit.
    ("refused_value", 1, None),
])
def test_the_replay_tool_ends_with_a_result_line(node, activates, tmp_path, capsys, chain, tip,
                                                 stop):
    if chain == "refused_value":
        block = _block_with_a_value_that_does_not_fit(node)
        with _no_value_check():
            _use(node, LENT)
            assert chain_state.process_new_block(block)
    elif chain == "wrong_fee":
        _write_a_block_with_a_wrong_fee()
    else:
        _write_an_unserved_rule(activates, "rule")
    stored = db.get_canonical_head_block()["header"]["state_hash"]
    genesis = _genesis_file(tmp_path / "genesis.json")
    auth.reset(None)
    # The tool puts its copy in the place of this database, with no close.
    db._db_conn.close()
    db._db_conn = None
    capsys.readouterr()
    code = audit.main([config.STRING_DB_PATH, "--work-dir", str(tmp_path / "work"),
                       "--genesis", str(genesis), *(["--tip", str(tip)] if tip else [])])
    lines = capsys.readouterr().out.splitlines()
    assert lines[-1] == ("result: FAIL" if stop else "result: PASS")
    assert code == (1 if stop else 0)
    if stop:
        assert lines[0].startswith(
            f"replay: FAILED at block {stop}: state_hash invariant mismatch (computed ")
        assert lines[0].endswith(f", stored {stored})")
    else:
        assert lines[0] == f"replay: ok through block {tip or 2}"


# The engine reads more in a value than the rule screen admits in a rule.
# W is the width of the stream, TOP the first number that does not fit.
VALUE_FORMS = """16|016|0x10|0X1f|0b11|0B1|#x1F|#b11|#X10|#B11|#x|0x|1_0|+5|-1|1'|1 6|5 + 3
{16}|{ 0x8 }|{ #b11 }|{ #X10 }|{ 1 6 }|{ }|{ 8|8 }|{{ 8 }}|{ 8 } { 9 }|{ 8 }.|{ 8 } .|{ 8. }
{ 8 }:|{ 8 }:.|{ 8 }:bv|{ 8 }: bv|{ 8 }: bv .|{ 8 }: b v|{ 8 }: b\vv [ W ]\f|{ 8 }: vb
{ 8 }: bv[W]|{ 8 }: bv[W].|{ 8 }: bv[W]..|{ 8 }: bv[0W]|{ 8 }: bv[8]|{ 8 }: bv[W|{ 8 }: bv[n]
{ 8 }: bv[2 4]|{ 8 }: bv[2 56]|{ 8 }: bv[W] x|{ 8 }: BV[W]|{ 8 }: sbf|{ 8 }:bv[W|{ 8 }:bv[n]
{ 8 }:bv[W] x|{ 8 }:bv[8]|{ 8 }:bv[W] { 9 }:bv[W]|W:bv[W]|{\t8\r}|T|abc|0 x8|{ # x8 }
TOP|{ TOP }|{ TOP }: bv[W]|#x100000000000000000000000000000000000000000000000000000000000000000"""
PIECES = ["{", "}", "8", "0", "300", "#x10", "0x1F", "#b11", "0B1", "#X1", ":", "bv", "b", "v",
          "[", "]", "W", ".", "'", "-", "+", "#", "x", "n", "(", ")", " ", "\t", "\n", "\v", "\f",
          "\x1c", ",", "_"]


def _value_text(rng):
    """A form that the engine reads, with up to two changed parts, or some random parts."""
    if rng.random() < 0.3:
        parts = [rng.choice(PIECES) for _ in range(rng.randint(1, 8))]
    else:
        number = rng.choice(["8", "0", "016", "#x10", "0x1F", "#b11", "0B1", "TOP"])
        parts = ["{", number, "}", ":", "bv", "[", "W", "]", "."][:rng.choice([3, 5, 8, 8, 9])]
        for _ in range(rng.choice([0, 0, 1, 1, 2])):
            place = rng.randrange(len(parts))
            parts[place:place + rng.choice([0, 1])] = rng.choice([[], [rng.choice(PIECES)]])
    return rng.choice(["", "", " ", "\t", "\v"]).join(parts)


@pytest.mark.parametrize("width", [24, 256])
def test_the_session_reads_the_number_that_the_engine_reads(full_width, width):
    full_width.apply_rule(f"always ( o37[t]:bv[{width}] = i40[t]:bv[{width}] ).", record=False)
    assert full_width.last_receipt()["accepted"]
    rng = random.Random(20261225)
    forms = re.split(r"[|\n]", VALUE_FORMS) + ["0" * 300 + "8", "9" * 5000, ""]
    texts = [t.replace("TOP", str(2 ** width)).replace("W", str(width))
             for t in forms + [_value_text(rng) for _ in range(800)]]
    differ, numbers = [], 0
    for text in dict.fromkeys(tau_session.WorkerSession._bare(t) for t in texts):
        fork = full_width._spec.fork()
        try:
            result = fork.step({"i40": text})
        finally:
            fork.kill()
        engine = result["outputs"]["o37"] if result["ok"] else None
        number = tau_shrink.stream_number(text, width)
        numbers += engine is not None
        if engine != (None if number is None else str(number)):
            differ.append((text, engine, number))
    assert differ == []
    assert numbers > 100


def _random_set(rng):
    """1 to 4 rules over i3, i4, i12, i40 and i41, some with two widths of one stream."""
    streams = (3, 4, 12, 40, 41)
    key = "{ #x" + "a1" * 48 + " }"
    out = []
    for n in range(rng.choice([1, 2, 3, 4])):
        parts = []
        for _ in range(rng.choice([1, 1, 2])):
            s, w = rng.choice(streams), rng.choice([384, 384, 384, 256, 24, 8])
            other = rng.choice(["key", "key", "stream", "order", "zero", "bare"])
            ref = f"i{s}[t]:bv[{w}]"
            const = f"{key}:bv[384]" if w == 384 else f"{{ 1 }}:bv[{w}]"
            parts.append({"key": f"{ref} = {const}", "order": f"{ref} > {const}",
                          "zero": f"{ref} != 0", "bare": f"i{s}[t] = {const}",
                          "stream": f"{ref} = i{rng.choice(streams)}[t]:bv[{w}]"}[other])
        cond = " && ".join(f"({p})" for p in parts)
        out.append(f"always ( {cond} -> o{50 + n}[t]:bv[24] = {{ 1 }}:bv[24] ).")
    return out


def _served(plan, text):
    """Whether a worker under `plan` reads each interned stream of `text` short and
    at the width of the plan. The session excludes the streams in this way."""
    exclude = plan.plain | (tau_shrink.wide_input_streams(text) - plan.interned)
    with tau_shrink.speculative_allocation(allocator=_scratch_ids()):
        done = tau_shrink.prepare_rule(text, exclude_streams=exclude)
    widths = plan.declared_widths()
    for s in {int(n) for n in re.findall(r"\bi(\d+)\b", text)} & plan.interned:
        written = {int(w) for n, w in re.findall(r"\bi(\d+)\[t\]:bv\[(\d+)\]", text)
                   if int(n) == s}
        if s not in done.shrunk_streams or not written <= {widths.get(s)}:
            return False
    return done.shrunk_streams <= plan.interned


def test_a_new_plan_serves_each_rule_of_its_set(temp_database):
    rng = random.Random(20261222)
    sets = [_random_set(rng) for _ in range(4000)]
    plans = [tau_reconstruction.plan_representation(candidate_rules=rules) for rules in sets]
    assert sum(bool(p.interned) for p in plans) > 1000
    assert [rules for rules, plan in zip(sets, plans)
            if not all(_served(plan, text) for text in rules)] == []


def test_the_worker_stops_a_rule_if_and_only_if_the_loan_check_refuses_it(temp_database):
    """Each rule of a user passes the loan check or gets a new plan before the worker
    sees it. So no rule can stop a node."""
    def stops(plan, rule):
        engine = SimpleNamespace(revise=lambda *a, **k: {"outcome": "ACCEPTED_CHANGED"})
        session = tau_session.WorkerSession(engine, allocation=_scratch_ids(), plan=plan)
        try:
            session.apply_rule(rule)
        except tau_reconstruction.RepresentationConflict:
            return True
        return False

    rng = random.Random(20261229)
    seen = {True: 0, False: 0}
    for _ in range(400):
        own, other = _random_set(rng), _random_set(rng)
        # A transaction can have spaces around its rule, and apply removes them.
        plan = tau_reconstruction.plan_representation(
            candidate_rules=[f"\n {rule}\n " for rule in own])
        assert not any(stops(plan, rule) for rule in own), own
        for rule in other:
            stopped = stops(plan, rule)
            assert stopped != tau_reconstruction.serves(plan, [rule]), (own, rule)
            seen[stopped] += 1
    assert min(seen.values()) > 50, seen
