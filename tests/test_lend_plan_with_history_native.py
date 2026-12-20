"""A node that lends its Tau worker and a node that starts a new one, on one chain.

Both must give the same verdict, the same outputs and the same state. A lent
worker keeps the plan that it runs under. A new worker gets a plan over the
history and the new rules.
"""
import contextlib
import json
import threading
import time
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_admission
import tau_authority as auth
import tau_commit
import tau_journal
import tau_shrink
from block import compute_tx_hash
from commands import createblock, sendtx
from consensus.governance import ConsensusLifecycleManager, ConsensusRuleUpdate
from consensus.rule_fragment import RuleFragmentError, parse_rule_unit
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

pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

LENT, OWN = "lent", "own"


class NodesDiffer(AssertionError):
    """Two nodes with the same chain give two results."""


def _differs(reason):
    return pytest.mark.xfail(raises=NodesDiffer, strict=True, reason=reason)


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


@pytest.mark.xfail(raises=RuleFragmentError, strict=True,
                   reason="the rewrite leaves a part of the old type behind")
@pytest.mark.parametrize("rule", [I40_IS_TYPED_ZERO, I40_WITH_SPACED_TYPE, KEY_WITH_SPACED_STREAM])
def test_the_text_with_short_ids_is_a_rule(temp_database, rule):
    parse_rule_unit(rule)
    parse_rule_unit(tau_shrink.prepare_rule(rule).runtime_text)


@pytest.mark.xfail(raises=AssertionError, strict=True,
                   reason="the rewrite gives both operands one width")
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


@_differs("the lent worker plans over the new rule alone")
@ALL_CASES
def test_both_miners_put_the_same_transactions_in_a_block(node, case):
    _wait_for_block(node, case)
    made = {w: len(_make(node, w).transactions) for w in (LENT, OWN)}
    if made[LENT] != made[OWN]:
        raise NodesDiffer(made)
    assert made[LENT] == (0 if case in REFUSED else 1)


@_differs("the lent worker plans over the new rule alone")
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
    pytest.param("ordered_partner", marks=_differs("the rebuild lends the worker of each block")),
    # The rebuild lends from genesis on, so its plan never names i40.
    "new_partner",
    pytest.param("second_width", marks=_differs("the rebuild has another plan than the author")),
    # The rebuild lends, as the author did.
    "typed_zero",
    "spaced_type",
    pytest.param("zero_at_another_width",
                 marks=_differs("the rebuild has another plan than the author")),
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


def _quote(tag, ops):
    sk, pk = _KEYS[tag]
    out = sendtx.queue_transaction(json.dumps(_signed(sk, pk, ops, 0)), propagate=False,
                                   dry_run=True)
    return out["ok"], out.get("code"), out.get("estimated_fee")


@_differs("sendtx judges under the plan that the lent worker has")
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


@_differs("the plan of the node decides if sendtx sees two widths")
def test_sendtx_gives_one_verdict_for_a_zero_at_another_width(node):
    _send("lend_first", {"0": I40_EQUAL})
    _mine()
    sent = {}
    for history in (LENT, OWN):
        _apply_chain_again(node, history)
        sent[history] = _quote("lend_quote", {"0": I40_IS_ZERO_AT_256})[:2]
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


@_differs("the lent worker keeps the plan of a rule that the block left out")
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


@_differs("the chain holds a fee that only the plan of the miner gives")
def test_a_rebuild_accepts_the_fee_of_the_miner(node):
    _chain_with_a_refused_rule()
    _mine_fee_rule()
    _rebuild()


@_differs("the journal holds outputs that only the plan of the miner gives")
def test_a_new_worker_can_replay_the_journal_of_the_miner(node):
    _chain_with_a_refused_rule()
    _mine_fee_rule()
    try:
        node.build_proposal(cwd=REPO, env=_env(), lend=False).dispose()
    except tau_journal.DivergenceError as exc:
        raise NodesDiffer(str(exc)) from exc


@_differs("the lent worker keeps the plan of a rule that the reset dropped")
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


@_differs("the plan of the node decides if the activation passes")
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


@_differs("the plan of the node decides if the activation passes")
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
