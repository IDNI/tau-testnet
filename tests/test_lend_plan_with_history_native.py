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
import threading
import time
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_admission
import tau_allocator
import tau_authority as auth
import tau_commit
import tau_journal
import tau_reconstruction
import tau_session
import tau_shrink
import tau_speculation
from block import compute_tx_hash
from commands import createblock, sendtx
from consensus.governance import ConsensusLifecycleManager, ConsensusRuleUpdate
from consensus.rule_fragment import one_spelling, parse_rule_unit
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
