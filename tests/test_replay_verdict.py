"""A replay gives each transaction the verdict of the live apply.

The first part scripts one evaluator answer for each reject of `engine.apply`.
The second part rebuilds and reorganizes a node over stored blocks.
"""
import ast
import contextlib
import copy
import os
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import block as block_mod
import chain_state
import db
import tau_authority as auth
import tau_commit as tc
import tau_defs
import tau_manager
import tau_proposal
from block import Block
from bls_keys import (
    SK_ALICE,
    SK_BOB,
    SK_CAROL,
    SK_MALLORY,
    pubkey_hex,
    sign_header,
    sign_tx,
)
from consensus import sender_policy
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager
from consensus.state import TauStateSnapshot, compute_consensus_state_hash

ALICE, BOB, CAROL = (pubkey_hex(sk) for sk in (SK_ALICE, SK_BOB, SK_CAROL))
PROPOSER = pubkey_hex(SK_MALLORY)
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEIGHT = 10
TS = 1_700_000_000
FEE = 10
RULE = "always (o13[t]:bv[16] = { #x0001 }:bv[16])."


def _tx(operations, **fields):
    return sign_tx({
        "tx_type": "user_tx", "sender_pubkey": ALICE, "sequence_number": 0,
        "expire_at_height": 1000, "fee_limit": "100", "operations": operations,
        **fields,
    })


def _pay(*amounts, **fields):
    return _tx({"1": [[ALICE, CAROL, str(a)] for a in amounts]}, **fields)


class Session:
    """An evaluator with one scripted answer for each kind of call."""

    request_budget = None
    journal = None
    allocation = None

    def __init__(self, rules, *, speculative=True, receipt=True, rule_error=None,
                 step_error=None, lands=True, o5="1"):
        self.rules = rules
        self.is_speculative = speculative
        self.receipt = receipt
        self.rule_error = rule_error
        self.step_error = step_error
        self.lands = lands
        self.o5 = o5

    def ready(self, timeout=5.0):
        return True

    def apply_rule(self, rule_text, **_kwargs):
        if self.rule_error:
            raise self.rule_error
        if not self.is_speculative and self.lands:
            self.rules.text += "\n" + rule_text
        return "ok"

    def last_receipt(self):
        if not self.is_speculative:
            return None
        return {"accepted": self.receipt, "outcome": "scripted"}

    def evaluate(self, _inputs, *, multi=False, **_kwargs):
        if self.step_error and multi:
            raise self.step_error
        if not multi:
            return "1"
        return {1: "1", tau_defs.USER_POLICY_STREAM_INDEX: self.o5,
                tau_defs.CONSENSUS_FEE_STREAM_INDEX: str(FEE)}


def _apply(txs, *, replay_mode, proposer=PROPOSER, clause=None, **session_args):
    rules = SimpleNamespace(text="rules")
    lifecycle = ConsensusLifecycleManager()
    if clause is not None:
        lifecycle.rule_offers.accepted_clauses[(ALICE, tau_defs.USER_POLICY_STREAM_INDEX)] = "x"
    parent = TauStateSnapshot(
        state_hash="0" * 64, tau_bytes=b"rules",
        metadata={
            "balances": {ALICE: 1000, CAROL: 0, PROPOSER: 0}, "sequence_numbers": {},
            "last_transfer_ts": {}, "lifecycle_manager": lifecycle,
            "consensus_rules_state": "", "active_consensus_id": "",
        },
    )
    view = ActiveConsensusView(
        target_height=HEIGHT, consensus_rules="",
        active_validators=[bytes.fromhex(PROPOSER)],
        mechanism_specific_metadata={"poa": True},
    )
    block = Block.create(
        block_number=HEIGHT, previous_hash="00" * 32, transactions=txs,
        proposer_pubkey=proposer, timestamp=TS)

    def save(text):
        rules.text = text

    with contextlib.ExitStack() as stack:
        stack.enter_context(patch("chain_state.get_application_rules_state",
                                  side_effect=lambda: rules.text))
        stack.enter_context(patch("chain_state.save_application_rules_state",
                                  side_effect=save))
        if clause is not None:
            stack.enter_context(patch.object(
                sender_policy, "clause_blocks", return_value=clause))
        result = TauConsensusEngine().apply_block(
            view, block, parent, session=Session(rules, **session_args),
            replay_mode=replay_mode)
    return result, rules.text


def _verdicts(result):
    return [(o.status, o.reason, o.receipt_logs) for o in result.outcomes]


REJECTED = {
    "expired_time": (lambda: [_pay(5, expiration_time=1000)], {}),
    "expired_height": (lambda: [_pay(5, expire_at_height=HEIGHT)], {}),
    "shared_policy": (lambda: [_pay(5)], {"o5": "0"}),
    "own_clause": (lambda: [_pay(5)], {"clause": (True, "0")}),
    "no_funds": (lambda: [_pay(5000)], {}),
    "second_transfer_no_funds": (lambda: [_pay(5, 5000)], {}),
    "transfer_step_error": (lambda: [_pay(5)], {"step_error": RuntimeError("step")}),
    "malformed_fee_limit": (lambda: [_pay(5, fee_limit="abc")], {}),
    "rule_refused": (lambda: [_tx({"0": RULE})], {"receipt": False}),
    "rule_not_landed": (lambda: [_tx({"0": RULE})],
                        {"speculative": False, "lands": False}),
    "rule_step_error": (lambda: [_tx({"0": RULE})], {"rule_error": RuntimeError("rule")}),
    "fee_query_error": (lambda: [_tx({"0": RULE})], {"step_error": RuntimeError("query")}),
    "fee_over_limit": (lambda: [_pay(5, fee_limit="1")], {}),
    "fee_not_covered": (lambda: [_pay(995)], {}),
    "landed_rule_fee_over_limit": (lambda: [_tx({"0": RULE}, fee_limit="1")],
                                   {"speculative": False}),
    "feeless_no_funds": (lambda: [_pay(5000)], {"proposer": ""}),
}


@pytest.mark.parametrize("name", list(REJECTED))
def test_replay_gives_the_live_verdict(name):
    build, args = REJECTED[name]
    txs = build()
    live, live_rules = _apply(txs, replay_mode=False, **args)
    replay, replay_rules = _apply(txs, replay_mode=True, **args)
    empty, _ = _apply([], replay_mode=False, proposer=args.get("proposer", PROPOSER),
                      clause=args.get("clause"))

    assert [o.status for o in live.outcomes] == ["invalid"]
    assert _verdicts(replay) == _verdicts(live)
    assert replay_rules == live_rules == "rules"
    assert replay.next_snapshot.state_hash == live.next_snapshot.state_hash
    assert live.next_snapshot.state_hash == empty.next_snapshot.state_hash


@pytest.mark.parametrize("replay_mode", [False, True])
def test_a_rejected_transaction_leaves_its_sequence_number_to_the_next_one(replay_mode):
    result, _ = _apply([_pay(5000), _pay(5)], replay_mode=replay_mode)
    assert [o.status for o in result.outcomes] == ["invalid", "applied"]
    meta = result.next_snapshot.metadata
    assert meta["sequence_numbers"][ALICE] == 1
    assert meta["balances"] == {ALICE: 1000 - 5 - FEE, CAROL: 5, PROPOSER: FEE}


@pytest.mark.parametrize("replay_mode", [False, True])
def test_an_accepted_rule_stays_accepted(replay_mode):
    result, rules = _apply([_tx({"0": RULE})], replay_mode=replay_mode, speculative=False)
    assert [o.status for o in result.outcomes] == ["applied"]
    assert rules == "rules\n" + RULE
    assert result.next_snapshot.tau_bytes.decode() == rules


def _direct_apply(tx, replay_mode, session=None, balances=None, sequences=None):
    """`engine.apply` with no proposer: the feeless path."""
    store = SimpleNamespace(commit=lambda snap: snap)
    return TauConsensusEngine(state_store=store).apply(
        TauStateSnapshot(b"hash", b"rules", {}), [tx], TS,
        target_balances=balances, target_sequences=sequences,
        target_lifecycle=ConsensusLifecycleManager(),
        session=session or Session(SimpleNamespace(text="")),
        replay_mode=replay_mode, block_height=HEIGHT)


@pytest.mark.parametrize("replay_mode", [False, True])
def test_a_feeless_transfer_error_is_rejected(replay_mode):
    class Broken(Session):
        def evaluate(self, *_args, **_kwargs):
            raise RuntimeError("step")

    sequences = {}
    result = _direct_apply(_pay(5), replay_mode, Broken(SimpleNamespace(text="")),
                           {ALICE: 1000}, sequences)
    assert not result.accepted_transactions
    assert sequences == {}


@pytest.mark.parametrize("replay_mode", [False, True])
def test_a_feeless_transfer_on_the_node_state_is_rejected(replay_mode):
    sequences = {}
    with patch.object(chain_state, "update_balances_after_transfer", return_value=False):
        result = _direct_apply(_pay(5), replay_mode, sequences=sequences)
    assert not result.accepted_transactions
    assert sequences == {}


# A replay with no evaluator cannot know the verdict, so these branches keep
# fee 0 or the transaction. Each is found by its function and its strict error.
NO_EVALUATOR_BRANCHES = {
    ("_measure_parked_transfer", "Tau unavailable measuring a parked transfer"),
    ("_execute_fee_era_transfer", "Tau unavailable during fee-era transfer execution"),
    ("_apply", "Tau unavailable during rule execution"),
    ("_apply", "Tau unavailable during fee-query step"),
}
LOG_CALLS = {"debug", "info", "warning", "error", "exception", "critical"}
VERDICT_RULE = "a replay gives the live verdict, so replay_mode must not change a verdict"


def _passes_the_value_on(name, parents):
    parent = parents[name]
    if isinstance(parent, ast.keyword):
        return parent.arg == "replay_mode"
    arg = name
    while isinstance(parent, (ast.FormattedValue, ast.JoinedStr)):
        arg, parent = parent, parents[parent]
    return (isinstance(parent, ast.Call) and arg in parent.args
            and isinstance(parent.func, ast.Attribute)
            and ast.unparse(parent.func.value) == "logger"
            and parent.func.attr in LOG_CALLS)


def _tests_replay_mode(test):
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test = test.operand
    return isinstance(test, ast.Name) and test.id == "replay_mode"


def _no_evaluator_case(owner, branch, parents):
    """The case of the first branch on replay_mode in `if not _session.ready(...)`."""
    ready = parents[branch]
    if not (isinstance(ready, ast.If) and branch in ready.body
            and ast.unparse(ready.test).startswith("not _session.ready(")):
        return None
    first = next(s for s in ready.body
                 if isinstance(s, ast.If) and _tests_replay_mode(s.test))
    if first is not branch:
        return None
    for node in ast.walk(ready):
        if not (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)
                and ast.unparse(node.exc.func) == "FeeRuleError"):
            continue
        text = ast.unparse(node.exc.args[0]) if node.exc.args else ""
        for case in NO_EVALUATOR_BRANCHES:
            if case[0] == owner and case[1] in text:
                return case
    return None


def test_replay_mode_changes_no_verdict():
    with open(os.path.join(REPO, "consensus", "engine.py")) as f:
        tree = ast.parse(f.read())
    parents, owners = {}, {}

    def visit(node, owner):
        for child in ast.iter_child_nodes(node):
            parents[child], owners[child] = node, owner
            is_def = isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
            visit(child, child.name if is_def else owner)

    visit(tree, None)
    uses = sorted((n for n in ast.walk(tree)
                   if isinstance(n, ast.Name) and n.id == "replay_mode"),
                  key=lambda n: (n.lineno, n.col_offset))
    seen = set()
    for name in uses:
        if _passes_the_value_on(name, parents):
            continue
        parent = parents[name]
        negated = isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not)
        branch = parents[parent] if negated else parent
        case = None
        if isinstance(branch, ast.If) and branch.test is (parent if negated else name):
            case = _no_evaluator_case(owners[name], branch, parents)
        assert case is not None and case not in seen, (
            f"{VERDICT_RULE}: use of replay_mode in {owners[name]} "
            f"at consensus/engine.py:{name.lineno}")
        seen.add(case)
    missing = sorted(NO_EVALUATOR_BRANCHES - seen)
    assert not missing, (
        f"{VERDICT_RULE}: no case in {missing[0][0]} for \"{missing[0][1]}\"")


# --- a node over stored blocks ------------------------------------------------


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _new_owner():
    with open(os.path.join(REPO, "genesis.tau"), encoding="utf-8") as f:
        baseline = "always ( " + f.read().strip() + " )."
    return auth.AuthoritativeTauOwner(ready=threading.Event(), program_baseline=baseline)


@pytest.fixture(params=["mock", pytest.param("native", marks=pytest.mark.skipif(
    not _native_available(), reason="native tau module not built"))])
def node(request, node_state, monkeypatch):
    """A node at genesis, with the mock evaluator or with worker-backed authority."""
    lifecycle = chain_state._lifecycle_manager
    for name, value in (
            ("_genesis_accounts_state", {ALICE: 1_000_000, BOB: 1_000_000}),
            ("_genesis_active_validators", list(lifecycle.active_validators)),
            ("_genesis_vote_quorum", lifecycle.quorum_policy),
            ("_genesis_eligibility_mode", lifecycle.eligibility_mode),
            ("_genesis_fee_beneficiary", lifecycle.fee_beneficiary),
    ):
        monkeypatch.setattr(chain_state, name, value)
    chain_state._balances.clear()
    chain_state._balances.update(chain_state._genesis_accounts_state)
    chain_state._sequence_numbers.clear()
    chain_state._sequence_numbers.update({ALICE: 0, BOB: 0})
    chain_state._application_rules_state = chain_state._genesis_application_rules
    chain_state._consensus_rules_state = chain_state._genesis_consensus_rules
    if request.param == "native":
        auth.reset(_new_owner())
        tc.registry().discard()
        auth.owner().initialize(cwd=REPO, env=_env())
    with patch.object(TauConsensusEngine, "verify_block_header", lambda *a, **k: True):
        yield request.param
    tc.registry().discard()
    auth.reset(None)


def _parent_snapshot():
    app = (chain_state._application_rules_state or "").encode()
    consensus = (chain_state._consensus_rules_state or "").encode()
    lifecycle = chain_state._lifecycle_manager
    accounts = chain_state.compute_accounts_hash(
        chain_state._balances, chain_state._sequence_numbers)
    return TauStateSnapshot(
        state_hash=compute_consensus_state_hash(
            consensus, app, accounts, lifecycle.consensus_meta_hash()),
        tau_bytes=app,
        metadata={
            "balances": chain_state._balances,
            "sequence_numbers": chain_state._sequence_numbers,
            "last_transfer_ts": chain_state._last_transfer_ts,
            "lifecycle_manager": lifecycle,
            "active_consensus_id": chain_state._active_consensus_id,
            "consensus_rules_state": chain_state._consensus_rules_state,
        },
    )


def _build(txs, parent_hash, number, ts):
    """A signed block on the present state, with the state hash of its live apply."""
    blk = Block.create(block_number=number, previous_hash=parent_hash, transactions=txs,
                       proposer_pubkey=PROPOSER, timestamp=ts)
    engine, owner, parent = TauConsensusEngine(), auth.owner(), _parent_snapshot()
    view = engine.derive_active_consensus(parent, number)
    kept = chain_state._application_rules_state, copy.deepcopy(chain_state._lifecycle_manager)
    if owner.enabled:
        with tau_proposal.boundary(label="build"):
            proposal = owner.build_proposal(candidate_rules=[], label="build")
        with tau_proposal.boundary(proposal, label="build"):
            result = engine.apply_block(view, blk, parent, session=proposal.session,
                                        proposal=proposal)
        proposal.dispose()
    else:
        result = engine.apply_block(view, blk, parent)
        chain_state._application_rules_state, chain_state._lifecycle_manager = kept
    blk.header.state_hash = result.next_snapshot.state_hash
    blk.block_hash = block_mod.sha256_hex(blk.header.canonical_bytes())
    blk.consensus_proof = sign_header(blk.header, SK_MALLORY)
    return blk, [o.status for o in result.outcomes]


def _commit(txs, ts):
    head = db.get_canonical_head()
    blk, statuses = _build(txs, head["block_hash"], head["header"]["block_number"] + 1, ts)
    assert chain_state.process_new_block(blk)
    return blk, statuses


def _state():
    return (dict(chain_state._balances), dict(chain_state._sequence_numbers),
            _parent_snapshot().state_hash, chain_state._canonical_head_hash,
            db.get_canonical_head()["block_hash"])


def _node_pay(amount, sequence=0):
    return _tx({"1": [[ALICE, CAROL, str(amount)]]}, sequence_number=sequence,
               expire_at_height=5000)


NODE_BLOCKS = {
    "accepted": (lambda: [_node_pay(5)], ["applied"]),
    "rejected": (lambda: [_node_pay(10 ** 9)], ["invalid"]),
    "rejected_then_accepted": (
        lambda: [_node_pay(10 ** 9), _node_pay(5)], ["invalid", "applied"]),
}


@pytest.mark.parametrize("name", list(NODE_BLOCKS))
def test_a_rebuild_keeps_the_state(node, name):
    build, expected = NODE_BLOCKS[name]
    ts = int(time.time()) - 1000
    _, statuses = _commit(build(), ts)
    assert statuses == expected
    _commit([], ts + 10)
    before = _state()
    result = chain_state.rebuild_state_from_blockchain(0)
    assert result.ok, result.reason
    assert _state() == before


@pytest.mark.parametrize("name", list(NODE_BLOCKS))
def test_a_reorg_over_a_shared_block_keeps_its_state(node, name):
    build, _ = NODE_BLOCKS[name]
    ts = int(time.time()) - 1000
    shared, _ = _commit(build(), ts)
    accounts = _state()[:2]
    branch, parent = [], shared.block_hash
    for number in (2, 3):
        blk, _ = _build([], parent, number, ts + 100 + number)
        branch.append(blk)
        parent = blk.block_hash
    _commit([], ts + 50)
    for blk in branch:
        assert chain_state.ingest_block(blk).status == "added"
    assert chain_state.maybe_update_canonical_head() is True
    assert db.get_canonical_head()["block_hash"] == branch[-1].block_hash
    assert _state()[:2] == accounts
    if node == "native":
        assert auth.owner().active


@pytest.mark.parametrize("node", ["mock"], indirect=True)
def test_a_rebuild_without_an_evaluator_keeps_the_state(node, monkeypatch):
    # This replay still checks the proposer against the active validator set.
    monkeypatch.setattr(chain_state.config, "MINER_PUBKEYS", [PROPOSER])
    ts = int(time.time()) - 1000
    _commit([_node_pay(5)], ts)
    _commit([], ts + 10)
    before = _state()
    tau_manager.tau_ready.clear()
    try:
        with patch.object(tau_manager.tau_ready, "wait", return_value=False):
            result = chain_state.rebuild_state_from_blockchain(0)
    finally:
        tau_manager.tau_ready.set()
    assert result.ok, result.reason
    assert _state() == before


def test_the_committed_head_hashes_come_from_the_apply_and_match_memory(node, monkeypatch):
    applied = []
    note = chain_state._note_committed_head_locked
    monkeypatch.setattr(chain_state, "_note_committed_head_locked",
                        lambda pair=None: applied.append(pair) or note(pair))

    def memory_pair():
        with chain_state._balance_lock, chain_state._sequence_lock, chain_state._rules_lock:
            snapshot = _parent_snapshot()
            return snapshot.state_hash, chain_state.compute_accounts_hash(
                chain_state._balances, chain_state._sequence_numbers)

    ts = int(time.time()) - 1000
    blk, _ = _commit([_node_pay(5)], ts)
    assert applied[-1] == memory_pair() == chain_state._committed_head_hashes
    assert applied[-1][0] == blk.header.state_hash

    applied.clear()
    result = chain_state.rebuild_state_from_blockchain(0)
    assert result.ok, result.reason
    assert applied[-1] == memory_pair() == chain_state._committed_head_hashes
