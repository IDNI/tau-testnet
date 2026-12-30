"""A refused block and the blocks after it are no candidates.

A reorg replay that refuses a block of a branch on its own verdict keeps that
block and its descendants out of fork choice. A refusal that can have a
node-local cause records nothing. The tests inject a fault into the replay,
with the real header check, on the native owner and on the mock engine.
A stored child whose number does not follow its parent hides no block from
fork choice.
"""
import contextlib
import copy
import ctypes
import dataclasses
import os
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from unittest.mock import patch

import pytest

import block as block_mod
import chain_state
import db
import tau_authority as auth
import tau_commit as tc
import tau_manager
import tau_proposal
import tau_session
from block import Block
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, pubkey_hex, sign_header, sign_payload
from consensus import engine as engine_mod
from consensus.engine import TauConsensusEngine
from consensus.fees import FeeRuleError
from consensus.state import TauStateSnapshot, compute_consensus_state_hash
from errors import EvaluatorLost, TauCommunicationError
from stream_text import bare, ref

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALICE, BOB, CAROL = (pubkey_hex(k) for k in (SK_ALICE, SK_BOB, SK_CAROL))
PROPOSER = pubkey_hex(SK_MALLORY)
REAL_APPLY = TauConsensusEngine.apply_block
REAL_VERIFY = TauConsensusEngine.verify_block_header
# A native case starts evaluator workers, so it runs in a bounded child process.
CHILD_ENV = "REFUSED_BRANCH_CASE"
CHILD_SECONDS = 600
# With no cgroup, each process of a case gets this address space limit.
CHILD_ADDRESS_SPACE = 1500 * 1024 * 1024
BOUNDED = "bounded"


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


def _owner():
    with open(os.path.join(REPO, "genesis.tau"), encoding="utf-8") as f:
        baseline = "always ( " + f.read().strip() + " )."
    return auth.AuthoritativeTauOwner(ready=threading.Event(), program_baseline=baseline)


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _skip_off_linux():
    # The bound of a native case calls prctl, which only Linux has.
    if not sys.platform.startswith("linux"):
        pytest.skip("a native case needs Linux for its bound")


def _die_with_parent():
    ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


def _limit_address_space(limit):
    def preexec():
        _die_with_parent()
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    return preexec


def _run_in_group(cmd, env, seconds, address_space):
    """Run `cmd` in its own process group, and kill that group at the end or after `seconds`."""
    proc = subprocess.Popen(cmd, cwd=REPO, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            start_new_session=True,
                            preexec_fn=_limit_address_space(address_space))
    timer = threading.Timer(seconds, os.killpg, (proc.pid, signal.SIGKILL))
    timer.start()
    try:
        out = proc.stdout.read()
    finally:
        timer.cancel()
        # The evaluator workers of the case are in its group. An unreaped
        # child keeps its group id, so the id names no other process.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.stdout.close()
        proc.wait()
    return proc.returncode, out


def _run_bounded(nodeid):
    """Run one case in a bounded child process: a systemd scope, else its own process group."""
    env = _env()
    env[CHILD_ENV] = nodeid
    # The failure lines, not the captured log, must reach the parent.
    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rfE",
                  "--tb=short", "--show-capture=no", nodeid]
    if shutil.which("systemd-run") is None:
        # A container has no user manager. The end of the container
        # stops each process that the group kill misses.
        returncode, out = _run_in_group(pytest_cmd, env, CHILD_SECONDS + 60, CHILD_ADDRESS_SPACE)
    else:
        unit = f"refused-branch-{uuid.uuid4().hex[:12]}"
        cmd = ["systemd-run", "--user", "--scope", "--quiet", "--collect", f"--unit={unit}",
               "-p", "TasksMax=60", "-p", "MemoryMax=1500M", "-p", "MemorySwapMax=0",
               "-p", f"RuntimeMaxSec={CHILD_SECONDS}", *pytest_cmd]
        try:
            proc = subprocess.run(cmd, cwd=REPO, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=CHILD_SECONDS + 60, preexec_fn=_die_with_parent)
        finally:
            subprocess.run(["systemctl", "--user", "stop", unit], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        returncode, out = proc.returncode, proc.stdout
    out = out.decode("utf-8", "replace")
    assert returncode == 0 and "1 passed" in out, out[-6000:]


@pytest.fixture(params=["native", "mock"])
def engine(request, monkeypatch):
    if request.param == "native":
        _skip_off_linux()
        if not _native_available():
            pytest.skip("native tau module not built")
        if os.environ.get(CHILD_ENV) != request.node.nodeid:
            _run_bounded(request.node.nodeid)
            yield BOUNDED
            return
    request.getfixturevalue("node_state")
    live = chain_state._lifecycle_manager
    for name, value in (
            ("_genesis_accounts_state", {ALICE: 1_000_000, BOB: 1_000_000}),
            # The real header check needs the proposer in the validator set.
            ("_genesis_active_validators", [PROPOSER]),
            ("_genesis_vote_quorum", live.quorum_policy),
            ("_genesis_eligibility_mode", live.eligibility_mode),
            ("_genesis_fee_beneficiary", live.fee_beneficiary),
    ):
        monkeypatch.setattr(chain_state, name, value)
    live.active_validators = [PROPOSER]
    chain_state._application_rules_state = chain_state._genesis_application_rules
    chain_state._consensus_rules_state = chain_state._genesis_consensus_rules
    chain_state._balances.clear()
    chain_state._balances.update({ALICE: 1_000_000, BOB: 1_000_000})
    chain_state._sequence_numbers.clear()
    chain_state._sequence_numbers.update({ALICE: 0, BOB: 0})
    chain_state._last_transfer_ts.clear()
    monkeypatch.setattr(chain_state, "_refused_blocks", {}, raising=False)
    if request.param == "native":
        owner = _owner()
        auth.reset(owner)
        tc.registry().discard()
        owner.initialize(cwd=REPO, env=_env())
    yield request.param
    tc.registry().discard()
    auth.reset(None)


def _pay(amount, seq):
    return sign_payload({
        "tx_type": "user_tx", "sender_pubkey": ALICE, "sequence_number": seq,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": {"1": [[ALICE, CAROL, str(amount)]]}, "fee_limit": "1000"}, SK_ALICE)


def _parent_snapshot():
    app = (chain_state._application_rules_state or "").encode()
    cons = (chain_state._consensus_rules_state or "").encode()
    lm = chain_state._lifecycle_manager
    state_hash = compute_consensus_state_hash(
        cons, app,
        chain_state.compute_accounts_hash(chain_state._balances, chain_state._sequence_numbers),
        lm.consensus_meta_hash())
    return TauStateSnapshot(state_hash=state_hash, tau_bytes=app, metadata={
        "source": "chain_state", "balances": chain_state._balances,
        "sequence_numbers": chain_state._sequence_numbers,
        "last_transfer_ts": chain_state._last_transfer_ts, "lifecycle_manager": lm,
        "active_consensus_id": chain_state._active_consensus_id,
        "consensus_rules_state": chain_state._consensus_rules_state})


def _build(txs, parent, number, ts, sk=SK_MALLORY):
    """A signed block on the state in memory, with the state hash of its apply."""
    blk = Block.create(block_number=number, previous_hash=parent, transactions=txs,
                       proposer_pubkey=pubkey_hex(sk), timestamp=ts)
    eng, owner, snap = TauConsensusEngine(), auth.owner(), _parent_snapshot()
    view = eng.derive_active_consensus(snap, number)
    saved = (chain_state._application_rules_state, copy.deepcopy(chain_state._lifecycle_manager))
    if owner.enabled:
        with tau_proposal.boundary(label="test"):
            proposal = owner.build_proposal(candidate_rules=[], label="test")
        with tau_proposal.boundary(proposal, label="test"):
            res = eng.apply_block(view, blk, snap, session=proposal.session, proposal=proposal)
        proposal.dispose()
    else:
        res = eng.apply_block(view, blk, snap)
        chain_state._application_rules_state, chain_state._lifecycle_manager = saved
    blk.header.state_hash = res.next_snapshot.state_hash
    blk.block_hash = block_mod.sha256_hex(blk.header.canonical_bytes())
    blk.consensus_proof = sign_header(blk.header, sk)
    return blk


def _commit(txs, ts):
    head = db.get_canonical_head()
    blk = _build(txs, head["block_hash"], head["header"]["block_number"] + 1, ts)
    assert chain_state.process_new_block(blk)
    return blk


def _seal(parent, number, ts, state_hash, sk=SK_MALLORY):
    """A signed empty block with a given state hash. No apply."""
    blk = Block.create(block_number=number, previous_hash=parent, transactions=[],
                       proposer_pubkey=pubkey_hex(sk), timestamp=ts)
    blk.header.state_hash = state_hash
    blk.block_hash = block_mod.sha256_hex(blk.header.canonical_bytes())
    blk.consensus_proof = sign_header(blk.header, sk)
    return blk


class _Replays:
    """Counts the reorg replays through a block and injects a fault at a block."""

    def __init__(self, watched, fault_at=(), fault=None):
        self.watched = watched
        self.fault_at = set(fault_at)
        self.fault = fault
        self.count = 0

    def take(self):
        out, self.count = self.count, 0
        return out

    def patches(self):
        real_chain = chain_state._replay_chain
        counter = self

        def replay_chain(start_block, path_hashes, *a, **k):
            if path_hashes is not None and counter.watched in path_hashes:
                counter.count += 1
            return real_chain(start_block, path_hashes, *a, **k)

        def apply_block(eng, *a, **k):
            blk = a[1] if len(a) > 1 else k.get("block")
            if (k.get("replay_mode") and counter.fault is not None
                    and blk is not None and blk.block_hash in counter.fault_at):
                counter.fault()
            return REAL_APPLY(eng, *a, **k)

        return [patch.object(TauConsensusEngine, "apply_block", apply_block),
                patch.object(chain_state, "_replay_chain", replay_chain),
                patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY)]


@pytest.fixture
def replays():
    started = []

    def start(watched, fault_at=(), fault=None):
        counter = _Replays(watched, fault_at, fault)
        for p in counter.patches():
            p.start()
            started.append(p)
        return counter

    yield start
    for p in reversed(started):
        p.stop()


def _head():
    return db.get_canonical_head()["block_hash"]


def _restart(engine):
    """A restart in the order of server.py: the rows, then the owner."""
    if engine == "native":
        auth.owner().dispose()
        auth.reset(_owner())
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state.load_state_from_db()
    if engine == "native":
        auth.owner().initialize(cwd=REPO, env=_env())


def _raising(make_exc):
    def fault():
        raise make_exc()
    return fault


def _wrapped_fee_rule_error(make_local):
    """A fee rule error raised while a node-local error is handled, as apply_block does."""
    def fault():
        try:
            raise make_local()
        except Exception as exc:
            raise FeeRuleError(f"injected wrap of {type(exc).__name__}")
    return fault


def _verdict_fault(fault):
    """The side block fields and the injected apply fault of a verdict refusal."""
    if fault == "state_hash":
        return {"state_hash": "ab" * 32}, None
    if fault == "header":
        # Not a validator: the proof verifies, the replay header check refuses.
        return {"state_hash": "cd" * 32, "sk": SK_ALICE}, None
    return {"state_hash": "cd" * 32}, _raising(lambda: FeeRuleError("injected fee rule fault"))


def _chain_with_refused_side(fault, t0):
    """genesis - s1 - o1 (head), and a side s1 - n1 - n2 above the head.

    Returns s1, o1, [n1, n2] and the injected apply fault."""
    s1 = _commit([_pay(5, 0)], t0 + 10)
    o1 = _commit([_pay(7, 1)], t0 + 12)
    fields, apply_fault = _verdict_fault(fault)
    n1 = _seal(s1.block_hash, 2, t0 + 101, **fields)
    n2 = _seal(n1.block_hash, 3, t0 + 102, **fields)
    return s1, o1, [n1, n2], apply_fault


def _tie(o2, n2, fields, want_lower, t0):
    """o3 on o2 and n3 on n2 at height 4, with n3 below o3 when `want_lower`.

    The search fails only when all 60 o3 hashes lie on the wrong side of
    all 797 n3 hashes: a chance of 1 / C(857, 60), below 1e-93."""
    for o3_ts in range(t0 + 40, t0 + 100):
        o3 = _build([], o2.block_hash, 4, o3_ts)
        for ts in range(t0 + 103, t0 + 900):
            n3 = _seal(n2.block_hash, 4, ts, **fields)
            if (bytes.fromhex(n3.block_hash) < bytes.fromhex(o3.block_hash)) == want_lower:
                return o3, n3
    pytest.fail("no timestamp gives the wanted tie order")


FAULTS = ["fee_rule", "state_hash", "header"]


@pytest.mark.parametrize("tie", ["honest_lower", "refused_lower"])
@pytest.mark.parametrize("fault", FAULTS)
def test_honest_blocks_move_the_head_after_a_refused_branch(engine, replays, fault, tie):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    s1, o1, (n1, n2), apply_fault = _chain_with_refused_side(fault, t0)
    o2 = _build([], o1.block_hash, 3, t0 + 30)
    fields, _ = _verdict_fault(fault)
    # n3 has the height of o3. Their timestamps set the hash order of the tie.
    o3, n3 = _tie(o2, n2, fields, tie == "refused_lower", t0)
    counter = replays(n1.block_hash, [n1.block_hash], apply_fault)

    assert [chain_state.ingest_block(b).status for b in (n1, n2)] == ["added", "added"]
    assert chain_state.maybe_update_canonical_head() is False
    assert _head() == o1.block_hash
    assert counter.take() == 1

    # Each batch of honest blocks of the own chain moves the head.
    assert chain_state.ingest_block(n3).status == "added"
    assert chain_state.ingest_block(o2).status == "added"
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == o2.block_hash
    assert chain_state.ingest_block(o3).status == "added"
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == o3.block_hash
    assert chain_state.maybe_update_canonical_head() is None
    assert counter.take() == 0


def test_a_child_of_a_refused_block_is_no_candidate(engine, replays):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    s1, o1, (n1, n2), apply_fault = _chain_with_refused_side("fee_rule", t0)
    counter = replays(n1.block_hash, [n1.block_hash], apply_fault)
    for b in (n1, n2):
        chain_state.ingest_block(b)
    assert chain_state.maybe_update_canonical_head() is False
    assert counter.take() == 1

    n3 = _seal(n2.block_hash, 4, t0 + 103, state_hash="cd" * 32)
    n4 = _seal(n3.block_hash, 5, t0 + 104, state_hash="cd" * 32)
    for b in (n3, n4):
        assert chain_state.ingest_block(b).status == "added"
    # A block with no known parent is no candidate either.
    orphan = _seal("ee" * 32, 9, t0 + 109, state_hash="cd" * 32)
    assert chain_state.ingest_block(orphan).status == "orphan"
    assert chain_state.maybe_update_canonical_head() is None
    assert _head() == o1.block_hash
    assert counter.take() == 0


def test_honest_blocks_move_the_head_after_a_restart(engine, replays):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    s1, o1, (n1, n2), apply_fault = _chain_with_refused_side("fee_rule", t0)
    o2 = _build([], o1.block_hash, 3, t0 + 30)
    n3 = _seal(n2.block_hash, 4, t0 + 103, state_hash="cd" * 32)
    counter = replays(n1.block_hash, [n1.block_hash], apply_fault)
    for b in (n1, n2, n3):
        chain_state.ingest_block(b)
    assert chain_state.maybe_update_canonical_head() is False
    assert counter.take() == 1

    _restart(engine)
    assert chain_state._refused_blocks == {}
    assert _head() == o1.block_hash
    assert chain_state.ingest_block(o2).status == "added"
    # The first scan replays the side branch again. The second scan takes o2.
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == o2.block_hash
    assert counter.take() == 1
    assert chain_state.maybe_update_canonical_head() is None
    assert counter.take() == 0


@pytest.mark.parametrize("fault", FAULTS)
def test_a_refused_branch_is_replayed_once(engine, replays, fault):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    s1, o1, (n1, n2), apply_fault = _chain_with_refused_side(fault, t0)
    fields, _ = _verdict_fault(fault)
    side = [n1, n2]
    for number in range(4, 8):
        side.append(_seal(side[-1].block_hash, number, t0 + 100 + number, **fields))
    counter = replays(n1.block_hash, [n1.block_hash], apply_fault)
    for b in side:
        assert chain_state.ingest_block(b).status == "added"
    parent, replayed = o1.block_hash, []
    for number in range(3, 6):
        honest = _build([], parent, number, t0 + 20 + number)
        assert chain_state.ingest_block(honest).status == "added"
        verdict = chain_state.maybe_update_canonical_head()
        replayed.append(counter.take())
        assert verdict is True
        assert _head() == honest.block_hash
        parent = honest.block_hash
    assert replayed == [1, 0, 0]


def _valid_side_then_refused(fault, t0, valid, tie=None):
    """genesis - s1 - o1 (head), and a side s1 - v.. (valid) - r1 (refused) - r2.

    `tie` sets the hash order of a single valid block against o1. Each try
    gives new timestamps to o1 and to the side, so it has the wanted order with
    a chance of 1/2. All 188 tries fail with a chance of 2**-188, below 1e-56.
    Returns o1, the valid side blocks, [r1, r2] and the injected apply fault."""
    s1 = _commit([_pay(5, 0)], t0 + 10)
    for o1_ts, ts in zip(range(t0 + 12, t0 + 200), range(t0 + 200, t0 + 388)):
        o1 = _build([_pay(7, 1)], s1.block_hash, 2, o1_ts)
        side, parent = [], s1.block_hash
        for number in range(2, 2 + valid):
            side.append(_build([], parent, number, ts + number))
            parent = side[-1].block_hash
        if tie is None or ((bytes.fromhex(side[0].block_hash) < bytes.fromhex(o1.block_hash))
                           == (tie == "prefix_lower")):
            break
    else:
        pytest.fail("no timestamp gives the wanted tie order")
    assert chain_state.process_new_block(o1)
    fields, apply_fault = _verdict_fault(fault)
    r1 = _seal(parent, 2 + valid, t0 + 950, **fields)
    r2 = _seal(r1.block_hash, 3 + valid, t0 + 951, **fields)
    return o1, side, [r1, r2], apply_fault


@pytest.mark.parametrize("seen", ["with_refused", "valid_only"])
@pytest.mark.parametrize("fault", FAULTS)
def test_the_valid_blocks_before_a_refused_block_are_a_candidate(engine, replays, fault, seen):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, refused, apply_fault = _valid_side_then_refused(fault, t0, 2)
    counter = replays(refused[0].block_hash, [refused[0].block_hash], apply_fault)
    for b in side + (refused if seen == "with_refused" else []):
        assert chain_state.ingest_block(b).status == "added"

    # Each node takes the valid side blocks, with or without the refused ones.
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash
    assert counter.take() == (1 if seen == "with_refused" else 0)
    assert (refused[0].block_hash in chain_state._refused_blocks) == (seen == "with_refused")
    assert chain_state.maybe_update_canonical_head() is None
    assert counter.take() == 0


@pytest.mark.parametrize("seen", ["with_refused", "valid_only"])
@pytest.mark.parametrize("tie", ["prefix_lower", "head_lower"])
def test_a_valid_prefix_at_the_height_of_the_head_takes_the_hash_order(engine, replays, tie, seen):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, refused, apply_fault = _valid_side_then_refused("fee_rule", t0, 1, tie=tie)
    counter = replays(refused[0].block_hash, [refused[0].block_hash], apply_fault)
    for b in side + (refused if seen == "with_refused" else []):
        assert chain_state.ingest_block(b).status == "added"

    verdict = chain_state.maybe_update_canonical_head()
    if tie == "prefix_lower":
        assert verdict is True
        assert _head() == side[0].block_hash
    else:
        assert verdict is (False if seen == "with_refused" else None)
        assert _head() == o1.block_hash
    assert counter.take() == (1 if seen == "with_refused" else 0)
    assert chain_state.maybe_update_canonical_head() is None
    assert counter.take() == 0


def test_a_valid_prefix_stays_the_head_after_a_restart(engine, replays):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    # A wrong state hash: the replay and a commit on the head both refuse it.
    o1, side, (r1, r2), _ = _valid_side_then_refused("state_hash", t0, 2)
    replays(r1.block_hash)
    for b in side + [r1, r2]:
        assert chain_state.ingest_block(b).status == "added"
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash

    _restart(engine)
    assert chain_state._refused_blocks == {}
    assert _head() == side[-1].block_hash
    # The restart forgets r1, so r1 is checked one more time.
    assert chain_state.maybe_update_canonical_head() is False
    assert _head() == side[-1].block_hash
    assert r1.block_hash in chain_state._refused_blocks
    assert chain_state.maybe_update_canonical_head() is None


def test_two_refused_children_of_one_valid_prefix(engine, replays):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, (r1, r2), _ = _valid_side_then_refused("state_hash", t0, 2)
    rb = _seal(side[-1].block_hash, 4, t0 + 960, state_hash="ab" * 32)
    counter = replays(side[0].block_hash)
    for b in side + [r1, r2, rb]:
        assert chain_state.ingest_block(b).status == "added"

    # One call checks two branches at most: r2 and then rb.
    assert chain_state.maybe_update_canonical_head() is False
    assert _head() == o1.block_hash
    assert {r1.block_hash, rb.block_hash} <= set(chain_state._refused_blocks)
    assert counter.take() == 2
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash
    assert counter.take() == 1
    assert chain_state.maybe_update_canonical_head() is None


def test_a_branch_with_no_refused_block_keeps_its_tip(engine, replays):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, _, _ = _valid_side_then_refused("state_hash", t0, 3)
    counter = replays(side[0].block_hash)
    for b in side:
        assert chain_state.ingest_block(b).status == "added"
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash
    assert counter.take() == 1
    assert chain_state._refused_blocks == {}


def _misnumbered(parent, number, ts):
    """A signed child of `parent` whose number is not the parent's plus one."""
    return _seal(parent.block_hash, number, ts, state_hash="cd" * 32)


# The valid side ends at #3. Its next block is #4.
MISNUMBERS = [0, 1, 3, 6]


@pytest.mark.parametrize("seen", ["child_first", "parent_first", "valid_only"])
@pytest.mark.parametrize("number", MISNUMBERS)
def test_a_misnumbered_child_does_not_hide_its_valid_parent(engine, replays, number, seen):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, _, _ = _valid_side_then_refused("state_hash", t0, 2)
    child = _misnumbered(side[-1], number, t0 + 970)
    replays(side[0].block_hash)
    if seen == "child_first":
        assert chain_state.ingest_block(child).status == "orphan"
    for b in side:
        assert chain_state.ingest_block(b).status == "added"
    if seen == "parent_first":
        assert chain_state.ingest_block(child).status == "invalid"

    # Each node takes the valid side, with or without the stored child.
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash
    assert chain_state.maybe_update_canonical_head() is None


@pytest.mark.parametrize("seen", ["with_child", "valid_only"])
def test_a_misnumbered_link_deeper_in_a_branch(engine, replays, seen):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, _, _ = _valid_side_then_refused("state_hash", t0, 2)
    child = _misnumbered(side[-1], 9, t0 + 970)
    grandchild = _seal(child.block_hash, 10, t0 + 971, state_hash="cd" * 32)
    replays(side[0].block_hash)
    if seen == "with_child":
        for b in (grandchild, child):
            assert chain_state.ingest_block(b).status == "orphan"
    for b in side:
        assert chain_state.ingest_block(b).status == "added"

    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash
    _restart(engine)
    assert _head() == side[-1].block_hash
    assert chain_state.maybe_update_canonical_head() is None


@pytest.mark.parametrize("seen", ["with_child", "valid_only"])
def test_a_misnumbered_child_of_a_refused_block(engine, replays, seen):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, (r1, _), _ = _valid_side_then_refused("state_hash", t0, 2)
    child = _misnumbered(r1, 9, t0 + 970)
    counter = replays(r1.block_hash)
    if seen == "with_child":
        assert chain_state.ingest_block(child).status == "orphan"
    for b in side + [r1]:
        assert chain_state.ingest_block(b).status == "added"

    # The refused block is a candidate, and the valid blocks before it win.
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash
    assert r1.block_hash in chain_state._refused_blocks
    assert counter.take() == 1
    assert chain_state.maybe_update_canonical_head() is None


def test_a_misnumbered_sibling_does_not_hide_a_valid_child(engine, replays):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, _, _ = _valid_side_then_refused("state_hash", t0, 3)
    sibling = _misnumbered(side[-2], 7, t0 + 970)
    replays(side[0].block_hash)
    assert chain_state.ingest_block(sibling).status == "orphan"
    for b in side:
        assert chain_state.ingest_block(b).status == "added"
    assert {h for h, _ in db.get_candidate_heads()} >= {side[-1].block_hash}
    assert side[-2].block_hash not in {h for h, _ in db.get_candidate_heads()}
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash


@pytest.mark.parametrize("seen", ["with_refused", "valid_only"])
def test_a_prefix_tip_with_an_unreadable_row_does_not_stop_fork_choice(engine, replays, seen):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, side, (r1, r2), _ = _valid_side_then_refused("state_hash", t0, 2)
    replays(r1.block_hash)
    for b in side + ([r1, r2] if seen == "with_refused" else []):
        assert chain_state.ingest_block(b).status == "added"
    if seen == "with_refused":
        chain_state._record_refused_block(r1.block_hash)
    with db._db_lock:
        db._db_conn.execute("UPDATE blocks SET block_data = ? WHERE block_hash = ?",
                            ("{", side[-1].block_hash))
        db._db_conn.commit()

    # Each node ranks the prefix tip from the walk and tries the same reorg.
    # The row is a local fault, so the prefix tip is not recorded as refused.
    assert chain_state.maybe_update_canonical_head() is False
    assert _head() == o1.block_hash
    assert side[-1].block_hash not in chain_state._refused_blocks


@pytest.mark.parametrize("fault", [
    _raising(lambda: OSError("injected local fault")),
    _raising(lambda: EvaluatorLost("injected lost worker", timed_out=True)),
    _wrapped_fee_rule_error(lambda: TauCommunicationError("injected activation fault")),
    _wrapped_fee_rule_error(lambda: OSError("injected reset fault")),
], ids=["os_error", "lost_worker", "fee_rule_on_activation_error", "fee_rule_on_reset_error"])
def test_a_local_error_does_not_refuse_the_branch(engine, replays, fault):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    s1 = _commit([_pay(5, 0)], t0 + 10)
    # Valid blocks on the state of s1, above the head after o1.
    side, parent = [], s1.block_hash
    for number in range(2, 5):
        side.append(_build([], parent, number, t0 + 200 + number))
        parent = side[-1].block_hash
    o1 = _commit([_pay(7, 1)], t0 + 12)
    counter = replays(side[0].block_hash, [side[0].block_hash], fault)
    for b in side:
        assert chain_state.ingest_block(b).status == "added"

    assert chain_state.maybe_update_canonical_head() is False
    assert _head() == o1.block_hash
    assert counter.take() == 1
    assert chain_state._refused_blocks == {}

    counter.fault = None
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == side[-1].block_hash
    assert counter.take() == 1


def test_a_header_refusal_alone_records_the_block(engine, replays):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    s1 = _commit([_pay(5, 0)], t0 + 10)
    # Correct state hashes, but the proposer is not a validator.
    side, parent = [], s1.block_hash
    for number in range(2, 5):
        side.append(_build([], parent, number, t0 + 200 + number, sk=SK_ALICE))
        parent = side[-1].block_hash
    o1 = _commit([_pay(7, 1)], t0 + 12)
    counter = replays(side[0].block_hash)
    for b in side:
        assert chain_state.ingest_block(b).status == "added"
    assert chain_state.maybe_update_canonical_head() is False
    assert _head() == o1.block_hash
    assert counter.take() == 1
    assert side[0].block_hash in chain_state._refused_blocks
    assert chain_state.maybe_update_canonical_head() is None
    assert counter.take() == 0


@pytest.mark.parametrize("fault", ["state_hash", "fee_rule"])
@pytest.mark.parametrize("engine", ["native"], indirect=True)
def test_a_refused_block_at_the_next_height_records_the_block(engine, monkeypatch, fault):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    _commit([_pay(5, 0)], t0 + 10)
    o1 = _commit([_pay(7, 1)], t0 + 12)
    o2 = _build([], o1.block_hash, 3, t0 + 30)
    # The worker-backed node commits a branch on its head block by block.
    fields, apply_fault = _verdict_fault(fault)
    x1 = _seal(o1.block_hash, 3, t0 + 101, **fields)
    x2 = _seal(x1.block_hash, 4, t0 + 102, **fields)

    def apply_block(eng, *a, **k):
        blk = a[1] if len(a) > 1 else k.get("block")
        if apply_fault is not None and blk is not None and blk.block_hash == x1.block_hash:
            apply_fault()
        return REAL_APPLY(eng, *a, **k)

    monkeypatch.setattr(TauConsensusEngine, "apply_block", apply_block)
    monkeypatch.setattr(TauConsensusEngine, "verify_block_header", REAL_VERIFY)
    for b in (x1, x2, o2):
        assert chain_state.ingest_block(b).status == "added"
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == o2.block_hash
    assert x1.block_hash in chain_state._refused_blocks
    assert chain_state.maybe_update_canonical_head() is None


@pytest.mark.parametrize("fault", [
    _raising(lambda: OSError("injected local fault")),
    _wrapped_fee_rule_error(lambda: TauCommunicationError("injected activation fault")),
], ids=["os_error", "fee_rule_on_activation_error"])
@pytest.mark.parametrize("engine", ["native"], indirect=True)
def test_a_local_error_at_the_next_height_records_nothing(engine, monkeypatch, fault):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    _commit([_pay(5, 0)], t0 + 10)
    o1 = _commit([_pay(7, 1)], t0 + 12)
    x1 = _build([], o1.block_hash, 3, t0 + 101)
    x2 = _build([], x1.block_hash, 4, t0 + 102)
    faulty = {x1.block_hash}

    def apply_block(eng, *a, **k):
        blk = a[1] if len(a) > 1 else k.get("block")
        if blk is not None and blk.block_hash in faulty:
            fault()
        return REAL_APPLY(eng, *a, **k)

    monkeypatch.setattr(TauConsensusEngine, "apply_block", apply_block)
    monkeypatch.setattr(TauConsensusEngine, "verify_block_header", REAL_VERIFY)
    for b in (x1, x2):
        assert chain_state.ingest_block(b).status == "added"
    assert chain_state.maybe_update_canonical_head() is False
    assert _head() == o1.block_hash
    assert chain_state._refused_blocks == {}

    faulty.clear()
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == x2.block_hash


def _honest_next_height(t0):
    """genesis - s1 - o1 (head), and valid empty blocks x1 - x2 on o1."""
    _commit([_pay(5, 0)], t0 + 10)
    o1 = _commit([_pay(7, 1)], t0 + 12)
    x1 = _build([], o1.block_hash, 3, t0 + 101)
    x2 = _build([], x1.block_hash, 4, t0 + 102)
    return o1, x1, x2


@pytest.mark.parametrize("engine", ["native"], indirect=True)
def test_a_live_header_refusal_at_the_next_height_records_nothing(engine, monkeypatch):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    o1, x1, x2 = _honest_next_height(t0)
    monkeypatch.setattr(TauConsensusEngine, "verify_block_header", REAL_VERIFY)
    for b in (x1, x2):
        assert chain_state.ingest_block(b).status == "added"

    def for_x1(inputs):
        return any(str(x1.header.timestamp) in str(v) for v in (inputs or {}).values())

    real_evaluator = engine_mod.tau_advisory.evaluator

    class _NoAnswerForX1:
        def evaluate_consensus(self, rules, inputs, targets):
            if for_x1(inputs):
                return None
            return real_evaluator().evaluate_consensus(rules, inputs, targets)

    with monkeypatch.context() as m:
        # No advisory answer, and the live interpreter refuses x1.
        m.setattr(engine_mod.tau_advisory, "evaluator", lambda: _NoAnswerForX1())
        m.setattr(tau_manager, "inprocess_ready", lambda: True)
        m.setattr(tau_manager, "communicate_with_tau", lambda *a, **k: "0")
        m.setattr(tau_manager, "communicate_with_tau_multi", lambda *a, **k: {6: "0", 7: "0"})
        assert chain_state.maybe_update_canonical_head() is False
    assert _head() == o1.block_hash
    assert chain_state._refused_blocks == {}
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == x2.block_hash


@pytest.mark.parametrize("engine", ["native"], indirect=True)
def test_a_refused_activation_at_the_next_height_records_nothing(engine, monkeypatch):
    if engine == BOUNDED:
        return
    from consensus.governance import ConsensusLifecycleManager
    t0 = int(time.time()) - 1000
    o1, x1, x2 = _honest_next_height(t0)
    monkeypatch.setattr(TauConsensusEngine, "verify_block_header", REAL_VERIFY)
    for b in (x1, x2):
        assert chain_state.ingest_block(b).status == "added"
    revision = f"always ( o13[t]:bv[24] = {ref('transfer.amount')} )."
    real_transitions = ConsensusLifecycleManager.process_height_transitions
    real_apply_rule = tau_session.WorkerSession.apply_rule
    real_receipt = tau_session.WorkerSession.last_receipt
    update = type("Update", (), {"update_id_hex": "ab" * 32, "rule_revisions": [revision]})
    refused_sessions = set()

    def transitions(self, height, *a, **k):
        real = real_transitions(self, height, *a, **k)
        return [update] if height == x1.header.block_number else real

    def apply_rule(self, rule_text, *a, **k):
        if rule_text == revision:
            refused_sessions.add(id(self))
            return "ok"
        return real_apply_rule(self, rule_text, *a, **k)

    def last_receipt(self):
        if id(self) in refused_sessions:
            return {"accepted": False, "outcome": "INCOMPLETE"}
        return real_receipt(self)

    with monkeypatch.context() as m:
        # x1 activates a revision, and the worker does not accept it.
        m.setattr(ConsensusLifecycleManager, "process_height_transitions", transitions)
        m.setattr(tau_session.WorkerSession, "apply_rule", apply_rule)
        m.setattr(tau_session.WorkerSession, "last_receipt", last_receipt)
        assert chain_state.maybe_update_canonical_head() is False
    assert refused_sessions
    assert _head() == o1.block_hash
    assert chain_state._refused_blocks == {}
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == x2.block_hash


@pytest.mark.parametrize("engine", ["native"], indirect=True)
def test_a_step_error_at_the_next_height_records_nothing(engine, monkeypatch):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    _commit([_pay(5, 0)], t0 + 10)
    o1 = _commit([_pay(7, 1)], t0 + 12)
    x1 = _build([_pay(9, 2)], o1.block_hash, 3, t0 + 101)
    monkeypatch.setattr(TauConsensusEngine, "verify_block_header", REAL_VERIFY)
    assert chain_state.ingest_block(x1).status == "added"

    real_evaluate = tau_session.WorkerSession.evaluate
    refused = []

    def evaluate(self, inputs, *a, **k):
        if str((inputs or {}).get(1)) == "9":
            refused.append(inputs)
            raise tau_session.StepRefused("injected step refusal")
        return real_evaluate(self, inputs, *a, **k)

    with monkeypatch.context() as m:
        # The transfer step of x1 fails, so x1 applies with another state hash.
        m.setattr(tau_session.WorkerSession, "evaluate", evaluate)
        assert chain_state.maybe_update_canonical_head() is False
    assert refused
    assert _head() == o1.block_hash
    assert chain_state._refused_blocks == {}
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == x1.block_hash


@pytest.mark.parametrize("engine", ["native"], indirect=True)
def test_a_rule_step_error_at_the_next_height_records_nothing(engine, monkeypatch):
    if engine == BOUNDED:
        return
    t0 = int(time.time()) - 1000
    _commit([_pay(5, 0)], t0 + 10)
    o1 = _commit([_pay(7, 1)], t0 + 12)
    rule = f"always ( o13[t]:bv[24] = {ref('transfer.amount')} )."
    rule_tx = sign_payload({
        "tx_type": "user_tx", "sender_pubkey": ALICE, "sequence_number": 2,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": {"0": rule}, "fee_limit": "1000"}, SK_ALICE)
    x1 = _build([rule_tx], o1.block_hash, 3, t0 + 101)
    monkeypatch.setattr(TauConsensusEngine, "verify_block_header", REAL_VERIFY)
    assert chain_state.ingest_block(x1).status == "added"
    real_apply_rule = tau_session.WorkerSession.apply_rule
    refused = []

    def apply_rule(self, rule_text, *a, **k):
        if rule_text == rule:
            refused.append(rule_text)
            raise RuntimeError("injected rule step fault")
        return real_apply_rule(self, rule_text, *a, **k)

    with monkeypatch.context() as m:
        # The rule step of x1 fails, so x1 applies with another state hash.
        m.setattr(tau_session.WorkerSession, "apply_rule", apply_rule)
        assert chain_state.maybe_update_canonical_head() is False
    assert refused
    assert _head() == o1.block_hash
    assert chain_state._refused_blocks == {}
    assert chain_state.maybe_update_canonical_head() is True
    assert _head() == x1.block_hash


@pytest.mark.parametrize("engine", ["mock"], indirect=True)
def test_a_header_refusal_by_the_live_interpreter_records_nothing(engine, replays, monkeypatch):
    t0 = int(time.time()) - 1000
    s1, o1, (n1, n2), _ = _chain_with_refused_side("fee_rule", t0)
    real, real_multi = tau_manager.communicate_with_tau, tau_manager.communicate_with_tau_multi

    def for_n1(k):
        inputs = k.get("input_stream_values") or {}
        return any(str(n1.header.timestamp) in str(v) for v in inputs.values())

    def communicate(*a, **k):
        return "0" if for_n1(k) else real(*a, **k)

    def communicate_multi(*a, **k):
        return {6: "0", 7: "0"} if for_n1(k) else real_multi(*a, **k)

    class _NoAnswer:
        def evaluate_consensus(self, *a, **k):
            return None

    counter = replays(n1.block_hash)
    for b in (n1, n2):
        assert chain_state.ingest_block(b).status == "added"
    # The advisory evaluator gives no answer, so the check falls back.
    monkeypatch.setattr(engine_mod.tau_advisory, "evaluator", lambda: _NoAnswer())
    monkeypatch.setattr(tau_manager, "communicate_with_tau", communicate)
    monkeypatch.setattr(tau_manager, "communicate_with_tau_multi", communicate_multi)
    assert chain_state.maybe_update_canonical_head() is False
    assert counter.take() == 1
    # The live interpreter holds the rules of the own head, not of the parent.
    assert chain_state._refused_blocks == {}
    assert chain_state.maybe_update_canonical_head() is False
    assert counter.take() == 1
    assert _head() == o1.block_hash


@pytest.mark.parametrize("engine", ["mock"], indirect=True)
def test_a_replay_without_tau_records_nothing(engine, replays):
    t0 = int(time.time()) - 1000
    s1, o1, (n1, n2), _ = _chain_with_refused_side("state_hash", t0)
    counter = replays(n1.block_hash)
    for b in (n1, n2):
        assert chain_state.ingest_block(b).status == "added"
    tau_manager.tau_ready.clear()
    try:
        assert chain_state.maybe_update_canonical_head() is False
    finally:
        tau_manager.tau_ready.set()
    assert counter.take() == 1
    assert chain_state._refused_blocks == {}

    # With Tau, the same refusal is a verdict.
    assert chain_state.maybe_update_canonical_head() is False
    assert counter.take() == 1
    assert n1.block_hash in chain_state._refused_blocks
    assert chain_state.maybe_update_canonical_head() is None
    assert counter.take() == 0


class _ClearAtTheReset(threading.Event):
    """Clear only for the first question of the replay, which is the reset."""

    def __init__(self):
        super().__init__()
        self.set()
        self.asked = False

    def is_set(self):
        if not self.asked and sys._getframe(1).f_code.co_name == "_replay_chain":
            self.asked = True
            return False
        return super().is_set()


@pytest.mark.parametrize("engine", ["mock"], indirect=True)
@pytest.mark.parametrize("cause", ["reset_fails", "not_ready_at_reset"])
def test_a_replay_without_the_interpreter_reset_records_nothing(engine, replays, monkeypatch, cause):
    t0 = int(time.time()) - 1000
    s1, o1, (n1, n2), _ = _chain_with_refused_side("state_hash", t0)
    counter = replays(n1.block_hash)
    for b in (n1, n2):
        assert chain_state.ingest_block(b).status == "added"
    monkeypatch.setattr(tau_manager, "inprocess_out_of_service", threading.Event())
    with monkeypatch.context() as m:
        if cause == "reset_fails":
            real_restore = tau_manager.restore_full_tau_spec

            def fail(*a, **k):
                # Only the reset before the replay fails.
                if sys._getframe(1).f_code.co_name == "_replay_chain":
                    raise RuntimeError("injected reset fault")
                return real_restore(*a, **k)
            m.setattr(tau_manager, "restore_full_tau_spec", fail)
        else:
            ready = _ClearAtTheReset()
            m.setattr(tau_manager, "tau_ready", ready)
        assert chain_state.maybe_update_canonical_head() is False
        if cause == "not_ready_at_reset":
            assert ready.asked
    assert counter.take() == 1
    assert chain_state._refused_blocks == {}

    # With a reset, the same refusal is a verdict.
    assert chain_state.maybe_update_canonical_head() is False
    assert counter.take() == 1
    assert n1.block_hash in chain_state._refused_blocks


class _NotReadySession(tau_session.InProcessSession):
    def ready(self, timeout=5.0):
        return False


@pytest.mark.parametrize("engine", ["mock"], indirect=True)
def test_a_replay_step_without_tau_is_counted(engine):
    blk = Block.create(block_number=1, previous_hash=db.get_genesis_hash(),
                       transactions=[_pay(5, 0)], proposer_pubkey=PROPOSER,
                       timestamp=int(time.time()) - 100)
    eng, snap = TauConsensusEngine(), _parent_snapshot()
    view = eng.derive_active_consensus(snap, 1)
    with engine_mod.count_steps_without_evaluator() as unsure:
        REAL_APPLY(eng, view, blk, snap, replay_mode=True,
                   session=_NotReadySession(manager=tau_manager))
    assert unsure[0] > 0


@pytest.mark.parametrize("engine", ["mock"], indirect=True)
def test_a_header_check_error_is_counted(engine, monkeypatch):
    class _Failing:
        def evaluate_consensus(self, *a, **k):
            raise KeyError("injected evaluator fault")

    monkeypatch.setattr(engine_mod, "_advisory_is_available", lambda: True)
    monkeypatch.setattr(engine_mod.tau_advisory, "evaluator", lambda: _Failing())
    blk = _seal(db.get_genesis_hash(), 1, int(time.time()) - 100, "cd" * 32)
    eng, snap = TauConsensusEngine(), _parent_snapshot()
    view = eng.derive_active_consensus(snap, 1)
    with engine_mod.count_steps_without_evaluator() as unsure:
        assert REAL_VERIFY(eng, view, blk, {"proof_ok": True}) is False
    assert unsure[0] == 1


def _site(marker):
    """The line of the count call in the 6 lines from `marker` in consensus/engine.py, or None."""
    with open(engine_mod.__file__, encoding="utf-8") as f:
        lines = f.read().splitlines()
    start = next(i for i, line in enumerate(lines) if marker in line)
    return next((i + 1 for i in range(start, start + 6)
                 if "note_step_without_evaluator()" in lines[i]), None)


@pytest.fixture
def counted_sites(monkeypatch):
    sites = []
    monkeypatch.setattr(engine_mod, "note_step_without_evaluator",
                        lambda: sites.append(sys._getframe(1).f_lineno))
    return sites


def _replay_apply(txs):
    """Apply one block in replay mode on an evaluator that is never ready."""
    import test_approval_apply as ap
    lm = ap._lm()
    snap = TauStateSnapshot(state_hash="0" * 64, tau_bytes=f"always ({bare('rule_ack')}=1).".encode(), metadata={
        "balances": {ap.ALICE: 100000, ap.AUTH: 10, ap.SCAN: 10, ap.BOB: 0},
        "sequence_numbers": {}, "last_transfer_ts": {}, "lifecycle_manager": lm,
        "consensus_rules_state": f"always ({ref('block_valid')} = {ref('block.proof_ok')}).",
        "active_consensus_id": ""})
    view = engine_mod.ActiveConsensusView(
        target_height=ap.HEIGHT, consensus_rules=snap.metadata["consensus_rules_state"],
        active_validators=[bytes.fromhex(ap.ALICE)],
        mechanism_specific_metadata={"poa": True, "approval_slots_active": True})
    blk = Block.create(block_number=ap.HEIGHT, previous_hash="00" * 32, transactions=txs,
                       proposer_pubkey=ap.ALICE, timestamp=1234567890)
    REAL_APPLY(TauConsensusEngine(), view, blk, snap, replay_mode=True,
               session=_NotReadySession(manager=tau_manager))


def _user_tx(operations):
    import test_approval_apply as ap
    return ap._sign({
        "tx_type": "user_tx", "sender_pubkey": ap.ALICE, "sequence_number": 0,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": operations, "fee_limit": "1000"}, ap.SK_ALICE)


def test_a_replay_counts_the_fee_step_without_tau(counted_sites):
    import test_approval_apply as ap
    _replay_apply([_user_tx({"1": [[ap.ALICE, ap.BOB, "5"]]})])
    assert _site("Replay without Tau: fee step assumed 0") in counted_sites, counted_sites


def test_a_replay_counts_the_rule_and_fee_query_steps_without_tau(counted_sites):
    _replay_apply([_user_tx({"0": f"always ( o13[t]:bv[24] = {ref('transfer.amount')} )."})])
    assert _site("Tau process not ready for rule execution") in counted_sites, counted_sites
    assert _site("Replay without Tau: fee-query step assumed 0") in counted_sites, counted_sites


def test_a_replay_counts_the_parked_transfer_without_tau(counted_sites):
    import test_approval_apply as ap
    _replay_apply([ap.request_tx()])
    assert _site("parked transfer for tx %s assumed") in counted_sites, counted_sites


@pytest.mark.parametrize("engine", ["mock"], indirect=True)
@pytest.mark.parametrize("mode, marker", [
    ("tau_validator_set", "The live interpreter holds the rules of the own head"),
    ("validator_set", "output = None if answered is None else answered.get(6)"),
], ids=["multi_output", "single_output"])
def test_a_header_check_on_the_live_interpreter_is_counted(
        engine, counted_sites, monkeypatch, mode, marker):
    class _NoAnswer:
        def evaluate_consensus(self, *a, **k):
            return None

    monkeypatch.setattr(engine_mod, "_advisory_is_available", lambda: True)
    monkeypatch.setattr(engine_mod.tau_advisory, "evaluator", lambda: _NoAnswer())
    monkeypatch.setattr(tau_manager, "inprocess_ready", lambda: True)
    blk = _seal(db.get_genesis_hash(), 1, int(time.time()) - 100, "cd" * 32)
    eng, snap = TauConsensusEngine(), _parent_snapshot()
    view = eng.derive_active_consensus(snap, 1)
    meta = dict(view.mechanism_specific_metadata or {}, eligibility_mode=mode)
    view = dataclasses.replace(view, mechanism_specific_metadata=meta)
    REAL_VERIFY(eng, view, blk, {"proof_ok": True})
    assert _site(marker) in counted_sites, counted_sites


def test_the_refused_blocks_stay_at_their_bound(monkeypatch):
    monkeypatch.setattr(chain_state, "_refused_blocks", {}, raising=False)
    bound = chain_state.REFUSED_BLOCKS_MAX
    hashes = [f"{i:064x}" for i in range(bound + 5)]
    for h in hashes:
        chain_state._record_refused_block(h)
    assert len(chain_state._refused_blocks) == bound
    assert not chain_state._holds_refused_block(hashes[:5])
    assert list(chain_state._refused_blocks) == hashes[5:]

    # A block refused again goes to the end, so it leaves last.
    chain_state._record_refused_block(hashes[5])
    chain_state._record_refused_block("f" * 64)
    assert len(chain_state._refused_blocks) == bound
    assert chain_state._holds_refused_block([hashes[5]])
    assert not chain_state._holds_refused_block([hashes[6]])


def test_the_candidate_query_reads_the_parent_hash_index(node_state):
    plan = db._db_conn.execute("EXPLAIN QUERY PLAN " + db._CANDIDATE_HEADS_SQL).fetchall()
    assert any("idx_blocks_prev_hash" in row[-1] for row in plan), plan


@pytest.mark.parametrize("platform", ["darwin", "win32", "freebsd14"])
def test_a_native_case_skips_off_linux(monkeypatch, platform):
    monkeypatch.setattr(sys, "platform", platform)
    with pytest.raises(pytest.skip.Exception, match="needs Linux"):
        _skip_off_linux()


def test_a_native_case_runs_on_linux(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    _skip_off_linux()
