"""A replay works on its own state: memory changes only when it ends well, and
other threads read the head before it. After an abort the in-process interpreter
gets the rules of memory again, or goes out of service."""
import copy
import os
import threading
import time
from unittest.mock import patch

import pytest

import block as block_mod
import chain_state
import db
import tau_authority as auth
import tau_commit as tc
import tau_manager
import tau_proposal
from block import Block
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, pubkey_hex, sign_header, sign_payload
from consensus.engine import TauConsensusEngine
from consensus.state import TauStateSnapshot, compute_consensus_state_hash
from stream_text import bare, ref

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALICE, BOB, CAROL = (pubkey_hex(k) for k in (SK_ALICE, SK_BOB, SK_CAROL))
PROPOSER = pubkey_hex(SK_MALLORY)
REAL_APPLY = TauConsensusEngine.apply_block
# conftest stubs it for each test, so take the real one at import.
REAL_ELIGIBILITY = TauConsensusEngine.query_eligibility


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


@pytest.fixture(params=["native", "mock"])
def engine(request, node_state, monkeypatch):
    if request.param == "native" and not _native_available():
        pytest.skip("native tau module not built")
    # The replay starts from the genesis values: make them the live start.
    live = chain_state._lifecycle_manager
    for name, value in (
            ("_genesis_accounts_state", {ALICE: 1_000_000, BOB: 1_000_000}),
            ("_genesis_active_validators", list(live.active_validators)),
            ("_genesis_vote_quorum", live.quorum_policy),
            ("_genesis_eligibility_mode", live.eligibility_mode),
            ("_genesis_fee_beneficiary", live.fee_beneficiary),
    ):
        monkeypatch.setattr(chain_state, name, value)
    chain_state._application_rules_state = chain_state._genesis_application_rules
    chain_state._consensus_rules_state = chain_state._genesis_consensus_rules
    chain_state._balances.clear()
    chain_state._balances.update({ALICE: 1_000_000, BOB: 1_000_000})
    chain_state._sequence_numbers.clear()
    chain_state._sequence_numbers.update({ALICE: 0, BOB: 0})
    chain_state._last_transfer_ts.clear()
    if request.param == "native":
        owner = _owner()
        auth.reset(owner)
        tc.registry().discard()
        owner.initialize(cwd=REPO, env=_env())
    with patch.object(TauConsensusEngine, "verify_block_header", lambda *a, **k: True):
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


def _build(txs, parent, number, ts):
    """A signed block on the state in memory, with the state hash of its apply."""
    blk = Block.create(block_number=number, previous_hash=parent, transactions=txs,
                       proposer_pubkey=PROPOSER, timestamp=ts)
    engine, owner, snap = TauConsensusEngine(), auth.owner(), _parent_snapshot()
    view = engine.derive_active_consensus(snap, number)
    saved = (chain_state._application_rules_state, copy.deepcopy(chain_state._lifecycle_manager))
    if owner.enabled:
        with tau_proposal.boundary(label="test"):
            proposal = owner.build_proposal(candidate_rules=[], label="test")
        with tau_proposal.boundary(proposal, label="test"):
            res = engine.apply_block(view, blk, snap, session=proposal.session, proposal=proposal)
        proposal.dispose()
    else:
        res = engine.apply_block(view, blk, snap)
        chain_state._application_rules_state, chain_state._lifecycle_manager = saved
    blk.header.state_hash = res.next_snapshot.state_hash
    blk.block_hash = block_mod.sha256_hex(blk.header.canonical_bytes())
    blk.consensus_proof = sign_header(blk.header, SK_MALLORY)
    return blk


def _commit(txs, ts):
    head = db.get_canonical_head()
    blk = _build(txs, head["block_hash"], head["header"]["block_number"] + 1, ts)
    assert chain_state.process_new_block(blk)
    return blk


def _fork(n1_txs=(), n1_ranks_below_o1=False):
    """genesis - s1 - o1 (the head), and a higher side branch s1 - n1 - n2.
    n2 is built on the state of s1, so it replays only when n1 changes nothing.

    With `n1_ranks_below_o1`, n1 gets a hash above the hash of o1, so fork choice
    prefers o1. Each try gives new timestamps to o1 and to n1, so it has this
    order with a chance of 1/2.
    All 80 tries fail with a chance of 2**-80, below 1e-24."""
    t0 = int(time.time()) - 1000
    s1 = _commit([_pay(5, 0)], t0 + 10)
    for o1_ts, ts in zip(range(t0 + 20, t0 + 100), range(t0 + 101, t0 + 181)):
        o1 = _build([_pay(7, 1)], s1.block_hash, 2, o1_ts)
        n1 = _build(list(n1_txs), s1.block_hash, 2, ts)
        if not n1_ranks_below_o1 or bytes.fromhex(n1.block_hash) > bytes.fromhex(o1.block_hash):
            break
    else:
        pytest.fail("no timestamp gives n1 a hash above the hash of o1")
    n2 = _build([], n1.block_hash, 3, ts + 1)
    assert chain_state.process_new_block(o1)
    for blk in (n1, n2):
        assert chain_state.ingest_block(blk).status == "added"
    return {"s1": s1, "o1": o1, "n1": n1, "n2": n2}


def _memory():
    with chain_state._balance_lock, chain_state._sequence_lock, chain_state._rules_lock:
        return {
            "balances": dict(chain_state._balances),
            "sequences": dict(chain_state._sequence_numbers),
            "last_transfer_ts": dict(chain_state._last_transfer_ts),
            "application_rules": chain_state._application_rules_state,
            "consensus_rules": chain_state._consensus_rules_state,
            "consensus_id": chain_state._active_consensus_id,
            "lifecycle": chain_state._lifecycle_manager.consensus_meta_hash(),
            "head": chain_state._canonical_head_hash,
            "state_hash": chain_state._tau_engine_state_hash,
        }


def _failing_replay(blocks, on_replay=None, hits=None):
    """apply_block raises in a replay of the given blocks."""
    hashes = {b.block_hash for b in blocks}

    def apply_block(self, *a, **k):
        blk = a[1] if len(a) > 1 else k.get("block")
        if k.get("replay_mode") and blk is not None:
            if on_replay is not None:
                on_replay(blk)
            if blk.block_hash in hashes:
                if hits is not None:
                    hits.append(blk.block_hash)
                raise RuntimeError("replay fault")
        return REAL_APPLY(self, *a, **k)
    return patch.object(TauConsensusEngine, "apply_block", apply_block)


def test_a_failed_replay_keeps_memory_at_the_head_with_no_second_replay(engine):
    chain = _fork()
    before = _memory()
    assert before["head"] == chain["o1"].block_hash

    hits = []
    with _failing_replay([chain["n2"], chain["o1"]], hits=hits):
        assert chain_state.maybe_update_canonical_head() is False

    assert hits == [chain["n2"].block_hash]
    assert _memory() == before
    assert db.get_canonical_head()["block_hash"] == chain["o1"].block_hash


def test_a_reader_during_the_replay_sees_the_head_before_it(engine):
    if engine != "mock":
        pytest.skip("the memory of chain_state is the same in both modes")
    chain = _fork()
    before = _memory()
    seen = []

    def read_from_another_thread(blk):
        if blk.block_hash == chain["n2"].block_hash and not seen:
            reader = threading.Thread(target=lambda: seen.append(_memory()))
            reader.start()
            reader.join(timeout=30)

    with _failing_replay([], on_replay=read_from_another_thread):
        assert chain_state.maybe_update_canonical_head() is True

    assert seen == [before]
    assert chain_state._canonical_head_hash == chain["n2"].block_hash


def test_a_start_rebuild_publishes_the_state_it_reached(engine):
    if engine != "mock":
        pytest.skip("the publish of a start is the same in both modes")
    chain = _fork()
    with _failing_replay([chain["o1"]]):
        result = chain_state.rebuild_state_from_blockchain(0)
    assert not result.ok
    assert chain_state._canonical_head_hash == chain["s1"].block_hash
    assert chain_state._balances.get(CAROL) == 5
    assert chain_state._last_transfer_ts.get(ALICE) == chain["s1"].header.timestamp


def test_an_aborted_replay_loads_the_interpreter_again(engine):
    chain = _fork()
    events = []
    real_restore = tau_manager.restore_full_tau_spec

    def restore(*a, **k):
        events.append("load")
        return real_restore(*a, **k)

    def mark(blk):
        if blk.block_hash == chain["o1"].block_hash:
            events.append("o1")

    with _failing_replay([chain["n2"]], on_replay=mark), \
            patch.object(tau_manager, "restore_full_tau_spec", restore):
        assert chain_state.maybe_update_canonical_head() is False
    assert "o1" not in events
    assert events[-1] == "load"
    assert tau_manager.tau_ready.is_set()


def test_the_rule_accessors_use_the_replay_state_of_their_context(engine):
    if engine != "mock":
        pytest.skip("the accessors are the same in both modes")
    before = _memory()
    state = chain_state._ReplayState()
    token = chain_state._replay_state.set(state)
    try:
        chain_state.save_application_rules_state("app-of-the-replay")
        chain_state.save_effective_tau_spec("always ( o99[t] = 0 ).")
        chain_state.save_consensus_rules_state("consensus-of-the-replay")
        assert chain_state.get_application_rules_state().startswith("app-of-the-replay\n")
        assert chain_state._rule_states()[1] == "consensus-of-the-replay"
        seen = []
        reader = threading.Thread(target=lambda: seen.append(
            (chain_state.get_application_rules_state(), chain_state._rule_states()[1])))
        reader.start()
        reader.join(timeout=30)
        assert seen == [(before["application_rules"], before["consensus_rules"])]
    finally:
        chain_state._replay_state.reset(token)
    assert _memory() == before


def test_a_rule_of_a_failed_replay_stays_out_of_memory(engine, monkeypatch):
    if engine != "mock":
        pytest.skip("the rules handler is bound only without worker-backed authority")
    monkeypatch.setattr(tau_manager, "_rules_handler", None)
    tau_manager.set_rules_handler(chain_state.save_effective_tau_spec)
    chain_state.replay_tau_restore_plan(
        chain_state.get_tau_restore_plan(use_persisted_state=True), source_prefix="startup")
    rule = (f"always ( ({ref('transfer.signer')} = {{ #x{BOB} }}:bv[384]) -> "
            f"({ref('custom_fee')} = {{ #x000005 }}:bv[24]) ).")
    rule_tx = sign_payload({
        "tx_type": "user_tx", "sender_pubkey": BOB, "sequence_number": 0,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": {"0": rule}, "fee_limit": "1000"}, SK_BOB)
    # n1 is valid, but its hash is above the hash of o1.
    # So o1 stays the head after n2 is refused.
    chain = _fork(n1_txs=[rule_tx], n1_ranks_below_o1=True)
    before = _memory()
    assert bare("custom_fee") not in before["application_rules"]
    written = []
    real_write = db.set_chain_state_value

    def write(key, value):
        if key == "full_tau_spec":
            written.append(value)
        return real_write(key, value)

    seen = []

    def read_from_another_thread(blk):
        if blk.block_hash == chain["n2"].block_hash and not seen:
            reader = threading.Thread(target=lambda: seen.append(_memory()))
            reader.start()
            reader.join(timeout=30)

    with patch.object(db, "set_chain_state_value", write), \
            _failing_replay([], on_replay=read_from_another_thread):
        assert chain_state.maybe_update_canonical_head() is False
    assert written == []
    assert len(seen) == 1 and bare("custom_fee") not in seen[0]["application_rules"]
    assert _memory() == before


def _eligible(chain, advisory_answer):
    """The real eligibility query, with a given advisory answer, and the in-process calls it made."""
    import consensus.engine as engine_mod

    class Advisory:
        def evaluate_consensus(self, *a, **k):
            return advisory_answer

    calls = []

    def inprocess(*a, **k):
        calls.append(k.get("target_output_stream_index"))
        raise RuntimeError("in-process call")

    with patch.object(engine_mod.tau_advisory, "evaluator", lambda: Advisory()), \
            patch.object(tau_manager, "communicate_with_tau", inprocess):
        answer = REAL_ELIGIBILITY(TauConsensusEngine(), PROPOSER, 4, int(time.time()),
                                  chain["o1"].block_hash)
    return answer, calls


def test_a_failed_interpreter_reset_takes_it_out_of_service(engine):
    chain = _fork()
    assert tau_manager.tau_ready.is_set()

    def broken_restore(*a, **k):
        raise RuntimeError("interpreter reset fault")

    try:
        with _failing_replay([chain["n2"]]), \
                patch.object(tau_manager, "restore_full_tau_spec", broken_restore):
            assert chain_state.maybe_update_canonical_head() is False
        assert not tau_manager.inprocess_ready()
        assert "Out of Service" in tau_manager.get_tau_process_status()
        if engine == "mock":
            assert not tau_manager.tau_ready.is_set()
            assert _eligible(chain, None) == (False, [])
        else:
            # Only the fallback stops. The miner asks the advisory evaluator.
            assert tau_manager.tau_ready.is_set()
            assert _eligible(chain, {7: "1"}) == (True, [])
            assert _eligible(chain, None) == (False, [])
            with pytest.raises(Exception, match="out of service"):
                tau_manager.communicate_with_tau(target_output_stream_index=7,
                                                 input_stream_values={})
    finally:
        tau_manager.inprocess_out_of_service.clear()
        tau_manager.tau_ready.set()
