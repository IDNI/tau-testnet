"""A reorg replays the new branch on a staged store and swaps it in with one
transaction. An abort drops the new side, so the stored state, memory and the
serving owner stay at the prior head, and a plain restart agrees with them."""
import contextlib
import os
import threading
import time
import traceback
from unittest.mock import patch

import pytest

import chain_state
import config
import db
import tau_authority as auth
import tau_manager
import tau_staging
from consensus.engine import TauConsensusEngine
from stream_text import bare, ref
from test_replay_state_isolation import (  # noqa: F401 - the engine fixture
    ALICE, BOB, CAROL, PROPOSER, REPO, SK_ALICE, SK_BOB, _build, _commit, _env, _failing_replay, _fork,
    _memory, _owner, _pay, engine, sign_payload,
)

# The engine fixture replaces the header check, so take the real one at import.
REAL_VERIFY = TauConsensusEngine.verify_block_header

# _workers reads the children file of each thread. Some runners have no procfs,
# and some kernels have no children files.
_CHILDREN = f"/proc/self/task/{threading.get_native_id()}/children"
needs_proc_tasks = pytest.mark.skipif(
    not os.path.exists(_CHILDREN), reason=f"{_CHILDREN} is missing: the workers cannot be counted")


def _workers():
    """The live child processes of this test process (the evaluator workers)."""
    pids = set()
    for task in os.listdir("/proc/self/task"):
        with open(f"/proc/self/task/{task}/children") as f:
            pids.update(f.read().split())
    live = 0
    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat") as f:
                state = f.read().rsplit(")", 1)[1].split()[0]
        except OSError:
            continue
        live += state != "Z"
    return live


@contextlib.contextmanager
def _replay_owners():
    made = []
    real_for_replay = auth.AuthoritativeTauOwner.for_replay

    def for_replay(self, store):
        made.append(real_for_replay(self, store))
        return made[-1]

    with patch.object(auth.AuthoritativeTauOwner, "for_replay", for_replay):
        yield made


def _assert_dropped(made, workers_before):
    assert len(made) == 1
    assert made[0].state == auth.UNINITIALIZED and made[0]._session is None
    assert _workers() == workers_before


def _stored():
    """The committed authority state and the canonical head on disk."""
    return {
        "journal": db.committed_journal_entries(),
        "records": db._db_conn.execute(
            "SELECT execution_id, tip FROM block_commits_v1 ORDER BY rowid").fetchall(),
        "epoch": db.shrink_mapping_epoch(),
        "head": db.get_canonical_head()["block_hash"],
    }


def _journal_and_commit_snapshot():
    conn = db._db_conn
    journal = conn.execute(
        "SELECT seq, kind, phase, rule_text, link, tip FROM tau_journal_v1 ORDER BY seq"
    ).fetchall()
    commits = conn.execute(
        "SELECT execution_id, tip, parent, journal_head FROM block_commits_v1 ORDER BY rowid"
    ).fetchall()
    return journal, commits


def _seed_stale_journal_and_commit_rows(tip, parent):
    """Rows an earlier owner run left; a mock reorg must not rewrite them."""
    with db._db_lock, db._db_conn:
        db._db_conn.execute(
            "INSERT INTO tau_journal_v1 (seq, kind, phase, rule_text, inputs, "
            "target, accumulate, outcome, result_fp, identity, prev, link, tip) "
            "VALUES (1, 'revision', 'apply', 'stale-rule', '{}', 0, 1, "
            "'ACCEPTED_CHANGED', 'fp-stale', NULL, NULL, 'stale-link', ?)",
            (tip,),
        )
        db._db_conn.execute(
            "INSERT INTO block_commits_v1 (execution_id, tip, parent, journal_head, "
            "allocator_digest, plan_id, plan_json, spec_revision, time_point, "
            "committed_at) VALUES (?, ?, ?, 'stale-link', 'digest-stale', 'plan-stale', "
            "'{}', NULL, NULL, 1)",
            ("exec-stale-branch", tip, parent),
        )
        db._db_conn.commit()


@pytest.mark.parametrize("engine", ["mock"], indirect=True)
def test_a_reorg_with_no_owner_keeps_the_journal_and_commit_rows(engine):
    # Stale rows stay on disk because swap with no owner skips both tables. A
    # later start with an owner refuses them in verify_committed_anchors.
    assert not auth.owner().enabled
    chain = _fork()
    stale_tip = chain["s1"].block_hash
    stale_parent = chain["s1"].header.previous_hash
    _seed_stale_journal_and_commit_rows(stale_tip, stale_parent)
    before = _journal_and_commit_snapshot()
    assert len(before[0]) == 1 and len(before[1]) == 1
    assert chain_state.maybe_update_canonical_head() is True
    assert db.get_canonical_head()["block_hash"] == chain["n2"].block_hash
    assert _journal_and_commit_snapshot() == before


def _restart(engine):
    """A plain restart: a new owner from the committed state, memory from the rows."""
    if engine == "native":
        restarted = _owner()
        auth.reset(restarted)
        restarted.initialize(cwd=REPO, env=_env())
        assert restarted.active
        restarted.verify_committed_anchors()
    chain_state.load_state_from_db()
    return chain_state._canonical_head_hash


def _next_block(n):
    return _commit([_pay(3, n)], int(time.time()) - 500)


@needs_proc_tasks
def test_a_failed_reorg_then_the_next_block_and_a_restart(engine):
    chain = _fork()
    live = auth.owner()
    stored, workers = _stored(), _workers()
    hits = []
    with _failing_replay([chain["n2"], chain["o1"]], hits=hits), _replay_owners() as made:
        assert chain_state.maybe_update_canonical_head() is False
    assert hits == [chain["n2"].block_hash]
    if engine == "native":
        _assert_dropped(made, workers)
    after = _stored()
    if engine == "mock":
        # The in-process interpreter interns its own shrink ids: insert-only.
        after.pop("epoch"), stored.pop("epoch")
    assert after == stored
    assert auth.owner() is live
    assert _memory()["head"] == chain["o1"].block_hash

    o2 = _next_block(2)
    assert db.get_canonical_head()["block_hash"] == o2.block_hash
    assert _restart(engine) == o2.block_hash
    if engine == "native":
        assert db.latest_block_commit()["tip"] == o2.block_hash


@needs_proc_tasks
def test_a_refused_swap_changes_nothing(engine):
    if engine != "native":
        pytest.skip("only a swap with an owner checks the shrink mapping")
    chain = _fork()
    live = auth.owner()
    before, stored, workers = _memory(), _stored(), _workers()

    def move_the_mapping(blk):
        if blk.block_hash == chain["n2"].block_hash:
            db.get_shrink_id("bv16:f00d")

    with _failing_replay([], on_replay=move_the_mapping), _replay_owners() as made:
        assert chain_state.maybe_update_canonical_head() is False
    _assert_dropped(made, workers)
    after = _stored()
    assert after["epoch"] != stored["epoch"]
    assert {k: after[k] for k in ("journal", "records", "head")} == \
        {k: stored[k] for k in ("journal", "records", "head")}
    assert _memory() == before
    assert auth.owner() is live and live.active

    o2 = _next_block(2)
    assert _restart(engine) == o2.block_hash


def test_a_fault_after_the_swap_commit_serves_no_mixed_state(engine):
    chain = _fork()
    live = auth.owner()
    real_confirm = db._confirm_rule_clauses
    calls = []

    def confirm(canonical):
        calls.append(canonical)
        if len(calls) == 1:
            raise RuntimeError("fault after the commit")
        return real_confirm(canonical)

    was_ready = tau_manager.tau_ready.is_set()
    try:
        with patch.object(db, "_confirm_rule_clauses", confirm), _replay_owners() as made:
            assert chain_state.maybe_update_canonical_head() is True
        assert calls
        assert db.get_canonical_head()["block_hash"] == chain["n2"].block_hash
        assert _memory()["head"] == chain["n2"].block_hash
        if engine == "native":
            assert made[0].state == auth.UNINITIALIZED and made[0]._session is None
            assert db.latest_block_commit()["tip"] == chain["n2"].block_hash
            serving = auth.owner()
            assert serving is live and not serving.active
            assert not live._ready.is_set()
            with pytest.raises(auth.AuthorityUnavailable):
                serving.current()
        else:
            assert not tau_manager.inprocess_ready()
            assert not tau_manager.tau_ready.is_set()
        assert _restart(engine) == chain["n2"].block_hash
    finally:
        tau_manager.inprocess_out_of_service.clear()
        if was_ready:
            tau_manager.tau_ready.set()


def test_a_good_reorg_switches_memory_and_the_owner_and_a_restart_agrees(engine):
    chain = _fork()
    live = auth.owner()
    swaps = []
    real_swap = tau_staging.StagedStore.swap

    def swap(self, canonical, **kwargs):
        swaps.append(canonical["head_hash"])
        return real_swap(self, canonical, **kwargs)

    with patch.object(tau_staging.StagedStore, "swap", swap):
        assert chain_state.maybe_update_canonical_head() is True
    assert swaps == [chain["n2"].block_hash]
    assert db.get_canonical_head()["block_hash"] == chain["n2"].block_hash
    assert _memory()["head"] == chain["n2"].block_hash
    if engine == "native":
        serving = auth.owner()
        assert serving is not live and serving.active
        assert serving.store is db
        assert live._ready.is_set() and serving._ready is live._ready
        tips = [tip for _, tip in _stored()["records"]]
        assert tips == [db.get_genesis_hash(), chain["s1"].block_hash,
                        chain["n1"].block_hash, chain["n2"].block_hash]
    assert _restart(engine) == chain["n2"].block_hash


def test_a_mock_reorg_with_a_rule_and_an_interning_writes_at_the_swap(engine, monkeypatch):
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
    # n1 changes nothing, so n2 with the rule is built on the state of s1.
    t0 = int(time.time()) - 1000
    s1 = _commit([_pay(5, 0)], t0 + 10)
    n1 = _build([], s1.block_hash, 2, t0 + 101)
    n2 = _build([rule_tx], n1.block_hash, 3, t0 + 102)
    _commit([_pay(7, 1)], t0 + 20)
    for blk in (n1, n2):
        assert chain_state.ingest_block(blk).status == "added"
    assert bare("custom_fee") not in chain_state.get_application_rules_state()

    written = []
    real_write = db.set_chain_state_value

    def write(key, value):
        if key == "full_tau_spec":
            written.append(value)
        return real_write(key, value)

    def intern(blk):
        if blk.block_hash == n2.block_hash:
            db.get_shrink_id("bv16:beef")

    with patch.object(db, "set_chain_state_value", write), _failing_replay([], on_replay=intern):
        assert chain_state.maybe_update_canonical_head() is True
    assert written == []
    assert db.get_canonical_head()["block_hash"] == n2.block_hash
    assert bare("custom_fee") in chain_state.get_application_rules_state()
    assert db.get_chain_state_value("full_tau_spec") == chain_state.get_application_rules_state()


def test_an_out_of_service_mock_node_refuses_a_reorg(engine):
    if engine != "mock":
        pytest.skip("with worker-backed authority the replay does not use this interpreter")
    chain = _fork()
    before, stored = _memory(), _stored()
    tau_manager.inprocess_out_of_service.set()
    tau_manager.tau_ready.clear()
    try:
        assert chain_state.maybe_update_canonical_head() is None
        assert _memory() == before
        assert _stored() == stored
    finally:
        tau_manager.inprocess_out_of_service.clear()
        tau_manager.tau_ready.set()


def test_an_out_of_service_interpreter_is_not_loaded_by_a_reorg(engine):
    if engine != "native":
        pytest.skip("a mock node with this event refuses the reorg")
    chain = _fork()
    loads = []
    tau_manager.inprocess_out_of_service.set()
    try:
        with patch.object(tau_manager, "restore_full_tau_spec",
                          lambda *a, **k: loads.append(a)), \
                patch.object(chain_state, "_inprocess_consensus_stale", lambda: True), \
                patch.object(tau_manager, "tau_direct_interface", object()), \
                patch.object(tau_manager, "tau_test_mode", False):
            assert chain_state.maybe_update_canonical_head() is True
            assert chain_state.reload_consensus_interpreter_from_state(force=True) is False
        assert loads == []
        assert _memory()["head"] == chain["n2"].block_hash
    finally:
        tau_manager.inprocess_out_of_service.clear()


def _build_with_rules(txs, parent, number, ts):
    """`_build`, with the rules of `txs` as candidates of the proposal."""
    rules = [tx["operations"]["0"] for tx in txs if "0" in (tx.get("operations") or {})]
    real = auth.AuthoritativeTauOwner.build_proposal

    def build_proposal(self, *, candidate_rules=(), label="proposal", **k):
        return real(self, candidate_rules=list(candidate_rules) or rules, label=label, **k)

    with patch.object(auth.AuthoritativeTauOwner, "build_proposal", build_proposal):
        return _build(txs, parent, number, ts)


# Writes before the swap that no read of the committed state depends on.
NAMED_EXCEPTIONS = {"tau_strings", "retractable_events", "mempool"}


def test_the_writes_before_the_swap_of_a_reorg_are_named_exceptions(engine, monkeypatch):
    if engine == "mock":
        monkeypatch.setattr(tau_manager, "_rules_handler", None)
        tau_manager.set_rules_handler(chain_state.save_effective_tau_spec)
        chain_state.replay_tau_restore_plan(
            chain_state.get_tau_restore_plan(use_persisted_state=True), source_prefix="startup")
    # BOB appears in no rule before this one, so its key is a new constant.
    rule = (f"always ( ({ref('transfer.signer')} = {{ #x{BOB} }}:bv[384]) -> "
            f"({ref('custom_fee')} = {{ #x000005 }}:bv[24]) ).")
    rule_tx = sign_payload({
        "tx_type": "user_tx", "sender_pubkey": BOB, "sequence_number": 0,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": {"0": rule}, "fee_limit": "1000"}, SK_BOB)
    park = sign_payload({
        "tx_type": "retractable_transfer", "sender_pubkey": ALICE, "sequence_number": 1,
        "expiration_time": 9999999999, "expire_at_height": 5000, "fee_limit": "1000",
        "recipient_pubkey": CAROL, "amount": 11, "release_at_height": 40}, SK_ALICE)
    # The real header check needs the test proposer in the validator set.
    monkeypatch.setattr(chain_state, "_genesis_active_validators", [PROPOSER])
    chain_state._lifecycle_manager.active_validators = [PROPOSER]
    t0 = int(time.time()) - 1000
    s1 = _commit([_pay(5, 0)], t0 + 10)
    n1 = _build([], s1.block_hash, 2, t0 + 101)
    n2 = _build_with_rules([park, rule_tx], n1.block_hash, 3, t0 + 102)
    _commit([_pay(7, 1)], t0 + 20)
    for blk in (n1, n2):
        assert chain_state.ingest_block(blk).status == "added"

    writes, swapping = [], []
    real_swap = tau_staging.StagedStore.swap

    def swap(self, canonical, **kwargs):
        swapping.append(dict(self._shrink))
        return real_swap(self, canonical, **kwargs)

    def trace(sql):
        head = sql.lstrip().split(None, 1)[0].upper()
        if not swapping and head in ("INSERT", "UPDATE", "DELETE", "REPLACE"):
            words = sql.replace("(", " ").split()
            marker = next((w for w in ("INTO", "FROM") if w in words), None)
            table = words[words.index(marker) + 1] if marker else words[1]
            writes.append((head, table, "".join(traceback.format_stack(limit=8)[:-1])
                           if table == "tau_shrink_ids" else ""))

    db._db_conn.set_trace_callback(trace)
    try:
        with patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY), \
                patch.object(tau_staging.StagedStore, "swap", swap):
            moved = chain_state.maybe_update_canonical_head()
    finally:
        db._db_conn.set_trace_callback(None)
    assert moved is True and swapping
    tables = {table for _, table, _ in writes}
    allowed = NAMED_EXCEPTIONS | ({"tau_shrink_ids"} if engine == "mock" else set())
    assert tables <= allowed, [w for w in writes if w[1] not in allowed]
    assert "tau_strings" in tables and "retractable_events" in tables
    assert bare("custom_fee") in chain_state.get_application_rules_state()
    if engine == "native":
        assert any(rule == row.get("rule_text") for row in db.committed_journal_entries())


@needs_proc_tasks
@pytest.mark.parametrize("moved", [False, True], ids=["staged-id", "staged-id-and-moved-mapping"])
def test_a_native_reorg_that_allocates_a_new_shrink_id(engine, monkeypatch, moved):
    if engine != "native":
        pytest.skip("only worker-backed authority allocates through the staged store")
    monkeypatch.setattr(chain_state, "_genesis_active_validators", [PROPOSER])
    chain_state._lifecycle_manager.active_validators = [PROPOSER]
    # No earlier block pays BOB, so the replay allocates an id for BOB.
    to_bob = sign_payload({
        "tx_type": "user_tx", "sender_pubkey": ALICE, "sequence_number": 1,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": {"1": [[ALICE, BOB, "9"]]}, "fee_limit": "1000"}, SK_ALICE)
    t0 = int(time.time()) - 1000
    s1 = _commit([_pay(5, 0)], t0 + 10)
    n1 = _build([], s1.block_hash, 2, t0 + 101)
    n2 = _build([to_bob], n1.block_hash, 3, t0 + 102)
    _commit([_pay(7, 1)], t0 + 20)
    for blk in (n1, n2):
        assert chain_state.ingest_block(blk).status == "added"
    stored, workers, staged = _stored(), _workers(), []
    real_swap = tau_staging.StagedStore.swap

    def swap(self, canonical, **kwargs):
        staged.append(dict(self._shrink))
        return real_swap(self, canonical, **kwargs)

    def intern(blk):
        if moved and blk.block_hash == n2.block_hash:
            db.get_shrink_id("bv384:" + "cd" * 48)

    with patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY), \
            patch.object(tau_staging.StagedStore, "swap", swap), \
            _failing_replay([], on_replay=intern), _replay_owners() as made:
        result = chain_state.maybe_update_canonical_head()
    assert len(staged) == 1 and list(staged[0]) == ["bv384:" + BOB.lower()]
    on_disk = dict(db._db_conn.execute("SELECT key, id FROM tau_shrink_ids").fetchall())
    if moved:
        # The swap refuses a moved mapping and drops the new side.
        assert result is False
        _assert_dropped(made, workers)
        assert "bv384:" + BOB.lower() not in on_disk
        assert {k: v for k, v in _stored().items() if k != "epoch"} == \
            {k: v for k, v in stored.items() if k != "epoch"}
        # The next attempt starts from the moved mapping and commits.
        with patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY), \
                patch.object(tau_staging.StagedStore, "swap", swap):
            assert chain_state.maybe_update_canonical_head() is True
        on_disk = dict(db._db_conn.execute("SELECT key, id FROM tau_shrink_ids").fetchall())
        assert len(staged) == 2
        assert on_disk["bv384:" + BOB.lower()] == staged[1]["bv384:" + BOB.lower()]
        assert db.get_canonical_head()["block_hash"] == n2.block_hash
    else:
        assert result is True
        assert on_disk["bv384:" + BOB.lower()] == staged[0]["bv384:" + BOB.lower()]
        assert db.get_canonical_head()["block_hash"] == n2.block_hash
        assert _restart(engine) == n2.block_hash


class _Stop(BaseException):
    pass


@needs_proc_tasks
def test_an_exception_out_of_the_replay_drops_the_new_side(engine):
    if engine != "native":
        pytest.skip("only worker-backed authority has a replay owner")
    chain = _fork()
    live = auth.owner()
    before, stored, workers = _memory(), _stored(), _workers()
    seen = []

    def stop(blk):
        if blk.block_hash == chain["n2"].block_hash:
            seen.append((made[0].state, _workers()))
            raise _Stop()

    with _replay_owners() as made, _failing_replay([], on_replay=stop), pytest.raises(_Stop):
        chain_state.maybe_update_canonical_head()
    # The replay worker is lent to the proposal of n2 when the replay stops.
    assert seen and seen[0][0] != auth.UNINITIALIZED and seen[0][1] > workers
    _assert_dropped(made, workers)
    assert auth.owner() is live and live.active
    assert _memory() == before
    assert _stored() == stored


def test_a_switch_to_an_owner_with_no_evaluator_takes_it_out_of_service():
    ready = threading.Event()
    ready.set()
    live = auth.AuthoritativeTauOwner(ready=ready)
    auth.reset(live)
    try:
        new = live.for_replay(store=object())
        auth.switch_to(new)
        assert auth.owner() is new
        assert new.store is db
        assert new.state == auth.UNAVAILABLE
        assert not ready.is_set()
    finally:
        auth.reset(None)


@pytest.mark.parametrize("ready", [None, threading.Event()], ids=["no-event", "clear-event"])
def test_a_switch_to_a_serving_owner_sets_the_ready_event(ready):
    auth.reset(auth.AuthoritativeTauOwner(ready=ready))
    try:
        new = auth.owner().for_replay(store=object())
        with new._lock:
            new._serve(object())
        auth.switch_to(new)
        assert auth.owner() is new and new.active
        assert ready is None or ready.is_set()
    finally:
        auth.reset(None)


@needs_proc_tasks
def test_a_start_rebuild_swaps_one_record_for_each_block(engine):
    if engine != "native":
        pytest.skip("only worker-backed authority has a journal")
    chain = _fork()
    live = auth.owner()
    before, workers = _stored(), _workers()
    with _replay_owners() as made:
        result = chain_state.rebuild_state_from_blockchain(0)
    assert result.ok
    assert auth.owner() is live and live.active
    assert len(made) == 1 and made[0]._session is None
    assert _workers() == workers
    after = _stored()
    assert [tip for _, tip in after["records"]] == [
        db.get_genesis_hash(), chain["s1"].block_hash, chain["o1"].block_hash]
    assert after["head"] == before["head"] == chain["o1"].block_hash
    live.verify_committed_anchors()
    assert _memory()["head"] == chain["o1"].block_hash


def test_a_start_rebuild_publishes_inside_the_admission_window(engine):
    # Admission must not check a transaction against half-published memory.
    if engine != "native":
        pytest.skip("only worker-backed authority takes the staged path")
    _fork()
    held = []
    real_publish = chain_state._publish_replay_state

    def publish(state):
        held.append(chain_state._admission_lock.locked())
        real_publish(state)

    with patch.object(chain_state, "_publish_replay_state", publish):
        result = chain_state.rebuild_state_from_blockchain(0)
    assert result.ok
    assert held == [True]


def test_the_audit_with_a_tip_replays_on_a_replay_owner(engine, tmp_path, monkeypatch):
    if engine != "native":
        pytest.skip("the audit replays on native only")
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "audit_authority_cutover", os.path.join(REPO, "scripts", "audit_authority_cutover.py"))
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    monkeypatch.setattr(chain_state, "_genesis_active_validators", [PROPOSER])
    chain_state._lifecycle_manager.active_validators = [PROPOSER]
    chain = _fork()
    seeds = {name: getattr(chain_state, name) for name in (
        "_genesis_accounts_state", "_genesis_active_validators", "_genesis_vote_quorum",
        "_genesis_eligibility_mode", "_genesis_fee_beneficiary")}
    real_load = chain_state.load_genesis

    def load_genesis(path, authority=False):
        real_load(path, authority=authority)
        for name, value in seeds.items():  # the test chain starts from these values
            setattr(chain_state, name, value)

    monkeypatch.setattr(chain_state, "load_genesis", load_genesis)
    copy = audit.copy_database(config.STRING_DB_PATH, tmp_path / "audit")
    result, registry = audit.replay(copy, os.path.join(REPO, "data", "genesis.json"), tip=1)
    assert result.ok, result
    assert chain_state._canonical_head_hash == chain["s1"].block_hash
    assert db.latest_block_commit()["tip"] == chain["s1"].block_hash
    assert registry == dict(chain_state._lifecycle_manager.rule_offers.accepted_clauses)


@needs_proc_tasks
def test_a_failed_start_rebuild_writes_nothing_and_keeps_memory(engine):
    if engine != "native":
        pytest.skip("only worker-backed authority has a journal")
    chain = _fork()
    before, stored, workers = _memory(), _stored(), _workers()
    with _failing_replay([chain["o1"]]), _replay_owners() as made:
        result = chain_state.rebuild_state_from_blockchain(0)
    assert not result.ok
    _assert_dropped(made, workers)
    assert _stored() == stored
    assert _memory() == before
