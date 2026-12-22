"""One published view per head: where the node publishes it, and what a reader sees.

The mock engine commits real blocks. Each publish point gives one view of its
head. A reorg changes the view and sweeps the mempool in one admission section,
and a view does not change after the next publish.
"""
import threading
import time
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import chain_state
import db
import server
import tau_admission
import tau_authority
import tau_manager
import tau_staging
from consensus.facade import TipAdmissionView

from test_replay_state_isolation import (  # noqa: F401 - the engine fixture
    ALICE, BOB, CAROL, _build, _commit, _failing_replay, _fork, _memory, _pay, engine,
)
from test_server_shutdown_path import (  # noqa: F401 - the manager fixture
    _container, isolated_manager,
)

MOCK = pytest.mark.parametrize("engine", ["mock"], indirect=True)


class Probe:
    """Records each view publish, each sweep and each standby refill, with the
    admission section that it runs in (None: outside each section)."""

    def __init__(self):
        self.events = []
        self.sections = 0
        self.current = None

    def head(self):
        view = chain_state.admission_view()
        return view.head_hash if view is not None else None

    @contextmanager
    def watch(self):
        real_window = chain_state.admission_window
        real_publish = chain_state._publish_admission_view
        real_evict = chain_state._evict_settled_from_mempool
        real_committed = tau_admission.committed

        @contextmanager
        def window():
            with real_window():
                self.sections += 1
                outer, self.current = self.current, self.sections
                try:
                    yield
                finally:
                    self.current = outer

        def publish(view):
            real_publish(view)
            self.events.append(("publish", self.current, view.head_hash))

        def evict(hashes):
            self.events.append(("sweep", self.current, self.head()))
            return real_evict(hashes)

        def committed():
            self.events.append(("refill", self.current, self.head()))
            return real_committed()

        with patch.object(chain_state, "admission_window", window), \
                patch.object(chain_state, "_publish_admission_view", publish), \
                patch.object(chain_state, "_evict_settled_from_mempool", evict), \
                patch.object(tau_admission, "committed", committed):
            yield self

    def of(self, kind):
        return [event for event in self.events if event[0] == kind]


def _empty_blocks(count, t0):
    """`count` empty blocks on the head. An empty block keeps the state, so each
    is built on the state in memory."""
    blocks, parent = [], db.get_canonical_head()
    number, parent_hash = parent["header"]["block_number"], parent["block_hash"]
    for n in range(number + 1, number + count + 1):
        blocks.append(_build([], parent_hash, n, t0 + n))
        parent_hash = blocks[-1].block_hash
    return blocks


def _registry(view):
    return view.lifecycle_manager.rule_offers._accepted_clauses


def _answers(view):
    """What a reader of `view` gets, as plain data."""
    tip = TipAdmissionView(view)
    return {
        "head": (view.head_hash, view.head_number, view.head_timestamp),
        "balances": dict(view.balances),
        "sequences": dict(view.sequences),
        "rules": view.rules_state(),
        "meta": view.lifecycle_manager.consensus_meta_hash(),
        "clauses": view.clauses(),
        "offers": view.offers(),
        "requests": view.approval_requests(),
        "next_height": tip.next_block_height,
        "spendable": [view.balance_view(a) for a in (ALICE, BOB, CAROL)],
    }


def _assert_view_is_memory(view):
    memory = _memory()
    assert view.head_hash == memory["head"]
    assert dict(view.balances) == memory["balances"]
    assert dict(view.sequences) == memory["sequences"]
    assert view.application_rules == memory["application_rules"]
    assert view.consensus_rules == memory["consensus_rules"]
    assert view.active_consensus_id == memory["consensus_id"]
    assert view.lifecycle_manager is chain_state._lifecycle_manager
    head = db.get_block_by_hash(view.head_hash)
    assert (view.head_number, view.head_timestamp) == (
        head["header"]["block_number"], head["header"]["timestamp"])


@contextmanager
def _out_of_service_restored():
    was_ready = tau_manager.tau_ready.is_set()
    try:
        yield
    finally:
        tau_manager.inprocess_out_of_service.clear()
        if was_ready:
            tau_manager.tau_ready.set()


# -- start, genesis and load ---------------------------------------------------

@MOCK
def test_a_node_before_its_start_has_no_view_and_the_start_publishes_genesis(engine):
    assert chain_state.admission_view() is None
    chain_state.publish_memory_view()
    view = chain_state.admission_view()
    # Block 0 has number 0 too: the hash tells view 0 from no head.
    assert view.head_hash == db.get_genesis_hash() != ""
    assert view.head_number == 0
    _assert_view_is_memory(view)


@pytest.mark.parametrize("with_owner, expected", [
    (False, ["load", "publish", "tau manager"]),
    (True, ["load", "owner start", "publish", "standby", "tau manager"]),
])
def test_the_server_publishes_the_start_head_before_the_tau_manager_starts(
        isolated_manager, monkeypatch, with_owner, expected):
    order = []
    owner = SimpleNamespace(state="ready",
                            initialize=lambda **k: order.append("owner start"))

    def start():
        order.append("tau manager")
        raise KeyboardInterrupt

    monkeypatch.setenv("TAU_ADMISSION_STANDBY", "1")
    with patch.object(db, "init_db"), \
            patch.object(tau_manager, "is_force_test_enabled", return_value=not with_owner), \
            patch.object(tau_authority, "program_baseline", return_value="baseline"), \
            patch.object(tau_authority, "owner", return_value=owner), \
            patch.object(chain_state, "initialize_persistent_state",
                         side_effect=lambda **k: order.append("load")), \
            patch.object(chain_state, "publish_memory_view",
                         side_effect=lambda: order.append("publish")), \
            patch.object(tau_admission, "enable_standby",
                         side_effect=lambda on: order.append("standby")), \
            patch.object(tau_admission, "enable_warm_recheck"), \
            patch.object(tau_manager, "start_manager_thread", start):
        with pytest.raises(KeyboardInterrupt):
            server._run_server(_container())
    assert order == expected


@MOCK
def test_each_committed_getter_reads_the_published_view(engine):
    """Memory and the view name different states: each getter gives the view."""
    lm = chain_state.ConsensusLifecycleManager(active_validators=[CAROL])
    view = chain_state.AdmissionView.build(
        "ab" * 32, 9, 1234, {ALICE: 77}, {ALICE: 5}, lm,
        "view application rules", "view consensus rules", "view id")
    with chain_state.admission_window():
        chain_state._publish_admission_view(view)
    assert chain_state._sequence_numbers.get(ALICE, 0) != 5
    assert chain_state._lifecycle_manager is not lm
    assert chain_state.get_committed_head_hash() == "ab" * 32
    assert chain_state.get_committed_sequence_number(ALICE) == 5
    assert chain_state.get_committed_spendable_balance(ALICE) == 77
    assert chain_state.get_committed_lifecycle_manager() is lm
    assert chain_state.get_committed_application_rules_state() == "view application rules"
    assert chain_state.get_committed_consensus_rules_state() == "view consensus rules"
    assert chain_state.get_committed_rules_state() == view.rules_state()
    with chain_state._balance_lock, chain_state._sequence_lock, chain_state._rules_lock:
        assert chain_state.committed_view().active_consensus_id == "view id"
    tip = TipAdmissionView()
    assert (tip.next_block_height, tip.tip_timestamp) == (10, 1234)
    assert tip.active_validators == {CAROL}


def test_an_empty_database_publishes_no_view(temp_database):
    assert chain_state.load_state_from_db() is False
    assert chain_state.admission_view() is None


@MOCK
def test_the_load_publishes_nothing_and_the_start_publishes_the_loaded_head(engine):
    chain = _fork()
    before = _answers(chain_state.admission_view())
    # A process restart: no view, memory from the rows.
    chain_state._admission_view = None
    chain_state.load_genesis("data/genesis.json")
    assert chain_state.admission_view() is None
    chain_state.publish_memory_view()
    view = chain_state.admission_view()
    assert view.head_hash == chain["o1"].block_hash
    _assert_view_is_memory(view)
    # The rows hold a zero sequence for each genesis account, and the load takes
    # the genesis metadata of the file, not the one of this fixture.
    after = _answers(view)
    for answers in (before, after):
        answers["sequences"] = {k: v for k, v in answers["sequences"].items() if v}
        answers.pop("meta")
    assert after == before


# -- live blocks ---------------------------------------------------------------

@MOCK
def test_each_live_block_publishes_one_view_of_its_head(engine):
    with Probe().watch() as probe:
        s1 = _commit([_pay(5, 0)], int(time.time()) - 100)
        _assert_view_is_memory(chain_state.admission_view())
        o1 = _commit([_pay(7, 1)], int(time.time()) - 90)
        _assert_view_is_memory(chain_state.admission_view())
    assert [e[2] for e in probe.of("publish")] == [s1.block_hash, o1.block_hash]
    # The publish and the sweep of a block share one section.
    for publish, sweep in zip(probe.of("publish"), probe.of("sweep"), strict=True):
        assert publish[1] is not None and publish[1] == sweep[1]
        assert sweep[2] == publish[2]


@MOCK
def test_a_view_does_not_change_after_the_next_publish(engine):
    _commit([_pay(5, 0)], int(time.time()) - 100)
    old = chain_state.admission_view()
    before = _answers(old)
    manager = old.lifecycle_manager
    _commit([_pay(7, 1)], int(time.time()) - 90)
    new = chain_state.admission_view()
    assert new is not old
    assert new.lifecycle_manager is not manager
    assert _answers(old) == before
    assert _answers(new)["balances"] != before["balances"]


@MOCK
def test_no_step_after_a_live_publish_changes_the_manager_of_the_view(engine):
    seen = []
    real_publish = chain_state._publish_admission_view

    def publish(view):
        real_publish(view)
        registry = _registry(view)
        seen.append((view, _answers(view), registry._token, set(registry._changed)))

    with patch.object(chain_state, "_publish_admission_view", publish):
        _commit([_pay(5, 0)], int(time.time()) - 100)
    [(view, answers, token, changed)] = seen
    registry = _registry(view)
    assert _answers(view) == answers
    assert (registry._token, registry._changed) == (token, changed)


@MOCK
def test_a_peer_extension_publishes_one_view_per_block_with_its_sweep(engine):
    blocks = _empty_blocks(3, int(time.time()) - 200)
    for blk in blocks:
        assert chain_state.ingest_block(blk).status == "added"
    with Probe().watch() as probe, chain_state.chain_write_lock():
        assert chain_state._extend_through_commit_protocol(
            [b.block_hash for b in blocks], blocks[-1].block_hash)
    assert [e[2] for e in probe.of("publish")] == [b.block_hash for b in blocks]
    sections = [e[1] for e in probe.of("publish")]
    assert len(set(sections)) == 3
    assert [e[1] for e in probe.of("sweep")] == sections
    assert chain_state.admission_view().head_number == 3


@MOCK
def test_two_readers_during_publishes_read_one_head_in_each_section(engine):
    stop, errors, reads = threading.Event(), [], [0]

    def reader():
        while not stop.is_set():
            with chain_state.admission_window():
                view = chain_state.admission_view()
                seq = chain_state.get_committed_sequence_number(ALICE)
                balance = chain_state.get_committed_spendable_balance(ALICE)
                head = chain_state.get_committed_head_hash()
            if view is None:
                continue
            reads[0] += 1
            if (seq, balance, head) != (view.sequence(ALICE), view.balance_view(ALICE)[0],
                                        view.head_hash):
                errors.append((seq, balance, head, view.head_hash))

    threads = [threading.Thread(target=reader, daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    try:
        for n in range(4):
            _commit([_pay(3 + n, n)], int(time.time()) - 100 + n)
    finally:
        stop.set()
        for t in threads:
            t.join(30)
    assert not errors, errors[:3]
    assert reads[0] > 0


# -- reorg ---------------------------------------------------------------------

@MOCK
def test_a_reorg_changes_the_view_and_sweeps_in_one_section(engine):
    chain = _fork()
    old = chain_state.admission_view()
    with Probe().watch() as probe:
        assert chain_state.maybe_update_canonical_head() is True
    [publish] = probe.of("publish")
    [sweep] = probe.of("sweep")
    assert publish[2] == sweep[2] == chain["n2"].block_hash
    assert publish[1] is not None and publish[1] == sweep[1]
    assert probe.events.index(publish) < probe.events.index(sweep)
    view = chain_state.admission_view()
    assert view is not old and view.head_number == 3
    _assert_view_is_memory(view)


@MOCK
def test_after_a_reorg_the_standby_refill_starts_after_the_view_publish(engine):
    chain = _fork()
    with Probe().watch() as probe:
        assert chain_state.maybe_update_canonical_head() is True
    [refill] = probe.of("refill")
    assert refill == ("refill", None, chain["n2"].block_hash)
    assert probe.events.index(refill) > probe.events.index(probe.of("publish")[0])


@MOCK
def test_a_failed_memory_publish_after_a_swap_still_publishes_the_new_view(engine):
    chain = _fork()

    def fail(_state):
        raise RuntimeError("memory publish fault")

    with _out_of_service_restored(), \
            patch.object(chain_state, "_publish_replay_state", fail):
        assert chain_state.maybe_update_canonical_head() is True
    view = chain_state.admission_view()
    assert db.get_canonical_head()["block_hash"] == chain["n2"].block_hash
    assert view.head_hash == chain["n2"].block_hash
    assert chain_state._canonical_head_hash == chain["o1"].block_hash
    assert chain_state.get_committed_head_hash() == chain["n2"].block_hash


@MOCK
def test_a_failed_reorg_replay_keeps_view_n(engine):
    chain = _fork()
    old = chain_state.admission_view()
    before = _answers(old)
    with Probe().watch() as probe, _failing_replay([chain["n2"], chain["o1"]]):
        assert chain_state.maybe_update_canonical_head() is False
    assert chain_state.admission_view() is old
    assert _answers(old) == before
    assert probe.of("publish") == [] and probe.of("refill") == []


@MOCK
def test_a_failed_swap_keeps_view_n(engine):
    _fork()
    old = chain_state.admission_view()

    def fail(self, canonical, **kwargs):
        raise RuntimeError("swap fault")

    with Probe().watch() as probe, patch.object(tau_staging.StagedStore, "swap", fail):
        assert chain_state.maybe_update_canonical_head() is False
    assert chain_state.admission_view() is old
    assert probe.of("publish") == []


def _failing_view_build(*_args):
    raise RuntimeError("view build fault")


@MOCK
def test_a_failed_view_build_after_a_swap_keeps_view_n_and_logs(engine, caplog):
    chain = _fork()
    old = chain_state.admission_view()
    with patch.object(chain_state, "_view_of_replay", _failing_view_build), \
            caplog.at_level("ERROR", logger=chain_state.logger.name):
        assert chain_state.maybe_update_canonical_head() is True
    assert chain_state.admission_view() is old
    assert db.get_canonical_head()["block_hash"] == chain["n2"].block_hash
    assert chain_state._canonical_head_hash == chain["n2"].block_hash
    assert "No admission view of head" in caplog.text


@MOCK
def test_a_failed_view_build_in_a_rebuild_still_publishes_memory_and_logs(engine, caplog):
    chain = _fork()
    old = chain_state.admission_view()
    chain_state._canonical_head_hash = ""
    with patch.object(chain_state, "_view_of_replay", _failing_view_build), \
            caplog.at_level("ERROR", logger=chain_state.logger.name):
        assert chain_state.rebuild_state_from_blockchain(0).ok
    assert chain_state.admission_view() is old
    assert chain_state._canonical_head_hash == chain["o1"].block_hash
    assert "No admission view of head" in caplog.text


@MOCK
def test_no_step_after_a_reorg_publish_changes_the_manager_of_the_view(engine):
    _fork()
    seen = []
    real_publish = chain_state._publish_admission_view

    def publish(view):
        real_publish(view)
        registry = _registry(view)
        seen.append((view, _answers(view), registry._token, set(registry._changed)))

    with patch.object(chain_state, "_publish_admission_view", publish):
        assert chain_state.maybe_update_canonical_head() is True
    [(view, answers, token, changed)] = seen
    registry = _registry(view)
    assert _answers(view) == answers
    assert (registry._token, registry._changed) == (token, changed)


# -- rebuild with no owner -----------------------------------------------------

@MOCK
def test_a_rebuild_with_no_owner_publishes_the_reached_head_once(engine):
    chain = _fork()
    with Probe().watch() as probe:
        assert chain_state.rebuild_state_from_blockchain(0).ok
    [publish] = probe.of("publish")
    assert publish[1] is not None and publish[2] == chain["o1"].block_hash
    _assert_view_is_memory(chain_state.admission_view())


# -- anchors with no Tau worker ------------------------------------------------

@MOCK
def test_a_node_with_no_tau_worker_publishes_no_anchor(engine, monkeypatch):
    commits = []
    real = db.commit_block_and_canonical_state
    monkeypatch.setattr(db, "commit_block_and_canonical_state",
                        lambda *a, **k: commits.append(real(*a, **k)))
    chain = _fork()
    assert commits and db.latest_block_commit() is None
    assert chain_state.admission_view().anchor is None
    assert chain_state.maybe_update_canonical_head() is True
    assert chain_state.admission_view().head_hash == chain["n2"].block_hash
    assert chain_state.admission_view().anchor is None
    chain_state.publish_memory_view()
    assert chain_state.admission_view().anchor is None
