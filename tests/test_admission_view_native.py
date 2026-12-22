"""The published view under a worker-backed owner: a reorg and a start rebuild.

Each view that a reader can see while a replay runs, and between the swap and
the publication window of `reorg_to`, is the view of the old head. A failed
reorg keeps that view. A start rebuild publishes one view, at its end.
"""
import time
from unittest.mock import patch

import pytest

import chain_state
import db
from consensus.engine import TauConsensusEngine

from test_replay_state_isolation import (  # noqa: F401 - the engine fixture
    REAL_APPLY, _commit, _failing_replay, _fork, _pay, engine,
)
from test_staged_reorg import _replay_owners

NATIVE = pytest.mark.parametrize("engine", ["native"], indirect=True)


@NATIVE
def test_a_reorg_keeps_the_old_view_until_its_publication_window(engine):
    chain = _fork()
    old = chain_state.admission_view()
    assert old.head_hash == chain["o1"].block_hash
    seen = []

    def apply_block(self, *a, **k):
        if k.get("replay_mode"):
            seen.append(("replay", chain_state.admission_view()))
        return REAL_APPLY(self, *a, **k)

    real_switch = chain_state._switch_after_swap

    def switch(*args):
        real_switch(*args)
        seen.append(("swapped", chain_state.admission_view()))

    published = []
    real_publish = chain_state._publish_admission_view

    def publish(view):
        published.append((view.head_hash, chain_state._admission_lock.locked()))
        real_publish(view)

    with patch.object(TauConsensusEngine, "apply_block", apply_block), \
            patch.object(chain_state, "_switch_after_swap", switch), \
            patch.object(chain_state, "_publish_admission_view", publish), \
            _replay_owners():
        assert chain_state.maybe_update_canonical_head() is True
    assert [kind for kind, _ in seen].count("replay") >= 3
    assert seen[-1][0] == "swapped"
    assert all(view is old for _, view in seen)
    assert published == [(chain["n2"].block_hash, True)]
    view = chain_state.admission_view()
    assert (view.head_hash, view.head_number) == (chain["n2"].block_hash, 3)
    assert view.anchor is None


@NATIVE
def test_a_failed_reorg_keeps_the_old_view_and_anchor(engine):
    chain = _fork()
    old = chain_state.admission_view()
    before = (dict(old.balances), dict(old.sequences), old.rules_state(),
              old.lifecycle_manager.consensus_meta_hash())
    with _failing_replay([chain["n2"], chain["o1"]]), _replay_owners():
        assert chain_state.maybe_update_canonical_head() is False
    assert chain_state.admission_view() is old
    assert old.anchor is None
    assert (dict(old.balances), dict(old.sequences), old.rules_state(),
            old.lifecycle_manager.consensus_meta_hash()) == before
    # The node goes on from the old view.
    o2 = _commit([_pay(3, 2)], int(time.time()) - 500)
    assert chain_state.admission_view().head_hash == o2.block_hash


@NATIVE
def test_the_start_rebuild_publishes_once_at_its_end(engine):
    chain = _fork()
    old = chain_state.admission_view()
    events = []

    def apply_block(self, *a, **k):
        if k.get("replay_mode"):
            events.append(("replay", chain_state.admission_view()))
        return REAL_APPLY(self, *a, **k)

    real_publish = chain_state._publish_admission_view

    def publish(view):
        events.append(("publish", view, chain_state._admission_lock.locked()))
        real_publish(view)

    with patch.object(TauConsensusEngine, "apply_block", apply_block), \
            patch.object(chain_state, "_publish_admission_view", publish), \
            _replay_owners():
        assert chain_state.rebuild_state_from_blockchain(0).ok
    publishes = [e for e in events if e[0] == "publish"]
    assert len(publishes) == 1 and events[-1] is publishes[0]
    _, view, locked = publishes[0]
    assert locked
    assert all(e[1] is old for e in events if e[0] == "replay")
    head = db.get_block_by_hash(chain["o1"].block_hash)["header"]
    assert (view.head_hash, view.head_number, view.head_timestamp) == (
        chain["o1"].block_hash, head["block_number"], head["timestamp"])
    assert dict(view.balances) == dict(chain_state._balances)
    assert view.lifecycle_manager is chain_state._lifecycle_manager


@NATIVE
def test_a_block_that_was_already_committed_publishes_no_view(engine):
    _commit([_pay(5, 0)], int(time.time()) - 100)
    old = chain_state.admission_view()
    with patch.object(db, "commit_prepared_block", return_value={"committed": False}):
        _commit([_pay(7, 1)], int(time.time()) - 90)
    assert chain_state.admission_view() is old
