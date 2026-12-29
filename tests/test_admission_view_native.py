"""The published view under a worker-backed owner: a reorg and a start rebuild.

Each view that a reader can see while a replay runs, and between the swap and
the publication window of `reorg_to`, is the view of the old head. A failed
reorg keeps that view. A start rebuild publishes one view, at its end.
Each view holds the journal anchor of the commit transaction of its head.
"""
import time
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_authority as auth
import tau_staging
from consensus.engine import TauConsensusEngine

from test_replay_state_isolation import (  # noqa: F401 - the engine fixture
    REAL_APPLY, _commit, _failing_replay, _fork, _pay, engine,
)
from test_staged_reorg import _replay_owners

NATIVE = pytest.mark.parametrize("engine", ["native"], indirect=True)


def _returns(target, name, monkeypatch):
    """Records each return of `target.name`."""
    returned = []
    real = getattr(target, name)

    def spy(*args, **kwargs):
        returned.append(real(*args, **kwargs))
        return returned[-1]

    monkeypatch.setattr(target, name, spy)
    return returned


def _stored_anchor():
    """The anchor fields that the db holds now."""
    stored = db.committed_anchor(rows=False)
    return {key: stored[key] for key in (
        "journal_head", "journal_sequence", "high_water", "epoch", "plan_id", "plan_json")}


def _fields(anchor):
    return {key: getattr(anchor, key) for key in _stored_anchor()}


@pytest.fixture
def swaps(monkeypatch):
    return _returns(tau_staging.StagedStore, "swap", monkeypatch)


@pytest.fixture
def genesis_commits(monkeypatch):
    # Listed before `engine`, so the owner start of the fixture runs with it.
    return _returns(auth.AuthoritativeTauOwner, "_commit_genesis", monkeypatch)


@NATIVE
def test_a_reorg_keeps_the_old_view_until_its_publication_window(swaps, engine):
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
    assert len(swaps) == 1 and swaps[0] is not None
    assert view.anchor is swaps[0]
    assert _fields(view.anchor) == _stored_anchor()


@NATIVE
def test_a_failed_reorg_keeps_the_old_view_and_anchor(engine):
    chain = _fork()
    old = chain_state.admission_view()
    anchor = old.anchor
    assert anchor is not None
    before = (dict(old.balances), dict(old.sequences), old.rules_state(),
              old.lifecycle_manager.consensus_meta_hash())
    with _failing_replay([chain["n2"], chain["o1"]]), _replay_owners():
        assert chain_state.maybe_update_canonical_head() is False
    assert chain_state.admission_view() is old
    assert old.anchor is anchor
    assert _fields(anchor) == _stored_anchor()
    assert (dict(old.balances), dict(old.sequences), old.rules_state(),
            old.lifecycle_manager.consensus_meta_hash()) == before
    # The node goes on from the old view.
    o2 = _commit([_pay(3, 2)], int(time.time()) - 500)
    assert chain_state.admission_view().head_hash == o2.block_hash


@NATIVE
def test_the_start_rebuild_publishes_once_at_its_end(swaps, engine):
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
    assert len(swaps) == 1 and swaps[0] is not None
    assert view.anchor is swaps[0]
    assert _fields(view.anchor) == _stored_anchor()


@NATIVE
def test_a_live_block_publishes_the_anchor_of_its_commit(engine, monkeypatch):
    commits = _returns(db, "commit_prepared_block", monkeypatch)
    blk = _commit([_pay(5, 0)], int(time.time()) - 100)
    view = chain_state.admission_view()
    assert view.head_hash == blk.block_hash
    assert len(commits) == 1 and commits[0]["committed"]
    assert view.anchor is commits[0]["anchor"]
    assert _fields(view.anchor) == _stored_anchor()
    assert view.anchor.journal_head == db.latest_block_commit()["journal_head"]


@NATIVE
def test_the_start_view_of_a_new_chain_holds_the_anchor_of_the_genesis_commit(
        genesis_commits, engine):
    assert len(genesis_commits) == 1 and genesis_commits[0] is not None
    assert chain_state._canonical_head_hash == db.get_genesis_hash()
    chain_state.publish_memory_view()
    view = chain_state.admission_view()
    assert view.head_hash == db.get_genesis_hash()
    assert view.anchor == genesis_commits[0]
    assert _fields(view.anchor) == _stored_anchor()


@NATIVE
def test_the_load_anchor_is_the_last_commit_record_with_the_tip_of_the_head(engine):
    _commit([_pay(5, 0)], int(time.time()) - 100)
    head = chain_state._canonical_head_hash
    assert db.latest_block_commit()["tip"] == head
    chain_state.publish_memory_view()
    view = chain_state.admission_view()
    assert view.head_hash == head
    assert view.anchor is not None
    assert _fields(view.anchor) == _stored_anchor()


@NATIVE
def test_the_load_view_has_no_anchor_when_the_last_record_names_another_tip(engine):
    s1 = _commit([_pay(5, 0)], int(time.time()) - 100)
    _commit([_pay(7, 1)], int(time.time()) - 90)
    chain_state._canonical_head_hash = s1.block_hash
    chain_state.publish_memory_view()
    view = chain_state.admission_view()
    assert view.head_hash == s1.block_hash
    assert view.anchor is None


@NATIVE
def test_a_block_that_was_already_committed_publishes_no_view(engine):
    _commit([_pay(5, 0)], int(time.time()) - 100)
    old = chain_state.admission_view()
    with patch.object(db, "commit_prepared_block", return_value={"committed": False}):
        _commit([_pay(7, 1)], int(time.time()) - 90)
    assert chain_state.admission_view() is old
