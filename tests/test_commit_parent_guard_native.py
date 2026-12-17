"""A native node commits a block only on the tip of its last commit record.

No path of the node makes the head and the last record disagree, so the
refusal test writes a record for another tip directly into the database.
"""
import logging
import time

import pytest

import chain_state
import db
import tau_authority as auth
from test_replay_state_isolation import (  # noqa: F401 - the engine fixture
    REPO, _build, _commit, _env, _fork, _owner, _pay, engine,
)

pytestmark = pytest.mark.parametrize("engine", ["native"], indirect=True)


def _records():
    with db._db_lock:
        return [tuple(r) for r in db._db_conn.execute(
            "SELECT tip, parent FROM block_commits_v1 ORDER BY rowid")]


def _add_record_for(tip):
    """A record that names `tip` and repeats the anchors of the last record."""
    with db._db_lock, db._db_conn:
        db._db_conn.execute(
            "INSERT INTO block_commits_v1 (execution_id, tip, parent, journal_head, "
            "allocator_digest, plan_id, plan_json, spec_revision, time_point, committed_at) "
            "SELECT 'disagreeing', ?, tip, journal_head, allocator_digest, plan_id, "
            "plan_json, spec_revision, time_point, committed_at FROM block_commits_v1 "
            "ORDER BY rowid DESC LIMIT 1", (tip,))


@pytest.mark.parametrize("mode", [None, auth.REBUILD_MISSING, auth.REBUILD_DISCARD])
def test_block_zero_and_the_next_block_commit_with_each_rebuild_mode(engine, mode):
    genesis = db.get_genesis_hash()
    with db._db_lock, db._db_conn:
        db._db_conn.execute("DELETE FROM tau_journal_v1")
        db._db_conn.execute("DELETE FROM block_commits_v1")
    owner = _owner()
    auth.reset(owner)
    owner.initialize(cwd=REPO, env=_env(), rebuild=mode)
    assert _records() == [(genesis, None)]

    blk = _commit([_pay(3, 0)], int(time.time()) - 500)
    assert _records() == [(genesis, None), (blk.block_hash, genesis)]
    owner.verify_committed_anchors()


def test_a_side_branch_reorg_then_the_next_block(engine):
    chain = _fork()
    assert chain_state.maybe_update_canonical_head() is True
    assert db.get_canonical_head()["block_hash"] == chain["n2"].block_hash

    blk = _commit([], int(time.time()) - 500)
    assert _records()[-2:] == [(chain["n2"].block_hash, chain["n1"].block_hash),
                               (blk.block_hash, chain["n2"].block_hash)]
    auth.owner().verify_committed_anchors()


def test_a_block_on_disagreeing_records_is_not_accepted(engine, caplog):
    first = _commit([_pay(3, 0)], int(time.time()) - 600)
    _add_record_for("ab" * 32)
    before = _records()
    blk = _build([_pay(4, 1)], first.block_hash, 2, int(time.time()) - 500)

    with caplog.at_level(logging.ERROR, logger=chain_state.logger.name):
        assert chain_state.process_new_block(blk) is False
    assert "is not the tip of the last commit record" in caplog.text
    assert db.get_canonical_head()["block_hash"] == first.block_hash
    assert _records() == before
    assert db.get_block_by_hash(blk.block_hash) is None
