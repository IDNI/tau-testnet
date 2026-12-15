"""The newest commit record is the last one written, whatever the wall clock says.

`committed_at` is the wall clock of the commit. After a step back of the clock,
the record of the newest block has a smaller value than the record before it.
"""
import threading
from unittest.mock import patch

import pytest

import db
import tau_authority as auth
import tau_commit as tc
from tests import test_journal_migration_native as jm

pytestmark = jm.pytestmark

CLOCK_AHEAD = 1000


@pytest.fixture(autouse=True)
def _mining_allowed():
    with patch.object(jm.TauConsensusEngine, "query_eligibility", lambda *a, **k: True), \
         patch.object(jm.TauConsensusEngine, "verify_block_header", lambda *a, **k: True):
        yield


@pytest.fixture
def stepped_chain(node_state, monkeypatch):
    """Genesis and block 1 commit with the clock ahead, block 2 after the clock
    steps back, so the record of block 2 has the smallest `committed_at`."""
    monkeypatch.setattr(jm.chain_state, "_genesis_accounts_state",
                        dict(jm.chain_state._genesis_accounts_state))
    empty = jm.chain_state._lifecycle_manager
    monkeypatch.setattr(jm.chain_state, "_genesis_active_validators",
                        list(empty.active_validators))
    monkeypatch.setattr(jm.chain_state, "_genesis_vote_quorum", empty.quorum_policy)
    monkeypatch.setattr(jm.chain_state, "_genesis_eligibility_mode", empty.eligibility_mode)
    monkeypatch.setattr(jm.chain_state, "_genesis_fee_beneficiary", empty.fee_beneficiary)

    clock = {"offset": CLOCK_AHEAD}
    real_commit = db.commit_prepared_block

    def commit_at_clock(**kw):
        kw.setdefault("timestamp", int(jm.time.time()) + clock["offset"])
        return real_commit(**kw)

    monkeypatch.setattr(db, "commit_prepared_block", commit_at_clock)

    owner = auth.AuthoritativeTauOwner(ready=threading.Event(),
                                       program_baseline=jm._baseline())
    auth.reset(owner)
    tc.registry().discard()
    owner.initialize(cwd=jm.REPO, env=jm._env())

    (sk_a, pk_a), (sk_b, pk_b) = (jm._genesis_sender("order_a"),
                                  jm._genesis_sender("order_b"))
    assert jm._submit(sk_a, pk_a, {"0": jm.HISTORY_RULE}).get("ok")
    jm._mine()
    clock["offset"] = 0
    assert jm._submit(sk_b, pk_b, {"1": [[pk_b, jm.TRANSFER_PEER, "4"]]}).get("ok")
    jm._mine()
    monkeypatch.setattr(db, "commit_prepared_block", real_commit)

    head = db.get_canonical_head()["block_hash"]
    with db._db_lock:
        stamps = db._db_conn.execute(
            "SELECT tip, committed_at FROM block_commits_v1 ORDER BY rowid").fetchall()
    assert stamps[-1][0] == head and stamps[-1][1] < stamps[-2][1], stamps
    yield {"owner": owner, "head": head}
    tc.registry().discard()
    auth.reset(None)


def _head_record(chain):
    with db._db_lock:
        execution_id = db._db_conn.execute(
            "SELECT execution_id FROM block_commits_v1 WHERE tip = ?",
            (chain["head"],)).fetchone()[0]
    return db.find_block_commit(execution_id)


def test_the_newest_record_names_the_head_after_a_clock_step_back(stepped_chain):
    assert db.latest_block_commit() == _head_record(stepped_chain)


def test_the_committed_anchor_reads_the_plan_of_the_newest_record(stepped_chain):
    record = _head_record(stepped_chain)
    anchor = db.committed_anchor(rows=False)
    assert (anchor["plan_id"], anchor["plan_json"]) == (record["plan_id"],
                                                        record["plan_json"])


def test_the_running_node_anchors_agree_after_a_clock_step_back(stepped_chain):
    stepped_chain["owner"].verify_committed_anchors()


def test_a_rebuild_after_a_clock_step_back_ends_at_the_head(stepped_chain):
    db.reset_committed_journal()
    owner = jm._owner()
    auth.reset(owner)
    owner.initialize(cwd=jm.REPO, env=jm._env(), rebuild=auth.REBUILD_MISSING)
    try:
        assert db.latest_block_commit() == _head_record(stepped_chain)
        owner.verify_committed_anchors()
    finally:
        owner.dispose()


@pytest.mark.parametrize("mode", [None, auth.REBUILD_MISSING, auth.REBUILD_DISCARD])
def test_a_restart_after_a_clock_step_back_keeps_the_journal(stepped_chain, mode):
    before = jm._metadata()
    owner = jm._owner()
    auth.reset(owner)
    with patch.object(auth.AuthoritativeTauOwner, "_rebuild_journal",
                      side_effect=AssertionError("a complete journal was rebuilt")):
        owner.initialize(cwd=jm.REPO, env=jm._env(), rebuild=mode)
    try:
        assert jm._metadata() == before
        assert db.latest_block_commit()["tip"] == stepped_chain["head"]
        owner.verify_committed_anchors()
    finally:
        owner.dispose()
