"""A block commits only on the tip of the last commit record.

No path of the node makes the head and the last record disagree, so the
refusal tests write that state directly into the database.
"""
import pytest

import db
from tau_staging import StagedStore
from tests.test_commit_atomicity import _commit, _entry
from tests.test_staged_store import _canonical

REFUSED = "is not the tip of the last commit record"


def _next(execution_id, tip, parent, seq, **kw):
    """A block with one journal entry on the committed journal of `seq` entries."""
    args = dict(execution_id=execution_id, tip=tip, parent=parent,
                journal_entries=[_entry(seq + 1, prev=f"link{seq}", link=f"link{seq + 1}")],
                expected_journal_seq=seq, allocation_delta={},
                expected_epoch=db.shrink_mapping_epoch(), journal_head=f"link{seq + 1}")
    args.update(kw)
    return _commit(**args)


def _durable():
    with db._db_lock:
        records = db._db_conn.execute(
            "SELECT execution_id, tip FROM block_commits_v1 ORDER BY rowid").fetchall()
    return {"journal": db.committed_journal_head(), "records": [tuple(r) for r in records],
            "epoch": db.shrink_mapping_epoch(), "max_id": db.get_max_shrink_id(),
            "head": db.current_tip()}


def test_a_block_on_another_parent_writes_nothing(temp_database):
    _commit()
    before = _durable()
    with pytest.raises(ValueError, match=REFUSED):
        _next("exec-2", "tip-2", "tip-x", 2, allocation_delta={"bv384:cc": 3},
              canonical=_canonical("tip-2"))
    assert _durable() == before
    assert db.find_block_commit("exec-2") is None


def test_a_block_on_a_head_the_last_record_does_not_name_is_refused(temp_database):
    _commit()
    db.set_chain_state_value("canonical_head_hash", "tip-other")
    before = _durable()
    with pytest.raises(ValueError, match=REFUSED):
        _next("exec-2", "tip-2", "tip-other", 2)
    assert _durable() == before


def test_the_first_record_takes_any_parent(temp_database):
    assert _commit(parent="tip-0")["committed"] is True


def test_block_zero_has_no_parent_to_check(temp_database):
    _commit()
    out = _next("exec-g", "genesis", None, 2)
    assert out["committed"] is True
    assert db.latest_block_commit()["tip"] == "genesis"


@pytest.mark.parametrize("second_at", [1_000, 2_000, 3_000],
                         ids=["clock-stepped-back", "same-second", "clock-forward"])
def test_the_parent_is_read_in_write_order(temp_database, second_at):
    _commit(timestamp=2_000)
    assert _next("exec-2", "tip-2", "tip-1", 2, timestamp=second_at)["committed"] is True
    with pytest.raises(ValueError, match=REFUSED):
        _next("exec-x", "tip-x", "tip-1", 3, timestamp=second_at)
    assert _next("exec-3", "tip-3", "tip-2", 3, timestamp=second_at)["committed"] is True


def test_a_retry_is_answered_before_the_parent_check(temp_database):
    _commit()
    _next("exec-2", "tip-2", "tip-1", 2)
    out = _commit()
    assert out["committed"] is False
    assert out["already"]["tip"] == "tip-1"


def test_after_a_side_branch_swap_only_its_tip_takes_a_block(temp_database):
    _commit()
    _next("exec-2", "tip-2", "tip-1", 2)
    store = StagedStore()
    parent = None
    for seq, tip in ((1, "side-1"), (2, "side-2")):
        store.commit_prepared_block(
            execution_id=f"exec-{tip}", tip=tip, parent=parent,
            journal_entries=[_entry(seq, prev=f"link{seq - 1}" if seq > 1 else None)],
            expected_journal_seq=seq - 1, allocation_delta={},
            expected_epoch=store.shrink_mapping_epoch(), journal_head=f"link{seq}",
            allocator_digest="digest-1", plan_id="plan-1")
        parent = tip
    store.swap(_canonical("side-2"))

    with pytest.raises(ValueError, match=REFUSED):
        _next("exec-3", "tip-3", "tip-2", 2)
    assert _next("exec-side-3", "side-3", "side-2", 2)["committed"] is True
