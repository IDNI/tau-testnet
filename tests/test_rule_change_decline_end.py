"""A decline by the last declared approver ends a rule-change request when the
judging rule still blocks: status `declined`, no release, no time escape. The
node-local `end_reason` says why a request ended."""
import sqlite3

import pytest

import config
import db
import tau_defs
from consensus import sender_policy
from consensus.approvals import (
    END_REASON_APPROVED,
    END_REASON_DECLINED,
    END_REASON_ESCAPE,
    STATUS_DECLINED,
    STATUS_EXECUTED,
    STATUS_EXPIRED,
    STATUS_FAILED,
    STATUS_NAMES,
    STATUS_OPEN,
    ApprovalRequestLifecycleManager,
    TransferVote,
)
from consensus.policy_mock import MockPolicyEvaluator

from test_rule_change_release import Chain, D, LATE, _reload, _seed_state, _vote
from test_rule_change_requests import (
    ALICE,
    BOB,
    CAROL,
    GUARD_BODY,
    HEIGHT,
    OTHER_TEXT,
    POLICY_KEY,
    _admit,
    _cancel_tx,
    _lm,
    _logs,
    _request,
    _tx,
)
from bls_keys import SK_CAROL

TWO = {18: BOB, 19: CAROL}


@pytest.fixture(autouse=True)
def clock():
    """The guard allows once slot i18 holds a pubkey, or once the clock is late:
    a stand-in for a rule that reads the block time."""
    state = {"late": False}

    def verdict(inputs):
        return "1" if state["late"] or inputs.get("i18", "0") != "0" else "0"

    evs = {}
    for pool in ("apply", "admission"):
        evs[pool] = MockPolicyEvaluator(pool=pool)
        evs[pool].set_verdict(GUARD_BODY, verdict)
        sender_policy.set_evaluator(pool, evs[pool])
    state["evaluators"] = evs
    yield state
    for pool in evs:
        sender_policy.set_evaluator(pool, None)


def _guard_calls(clock):
    return [i for body, i in clock["evaluators"]["apply"].verdict_calls if body == GUARD_BODY]


def _parked(approvers=None, **req_kw):
    req = _request(expire=LATE, approvers=approvers, **req_kw)
    chain = Chain(_lm(guard=True))
    chain.block(_tx(req))
    return chain, req


def _carol(req):
    return _vote(req.request_id, sk=SK_CAROL, voter=CAROL)


def test_declined_is_status_five_with_its_name():
    assert STATUS_DECLINED == 5
    assert STATUS_NAMES[STATUS_DECLINED] == "declined"


def test_the_last_approvers_decline_ends_the_request_and_no_escape_follows():
    chain, req = _parked()
    result = chain.block(_vote(req.request_id, approve=False))
    entry = chain.entry(req)
    assert entry.status == STATUS_DECLINED and not entry.ready
    assert entry.end_reason == END_REASON_DECLINED
    assert "Rule-change request declined" in _logs(result)
    chain.block(height=HEIGHT + D + 5)
    assert chain.entry(req).status == STATUS_DECLINED
    assert chain.clause(POLICY_KEY) is None


def test_a_final_decline_with_a_rule_that_now_allows_releases_the_change(clock):
    chain, req = _parked()
    clock["late"] = True
    result = chain.block(_vote(req.request_id, approve=False))
    entry = chain.entry(req)
    assert entry.status == STATUS_EXECUTED
    assert entry.end_reason == END_REASON_APPROVED
    assert entry.declined == {18}
    assert "Rule-change request ready" in _logs(result)
    assert chain.clause(POLICY_KEY) is not None


def test_a_decline_with_an_approver_still_silent_keeps_the_escape(clock):
    chain, req = _parked(TWO)
    clock["evaluators"]["apply"].verdict_calls.clear()
    chain.block(_vote(req.request_id, approve=False))
    assert _guard_calls(clock) == []
    entry = chain.entry(req)
    assert entry.status == STATUS_OPEN and not entry.ready
    chain.block(height=HEIGHT + D)
    entry = chain.entry(req)
    assert entry.status == STATUS_EXECUTED
    assert entry.end_reason == END_REASON_ESCAPE


def test_every_approver_approved_and_the_rule_blocks_keeps_the_escape():
    chain, req = _parked({19: CAROL})
    chain.block(_carol(req))
    entry = chain.entry(req)
    assert entry.status == STATUS_OPEN and entry.voted == {19: CAROL}
    chain.block(height=HEIGHT + D)
    entry = chain.entry(req)
    assert entry.status == STATUS_EXECUTED
    assert entry.end_reason == END_REASON_ESCAPE


def test_a_final_approve_after_an_earlier_decline_ends_the_request_declined():
    chain, req = _parked(TWO)
    chain.block(_vote(req.request_id, approve=False))
    chain.block(_carol(req))
    entry = chain.entry(req)
    assert entry.status == STATUS_DECLINED
    assert entry.voted == {19: CAROL} and entry.declined == {18}
    chain.block(height=HEIGHT + D)
    assert chain.entry(req).status == STATUS_DECLINED


def test_a_decline_in_the_block_of_the_escape_height_wins():
    chain, req = _parked()
    chain.block(_vote(req.request_id, approve=False), height=HEIGHT + D)
    assert chain.entry(req).status == STATUS_DECLINED
    assert chain.clause(POLICY_KEY) is None


def test_a_decline_on_a_ready_request_does_not_end_it(clock):
    req = _request(expire=LATE, approvers=TWO)
    lm = _lm(guard=True)
    lm.approval_requests.submit_rule_change(req, HEIGHT)
    lm.approval_requests.commit_rule_change_vote(TransferVote(req.request_id, CAROL, True))
    assert lm.approval_requests.mark_rule_change_ready(req.request_id)
    chain = Chain(lm, height=HEIGHT + 1)
    chain.block(_vote(req.request_id, approve=False))
    assert _guard_calls(clock) == []
    entry = chain.entry(req)
    assert entry.status == STATUS_EXECUTED
    assert entry.end_reason == END_REASON_APPROVED


def test_a_cancel_of_a_declined_request_is_already_resolved():
    chain, req = _parked()
    chain.block(_vote(req.request_id, approve=False))
    cancel = _cancel_tx(req.request_id, seq=1)
    assert not _admit(cancel, chain.lm).is_valid
    result = chain.block(cancel)
    assert cancel["tx_id"] not in result.accepted_tx_ids
    assert "request already resolved" in _logs(result)
    assert chain.entry(req).status == STATUS_DECLINED


def test_a_vote_after_the_end_is_refused():
    chain, req = _parked(TWO)
    chain.block(_vote(req.request_id, approve=False))
    chain.block(_carol(req))
    again = _vote(req.request_id, seq=1)
    result = chain.block(again)
    assert again["tx_id"] not in result.accepted_tx_ids
    assert chain.entry(req).status == STATUS_DECLINED


@pytest.mark.parametrize("part", [2, 3, 4])
def test_a_request_of_another_policy_part_ends_the_same_way(clock, part):
    chain, req = _parked(part=part)
    clock["evaluators"]["apply"].verdict_calls.clear()
    chain.block(_vote(req.request_id, approve=False))
    assert chain.entry(req).status == STATUS_DECLINED
    calls = _guard_calls(clock)
    assert calls and all(c["i2"] == str(part) for c in calls)
    assert chain.clause((ALICE, tau_defs.policy_part_index(part))) is None


def test_the_declined_status_moves_the_root_and_the_end_reason_does_not():
    def declined(reason):
        book = ApprovalRequestLifecycleManager()
        req = _request(approvers={18: BOB})
        book.submit_rule_change(req, HEIGHT)
        book.commit_rule_change_vote(TransferVote(req.request_id, BOB, False))
        open_root = book.requests_root()
        book.resolve_rule_change(req.request_id, STATUS_DECLINED)
        book.get_rule_change(req.request_id).end_reason = reason
        return open_root, book.requests_root()

    open_root, root = declined("declined")
    assert root != open_root
    assert declined("something else")[1] == root


def test_a_ready_request_that_fails_or_expires_has_no_end_reason():
    book = ApprovalRequestLifecycleManager()
    failed = _request(seq=1, approvers={})
    lapsed = _request(seq=2, approvers={}, expire=HEIGHT + 3)
    for r in (failed, lapsed):
        book.submit_rule_change(r, HEIGHT)
        assert book.mark_rule_change_ready(r.request_id)
        assert book.get_rule_change(r.request_id).end_reason == END_REASON_APPROVED
    book.resolve_rule_change(failed.request_id, STATUS_FAILED, "why")
    book.expire_at_height(HEIGHT + 3)
    assert book.get_rule_change(failed.request_id).end_reason == ""
    assert book.get_rule_change(lapsed.request_id).status == STATUS_EXPIRED
    assert book.get_rule_change(lapsed.request_id).end_reason == ""


def test_an_unknown_request_or_voter_never_completes_with_a_decline():
    book = ApprovalRequestLifecycleManager()
    req = _request(approvers={18: BOB})
    book.submit_rule_change(req, HEIGHT)
    assert book.vote_completes_with_a_decline(req.request_id, TransferVote(req.request_id, BOB, False))
    assert not book.vote_completes_with_a_decline(
        b"\x07" * 32, TransferVote(b"\x07" * 32, BOB, False))
    assert not book.vote_completes_with_a_decline(
        req.request_id, TransferVote(req.request_id, CAROL, False))


def test_the_escape_marks_its_cause():
    book = ApprovalRequestLifecycleManager()
    req = _request(approvers={}, expire=LATE)
    book.submit_rule_change(req, HEIGHT)
    assert book.mark_escape_due_ready(HEIGHT + D, lambda entry: D) == [req.request_id]
    assert book.get_rule_change(req.request_id).end_reason == END_REASON_ESCAPE


def test_a_restart_restores_declined_and_its_end_reason(
        isolated_chain_state, temp_database):
    chain, req = _parked()
    chain.block(_vote(req.request_id, approve=False))
    escaped_chain, escaped = _parked(TWO, text=OTHER_TEXT)
    escaped_chain.block(height=HEIGHT + D)
    lm = _seed_state(chain.lm)
    lm.approval_requests.rule_change_requests[escaped.request_id] = (
        escaped_chain.entry(escaped))
    root = lm.approval_requests.requests_root()

    reloaded = _reload().approval_requests
    entry = reloaded.get_rule_change(req.request_id)
    assert entry.status == STATUS_DECLINED
    assert entry.end_reason == END_REASON_DECLINED
    assert reloaded.get_rule_change(escaped.request_id).end_reason == END_REASON_ESCAPE
    assert reloaded.requests_root() == root


def test_a_replay_of_the_same_blocks_derives_the_same_end():
    def run():
        chain, req = _parked(TWO)
        chain.block(_vote(req.request_id, approve=False))
        chain.block(_carol(req))
        return chain.entry(req), chain.book.requests_root()

    first, root = run()
    second, again = run()
    assert (second.status, second.end_reason) == (first.status, first.end_reason)
    assert second.end_reason == END_REASON_DECLINED
    assert again == root


@pytest.mark.parametrize("escape", [None, "700"])
def test_a_table_without_the_end_reason_column_gains_it(tmp_path, escape):
    # A node with the escape delays stores "escape" at column 14.
    path = tmp_path / "old.sqlite"
    old = sqlite3.connect(path)
    escape_col = "" if escape is None else ", \"escape\" TEXT NOT NULL DEFAULT ''"
    old.execute(f'''
        CREATE TABLE rule_change_requests_v1 (
            request_id TEXT PRIMARY KEY, sender_pubkey TEXT NOT NULL,
            kind INTEGER NOT NULL, body TEXT NOT NULL DEFAULT '',
            offer_id TEXT NOT NULL DEFAULT '', approvers_json TEXT NOT NULL DEFAULT '{{}}',
            voted_json TEXT NOT NULL DEFAULT '{{}}', declined_json TEXT NOT NULL DEFAULT '[]',
            ready INTEGER NOT NULL DEFAULT 0, created_height INTEGER NOT NULL DEFAULT 0,
            expire_at_height INTEGER NOT NULL, status INTEGER NOT NULL DEFAULT 0,
            failure_reason TEXT NOT NULL DEFAULT '', part INTEGER NOT NULL DEFAULT 1
            {escape_col}
        )''')
    old.execute(
        "INSERT INTO rule_change_requests_v1 (request_id, sender_pubkey, kind, "
        "expire_at_height, status) VALUES (?, ?, 1, 50, 1)", ("11" * 32, ALICE))
    if escape is not None:
        old.execute('UPDATE rule_change_requests_v1 SET "escape" = ?', (escape,))
    old.commit()
    old.close()

    original = config.STRING_DB_PATH
    if getattr(db, "_db_conn", None) is not None:
        db._db_conn.close()
        db._db_conn = None
    config.set_database_path(str(path))
    try:
        db.init_db()
        cols = [r[1] for r in db._db_conn.execute(
            "PRAGMA table_info(rule_change_requests_v1)").fetchall()]
        assert cols[14:] == ["escape", "end_reason"]
        (row,) = db.load_rule_change_requests()
        assert (row["escape"], row["end_reason"]) == (escape or "", "")
    finally:
        db._db_conn.close()
        db._db_conn = None
        config.set_database_path(original)
