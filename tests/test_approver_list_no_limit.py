"""No common limit for an approver, the oldest ready request written first, and
the pages of `getapprovalrequests`.

Strangers can name any account as their approver. The answer to "is this
request accepted" therefore reads only the data of its own sender, and the
order of the writes at the end of a block reads only the age of each request.
"""
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import types
from contextlib import redirect_stderr, redirect_stdout

import pytest

import chain_state
import db
import server
import tau_defs
from bls_keys import SK_BOB
from commands import getapprovalrequests
from consensus import sender_policy
from consensus.approvals import (
    MAX_PENDING_REQUESTS_PER_SENDER,
    STATUS_EXECUTED,
    STATUS_OPEN,
    ApprovalRequest,
    ApprovalRequestLifecycleManager,
    RuleChangeRequest,
)
from consensus.governance import ConsensusLifecycleManager
from consensus.policy_mock import MockPolicyEvaluator
from tau_testnet_cli import cli

import test_approval_apply as transfer_apply
from test_authority_chain_apply import SET, SLOT, Wired, _req
from test_reorg_deep_chain import quiet
from test_retractable_reorg import RetractableReorgTestCase
from test_rule_change_release import LATE, Chain, _vote
from test_rule_change_requests import (
    ALICE,
    BOB,
    CAROL,
    EXPIRE,
    GUARD_BODY,
    HEIGHT,
    KIND_SET,
    KIND_SET_GUARD,
    POLICY_KEY,
    _admit,
    _apply,
    _lm,
    _logs,
    _request,
    _tx,
)

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "scripts"))
import approval_bot_common as bot_common  # noqa: E402

KIND_SET_R2 = tau_defs.authority_kind("set", 2)
R2_TEXT = (
    "always ( (i19[t]:bv[384] = { #x" + "cd" * 48 + " }:bv[384]) ? "
    "(o5[t]:bv[24] = { #x000001 }:bv[24]) : (o5[t]:bv[24] = { #x000000 }:bv[24]) )."
)


def _stranger(n):
    return ("%02x" % (0x40 + n)) * 48


def _crowd(book, count, approver, *, created=HEIGHT):
    """`count` open requests of strangers that name `approver`, half transfers and
    half rule changes, at most MAX_PENDING_REQUESTS_PER_SENDER for each stranger."""
    for i in range(count):
        sender = _stranger(i // MAX_PENDING_REQUESTS_PER_SENDER)
        seq = i % MAX_PENDING_REQUESTS_PER_SENDER
        if i % 2:
            assert book.submit_rule_change(
                _request(KIND_SET, sender=sender, seq=seq, approvers={18: approver}),
                created)
        else:
            assert book.submit_request(ApprovalRequest(
                sender_pubkey=sender, recipient_pubkey=CAROL, amount=5000,
                sequence_number=seq, expire_at_height=EXPIRE,
                approvers={18: approver}, custom_inputs={}))


@pytest.fixture(autouse=True)
def evaluators():
    """The seeded guard blocks every change, so each request of the owner parks."""
    evs = {}
    for pool in ("apply", "admission"):
        evs[pool] = MockPolicyEvaluator(pool=pool)
        evs[pool].set_verdict(GUARD_BODY, "0")
        sender_policy.set_evaluator(pool, evs[pool])
    yield evs
    for pool in evs:
        sender_policy.set_evaluator(pool, None)


# --- admission and block: strangers cannot use up an approver ------------

OWNER_KINDS = {
    "kind1_set_policy": lambda: _request(KIND_SET, seq=0),
    "kind4_set_guard": lambda: _request(KIND_SET_GUARD, seq=0),
    "kind6_set_r2": lambda: _request(KIND_SET_R2, seq=0, text=R2_TEXT),
}


@pytest.mark.parametrize("crowd", [64, 480])
@pytest.mark.parametrize("name", list(OWNER_KINDS))
def test_strangers_that_name_the_approver_do_not_block_a_rule_change_of_the_owner(
        evaluators, crowd, name):
    lm = _lm(guard=True)
    _crowd(lm.approval_requests, crowd, BOB)
    req = OWNER_KINDS[name]()

    admitted = _admit(_tx(req), lm)
    assert admitted.is_valid, admitted.error

    result, post, _ = _apply(_tx(req), lm)
    assert _tx(req)["tx_id"] in result.accepted_tx_ids, _logs(result)
    assert post.approval_requests.get_rule_change(req.request_id).status == STATUS_OPEN


@pytest.mark.parametrize("crowd", [64, 480])
def test_strangers_that_name_the_approver_do_not_block_a_parked_transfer_at_admission(
        crowd):
    lm = _lm()
    _crowd(lm.approval_requests, crowd, BOB)
    tx = {
        "tx_type": "approval_request", "sender_pubkey": ALICE,
        "expire_at_height": EXPIRE, "recipient_pubkey": CAROL, "amount": 9000,
        "sequence_number": 9, "approvers": {"18": BOB}, "custom_inputs": {},
    }
    result = _admit(tx, lm)
    assert result.is_valid, result.error


@pytest.mark.parametrize("crowd", [64, 480])
def test_a_payment_that_needs_a_yes_parks_and_executes_beside_a_crowd_of_strangers(
        crowd):
    lm = transfer_apply._lm()
    _crowd(lm.approval_requests, crowd, transfer_apply.AUTH)
    req = transfer_apply._request(approvers={18: transfer_apply.AUTH})

    result, lm, _ = transfer_apply._apply([transfer_apply.request_tx(req)], lm=lm)
    assert lm.approval_requests.get_request(req.request_id) is not None, \
        transfer_apply._logs(result)

    result, lm, _ = transfer_apply._apply(
        [transfer_apply.vote_tx(req)], lm=lm, height=transfer_apply.HEIGHT + 1)
    assert lm.approval_requests.get_request(req.request_id) is None
    assert lm.approval_requests.terminal_status[req.request_id] == STATUS_EXECUTED
    assert transfer_apply._balances(result)[transfer_apply.BOB] == req.amount


def test_the_ninth_open_request_of_one_sender_is_still_refused(evaluators):
    lm = _lm(guard=True)
    _crowd(lm.approval_requests, 480, BOB)
    meta = {"balances": None, "sequence_numbers": None}
    for seq in range(MAX_PENDING_REQUESTS_PER_SENDER):
        req = _request(KIND_SET, seq=seq,
                       text=f"always ( o5[t]:bv[24] = {{ #x{seq + 2:06x} }}:bv[24] ).")
        assert _admit(_tx(req), lm).is_valid
        result, lm, meta = _apply(_tx(req), lm, balances=meta["balances"],
                                  sequences=meta["sequence_numbers"])
        assert _tx(req)["tx_id"] in result.accepted_tx_ids, _logs(result)

    ninth = _request(KIND_SET, seq=MAX_PENDING_REQUESTS_PER_SENDER)
    assert _admit(_tx(ninth), lm).code == "TOO_MANY_REQUESTS"
    result, post, _ = _apply(_tx(ninth), lm, balances=meta["balances"],
                             sequences=meta["sequence_numbers"])
    assert "too many" in _logs(result)
    assert post.approval_requests.get_rule_change(ninth.request_id) is None


# --- the order of the writes: the oldest ready request first ------------

def _ready(book, req, created):
    assert book.submit_rule_change(req, created)
    assert book.mark_rule_change_ready(req.request_id)


def _owner_request(high):
    for seq in range(4000):
        req = _request(KIND_SET, seq=seq, expire=LATE)
        if (req.request_id[0] >= 0xF0) if high else (req.request_id[0] < 0x10):
            return req
    raise AssertionError("no such id found")


def _low_id_requests(sender, below, count, tag):
    out = []
    for n in range(4000):
        req = _request(KIND_SET, sender=sender, seq=n, expire=LATE,
                       text=f"always ( o5[t]:bv[24] = {{ #x{(tag * 4000 + n) % 0xFFFFFF:06x} }}:bv[24] ).")
        if req.request_id < below:
            out.append(req)
            if len(out) == count:
                return out
    raise AssertionError("no low ids found")


def test_new_low_ids_in_each_block_do_not_delay_an_older_ready_request():
    chain = Chain(_lm())
    owner = _owner_request(high=True)
    _ready(chain.book, owner, HEIGHT - 10)
    for block in range(30):
        for k in range(tau_defs.MAX_RULE_CHANGE_RELEASES_PER_BLOCK):
            (req,) = _low_id_requests(_stranger(k), owner.request_id, 1, block)
            _ready(chain.book, req, chain.height)
        chain.block()
        assert chain.entry(owner).status == STATUS_EXECUTED, f"waits after block {block}"


def test_older_requests_of_strangers_delay_the_owner_by_one_block_for_each_eight():
    """The limit: a stranger can only prepare older requests, and pays for each."""
    chain = Chain(_lm())
    owner = _owner_request(high=False)
    older = []
    for k in range(6):
        older += _low_id_requests(_stranger(k), b"\xff" * 32, 8, k)
    for req in older:
        _ready(chain.book, req, HEIGHT - 20)
    _ready(chain.book, owner, HEIGHT - 10)
    for _ in range(6):
        chain.block()
        assert chain.entry(owner).status == STATUS_OPEN
    chain.block()
    assert chain.entry(owner).status == STATUS_EXECUTED


def test_requests_of_the_same_age_go_in_id_order():
    chain = Chain(_lm())
    reqs = [_request(KIND_SET, seq=i, expire=LATE,
                     text=f"always ( o5[t]:bv[24] = {{ #x{i + 1:06x} }}:bv[24] ).")
            for i in range(9)]
    for r in reqs:
        _ready(chain.book, r, HEIGHT)
    assert chain.book.ready_rule_change_ids() == sorted(r.request_id for r in reqs)


def test_the_order_of_ready_requests_is_by_start_height_then_id():
    book = ApprovalRequestLifecycleManager()
    owner = _owner_request(high=True)
    newer = _low_id_requests(BOB, owner.request_id, 2, 0)
    _ready(book, owner, HEIGHT - 1)
    for r in newer:
        _ready(book, r, HEIGHT)
    assert book.ready_rule_change_ids() == (
        [owner.request_id] + sorted(r.request_id for r in newer))


# --- the order of the writes across a reorg and a restart ---------------

class TestWriteOrderAcrossAReorg(RetractableReorgTestCase):
    """Two ready requests of one sender write the same policy in one block. The
    older one is written first, so the newer body stays."""

    def setUp(self):
        super().setUp()
        self.wired = Wired()
        self.enable_slots()
        self.addCleanup(self.clear_evaluators)

    def clear_evaluators(self):
        for pool in self.wired.evs:
            sender_policy.set_evaluator(pool, None)

    @staticmethod
    def enable_slots():
        chain_state._genesis_approval_slots_active = True
        chain_state._lifecycle_manager.activate_approval_slots()

    def fresh_node(self):
        super().fresh_node()
        self.enable_slots()

    @staticmethod
    def state():
        lm = chain_state._lifecycle_manager
        return {
            "clauses": dict(lm.rule_offers.accepted_clauses.items()),
            "requests": copy.deepcopy(lm.approval_requests.rule_change_requests),
            "requests_root": lm.approval_requests.requests_root(),
            "meta": lm.consensus_meta_hash(),
        }

    def reorg_to(self, blocks):
        for blk in blocks:
            self.assertIn(chain_state.ingest_block(blk).status, ("added", "known"))
        with quiet():
            assert chain_state.maybe_update_canonical_head()
        self.assertEqual(self.head(), blocks[-1].block_hash)

    def assertFollowsOnly(self, expected):
        self.assertEqual(self.state(), expected)
        self.restart()
        chain_state._genesis_approval_slots_active = True
        self.assertEqual(self.state(), expected)

    def build_order(self):
        install_r1 = _req(SET[1], 1, 0, seq=0)
        common = self.blocks(self.genesis_hash, [(1, [_tx(install_r1)])])
        older = _request(KIND_SET, seq=1, approvers={SLOT[1]: BOB}, expire=3000,
                         text="always ( o5[t]:bv[24] = { #x000011 }:bv[24] ).")
        newer = None
        for n in range(4000):
            candidate = _request(
                KIND_SET, seq=2, approvers={SLOT[1]: BOB}, expire=3000,
                text=f"always ( o5[t]:bv[24] = {{ #x{0x100 + n:06x} }}:bv[24] ).")
            if candidate.request_id < older.request_id:
                newer = candidate
                break
        assert newer is not None
        a_txs = [[_tx(older)], [_tx(newer)],
                 [_vote(older.request_id, sk=SK_BOB, voter=BOB, seq=0, tx_id="v-old"),
                  _vote(newer.request_id, sk=SK_BOB, voter=BOB, seq=1, tx_id="v-new")]]
        fork_a = self.blocks(common[-1], [(2 + i, t) for i, t in enumerate(a_txs)])
        fork_b = self.blocks(common[-1], [(10 + i, []) for i in range(5)])
        return common, fork_a, fork_b, older, newer

    @staticmethod
    def policy():
        return chain_state._lifecycle_manager.rule_offers.clause_for(*POLICY_KEY)

    def test_the_newer_body_stays_after_a_reorg_and_a_restart(self):
        common, fork_a, fork_b, older, newer = self.build_order()
        self.adopt(common + fork_a)
        book = chain_state._lifecycle_manager.approval_requests
        self.assertEqual(book.get_rule_change(older.request_id).status, STATUS_EXECUTED)
        self.assertEqual(book.get_rule_change(newer.request_id).status, STATUS_EXECUTED)
        self.assertEqual(self.policy(), newer.body)

        self.reorg_to(fork_b)
        self.assertIsNone(self.policy())
        longer_a = fork_a + self.blocks(fork_a[-1], [(20 + i, []) for i in range(4)])
        self.reorg_to(longer_a)
        back = self.state()
        self.assertEqual(self.policy(), newer.body)

        self.assertFollowsOnly(back)
        self.assertEqual(self.policy(), newer.body)
        self.fresh_node()
        self.adopt(common + longer_a)
        self.assertEqual(self.state(), back)


# --- getapprovalrequests: pages and filters -----------------------------

BIG_TEXT_BYTES = 8000


@pytest.fixture
def tip(temp_database, monkeypatch):
    monkeypatch.setattr(chain_state, "_lifecycle_manager", ConsensusLifecycleManager())
    chain_state._lifecycle_manager.activate_approval_slots()
    monkeypatch.setattr(db, "get_mempool_txs", lambda: [])
    yield


def _persist(mgr, head=HEIGHT):
    db.save_canonical_state_atomically(
        head_hash="h", head_num=head, balances={ALICE: 100000}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[],
        rule_offers=[], rule_clauses=[],
        approval_requests=mgr.snapshot_requests(),
        rule_change_requests=mgr.snapshot_rule_change_requests(),
        approval_slots_active=True,
    )


def _big_request(sender, seq, approver=BOB):
    """A request whose row carries about 8 KB of text."""
    text = ("%02x" % seq) * (BIG_TEXT_BYTES // 2)
    return RuleChangeRequest(
        sender_pubkey=sender, sequence_number=seq,
        kind=tau_defs.RULE_CHANGE_KIND_ACCEPT_OFFER, part=1, rule_text=text,
        offer_id=("%02x" % seq) * 32, approvers={18: approver}, expire_at_height=EXPIRE)


def _big_crowd(mgr, count, *, created=12):
    reqs = []
    for i in range(count):
        req = _big_request(_stranger(i // MAX_PENDING_REQUESTS_PER_SENDER),
                           i % MAX_PENDING_REQUESTS_PER_SENDER)
        assert mgr.submit_rule_change(req, created)
        reqs.append(req)
    return reqs


def _call(command):
    return getapprovalrequests.execute(command, types.SimpleNamespace(db=db))


def _data(resp):
    parsed = json.loads(resp)
    assert parsed.get("status") == "ok", parsed
    return parsed["data"]


def _walk(command):
    """Every page of `command`, as (raw response, data) pairs."""
    pages = []
    resp = _call(command)
    while True:
        data = _data(resp)
        pages.append((resp, data))
        if not data["more"]:
            return pages
        assert len(pages) < 100
        resp = _call(f"{command} after={data['next']}")


def test_480_rows_of_8_kb_come_in_pages_below_the_websocket_limit(tip):
    mgr = ApprovalRequestLifecycleManager()
    reqs = _big_crowd(mgr, 480)
    _persist(mgr)

    first = _call("getapprovalrequests " + BOB + " in")
    assert len(first) < server._WS_MAX_RESPONSE_BYTES

    pages = _walk("getapprovalrequests " + BOB + " in")
    seen = []
    for resp, data in pages:
        assert len(resp) < server._WS_MAX_RESPONSE_BYTES
        assert 1 <= len(data["incoming"]) <= getapprovalrequests.PAGE_ROWS
        rows_bytes = sum(len(json.dumps(r, separators=(",", ":")))
                         for r in data["incoming"])
        assert rows_bytes <= getapprovalrequests.PAGE_BYTES
        seen += [r["request_id"] for r in data["incoming"]]
    assert len(seen) == len(set(seen)) == 480
    assert set(seen) == {r.request_id_hex for r in reqs}
    assert pages[-1][1]["next"] is None


def test_the_first_page_has_the_form_of_today(tip):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 64)
    _persist(mgr)
    data = _data(_call("getapprovalrequests " + BOB))
    assert {"address", "mempool", "incoming", "outgoing"} <= set(data)
    assert isinstance(data["incoming"], list) and data["incoming"]
    assert data["incoming"][0]["request_type"] == "rule_change"
    assert data["more"] is True and isinstance(data["next"], str)


def test_the_oldest_request_comes_first(tip):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 480, created=12)
    owner = None
    for seq in range(256):
        candidate = _big_request(ALICE, seq)
        if candidate.request_id[0] >= 0xF0:
            owner = candidate
            break
    assert mgr.submit_rule_change(owner, 5)
    _persist(mgr)
    data = _data(_call("getapprovalrequests " + BOB + " in"))
    assert data["incoming"][0]["request_id"] == owner.request_id_hex


def test_the_filter_by_sender(tip):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 480)
    mine = [_big_request(ALICE, 200 + i) for i in range(3)]
    for req in mine:
        assert mgr.submit_rule_change(req, 30)
    _persist(mgr)
    data = _data(_call(f"getapprovalrequests {BOB} in sender={ALICE}"))
    assert {r["request_id"] for r in data["incoming"]} == {r.request_id_hex for r in mine}
    assert data["more"] is False


def test_the_filter_known_keeps_senders_that_the_approver_approved_before(tip):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 480)
    earlier = ApprovalRequest(
        sender_pubkey=ALICE, recipient_pubkey=CAROL, amount=7, sequence_number=1,
        expire_at_height=EXPIRE, approvers={18: BOB}, custom_inputs={})
    mgr.submit_request(earlier)
    mgr.open_requests[earlier.request_id].voted[18] = BOB
    mgr.resolve(earlier.request_id, STATUS_EXECUTED)
    declined_only = ApprovalRequest(
        sender_pubkey=CAROL, recipient_pubkey=ALICE, amount=7, sequence_number=1,
        expire_at_height=EXPIRE, approvers={18: BOB}, custom_inputs={})
    mgr.submit_request(declined_only)
    mgr.open_requests[declined_only.request_id].declined.add(18)
    mine = _big_request(ALICE, 250)
    assert mgr.submit_rule_change(mine, 40)
    _persist(mgr)

    data = _data(_call(f"getapprovalrequests {BOB} in known"))
    assert [r["request_id"] for r in data["incoming"]] == [mine.request_id_hex]
    assert data["more"] is False


def test_the_waiting_transactions_are_limited_to_100_rows(tip, monkeypatch):
    queued = [
        "json:" + json.dumps({"tx_type": "approval_request", "sender_pubkey": _stranger(i % 60),
                              "amount": 5, "approvers": {"18": BOB}})
        for i in range(150)
    ]
    monkeypatch.setattr(db, "get_mempool_txs", lambda: queued)
    _persist(ApprovalRequestLifecycleManager())
    data = _data(_call("getapprovalrequests " + BOB + " in"))
    assert len(data["mempool"]) == getapprovalrequests.MEMPOOL_ROWS == 100
    assert data["mempool_more"] is True


@pytest.mark.parametrize("option", ["after=zz", "after=in.1.x.00", "after=in.x." + "00" * 32,
                                    "after=in.1.00", "after=out.1." + "00" * 32,
                                    "sender=nothex", "page=2", "known=1"])
def test_a_bad_page_option_is_refused(tip, option):
    _persist(ApprovalRequestLifecycleManager())
    parsed = json.loads(_call(f"getapprovalrequests {BOB} in {option}"))
    assert parsed["status"] == "error"
    assert parsed["error"]["code"] == "INVALID_PARAMS"


def test_an_old_bot_reads_the_first_page(tip):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 480)
    _persist(mgr)

    class _Client(bot_common.NodeClient):
        def rpc(self, command):
            return json.loads(_call(command))

    # The call of a bot of earlier versions, which reads only `incoming`.
    inbox = _Client().data(f"getapprovalrequests {BOB} in").get("incoming") or []
    first = _data(_call("getapprovalrequests " + BOB + " in"))["incoming"]
    assert 1 <= len(inbox) <= getapprovalrequests.PAGE_ROWS
    assert inbox == first


# --- the age of a transfer row ------------------------------------------

def _transfer(sender, seq, *, approver=BOB, expire=EXPIRE):
    return ApprovalRequest(
        sender_pubkey=sender, recipient_pubkey=CAROL, amount=5000, sequence_number=seq,
        expire_at_height=expire, approvers={18: approver}, custom_inputs={})


def test_transfers_with_short_windows_do_not_push_an_older_rule_change_off_the_page(tip):
    mgr = ApprovalRequestLifecycleManager()
    for i in range(56):
        req = _transfer(_stranger(i // MAX_PENDING_REQUESTS_PER_SENDER),
                        i % MAX_PENDING_REQUESTS_PER_SENDER, expire=HEIGHT + 2)
        assert mgr.submit_request(req, 30)
    owner = _big_request(ALICE, 1)
    assert mgr.submit_rule_change(owner, 5)
    _persist(mgr)

    data = _data(_call("getapprovalrequests " + BOB + " in"))
    assert data["incoming"][0]["request_id"] == owner.request_id_hex
    heights = [r["created_height"] for r in data["incoming"]]
    assert heights == sorted(heights) and heights[0] == 5


def test_a_parked_transfer_gets_the_height_of_its_block_on_each_fork():
    """A reorg applies the block again on another parent; the height is not hashed."""
    req = transfer_apply._request(approvers={18: transfer_apply.AUTH})
    parent = transfer_apply._lm()
    books = {}
    for height in (transfer_apply.HEIGHT, transfer_apply.HEIGHT + 3):
        result, lm, _ = transfer_apply._apply(
            [transfer_apply.request_tx(req)], lm=copy.deepcopy(parent), height=height)
        entry = lm.approval_requests.get_request(req.request_id)
        assert entry is not None, transfer_apply._logs(result)
        assert entry.created_height == height
        books[height] = lm.approval_requests
    first, second = books.values()
    assert first.requests_root() == second.requests_root()
    assert first.snapshot_requests()[0]["created_height"] == transfer_apply.HEIGHT


@pytest.mark.usefixtures("isolated_chain_state")
def test_the_height_of_a_transfer_row_survives_a_restart(temp_database):
    lm = ConsensusLifecycleManager(active_validators=["d" * 96])
    lm.activate_approval_slots()
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state._lifecycle_manager = lm
    still_open, done = _transfer(ALICE, 1), _transfer(ALICE, 2)
    assert lm.approval_requests.submit_request(still_open, 17)
    assert lm.approval_requests.submit_request(done, 18)
    assert lm.approval_requests.resolve(done.request_id, STATUS_EXECUTED)
    before = lm.consensus_meta_hash()

    chain_state.commit_state_to_db("head-hash", 20)
    chain_state._lifecycle_manager = ConsensusLifecycleManager(active_validators=["d" * 96])
    assert chain_state.load_state_from_db() is True
    book = chain_state._lifecycle_manager.approval_requests
    assert book.get_request(still_open.request_id).created_height == 17
    assert book.resolved_details[done.request_id].created_height == 18
    assert chain_state._lifecycle_manager.consensus_meta_hash() == before


def test_a_database_from_before_the_height_column_of_transfers_is_upgraded(tmp_path):
    import sqlite3

    import config

    path = tmp_path / "old.sqlite"
    old = sqlite3.connect(path)
    old.execute('''
        CREATE TABLE approval_requests_v1 (
            request_id TEXT PRIMARY KEY, sender_pubkey TEXT NOT NULL,
            recipient_pubkey TEXT NOT NULL, amount INTEGER NOT NULL,
            expire_at_height INTEGER NOT NULL,
            approvers_json TEXT NOT NULL DEFAULT '{}',
            custom_inputs_json TEXT NOT NULL DEFAULT '{}',
            voted_json TEXT NOT NULL DEFAULT '{}',
            declined_json TEXT NOT NULL DEFAULT '[]',
            status INTEGER NOT NULL DEFAULT 0
        )''')
    old.execute(
        "INSERT INTO approval_requests_v1 (request_id, sender_pubkey, recipient_pubkey, "
        "amount, expire_at_height) VALUES (?, ?, ?, 5, 50)", ("11" * 32, ALICE, CAROL))
    old.commit()
    old.close()

    original = config.STRING_DB_PATH
    if getattr(db, "_db_conn", None) is not None:
        db._db_conn.close()
        db._db_conn = None
    config.set_database_path(str(path))
    try:
        db.init_db()
        assert [r["created_height"] for r in db.load_approval_requests()] == [0]
    finally:
        db._db_conn.close()
        db._db_conn = None
        config.set_database_path(original)


# --- a page reads only its own rows -------------------------------------

def _call_and_count_full_reads(command):
    """The answer, and the count of SQL reads of a full request row."""
    reads = []

    def trace(sql):
        if " body" in sql or "custom_inputs_json" in sql:
            reads.append(sql)

    db._db_conn.set_trace_callback(trace)
    try:
        return _data(_call(command)), len(reads)
    finally:
        db._db_conn.set_trace_callback(None)


@pytest.mark.parametrize("options", ["in", "all", "in known", f"in sender={_stranger(0)}"])
def test_a_page_reads_only_the_full_rows_of_the_page(tip, options):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 480)
    for seq in range(60):
        req = _transfer(BOB, seq, approver=ALICE)
        assert mgr.submit_request(req)
        assert mgr.resolve(req.request_id, STATUS_EXECUTED)
    approved = _transfer(_stranger(0), 100)
    assert mgr.submit_request(approved)
    mgr.open_requests[approved.request_id].voted[18] = BOB
    assert mgr.resolve(approved.request_id, STATUS_EXECUTED)
    _persist(mgr)

    data, reads = _call_and_count_full_reads(f"getapprovalrequests {BOB} {options}")
    shown = len(data.get("incoming", [])) + len(data.get("outgoing", []))
    assert shown >= 1
    # A cut by size reads the one row that does not fit.
    expected = shown + 1 if data["more"] and shown < getapprovalrequests.PAGE_ROWS else shown
    assert reads == expected <= getapprovalrequests.PAGE_ROWS


def test_a_row_with_a_malformed_approver_map_is_skipped(tip):
    _persist(ApprovalRequestLifecycleManager())
    for n, blob in enumerate(['{"18": "' + BOB + '"', '["' + BOB + '"]']):
        db._db_conn.execute(
            "INSERT INTO approval_requests_v1 (request_id, sender_pubkey, recipient_pubkey, "
            "amount, expire_at_height, approvers_json, status) VALUES (?, ?, ?, 5, ?, ?, ?)",
            (("%02x" % n) * 32, ALICE, CAROL, EXPIRE, blob, STATUS_OPEN))
    db._db_conn.commit()
    data = _data(_call(f"getapprovalrequests {BOB} in"))
    assert data["incoming"] == [] and data["more"] is False


@pytest.mark.parametrize("blob", ['["' + BOB + '"]', '{"' + BOB + '": "18"}',
                                  '{"18": "00' + BOB + '"}'])
def test_a_vote_map_that_only_holds_the_approver_as_text_is_no_vote(tip, blob):
    mgr = ApprovalRequestLifecycleManager()
    asks = _transfer(ALICE, 1)
    assert mgr.submit_request(asks)
    _persist(mgr)
    db._db_conn.execute(
        "INSERT INTO approval_requests_v1 (request_id, sender_pubkey, recipient_pubkey, "
        "amount, expire_at_height, voted_json, status) VALUES (?, ?, ?, 5, ?, ?, ?)",
        ("ab" * 32, ALICE, CAROL, EXPIRE, blob, STATUS_EXECUTED))
    db._db_conn.commit()
    everyone = _data(_call(f"getapprovalrequests {BOB} in"))
    assert [r["request_id"] for r in everyone["incoming"]] == [asks.request_id_hex]
    assert _data(_call(f"getapprovalrequests {BOB} in known"))["incoming"] == []


def test_a_page_of_the_outgoing_list_reads_only_its_own_rows(tip):
    mgr = ApprovalRequestLifecycleManager()
    for seq in range(120):
        req = _transfer(BOB, seq, approver=ALICE)
        assert mgr.submit_request(req)
        assert mgr.resolve(req.request_id, STATUS_EXECUTED)
    _persist(mgr)

    data, reads = _call_and_count_full_reads(f"getapprovalrequests {BOB} out")
    assert len(data["outgoing"]) == reads == getapprovalrequests.PAGE_ROWS
    assert data["more"] is True


# --- the filters keep the own rows of the waiting transactions ----------

@pytest.mark.parametrize("options", [f"sender={ALICE}", "known"])
def test_the_filters_keep_the_own_requests_and_votes_in_the_mempool(tip, monkeypatch, options):
    queued = [
        {"tx_type": "approval_request", "sender_pubkey": BOB, "request_id": "own-request",
         "amount": 5, "approvers": {"18": CAROL}},
        {"tx_type": "transfer_vote", "sender_pubkey": BOB, "request_id": "own-vote",
         "approve": True},
        {"tx_type": "approval_request", "sender_pubkey": _stranger(1),
         "request_id": "stranger", "amount": 5, "approvers": {"18": BOB}},
        {"tx_type": "approval_request", "sender_pubkey": ALICE, "request_id": "alice",
         "amount": 5, "approvers": {"18": BOB}},
    ]
    monkeypatch.setattr(db, "get_mempool_txs",
                        lambda: ["json:" + json.dumps(tx) for tx in queued])
    _persist(ApprovalRequestLifecycleManager())
    expected = {"own-request", "own-vote"} | ({"alice"} if options.startswith("sender") else set())

    for role in ("in", "out", "all"):
        data = _data(_call(f"getapprovalrequests {BOB} {role} {options}"))
        assert {row["request_id"] for row in data["mempool"]} == expected, role


# --- the clients read the pages -----------------------------------------

class _PageClient(bot_common.NodeClient):
    """The bot client, answered by the command of the node."""

    def __init__(self):
        super().__init__()
        self.commands = []

    def rpc(self, command):
        self.commands.append(command)
        return json.loads(_call(command))


class _RecordingBot(bot_common.ApproverBot):
    """Records each rule change that it is asked about, and defers it."""

    def __init__(self, client):
        super().__init__(client, types.SimpleNamespace(pubkey=BOB))
        self.asked = []

    def decide_rule_change(self, request):
        self.asked.append(request["request_id"])
        return None


def _approved_before(mgr, sender, seq):
    """A resolved request of `sender` that BOB approved: `sender` is known to BOB."""
    earlier = _transfer(sender, seq)
    assert mgr.submit_request(earlier, 1)
    mgr.open_requests[earlier.request_id].voted[18] = BOB
    assert mgr.resolve(earlier.request_id, STATUS_EXECUTED)


def test_the_bot_reads_every_page_and_asks_about_the_known_owner_first(tip):
    mgr = ApprovalRequestLifecycleManager()
    crowd = _big_crowd(mgr, 480, created=12)
    _approved_before(mgr, ALICE, 90)
    owner = _big_request(ALICE, 250)
    assert mgr.submit_rule_change(owner, 30)
    _persist(mgr)

    client = _PageClient()
    bot = _RecordingBot(client)
    assert bot.tick() == 0

    assert bot.asked[0] == owner.request_id_hex
    assert len(bot.asked) == len(set(bot.asked)) == 481
    assert set(bot.asked) == {r.request_id_hex for r in crowd} | {owner.request_id_hex}
    assert sum(" after=" in c for c in client.commands) >= 9
    assert all(c.endswith(" known") for c in client.commands[:1])


def test_the_bot_keeps_the_order_of_the_node_in_each_group(tip):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 120, created=12)
    _approved_before(mgr, CAROL, 90)
    mine = [_big_request(CAROL, 200 + i) for i in range(3)]
    for height, req in zip((40, 20, 30), mine):
        assert mgr.submit_rule_change(req, height)
    _persist(mgr)

    bot = _RecordingBot(_PageClient())
    bot.tick()
    walk = [r["request_id"] for _, d in _walk(f"getapprovalrequests {BOB} in") for r in d["incoming"]]
    assert bot.asked[:3] == [mine[1].request_id_hex, mine[2].request_id_hex, mine[0].request_id_hex]
    assert bot.asked[3:] == [rid for rid in walk if rid not in bot.asked[:3]]


def test_a_cut_walk_goes_on_at_the_next_poll(tip, monkeypatch):
    monkeypatch.setattr(bot_common, "MAX_PAGES_PER_POLL", 3)
    mgr = ApprovalRequestLifecycleManager()
    crowd = _big_crowd(mgr, 400, created=12)
    _persist(mgr)

    bot = _RecordingBot(_PageClient())
    polls = []
    for _ in range(4):
        before = len(bot.asked)
        bot.tick()
        polls.append(len(bot.asked) - before)
    assert polls[:3] == [132, 132, 132] and polls[3] == 4
    assert bot.asked[:400] == [r["request_id"] for _, d in _walk(
        f"getapprovalrequests {BOB} in") for r in d["incoming"]]
    assert set(bot.asked) == {r.request_id_hex for r in crowd}
    bot.tick()
    assert bot.asked[400] == bot.asked[0], "after the last page the walk starts again"


def test_a_refused_cursor_starts_the_walk_again(tip):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 60, created=12)
    _persist(mgr)

    client = _PageClient()
    bot = _RecordingBot(client)
    bot._cursors["all"] = "in.1.zz"
    assert bot.tick() == 0
    assert bot.asked == []
    assert bot._cursors == {"known": None, "all": None}
    bot.tick()
    assert len(bot.asked) == 60


class _BusyOnceClient(_PageClient):
    """Answers BUSY to the first command with a cursor."""

    def __init__(self):
        super().__init__()
        self.busy = True

    def rpc(self, command):
        if self.busy and " after=" in command:
            self.busy = False
            self.commands.append(command)
            return {"status": "error", "command": "getapprovalrequests",
                    "error": {"code": "BUSY", "message": "Too many heavy RPC calls in flight"}}
        return super().rpc(command)


def test_a_busy_node_keeps_the_place_of_the_walk(tip, monkeypatch):
    monkeypatch.setattr(bot_common, "MAX_PAGES_PER_POLL", 1)
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 120, created=12)
    _persist(mgr)

    pages = [[r["request_id"] for r in d["incoming"]]
             for _, d in _walk(f"getapprovalrequests {BOB} in")]
    client = _BusyOnceClient()
    bot = _RecordingBot(client)
    bot.tick()
    assert bot.asked == pages[0]
    place = dict(bot._cursors)
    assert place["all"] is not None
    assert bot.tick() == 0
    assert bot._cursors == place
    bot.tick()
    assert bot.asked == pages[0] + pages[1]


def test_the_rpc_error_of_the_bot_carries_the_code_of_the_node(tip):
    with pytest.raises(bot_common.RpcError) as exc:
        _PageClient().data(f"getapprovalrequests {BOB} in after=zz")
    assert exc.value.code == "INVALID_PARAMS"
    assert "INVALID_PARAMS" in str(exc.value)


def _cli(argv):
    from unittest.mock import patch

    sent = []

    def answer(command, *args, **kwargs):
        sent.append(command)
        return _call(command)

    with patch("tau_testnet_cli.rpc.send_command", side_effect=answer):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = cli.main(argv)
    return rc, out.getvalue(), sent


def test_the_cli_prints_more_and_next_beside_rule_change_rows_and_reads_the_next_page(tip):
    mgr = ApprovalRequestLifecycleManager()
    crowd = _big_crowd(mgr, 60, created=12)
    _persist(mgr)

    rc, out, sent = _cli(["approval", "list", BOB, "--role", "in"])
    first = _data(_call(f"getapprovalrequests {BOB} in"))
    assert rc == 0
    assert "rule change " in out and "more: true" in out
    assert f"next: {first['next']}" in out
    assert "mempool: 0" in out

    rc, out, sent = _cli(["approval", "list", BOB, "--role", "in", "--after", first["next"]])
    assert rc == 0
    assert sent == [f"getapprovalrequests {BOB} in after={first['next']}"]
    shown = {r.request_id_hex for r in crowd if f"rule change {r.request_id_hex}" in out}
    assert len(shown) == 60 - len(first["incoming"])
    assert "more: false" in out and "next:" not in out


def test_the_cli_passes_the_filters(tip):
    mgr = ApprovalRequestLifecycleManager()
    _big_crowd(mgr, 60, created=12)
    _approved_before(mgr, ALICE, 90)
    mine = _big_request(ALICE, 250)
    assert mgr.submit_rule_change(mine, 30)
    _persist(mgr)

    rc, out, sent = _cli(["approval", "list", BOB, "--role", "in",
                          "--sender", ALICE.upper(), "--known"])
    assert rc == 0
    assert sent == [f"getapprovalrequests {BOB} in sender={ALICE} known"]
    assert f"rule change {mine.request_id_hex}" in out
    assert out.count("rule change ") == 1


@pytest.mark.parametrize("argv,why", [
    (["--after", "in.1 known"], "must be the `next` value of a page"),
    (["--after", ""], "must be the `next` value of a page"),
    (["--sender", "nothex"], "public key must be 96 lowercase hex digits"),
    (["--sender", ALICE + " known"], "public key must be 96 lowercase hex digits"),
])
def test_the_cli_refuses_an_option_that_is_not_one_word(argv, why):
    err = io.StringIO()
    with redirect_stderr(err), pytest.raises(SystemExit) as exc:
        cli.main(["approval", "list", BOB, *argv])
    assert exc.value.code == 2
    assert why in err.getvalue()


def _wallet_function(src, name):
    m = re.search(rf"^(?:async )?function {name}\(.*?^\}}\n", src, re.S | re.M)
    return m.group(0) if m else ""


def _wallet_script(address, src, driver):
    """The request view of app.js behind its real socket code; `driver` sends and answers."""
    from test_authority_chain_clients import _FAKE_DOM

    consts = "".join(re.findall(r"^const POLICY_REQUEST_\w+ = .*;\n", src, re.M))
    state = "".join(m + "\n" for m in re.findall(
        r"^let (?:_policyWalk|rpcRequestsSent|rpcRepliesSeen) = [^;\n]*;", src, re.M))
    onclose = re.search(r"^        socket\.onclose = \(\) => \{\n.*?^        \};\n",
                        src, re.S | re.M).group(0)
    script = (
        _FAKE_DOM + state + consts
        + f"let currentKeyPair = {{pub: {json.dumps(address)}}};\n"
        + "function bytesToHex(x) { return typeof x === 'string' ? x : Buffer.from(x).toString('hex'); }\n"
        + "const _logs = [];\nfunction log(m) { _logs.push(m); }\n"
        + "const _sent = [];\nconst _times = [];\nlet _auto = null;\n"
        + "let isConnected = true;\nlet pendingSequence = null;\nconst url = 'ws://node';\n"
        + "let connectionIndex = 0;\nfunction attemptConnection() {}\nfunction enablePanels() {}\n"
        + "function checkGovPanelState() {}\nfunction refreshInfo() {}\n"
        + "function onRuleCheckReply() {}\nfunction onRuleCheckConnectionClosed() {}\n"
        + "function recheckRuleIfNotChecked() {}\nfunction onDraftFieldEdited() {}\n"
        + "const statusDiv = {classList: {replace() {}}};\nconst btnConnect = {};\n"
        + "const connectionInfo = {};\nconst statBalance = {};\nconst privKeyInput = {};\n"
        + "const pubKeyInput = {};\nconst walletDisplay = {style: {}};\n"
        + "let socket = {send(c) { _sent.push(c); _times.push(Date.now());\n"
        + "    if (_auto) setTimeout(() => _auto(c), 0); }};\n"
        + "const _socket = socket;\n"
        + "function _reconnect() { socket = _socket; isConnected = true; onRpcConnectionOpened(); }\n"
        + onclose.replace("socket.onclose", "const _onclose", 1)
        # A reply comes after the walk has the index of its send.
        + "async function _answer(env) { await null; onRpcReply(JSON.stringify(env)); }\n"
        + "function _reply(data) {\n"
        + "    return _answer({status: 'ok', command: 'getapprovalrequests', data}); }\n"
        + "function _refuse() {\n"
        + "    return _answer({status: 'error', command: 'rate_limit',\n"
        + "        error: {code: 'RATE_LIMITED', message: 'Rate limit exceeded'}}); }\n"
        + "function _key(pub) { setWallet(Buffer.alloc(32), Buffer.from(pub, 'hex')); }\n"
        + "".join(_wallet_function(src, n) for n in (
            "onRpcConnectionOpened", "onRpcReply", "sendRpc", "handleServerResponse", "setWallet",
            "refreshPolicyRequests", "sendPolicyPage", "authorityKindTarget",
            "ruleChangeChainName", "ruleChangeDelayText", "ruleChangeRequestedDelay",
            "ruleChangeJudgeText", "ruleChangeRowText", "renderPolicyRequests",
            "onPolicyRequestsAnswer", "onPolicyRequestsPage"))
        + "(async () => {\n" + driver + "})();\n"
        + "process.on('exit', () => process.stdout.write(JSON.stringify({sent: _sent, "
        + "logs: _logs.filter((m) => !m.startsWith('SEND: ')), "
        + "gaps: _times.slice(1).map((t, i) => t - _times[i]), walking: _policyWalk !== null, "
        + "rows: (_nodes['pc-requests'] || _el()).children.map(_texts), "
        + "text: (_nodes['pc-requests'] || _el()).textContent})));\n"
    )
    res = subprocess.run(["node", "-e", script], capture_output=True, timeout=60)
    assert res.returncode == 0, res.stderr.decode()
    return json.loads(res.stdout)


def _wallet_walk(pages, address, src=None):
    """Runs the request view of app.js over the pages that `pages` maps from each command."""
    from test_authority_chain_clients import _source

    driver = (
        f"const _pages = {json.dumps(pages)};\n"
        + "_auto = (c) => c in _pages ? _reply(_pages[c]) : _answer(\n"
        + "    {status: 'error', command: 'getapprovalrequests', error: {message: 'none'}});\n"
        + "refreshPolicyRequests();\n"
    )
    return _wallet_script(address, src or _source(), driver)


def _command_pages(command):
    pages = {command: _data(_call(command))}
    while pages[command]["more"]:
        command = f"{command.split(' after=')[0]} after={pages[command]['next']}"
        pages[command] = _data(_call(command))
    return pages


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_wallet_finds_an_open_rule_change_after_more_than_50_outgoing_rows(tip):
    mgr = ApprovalRequestLifecycleManager()
    for seq in range(120):
        req = _transfer(ALICE, seq)
        assert mgr.submit_request(req, 10)
        assert mgr.resolve(req.request_id, STATUS_EXECUTED)
    still_open = _big_request(ALICE, 200)
    assert mgr.submit_rule_change(still_open, 20)
    _persist(mgr)

    pages = _command_pages(f"getapprovalrequests {ALICE} out")
    assert len(pages) == 3
    got = _wallet_walk(pages, ALICE)
    assert got["sent"] == list(pages)
    assert min(got["gaps"]) >= 240, "the walk stays below the command rate of the node"
    assert len(got["rows"]) == 1
    assert still_open.request_id_hex in got["rows"][0]
    assert "Cancel" in got["rows"][0]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_wallet_walk_stops_at_its_bound_and_says_so(tip):
    mgr = ApprovalRequestLifecycleManager()
    for seq in range(120):
        req = _transfer(ALICE, seq)
        assert mgr.submit_request(req, 10)
        assert mgr.resolve(req.request_id, STATUS_EXECUTED)
    _persist(mgr)

    pages = _command_pages(f"getapprovalrequests {ALICE} out")
    first_two = dict(list(pages.items())[:2])
    from test_authority_chain_clients import _source

    src = _source().replace("const POLICY_REQUEST_MAX_PAGES = 200;",
                            "const POLICY_REQUEST_MAX_PAGES = 2;")
    got = _wallet_walk(first_two, ALICE, src)
    assert got["sent"] == list(first_two)
    assert got["rows"] == [["Only the oldest 2 pages of requests are shown. Use the CLI for the rest."]]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_wallet_says_so_when_the_account_has_no_rule_change(tip):
    _persist(ApprovalRequestLifecycleManager())
    pages = _command_pages(f"getapprovalrequests {ALICE} out")
    got = _wallet_walk(pages, ALICE)
    assert got["rows"] == []
    assert got["text"] == "No rule-change requests from this account."


def _two_pages_with_a_rule_change_first():
    """Pages of ALICE: an open rule change and 49 transfers, then 11 transfers."""
    mgr = ApprovalRequestLifecycleManager()
    mine = _big_request(ALICE, 200)
    assert mgr.submit_rule_change(mine, 5)
    for seq in range(60):
        req = _transfer(ALICE, seq)
        assert mgr.submit_request(req, 10)
        assert mgr.resolve(req.request_id, STATUS_EXECUTED)
    _persist(mgr)
    pages = _command_pages(f"getapprovalrequests {ALICE} out")
    assert len(pages) == 2
    return mine, pages


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_late_page_of_an_old_walk_is_not_taken_by_a_new_walk(tip):
    from test_authority_chain_clients import _source

    mine, pages = _two_pages_with_a_rule_change_first()
    first, second = pages
    driver = (
        f"const _pages = {json.dumps(pages)};\n"
        + "let _now = 1000;\nconst _realNow = Date.now;\nDate.now = () => _now;\n"
        + "refreshPolicyRequests();\n"
        + "_now += 10000;\n"                   # older wallets restarted a walk only after a stall
        + "refreshPolicyRequests();\n"
        + "Date.now = _realNow;\n"
        + "_auto = (c) => _reply(_pages[c]);\n"
        + "await _reply(_pages[_sent[0]]);\n"  # the late answer of the first walk
        + "await _reply(_pages[_sent[1]]);\n"
    )
    got = _wallet_script(ALICE, _source(), driver)
    assert got["sent"] == [first, first, second]
    assert len(got["rows"]) == 1
    assert mine.request_id_hex in got["rows"][0]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_page_for_another_key_is_not_shown(tip):
    from test_authority_chain_clients import _source

    mine, pages = _two_pages_with_a_rule_change_first()
    page_of_bob = {**pages[f"getapprovalrequests {ALICE} out"], "address": BOB, "more": False}
    _persist(ApprovalRequestLifecycleManager())
    empty = _data(_call(f"getapprovalrequests {ALICE} out"))
    driver = (
        f"_key({json.dumps(BOB)});\nrefreshPolicyRequests();\n"
        + f"_key({json.dumps(ALICE)});\nrefreshPolicyRequests();\n"
        + f"await _reply({json.dumps(page_of_bob)});\n"
        + f"await _reply({json.dumps(empty)});\n"
    )
    got = _wallet_script(ALICE, _source(), driver)
    assert got["sent"] == [f"getapprovalrequests {BOB} out", f"getapprovalrequests {ALICE} out"]
    assert mine.request_id_hex not in json.dumps(got["rows"])
    assert got["text"] == "No rule-change requests from this account."


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_closed_connection_ends_the_walk_and_its_answers(tip):
    from test_authority_chain_clients import _source

    mine, pages = _two_pages_with_a_rule_change_first()
    first = f"getapprovalrequests {ALICE} out"
    whole = {**pages[first], "more": False, "next": None}
    driver = (
        "refreshPolicyRequests();\n"
        + f"await _reply({json.dumps(pages[first])});\n"
        + "_onclose();\n"                       # before the next page goes out
        + "_reconnect();\n"
        + "refreshPolicyRequests();\n"
        + "_onclose();\n"                       # its answer never comes
        + "_reconnect();\n"
        + "refreshPolicyRequests();\n"
        + f"await _reply({json.dumps(whole)});\n"
    )
    got = _wallet_script(ALICE, _source(), driver)
    assert got["sent"] == [first] * 3
    assert len(got["rows"]) == 1 and mine.request_id_hex in got["rows"][0]
    assert got["walking"] is False


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_switch_of_the_key_ends_the_walk_of_the_old_key(tip):
    from test_authority_chain_clients import _source

    mine, pages = _two_pages_with_a_rule_change_first()
    first = f"getapprovalrequests {ALICE} out"
    driver = (
        f"const _pages = {json.dumps(pages)};\n"
        + "_auto = (c) => _reply(_pages[c]);\n"
        + "refreshPolicyRequests();\n"
        + f"_key({json.dumps(BOB)});\n"
        + f"await _reply(_pages[{json.dumps(first)}]);\n"
    )
    got = _wallet_script(ALICE, _source(), driver)
    assert got["sent"] == [first]
    assert got["rows"] == [] and got["text"] == ""
    assert got["walking"] is False


def _fast_retry(src):
    return src.replace("const POLICY_REQUEST_RETRY_DELAY_MS = 1000;",
                       "const POLICY_REQUEST_RETRY_DELAY_MS = 30;")


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_rate_limited_page_is_sent_again_after_a_wait(tip):
    from test_authority_chain_clients import _source

    mine, pages = _two_pages_with_a_rule_change_first()
    first, second = pages
    driver = (
        f"const _pages = {json.dumps(pages)};\n"
        + "let _refusals = 2;\n"
        + "_auto = (c) => (c === _sent[0] && _refusals-- > 0) ? _refuse() : _reply(_pages[c]);\n"
        + "refreshPolicyRequests();\n"
    )
    got = _wallet_script(ALICE, _fast_retry(_source()), driver)
    assert got["sent"] == [first, first, first, second]
    assert min(got["gaps"][:2]) >= 25
    assert len(got["rows"]) == 1 and mine.request_id_hex in got["rows"][0]
    assert not any("Rate limit" in m for m in got["logs"])


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_each_page_gets_its_own_count_of_refusals(tip):
    from test_authority_chain_clients import _source

    mgr = ApprovalRequestLifecycleManager()
    for seq in range(60):
        req = _transfer(ALICE, seq)
        assert mgr.submit_request(req, 10)
        assert mgr.resolve(req.request_id, STATUS_EXECUTED)
    mine = _big_request(ALICE, 200)
    assert mgr.submit_rule_change(mine, 20)
    _persist(mgr)
    pages = _command_pages(f"getapprovalrequests {ALICE} out")
    first, second = pages
    assert pages[first]["more"] is True
    assert mine.request_id_hex not in json.dumps(pages[first])
    driver = (
        f"const _pages = {json.dumps(pages)};\n"
        + "const _refusals = {[" + json.dumps(first) + "]: 5, [" + json.dumps(second) + "]: 1};\n"
        + "_auto = (c) => _refusals[c]-- > 0 ? _refuse() : _reply(_pages[c]);\n"
        + "refreshPolicyRequests();\n"
    )
    got = _wallet_script(ALICE, _fast_retry(_source()), driver)
    assert got["sent"] == [first] * 6 + [second] * 2
    assert not any("Rate limit" in m for m in got["logs"])
    assert got["walking"] is False
    assert len(got["rows"]) == 1 and mine.request_id_hex in got["rows"][0]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_page_that_the_node_refuses_too_often_ends_the_walk_with_a_text(tip):
    from test_authority_chain_clients import _source

    _, pages = _two_pages_with_a_rule_change_first()
    first = f"getapprovalrequests {ALICE} out"
    driver = "_auto = () => _refuse();\nrefreshPolicyRequests();\n"
    got = _wallet_script(ALICE, _fast_retry(_source()), driver)
    assert got["sent"] == [first] * 6
    assert got["logs"] == ["getapprovalrequests: Rate limit exceeded"]
    assert got["walking"] is False


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_rate_limit_answer_of_another_command_leaves_the_walk_alone(tip):
    from test_authority_chain_clients import _source

    mine, pages = _two_pages_with_a_rule_change_first()
    first = f"getapprovalrequests {ALICE} out"
    whole = {**pages[first], "more": False, "next": None}
    driver = (
        "sendRpc('getbalance x');\n"
        + "refreshPolicyRequests();\n"
        + "await _refuse();\n"
        + f"await _reply({json.dumps(whole)});\n"
    )
    got = _wallet_script(ALICE, _source(), driver)
    assert got["sent"] == ["getbalance x", first]
    assert "rate_limit: Rate limit exceeded" in got["logs"]
    assert len(got["rows"]) == 1 and mine.request_id_hex in got["rows"][0]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_walk_ends_on_an_error_an_answer_of_another_command_or_no_connection(tip):
    from test_authority_chain_clients import _source

    first = f"getapprovalrequests {ALICE} out"
    driver = (
        "sendRpc('getapprovalrequests x out');\n"      # a command of no walk
        + "await _answer({status: 'error', command: 'getapprovalrequests',\n"
        + "    error: {code: 'INVALID_PARAMS', message: 'bad'}});\n"
        + "refreshPolicyRequests();\n"
        + "await _answer({status: 'error', command: 'getapprovalrequests',\n"
        + "    error: {code: 'INTERNAL_ERROR', message: 'boom'}});\n"
        + "refreshPolicyRequests();\n"
        + "await _answer({status: 'ok', command: 'getbalance', data: {balance: 1}});\n"
        + "isConnected = false;\n"
        + "refreshPolicyRequests();\n"
    )
    got = _wallet_script(ALICE, _source(), driver)
    assert got["sent"] == ["getapprovalrequests x out", first, first]
    assert got["logs"] == ["getapprovalrequests: bad", "getapprovalrequests: boom",
                           "getapprovalrequests: the node answered getbalance",
                           "Not connected."]
    assert got["walking"] is False


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_walk_that_ends_during_its_retry_wait_sends_nothing_more(tip):
    from test_authority_chain_clients import _source

    first = f"getapprovalrequests {ALICE} out"
    driver = (
        "refreshPolicyRequests();\n"
        + "await _refuse();\n"
        + "_onclose();\n"
    )
    got = _wallet_script(ALICE, _fast_retry(_source()), driver)
    assert got["sent"] == [first]
    assert got["walking"] is False
