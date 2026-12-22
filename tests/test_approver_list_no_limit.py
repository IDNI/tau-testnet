"""No common limit for an approver, the oldest ready request written first, and
the pages of `getapprovalrequests`.

Strangers can name any account as their approver. The answer to "is this
request accepted" therefore reads only the data of its own sender, and the
order of the writes at the end of a block reads only the age of each request.
"""
import copy
import json
import os
import sys
import types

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

    bot = bot_common.ApproverBot(_Client(), types.SimpleNamespace(pubkey=BOB))
    inbox = bot.inbox()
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
