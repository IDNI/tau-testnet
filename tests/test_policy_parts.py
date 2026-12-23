"""Policy parts: an account holds up to eight o5 policy parts, a transfer passes
only if every part allows it, and a rule-change request names its part."""
import copy
import json
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_defs
from commands import getapprovalpreview, sendtx
from consensus import sender_policy
from consensus.admission import (
    GUARD_READABLE_INPUTS,
    _screen_clause_domains,
    _screen_guard_domains,
)
from consensus.approvals import (
    STATUS_EXECUTED,
    STATUS_FAILED,
    STATUS_OPEN,
    parse_rule_change_request_checked,
)
from consensus.clause_registry import ClauseRegistry, clause_corpus_label
from consensus.governance import ConsensusLifecycleManager
from consensus.policy_mock import MockPolicyEvaluator
from consensus import rule_offers
from consensus.rule_offers import RuleOfferDecision, RuleOfferShapeError
from consensus.serialization import (
    compute_approval_request_book_root,
    encode_rule_change_entry,
)
from consensus.tx_signing import signing_message_bytes, verify_tx_signature

import test_approval_apply as ap
import test_approval_rpc as rpc
import test_clause_domain_apply_screen as screen_h
import test_rule_change_guard_doors as doors
import test_sender_policy as sp
from test_clause_domain_apply_screen import tip_view  # noqa: F401  (fixture)
from test_sender_policy import admission  # noqa: F401  (fixture)
from test_rule_change_release import Chain, _vote
from test_rule_change_requests import (
    ALICE,
    BAD_GUARD_TEXT,
    BOB,
    GUARD_BODY,
    GUARD_KEY,
    HEIGHT,
    KIND_ACCEPT,
    KIND_REVOKE,
    KIND_SET,
    KIND_SET_GUARD,
    OFFER_TEXT,
    OTHER_TEXT,
    SET_TEXT,
    _admit,
    _apply,
    _lm,
    _logs,
    _outcome,
    _request,
    _transfer_req,
    _tx,
)

PART_KEYS = {p: (ALICE, tau_defs.policy_part_index(p)) for p in (1, 2, 3, 4)}
_ON = "(o5[t]:bv[24] = { #x000001 }:bv[24])"
_OFF = "(o5[t]:bv[24] = { #x000000 }:bv[24])"
ALLOW_BODY = "(i1[t]:bv[24] = { #x000001 }:bv[24]) ? " + _ON + " : " + _ON
BLOCK_BODY = "(i1[t]:bv[24] = { #x000001 }:bv[24]) ? " + _OFF + " : " + _OFF
SET_BODY2 = "(o5[t]:bv[24] = { #x000002 }:bv[24])"


# --- pinned values ---------------------------------

PIN_PUBKEY = "ab" * 48
PIN_BODY = "o5[t]:bv[24] = {0}:bv[24] && i3[t] = i3[t]"
PIN_ROOT = "2c79ee03fe8441fe25d9c93f64c9c66f1217d1037f39b93dab4cbc51b23b08d6"
PIN_SIGNING_TX = {
    "tx_type": "rule_change_request", "sender_pubkey": PIN_PUBKEY, "sequence_number": 3,
    "expiration_time": 1700000000, "fee_limit": 0, "expire_at_height": 500, "kind": 1,
    "rule_text": "always (o5[t]:bv[24] = 1:bv[24]).", "offer_id": "",
    "approvers": {"18": "cd" * 48},
}
PIN_SIGNING_BYTES = (
    b'{"approvers":{"18":"' + b"cd" * 48 + b'"},"expiration_time":1700000000,'
    b'"expire_at_height":500,"fee_limit":0,"kind":1,"offer_id":"",'
    b'"rule_text":"always (o5[t]:bv[24] = 1:bv[24]).","sender_pubkey":"'
    + PIN_PUBKEY.encode() + b'","sequence_number":3,"tx_type":"rule_change_request"}'
)


@pytest.fixture(autouse=True)
def evaluators():
    """The seeded guard blocks until slot i18 holds a pubkey; every call is recorded."""
    evs = {}
    for pool in ("apply", "admission"):
        evs[pool] = MockPolicyEvaluator(pool=pool)
        evs[pool].set_verdict(
            GUARD_BODY, lambda inputs: "0" if inputs.get("i18", "0") == "0" else "1")
        sender_policy.set_evaluator(pool, evs[pool])
    yield evs
    for pool in evs:
        sender_policy.set_evaluator(pool, None)


def _parts_lm(*parts, guard=False, offer=False):
    lm = _lm(guard=guard, offer=offer)
    bodies = {1: SET_BODY2, 2: SET_BODY2, 3: SET_BODY2, 4: SET_BODY2}
    for part in parts:
        lm.rule_offers.accepted_clauses[PART_KEYS[part]] = bodies[part]
    return lm


def _guard_calls(evs, pool="apply"):
    return [inputs for body, inputs in evs[pool].verdict_calls if body == GUARD_BODY]


# --- index helpers --------------------------------------------------------

def test_part_indices_round_trip():
    for part in range(1, tau_defs.MAX_POLICY_PARTS + 1):
        index = tau_defs.policy_part_index(part)
        assert tau_defs.policy_part(index) == part
        assert tau_defs.is_policy_part_index(index)
    assert tau_defs.policy_part_index(1) == tau_defs.USER_POLICY_STREAM_INDEX == 5
    assert tau_defs.policy_part_index(2) == 0xFFFF0002
    assert tau_defs.policy_part_indices() == [5] + [0xFFFF0000 + p for p in range(2, 9)]


@pytest.mark.parametrize("bad", [0, 9, -1, True, False, None, "2", 2.0, 100])
def test_part_index_refuses_what_is_not_a_part(bad):
    with pytest.raises(ValueError):
        tau_defs.policy_part_index(bad)


@pytest.mark.parametrize("index", [
    0, 4, 6, 0xFFFF0000, 0xFFFF0001, 0xFFFF0009, 0xFFFFFFFF, True, None, "5", -5])
def test_part_lookup_refuses_what_is_not_a_part_index(index):
    assert tau_defs.policy_part(index) is None
    assert not tau_defs.is_policy_part_index(index)


def test_part_indices_overlap_neither_authority_indices_nor_guard_inputs():
    parts = set(tau_defs.policy_part_indices())
    authority = {tau_defs.authority_index(level)
                 for level in range(1, tau_defs.MAX_AUTHORITY_LEVELS + 1)}
    assert not parts & authority
    assert tau_defs.RULE_CHANGE_GUARD_INDEX not in parts
    assert tau_defs.RULE_CHANGE_PART_INPUT_INDEX in GUARD_READABLE_INPUTS
    assert not {i for i in parts if i != 5} & GUARD_READABLE_INPUTS
    assert tau_defs.RULE_CHANGE_PART_INPUT_INDEX not in parts
    for index in authority:
        assert tau_defs.policy_part(index) is None


# --- parsing --------------------------------------------------------------

def _parse(**over):
    tx = _tx(_request())
    tx.update(over)
    return parse_rule_change_request_checked(tx)


def test_an_absent_part_is_part_one():
    request, why = _parse()
    assert why == "" and request.part == 1


@pytest.mark.parametrize("part", [1, 2, 3, 4])
def test_a_named_part_is_read(part):
    request, why = _parse(part=part)
    assert why == "" and request.part == part


@pytest.mark.parametrize("bad", [None, True, False, "1", "2", 0, 9, -1, 1.0, [1], {}])
def test_a_malformed_part_is_refused(bad):
    request, why = _parse(part=bad)
    assert request is None and "part" in why


@pytest.mark.parametrize("kind", range(4, tau_defs.RULE_CHANGE_KIND_MAX + 1))
def test_kinds_four_and_up_carry_no_part(kind):
    text = "always ( o5[t]:bv[24] = { #x000001 }:bv[24] )." if \
        tau_defs.kind_target(kind)[1] == "set" else ""
    tx = _tx(_request(kind, text=text))
    assert parse_rule_change_request_checked(tx)[0].part == 0
    for part in (1, 2):
        request, why = parse_rule_change_request_checked(dict(tx, part=part))
        assert request is None and why == "this kind carries no part"


@pytest.mark.parametrize("kind", [KIND_SET, KIND_REVOKE, KIND_ACCEPT])
def test_kinds_one_to_three_take_any_part(kind):
    tx = _tx(_request(kind))
    for part in (1, 2, 3, 4):
        assert parse_rule_change_request_checked(dict(tx, part=part))[0].part == part


# --- signing --------------------------------------------------------------

def test_signing_bytes_without_a_part_are_unchanged():
    assert signing_message_bytes(PIN_SIGNING_TX) == PIN_SIGNING_BYTES


def test_signing_bytes_carry_the_part_only_when_present():
    with_part = signing_message_bytes(dict(PIN_SIGNING_TX, part=1))
    assert with_part != PIN_SIGNING_BYTES
    assert json.loads(with_part)["part"] == 1
    assert signing_message_bytes(dict(PIN_SIGNING_TX, part=2)) != with_part


def _signed_with_part(part=2):
    return _tx(_request(part=part))


def test_a_signed_part_verifies():
    assert verify_tx_signature(_signed_with_part())[0]


@pytest.mark.parametrize("tamper", [
    lambda tx: tx.update(part=3),
    lambda tx: tx.update(part=1),
    lambda tx: tx.pop("part"),
])
def test_changing_or_removing_a_signed_part_breaks_the_signature(tamper, admission):
    tx = _signed_with_part()
    assert sendtx.queue_transaction(json.dumps(tx)).get("code") != "INVALID_SIGNATURE"
    tamper(tx)
    assert not verify_tx_signature(tx)[0]
    assert sendtx.queue_transaction(json.dumps(tx))["code"] == "INVALID_SIGNATURE"
    result, post, meta = _apply(tx)
    assert result.invalid_tx_ids == [tx["tx_id"]]
    assert _outcome(result, tx["tx_id"]).reason == "invalid_signature"
    assert post.approval_requests.rule_change_requests == {}
    assert meta["sequence_numbers"].get(ALICE, 0) == 0


def test_adding_a_part_to_a_request_signed_without_one_breaks_the_signature(admission):
    tx = _tx(_request())
    assert "part" not in tx and verify_tx_signature(tx)[0]
    tx["part"] = 2
    assert not verify_tx_signature(tx)[0]
    assert sendtx.queue_transaction(json.dumps(tx))["code"] == "INVALID_SIGNATURE"
    result, post, _ = _apply(tx)
    assert result.invalid_tx_ids == [tx["tx_id"]]
    assert post.approval_requests.rule_change_requests == {}


# --- ids, entries, book root ----------------------------------------------

def test_requests_that_differ_only_in_the_part_have_different_ids():
    ids = {_request(part=p).request_id for p in (1, 2, 3, 4)}
    assert len(ids) == 4
    assert (_request(KIND_REVOKE, part=2).request_id
            != _request(KIND_REVOKE, part=3).request_id)


def _entry(part):
    return (b"\x01" * 32, ALICE, 1, part, b"\x02" * 32, "", {18: BOB}, {}, 12, 500, 0, (), False)


def test_an_entry_encoding_depends_on_the_part():
    assert encode_rule_change_entry(*_entry(1)) != encode_rule_change_entry(*_entry(2))
    assert encode_rule_change_entry(*_entry(2)) != encode_rule_change_entry(*_entry(3))


def test_the_book_root_depends_on_the_part():
    roots = {compute_approval_request_book_root([], [], [_entry(p)]) for p in (1, 2, 3)}
    assert len(roots) == 3


def test_a_parked_request_enters_the_book_with_its_part():
    roots = []
    for part in (1, 2):
        lm = _lm()
        lm.approval_requests.submit_rule_change(_request(part=part), HEIGHT)
        roots.append(lm.approval_requests.requests_root())
        (entry,) = lm.approval_requests.rule_change_requests.values()
        assert entry.part == part
    assert roots[0] != roots[1]


# --- database and restart --------------------------------------------------

def test_the_part_round_trips_through_the_database_and_a_restart(
        isolated_chain_state, temp_database):
    lm = ConsensusLifecycleManager(active_validators=["d" * 96])
    lm.activate_approval_slots()
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state._balances["acct"] = 1
    chain_state._sequence_numbers["acct"] = 0
    chain_state._application_rules_state = "app rules"
    chain_state._consensus_rules_state = "consensus rules"
    chain_state._active_consensus_id = ""
    lm.quorum_policy = "majority"
    lm.eligibility_mode = ""
    lm.recompute_approval_threshold()
    chain_state._lifecycle_manager = lm
    requests = [_request(seq=i, part=part) for i, part in enumerate((1, 2, 3, 4), 1)]
    requests.append(_request(KIND_SET_GUARD, seq=9, text=SET_TEXT, part=3))
    for req in requests:
        assert lm.approval_requests.submit_rule_change(req, 12)
    before = copy.deepcopy(lm.approval_requests.rule_change_requests)
    before_root = lm.approval_requests.requests_root()

    rows = {r["request_id"]: r for r in lm.approval_requests.snapshot_rule_change_requests()}
    assert [rows[r.request_id_hex]["part"] for r in requests] == [1, 2, 3, 4, 3]

    chain_state.commit_state_to_db("head-hash", 20)
    chain_state._lifecycle_manager = ConsensusLifecycleManager(active_validators=["d" * 96])
    assert chain_state.load_state_from_db() is True
    reloaded = chain_state._lifecycle_manager.approval_requests
    assert reloaded.rule_change_requests == before
    assert reloaded.requests_root() == before_root
    assert [reloaded.get_rule_change(r.request_id).part for r in requests] == [1, 2, 3, 4, 3]
    assert [r["part"] for r in db.load_rule_change_requests()
            if r["request_id"] == requests[2].request_id_hex] == [3]


def test_a_table_without_the_part_column_gains_it(temp_database):
    with db._db_lock:
        db._db_conn.execute("DROP TABLE rule_change_requests_v1")
        db._db_conn.execute('''
            CREATE TABLE rule_change_requests_v1 (
                request_id       TEXT PRIMARY KEY,
                sender_pubkey    TEXT NOT NULL,
                kind             INTEGER NOT NULL,
                body             TEXT NOT NULL DEFAULT '',
                offer_id         TEXT NOT NULL DEFAULT '',
                approvers_json   TEXT NOT NULL DEFAULT '{}',
                voted_json       TEXT NOT NULL DEFAULT '{}',
                declined_json    TEXT NOT NULL DEFAULT '[]',
                ready            INTEGER NOT NULL DEFAULT 0,
                created_height   INTEGER NOT NULL DEFAULT 0,
                expire_at_height INTEGER NOT NULL,
                status           INTEGER NOT NULL DEFAULT 0,
                failure_reason   TEXT NOT NULL DEFAULT ''
            )''')
        db._db_conn.execute(
            "INSERT INTO rule_change_requests_v1 (request_id, sender_pubkey, kind, "
            "expire_at_height) VALUES (?, ?, 1, 500)", ("ab" * 32, ALICE))
        db._db_conn.commit()
        db._db_conn.close()
    db._db_conn = None
    db.init_db()
    cols = {row[1] for row in db._db_conn.execute(
        "PRAGMA table_info(rule_change_requests_v1)").fetchall()}
    assert "part" in cols
    (row,) = db.load_rule_change_requests()
    assert row["part"] == 1


# --- change_inputs --------------------------------------------------------

@pytest.mark.parametrize("kind", [1, 2, 3])
@pytest.mark.parametrize("part", [1, 2, 3, 4])
def test_the_part_is_fed_to_the_guard_for_kinds_one_to_three(kind, part):
    assert sender_policy.change_inputs(kind, 7, part=part)["i2"] == str(part)


@pytest.mark.parametrize("kind", range(4, tau_defs.RULE_CHANGE_KIND_MAX + 1))
def test_an_authority_kind_feeds_the_guard_the_chain_it_is_given(kind):
    assert sender_policy.change_inputs(kind, 7, part=0)["i2"] == "0"
    assert sender_policy.change_inputs(kind, 7, part=3)["i2"] == "3"


def test_the_part_is_a_required_argument():
    with pytest.raises(TypeError):
        sender_policy.change_inputs(1, 7)
    with pytest.raises(TypeError):
        sender_policy.rule_change_blocked(lambda *a: None, ALICE, 1, 0, pool="apply")
    with pytest.raises(TypeError):
        sender_policy.rule_change_state_error(lambda *a: None, ALICE, 1)


# --- the guard sees the right part on every path --------------------------

@pytest.mark.parametrize("part", [1, 2, 3, 4])
def test_request_apply_feeds_the_guard_the_part(evaluators, part):
    req = _request(part=part)
    result, post, _ = _apply(_tx(req), _lm(guard=True))
    assert post.approval_requests.get_rule_change(req.request_id).part == part
    (call,) = _guard_calls(evaluators)
    assert call["i1"] == "1" and call["i2"] == str(part)


def test_a_request_of_an_authority_kind_feeds_zero(evaluators):
    req = _request(KIND_SET_GUARD, text=SET_TEXT)
    _apply(_tx(req), _lm(guard=True))
    (call,) = _guard_calls(evaluators)
    assert call["i1"] == "4" and call["i2"] == "0"


def test_admission_does_not_consult_the_guard_for_a_request(evaluators):
    assert _admit(_tx(_request(part=2)), _lm(guard=True)).is_valid
    assert _guard_calls(evaluators, "admission") == []


@pytest.mark.parametrize("part", [2, 3, 4])
def test_a_vote_feeds_the_guard_the_requests_part(evaluators, part):
    chain = Chain(_lm(guard=True))
    req = _request(part=part)
    chain.block(_tx(req))
    evaluators["apply"].verdict_calls.clear()
    chain.block(_vote(req.request_id))
    calls = _guard_calls(evaluators)
    assert calls and all(c["i2"] == str(part) for c in calls)
    assert chain.entry(req).ready is True or chain.entry(req).status == STATUS_EXECUTED


@pytest.mark.parametrize("part", [2, 3, 4])
def test_the_release_writes_the_requests_part(part):
    chain = Chain(_lm(guard=True))
    req = _request(part=part)
    chain.block(_tx(req))
    chain.block(_vote(req.request_id))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(PART_KEYS[part]) == chain.entry(req).body
    for other in (p for p in (1, 2, 3, 4) if p != part):
        assert chain.clause(PART_KEYS[other]) is None


def test_the_time_escape_writes_the_requests_part(evaluators):
    chain = Chain(_lm(guard=True))
    req = _request(part=3, expire=3000)
    chain.block(_tx(req))
    chain.block(height=HEIGHT + tau_defs.RULE_CHANGE_DELAY_BLOCKS)
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(PART_KEYS[3]) == chain.entry(req).body
    assert chain.clause(PART_KEYS[1]) is None


@pytest.mark.parametrize("door", ["set", "revoke", "accept"])
def test_both_direct_doors_feed_part_one(evaluators, tip_view, door):  # noqa: F811
    doors._install(evaluators, "none")
    doors._admit_door(door, tip_view)
    doors._apply_door(door, doors._lm(door))
    for pool in ("admission", "apply"):
        body, inputs = evaluators[pool].verdict_calls[0]
        assert body == doors.GUARD
        assert inputs["i1"] == doors.KIND[door] and inputs["i2"] == "1"


# --- admission and apply agree --------------------------------------------

def test_setting_part_two_with_no_authority_rule_executes_in_the_same_block():
    req = _request(part=2, approvers={})
    lm = _lm()
    tx = _tx(req)
    assert _admit(tx, lm).is_valid
    result, post, _ = _apply(tx, lm)
    assert tx["tx_id"] in result.accepted_tx_ids
    assert post.approval_requests.get_rule_change(req.request_id).status == STATUS_EXECUTED
    assert post.rule_offers.clause_for(*PART_KEYS[2]) == req.body
    assert post.rule_offers.clause_for(*PART_KEYS[1]) is None


def test_revoking_an_unregistered_part_is_refused_with_the_same_text():
    lm = _parts_lm(1)
    tx = _tx(_request(KIND_REVOKE, part=2, approvers={}))
    admitted = _admit(tx, lm)
    result, post, _ = _apply(tx, lm)
    message = "there is no registered policy part 2 to revoke"
    assert not admitted.is_valid and message in admitted.error
    assert message in _logs(result)
    assert tx["tx_id"] not in result.accepted_tx_ids
    assert post.rule_offers.clause_for(*PART_KEYS[1]) == SET_BODY2


def test_revoking_a_registered_part_is_allowed():
    lm = _parts_lm(1, 2)
    tx = _tx(_request(KIND_REVOKE, part=2, approvers={}))
    assert _admit(tx, lm).is_valid
    result, post, _ = _apply(tx, lm)
    assert tx["tx_id"] in result.accepted_tx_ids
    assert post.rule_offers.clause_for(*PART_KEYS[2]) is None
    assert post.rule_offers.clause_for(*PART_KEYS[1]) == SET_BODY2


def test_part_nine_is_refused_with_the_same_text():
    tx = _tx(_request(part=9))
    admitted = _admit(tx, _lm())
    result, post, _ = _apply(tx)
    message = "part must be an integer 1..8"
    assert not admitted.is_valid and message in admitted.error
    assert message in _logs(result)
    assert tx["tx_id"] not in result.accepted_tx_ids
    assert post.approval_requests.rule_change_requests == {}


def test_the_state_check_refuses_a_part_above_the_cap():
    text = sender_policy.rule_change_state_error(lambda *a: None, ALICE, 1, 9)
    assert text == "policy part must be 1..8"
    assert sender_policy.rule_change_state_error(lambda *a: None, ALICE, 2, 0)
    assert sender_policy.rule_change_state_error(lambda *a: None, ALICE, 1, 8) is None


def test_a_duplicate_names_the_part_in_its_text():
    req = _request(part=2)
    lm = _lm()
    lm.approval_requests.submit_rule_change(req, HEIGHT)
    refused = _admit(_tx(req), lm)
    assert refused.code == "DUPLICATE_REQUEST" and "part" in refused.error


def test_admission_reports_the_part_on_success():
    result = _admit(_tx(_request(part=3)), _lm())
    assert result.is_valid and result.data["part"] == 3
    assert _admit(_tx(_request()), _lm()).data["part"] == 1


# --- a release leaves the other part alone --------------------------------

def test_a_released_change_of_part_one_leaves_part_two_alone():
    lm = _parts_lm(1, 2)
    lm.rule_offers.accepted_clauses[PART_KEYS[2]] = SET_BODY2 + " "
    before = lm.rule_offers.accepted_clauses[PART_KEYS[2]]
    req = _request(part=1, approvers={})
    chain = Chain(lm)
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(PART_KEYS[1]) == req.body
    assert chain.clause(PART_KEYS[2]) == before


def test_a_released_change_of_part_two_leaves_part_one_alone():
    lm = _parts_lm(1, 2)
    before = lm.rule_offers.accepted_clauses[PART_KEYS[1]]
    req = _request(part=2, text=OTHER_TEXT, approvers={})
    chain = Chain(lm)
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(PART_KEYS[2]) == req.body
    assert chain.clause(PART_KEYS[1]) == before


# --- the verdict ------------------------------------------------------

def _evaluator(*, p1="1", p2=None, p3=None, p4=None, pool="apply"):
    ev = MockPolicyEvaluator(pool=pool)
    bodies = {1: ALLOW_BODY, 2: BLOCK_BODY, 3: SET_BODY2, 4: "(o5[t]:bv[24] = { #x000004 }:bv[24])"}
    for part, value in zip((1, 2, 3, 4), (p1, p2, p3, p4)):
        if value is not None:
            ev.set_verdict(bodies[part], value)
    return ev, bodies


def _transfer_lm(parts, bodies):
    lm = ap._lm()
    for part in parts:
        lm.rule_offers.accepted_clauses[(ap.ALICE, tau_defs.policy_part_index(part))] = bodies[part]
    return lm


def test_part_one_allows_and_part_two_blocks_at_apply():
    ev, bodies = _evaluator(p1="1", p2="0")
    sender_policy.set_evaluator("apply", ev)
    tx = sp._transfer_tx(500)
    result, _lm_post, _ = ap._apply([tx], lm=_transfer_lm((1, 2), bodies))
    assert tx["tx_id"] in result.invalid_tx_ids
    assert sp._reason(result, tx) == "user_policy_block"
    assert "in policy part 2" in ap._logs(result)
    assert [b for b, _ in ev.verdict_calls] == [bodies[1], bodies[2]]
    assert ap._balances(result)[ap.ALICE] == 100000


def test_both_parts_allow_at_apply():
    ev, bodies = _evaluator(p1="1", p2="1")
    sender_policy.set_evaluator("apply", ev)
    tx = sp._transfer_tx(500)
    result, _lm_post, _ = ap._apply([tx], lm=_transfer_lm((1, 2), bodies))
    assert tx["tx_id"] in result.accepted_tx_ids
    assert ap._balances(result)[ap.BOB] == 500
    assert [b for b, _ in ev.verdict_calls] == [bodies[1], bodies[2]]


def test_evaluation_is_ascending_and_stops_at_the_first_block():
    ev, bodies = _evaluator(p1="0", p2="0", p3="0")
    sender_policy.set_evaluator("apply", ev)
    tx = sp._transfer_tx(500)
    result, _lm_post, _ = ap._apply([tx], lm=_transfer_lm((1, 2, 3), bodies))
    assert tx["tx_id"] in result.invalid_tx_ids
    assert [b for b, _ in ev.verdict_calls] == [bodies[1]]
    assert "in policy part" not in ap._logs(result)


def test_a_third_part_blocks_after_two_allow():
    ev, bodies = _evaluator(p1="1", p2="1", p3="0")
    sender_policy.set_evaluator("apply", ev)
    tx = sp._transfer_tx(500)
    result, _lm_post, _ = ap._apply([tx], lm=_transfer_lm((1, 2, 3), bodies))
    assert tx["tx_id"] in result.invalid_tx_ids
    assert "in policy part 3" in ap._logs(result)


def test_an_account_with_only_part_two_has_it_enforced():
    ev, bodies = _evaluator(p2="0")
    sender_policy.set_evaluator("apply", ev)
    tx = sp._transfer_tx(500)
    result, _lm_post, _ = ap._apply([tx], lm=_transfer_lm((2,), bodies))
    assert tx["tx_id"] in result.invalid_tx_ids
    assert sp._reason(result, tx) == "user_policy_block"
    assert "in policy part 2" in ap._logs(result)
    ev2, _ = _evaluator(p2="1")
    sender_policy.set_evaluator("apply", ev2)
    tx2 = sp._transfer_tx(500)
    result2, _lm2, _ = ap._apply([tx2], lm=_transfer_lm((2,), bodies))
    assert tx2["tx_id"] in result2.accepted_tx_ids


def _clause_view(bodies_by_index):
    return lambda who, idx: bodies_by_index.get(idx)


def test_admission_refuses_when_part_one_allows_and_part_two_blocks(admission):
    ev, bodies = _evaluator(p1="1", p2="0", pool="admission")
    sender_policy.set_evaluator("admission", ev)
    view = {tau_defs.policy_part_index(1): bodies[1], tau_defs.policy_part_index(2): bodies[2]}
    with patch(sp.ADMISSION_CLAUSE_VIEW, side_effect=_clause_view(view)):
        res = sp._queue()
    assert res["ok"] is False and res["code"] == "TX_REJECTED"
    assert "in policy part 2" in res["message"]
    assert [b for b, _ in ev.verdict_calls] == [bodies[1], bodies[2]]


def test_admission_accepts_when_both_parts_allow(admission):
    ev, bodies = _evaluator(p1="1", p2="1", pool="admission")
    sender_policy.set_evaluator("admission", ev)
    view = {tau_defs.policy_part_index(1): bodies[1], tau_defs.policy_part_index(2): bodies[2]}
    with patch(sp.ADMISSION_CLAUSE_VIEW, side_effect=_clause_view(view)):
        assert sp._queue()["ok"] is True


def test_admission_enforces_an_account_with_only_part_two(admission):
    ev, bodies = _evaluator(p2="0", pool="admission")
    sender_policy.set_evaluator("admission", ev)
    view = {tau_defs.policy_part_index(2): bodies[2]}
    with patch(sp.ADMISSION_CLAUSE_VIEW, side_effect=_clause_view(view)):
        res = sp._queue()
    assert res["ok"] is False and "in policy part 2" in res["message"]


def test_policy_parts_reads_at_most_four_indices_and_never_the_registry():
    seen = []

    def clause_for(who, idx):
        seen.append(idx)
        return {5: "a", 0xFFFF0003: "c"}.get(idx)

    assert sender_policy.policy_parts(clause_for, ALICE) == [(1, "a"), (3, "c")]
    assert seen == tau_defs.policy_part_indices()
    assert sender_policy.policy_blocks([], {}, pool="apply") == (False, "")


# --- the parked transfer and the preview ---------------------------------

def test_a_parked_transfer_is_measured_against_every_part():
    ev, bodies = _evaluator(p1="1", p2="0")
    sender_policy.set_evaluator("apply", ev)
    req = ap._request(amount=500)
    result, lm, _ = ap._apply([ap.request_tx(req)], lm=_transfer_lm((1, 2), bodies))
    assert lm.approval_requests.get_request(req.request_id) is not None
    assert "Approval request parked" in ap._logs(result)
    assert [b for b, _ in ev.verdict_calls] == [bodies[1], bodies[2]]


def test_a_parked_transfer_that_every_part_allows_is_refused_as_ungated():
    ev, bodies = _evaluator(p1="1", p2="1")
    sender_policy.set_evaluator("apply", ev)
    req = ap._request(amount=500)
    result, lm, _ = ap._apply([ap.request_tx(req)], lm=_transfer_lm((1, 2), bodies))
    assert lm.approval_requests.get_request(req.request_id) is None
    assert "allows this transfer with no votes" in ap._logs(result)


def _preview(draft, view, evaluator):
    sender_policy.set_evaluator("admission", evaluator)
    with patch(sp.ADMISSION_CLAUSE_VIEW, side_effect=_clause_view(view)), \
            patch("tau_manager.communicate_with_tau_multi", side_effect=rpc._fake_policy), \
            patch("tau_manager.tau_ready") as ready:
        ready.is_set.return_value = True
        return getapprovalpreview.execute("getapprovalpreview " + draft, None)


def test_the_preview_agrees_with_the_parked_transfer_on_every_part(temp_database):
    rpc._activate()
    rpc._persist()
    view_two = {tau_defs.policy_part_index(1): ALLOW_BODY, tau_defs.policy_part_index(2): BLOCK_BODY}
    ev, _ = _evaluator(p1="1", p2="0", pool="admission")
    blocked = rpc._data(_preview(rpc._draft(500, {18: rpc.AUTH}), view_two, ev))
    assert blocked["satisfiable"] is False and blocked["required_slots"] is None
    assert [b for b, _ in ev.verdict_calls][:2] == [ALLOW_BODY, BLOCK_BODY]

    ev_ok, _ = _evaluator(p1="1", p2="1", pool="admission")
    allowed = rpc._data(_preview(rpc._draft(500, {18: rpc.AUTH}), view_two, ev_ok))
    assert allowed["needs_no_approval"] is True


def test_the_preview_of_a_rule_change_feeds_the_drafts_part(evaluators, temp_database):
    rpc._activate()
    rpc._persist()
    draft = json.dumps({
        "request_type": "rule_change", "sender_pubkey": ALICE, "kind": 1, "part": 3,
        "rule_text": SET_TEXT, "approvers": {"18": BOB}})
    with patch(sp.ADMISSION_CLAUSE_VIEW, side_effect=_clause_view(
            {tau_defs.RULE_CHANGE_GUARD_INDEX: GUARD_BODY})):
        resp = getapprovalpreview.execute("getapprovalpreview " + draft, None)
    assert rpc._data(resp)["available"] is True
    calls = _guard_calls(evaluators, "admission")
    assert calls and all(c["i2"] == "3" for c in calls)


def test_the_preview_refuses_a_malformed_part(temp_database):
    rpc._activate()
    rpc._persist()
    draft = json.dumps({"request_type": "rule_change", "sender_pubkey": ALICE,
                        "kind": 1, "part": 9, "rule_text": SET_TEXT, "approvers": {}})
    resp = getapprovalpreview.execute("getapprovalpreview " + draft, None)
    assert rpc._err(resp)["code"] == "INVALID_PARAMS"


# --- one part: pinned root, label, detail ---------------------------------

def test_a_one_part_account_keeps_its_registry_root():
    assert ClauseRegistry({(PIN_PUBKEY, 5): PIN_BODY}).root().hex() == PIN_ROOT


def test_the_label_of_part_one_is_unchanged_and_the_others_are_new():
    assert clause_corpus_label(PIN_PUBKEY, 5) == "clause_" + "ab" * 5 + "_o5"
    assert clause_corpus_label(PIN_PUBKEY, tau_defs.policy_part_index(2)) == \
        "clause_" + "ab" * 5 + "_o5_part2"
    assert clause_corpus_label(PIN_PUBKEY, tau_defs.policy_part_index(4)) == \
        "clause_" + "ab" * 5 + "_o5_part4"


def test_a_one_part_verdict_detail_is_the_clauses_own():
    ev, bodies = _evaluator(p1="0")
    sender_policy.set_evaluator("apply", ev)
    assert sender_policy.policy_blocks([(1, bodies[1])], {1: "5"}, pool="apply") == (True, "0")
    assert sender_policy.clause_blocks(bodies[1], {1: "5"}, pool="apply") == (True, "0")
    ev2, bodies2 = _evaluator(p1="1", p2="0")
    sender_policy.set_evaluator("apply", ev2)
    assert sender_policy.policy_blocks(
        [(1, bodies2[1]), (2, bodies2[2])], {1: "5"}, pool="apply") == (True, "0 in policy part 2")


def test_the_registry_root_depends_on_which_part_holds_a_clause():
    one = ClauseRegistry({(PIN_PUBKEY, tau_defs.policy_part_index(1)): PIN_BODY})
    two = ClauseRegistry({(PIN_PUBKEY, tau_defs.policy_part_index(2)): PIN_BODY})
    assert one.root() != two.root()


# --- siblings ------------------------------------------------------------

def _siblings(lm):
    transfer = _transfer_req(0)
    assert lm.approval_requests.submit_request(transfer)
    other = _request(KIND_SET, seq=7, text=OTHER_TEXT, approvers={}, expire=3000)
    assert lm.approval_requests.submit_rule_change(other, HEIGHT)
    return transfer, other


def test_a_part_write_fails_open_transfer_requests_and_leaves_rule_changes_open():
    lm = _lm()
    transfer, other = _siblings(lm)
    req = _request(part=2, approvers={})
    chain = Chain(lm)
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert transfer.request_id not in chain.book.open_requests
    assert chain.book.terminal_status[transfer.request_id] == STATUS_FAILED
    assert chain.entry(other).status == STATUS_OPEN


def test_an_authority_write_still_fails_every_open_rule_change_sibling():
    lm = _lm()
    transfer, other = _siblings(lm)
    req = _request(KIND_SET_GUARD, text=SET_TEXT, approvers={})
    chain = Chain(lm)
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert transfer.request_id in chain.book.open_requests
    assert chain.entry(other).status == STATUS_FAILED


# --- offers --------------------------------------------------------------

def test_an_accepted_offer_with_part_two_registers_part_two_only():
    lm = _parts_lm(1, offer=True)
    before = lm.rule_offers.accepted_clauses[PART_KEYS[1]]
    req = _request(KIND_ACCEPT, part=2, approvers={})
    chain = Chain(lm)
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(PART_KEYS[2]) is not None
    assert chain.clause(PART_KEYS[1]) == before


def test_the_direct_offer_accept_still_writes_part_one(tip_view):  # noqa: F811
    lm = screen_h._lifecycle(slots=True, open_offer=OFFER_TEXT)
    lm.rule_offers.accepted_clauses[(screen_h.ALICE, tau_defs.policy_part_index(2))] = SET_BODY2
    result, post, _ = screen_h._apply(screen_h._accept_tx(OFFER_TEXT), lm)
    assert post.rule_offers.clause_for(screen_h.ALICE, 5) is not None
    assert post.rule_offers.clause_for(
        screen_h.ALICE, tau_defs.policy_part_index(2)) == SET_BODY2


def test_submit_decision_writes_the_named_part_and_returns_its_index():
    lm = screen_h._lifecycle(slots=True, open_offer=OFFER_TEXT)
    offers = lm.rule_offers
    offer_id = next(iter(offers.offered))
    decision = RuleOfferDecision(
        offer_id=offer_id, actor_pubkey=screen_h.ALICE, accept=True,
        rule_text=OFFER_TEXT)
    assert offers.submit_decision(decision, 3) == tau_defs.policy_part_index(3)
    assert offers.clause_for(screen_h.ALICE, tau_defs.policy_part_index(3)) is not None
    assert offers.clause_for(screen_h.ALICE, 5) is None


def test_submit_decision_refuses_a_part_outside_the_cap():
    lm = screen_h._lifecycle(slots=True, open_offer=OFFER_TEXT)
    offers = lm.rule_offers
    offer_id = next(iter(offers.offered))
    decision = RuleOfferDecision(
        offer_id=offer_id, actor_pubkey=screen_h.ALICE, accept=True,
        rule_text=OFFER_TEXT)
    with pytest.raises(ValueError):
        offers.submit_decision(decision, 9)
    assert offer_id in offers.offered
    assert offer_id not in offers.resolved
    assert not offers.accepted_clauses


@pytest.mark.parametrize("target", [
    tau_defs.policy_part_index(2),
    tau_defs.authority_index(1),
    tau_defs.RULE_CHANGE_GUARD_INDEX,
    7,
])
def test_an_offer_normalizing_to_another_target_registers_nothing(monkeypatch, target):
    lm = screen_h._lifecycle(slots=True, open_offer=OFFER_TEXT)
    offers = lm.rule_offers
    offer_id = next(iter(offers.offered))
    monkeypatch.setattr(rule_offers, "normalize_offer_rule_text", lambda _t: ("x", target))
    decision = RuleOfferDecision(
        offer_id=offer_id, actor_pubkey=screen_h.ALICE, accept=True,
        rule_text=OFFER_TEXT)
    with pytest.raises(RuleOfferShapeError):
        offers.submit_decision(decision)
    assert not offers.accepted_clauses


# --- the guard screen ----------------------------------------------------

def _guard_text(condition):
    return f"always ( ({condition}) ? {_ON} : {_OFF} )."


I2_OK = "i2[t]:bv[24] = { #x000002 }:bv[24]"
I2_BAD = {
    "bv16": "i2[t]:bv[16] = { #x0002 }:bv[16]",
    "untyped": "i2[t] = { #x000002 }:bv[24]",
    "mixed": "i2[t]:bv[24] = { #x000002 }:bv[24] && i2[t]:bv[16] = { #x0002 }:bv[16]",
}


def _body(text):
    return text[len("always ( "):-len(" ).")]


def test_a_guard_reading_the_part_typed_bv24_is_accepted():
    body = _body(_guard_text(I2_OK))
    assert _screen_guard_domains(body) is None
    request = _request(KIND_SET_GUARD, text=_guard_text(I2_OK), approvers={})
    assert _admit(_tx(request), _lm()).is_valid
    result, post, _ = _apply(_tx(request))
    assert _tx(request)["tx_id"] in result.accepted_tx_ids


@pytest.mark.parametrize("name", I2_BAD)
def test_a_guard_whose_part_is_not_bv24_is_refused_at_admission_and_apply(name):
    text = _guard_text(I2_BAD[name])
    error = _screen_guard_domains(_body(text))
    assert error is not None
    if name != "untyped":
        assert "i2" in error and "bv[24]" in error
    request = _request(KIND_SET_GUARD, text=text, approvers={})
    tx = _tx(request)
    assert not _admit(tx, _lm()).is_valid
    result, post, _ = _apply(tx)
    assert tx["tx_id"] not in result.accepted_tx_ids
    assert post.approval_requests.rule_change_requests == {}


def test_the_guard_screen_names_the_stream_and_the_width():
    error = _screen_guard_domains(_body(_guard_text(I2_BAD["bv16"])))
    assert error == "Rule-change guards: every mention of i2 must be written i2[t]:bv[24]"


def test_a_policy_body_may_still_type_i2_at_another_width():
    body = _body(_guard_text(I2_BAD["bv16"]))
    assert _screen_clause_domains(body) is None
    assert _screen_clause_domains(_body(_guard_text(I2_OK))) is None


def test_the_guard_screen_still_refuses_streams_that_are_not_readable():
    assert "i13" in _screen_guard_domains(_body(BAD_GUARD_TEXT))


# --- the evaluator never sees a part it was not asked about --------------------

def test_a_request_naming_a_part_does_not_consult_other_parts_clauses(evaluators):
    lm = _parts_lm(1, 2, guard=True)
    _apply(_tx(_request(part=2)), lm)
    bodies = {body for body, _ in evaluators["apply"].verdict_calls}
    assert bodies == {GUARD_BODY}
    assert GUARD_KEY in lm.rule_offers.accepted_clauses
