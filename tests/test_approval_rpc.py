"""Read RPCs for co-signature approvals.

The inbox is the interesting one. A request declares only the approvers its
amount requires, so `incoming` being EMPTY for an account is the tier scoping
working -- an approver whose vote a given amount does not need must not see it.
Both directions are asserted, because only checking that the right approver sees
it would pass just as happily if everyone saw everything.

The two discovery RPCs are advisory: they exist because a client must declare the
right approver set, the wallet that wrote the rule knows it and a fresh CLI does
not, and guessing means over-declaring.
"""
import hashlib
import json

import pytest
from unittest.mock import patch

import api_response
import chain_state
import db
import tau_admission
import tau_defs
from commands import (
    getapprovalpreview,
    getapprovalrequest,
    getapprovalrequests,
    getapprovalslots,
    getrequestid,
)
from consensus.governance import ConsensusLifecycleManager
from consensus.approvals import (
    MAX_PREVIEW_SLOTS,
    STATUS_EXECUTED,
    ApprovalRequest,
    ApprovalRequestLifecycleManager,
    TransferVote,
)

A = "1a" * 48          # sender
B = "2b" * 48          # recipient
AUTH = "aa" * 48
SCAN = "bb" * 48
PARTNER = "cc" * 48
STRANGER = "de" * 48

CLAUSE = (
    "( (i1[t]:bv[24] > { #x0003e8 }:bv[24] && !(i18[t]:bv[384] = { #x" + AUTH + " }:bv[384]))"
    " || (i1[t]:bv[24] > { #x002710 }:bv[24] && !(i19[t]:bv[384] = { #x" + SCAN + " }:bv[384]))"
    " ? (o5[t]:bv[24] = { #x000000 }:bv[24]) : (o5[t]:bv[24] = { #x000001 }:bv[24]) )"
)


@pytest.fixture(autouse=True)
def _tip_lifecycle(monkeypatch):
    monkeypatch.setattr(chain_state, "_lifecycle_manager", ConsensusLifecycleManager())


def _activate(on=True):
    db.set_chain_state_value("approval_slots_active", "1" if on else "0")
    if on:
        chain_state._lifecycle_manager.activate_approval_slots()


def _request(amount=200000, seq=1, approvers=None, customs=None, sender=A):
    return ApprovalRequest(
        sender_pubkey=sender, recipient_pubkey=B, amount=amount, sequence_number=seq,
        expire_at_height=900,
        approvers=approvers if approvers is not None else {18: AUTH, 19: SCAN},
        custom_inputs=customs or {},
    )


def _persist(*requests, votes=()):
    """Write requests straight to the table, as a mined block would."""
    mgr = ApprovalRequestLifecycleManager()
    for r in requests:
        mgr.submit_request(r)
    for v in votes:
        mgr.commit_vote(v)
    db.save_canonical_state_atomically(
        head_hash="h", head_num=1, balances={A: 100000}, sequences={A: 1},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[],
        approval_requests=mgr.snapshot_requests(), approval_slots_active=True,
    )
    return mgr


def _data(resp):
    parsed = json.loads(resp)
    assert parsed.get("status") == "ok", parsed
    return parsed["data"]


def _err(resp):
    parsed = json.loads(resp)
    assert parsed.get("status") == "error", parsed
    return parsed["error"]


# --- the activation gate -----------------------------------------------------

@pytest.mark.parametrize("mod,cmd", [
    (getapprovalrequests, "getapprovalrequests " + A),
    (getapprovalrequest, "getapprovalrequest " + "ab" * 32),
    (getapprovalslots, "getapprovalslots " + A),
])
def test_read_rpcs_report_inactive(temp_database, mod, cmd):
    _activate(False)
    assert _err(mod.execute(cmd, None))["code"] == "FEATURE_INACTIVE"


# --- the inbox, in both directions ------------------------------------------

def test_the_inbox_holds_only_declared_approvers(temp_database):
    _activate()
    req = _request(approvers={18: AUTH})
    _persist(req)

    seen = _data(getapprovalrequests.execute("getapprovalrequests " + AUTH + " in", None))
    assert [r["request_id"] for r in seen["incoming"]] == [req.request_id_hex]

    # The scoping IS the point: an approver this amount does not need sees nothing.
    for other in (SCAN, PARTNER, STRANGER):
        empty = _data(getapprovalrequests.execute(
            "getapprovalrequests " + other + " in", None))
        assert empty["incoming"] == [], f"{other[:6]} should not be notified"


def test_outgoing_lists_the_senders_own_requests(temp_database):
    _activate()
    req = _request()
    _persist(req)
    mine = _data(getapprovalrequests.execute("getapprovalrequests " + A + " out", None))
    assert [r["request_id"] for r in mine["outgoing"]] == [req.request_id_hex]
    theirs = _data(getapprovalrequests.execute(
        "getapprovalrequests " + STRANGER + " out", None))
    assert theirs["outgoing"] == []


def test_approver_state_distinguishes_awaiting_approved_and_declined(temp_database):
    _activate()
    req = _request(approvers={18: AUTH, 19: SCAN, 20: PARTNER})
    _persist(req, votes=[
        TransferVote(request_id=req.request_id, voter_pubkey=AUTH, approve=True),
        TransferVote(request_id=req.request_id, voter_pubkey=SCAN, approve=False),
    ])
    row = _data(getapprovalrequests.execute(
        "getapprovalrequests " + AUTH + " in", None))["incoming"][0]
    assert row["approvers"]["18"]["state"] == "approved"
    assert row["approvers"]["19"]["state"] == "declined"
    assert row["approvers"]["20"]["state"] == "awaiting"


def test_custom_inputs_are_surfaced_to_the_approver(temp_database):
    """A comment to a partner is the point of the field."""
    _activate()
    req = _request(customs={26: "rent for Q3"})
    _persist(req)
    row = _data(getapprovalrequests.execute(
        "getapprovalrequests " + AUTH + " in", None))["incoming"][0]
    assert row["custom_inputs"]["26"] == "rent for Q3"


def test_a_bad_address_is_rejected(temp_database):
    _activate()
    assert _err(getapprovalrequests.execute("getapprovalrequests nothex", None))["code"] \
        == "INVALID_PARAMS"


def test_a_bad_role_is_rejected(temp_database):
    _activate()
    assert _err(getapprovalrequests.execute(
        "getapprovalrequests " + A + " sideways", None))["code"] == "INVALID_PARAMS"


# --- one request in full ----------------------------------------------------

def test_a_single_request_reports_who_is_still_holding_it_up(temp_database):
    _activate()
    req = _request(approvers={18: AUTH, 19: SCAN})
    _persist(req, votes=[TransferVote(request_id=req.request_id,
                                      voter_pubkey=AUTH, approve=True)])
    row = _data(getapprovalrequest.execute(
        "getapprovalrequest " + req.request_id_hex, None))
    assert row["awaiting_slots"] == [19]
    assert row["all_answered"] is False
    assert row["status"] == "open"


def test_an_unknown_request_is_reported(temp_database):
    _activate()
    _persist()
    assert _err(getapprovalrequest.execute(
        "getapprovalrequest " + "ab" * 32, None))["code"] == "REQUEST_UNKNOWN"


# --- the id calculator ------------------------------------------------------

def test_the_request_id_matches_the_canonical_computation(temp_database):
    req = _request()
    payload = json.dumps({
        "sender_pubkey": A, "recipient_pubkey": B, "amount": req.amount,
        "sequence_number": req.sequence_number,
        "expire_at_height": req.expire_at_height,
        "approvers": {"18": AUTH, "19": SCAN},
    })
    data = _data(getrequestid.execute("getrequestid " + payload, None))
    assert data["request_id"] == req.request_id_hex
    assert "shape_error" not in data


def test_the_id_calculator_reports_shape_problems_without_failing(temp_database):
    """The id is still well defined, and a client computing it up front may not
    have chosen an expiry height yet."""
    payload = json.dumps({
        "sender_pubkey": A, "recipient_pubkey": B, "amount": 5000,
        "sequence_number": 1, "expire_at_height": 0, "approvers": {},
    })
    data = _data(getrequestid.execute("getrequestid " + payload, None))
    assert data["request_id"]
    assert "at least one approver" in data["shape_error"]


def test_the_id_calculator_tolerates_quoted_json(temp_database):
    payload = json.dumps({
        "sender_pubkey": A, "recipient_pubkey": B, "amount": 5000,
        "sequence_number": 1, "expire_at_height": 900, "approvers": {"18": AUTH},
    })
    quoted = _data(getrequestid.execute("getrequestid '" + payload + "'", None))
    plain = _data(getrequestid.execute("getrequestid " + payload, None))
    assert quoted["request_id"] == plain["request_id"]


# --- advisory: who sits in which slot ---------------------------------------

def test_slots_are_read_from_the_registered_clause(temp_database):
    _activate()
    db.save_canonical_state_atomically(
        head_hash="h", head_num=1, balances={}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[],
        rule_clauses=[{"acceptor_pubkey": A, "target_stream": 5, "clause_body": CLAUSE}],
        approval_slots_active=True,
    )
    data = _data(getapprovalslots.execute("getapprovalslots " + A, None))
    assert data["advisory"] is True
    assert data["has_clause"] is True
    assert data["clause_sha256"] == hashlib.sha256(CLAUSE.encode("utf-8")).hexdigest()
    assert data["slots"] == {"18": AUTH, "19": SCAN}


def test_an_unreadable_clause_returns_an_empty_map_not_an_error(temp_database):
    """Never consensus-binding, so an unrecognised shape must degrade, not fail:
    the client falls back to explicit flags."""
    _activate()
    unreadable = "(o5[t]:bv[24] = { #x000000 }:bv[24])"
    db.save_canonical_state_atomically(
        head_hash="h", head_num=1, balances={}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[],
        rule_clauses=[{"acceptor_pubkey": A, "target_stream": 5,
                       "clause_body": unreadable}],
        approval_slots_active=True,
    )
    data = _data(getapprovalslots.execute("getapprovalslots " + A, None))
    assert data["slots"] == {} and data["unreadable"] is True
    assert data["clause_sha256"] == hashlib.sha256(unreadable.encode("utf-8")).hexdigest()


def test_no_clause_at_all(temp_database):
    _activate()
    _persist()
    data = _data(getapprovalslots.execute("getapprovalslots " + A, None))
    assert data["has_clause"] is False and data["clause_sha256"] is None and data["slots"] == {}


# --- advisory: which approvers does this transfer need ----------------------

def _draft(amount, approvers):
    return json.dumps({
        "sender_pubkey": A, "recipient_pubkey": B, "amount": amount,
        "approvers": {str(k): v for k, v in approvers.items()},
    })


def _fake_policy(**kwargs):
    """A tier-1 policy: over 1000 needs slot 18 filled with AUTH."""
    vals = kwargs.get("input_stream_values") or {}
    amount = int(str(vals.get(1, "0")) or 0)
    blocked = amount > 1000 and AUTH not in str(vals.get(18, "0"))
    return {1: str(amount), 5: "0" if blocked else "1"}


def test_the_preview_returns_the_minimal_required_set(temp_database):
    _activate()
    _persist()
    with patch("tau_manager.communicate_with_tau_multi", side_effect=_fake_policy), \
         patch("tau_manager.tau_ready") as ready:
        ready.is_set.return_value = True
        data = _data(getapprovalpreview.execute(
            "getapprovalpreview " + _draft(5000, {18: AUTH, 19: SCAN}), None))
    assert data["required_slots"] == [18], data
    assert data["satisfiable"] is True
    assert data["needs_no_approval"] is False


def test_the_preview_says_when_no_approval_is_needed(temp_database):
    _activate()
    _persist()
    with patch("tau_manager.communicate_with_tau_multi", side_effect=_fake_policy), \
         patch("tau_manager.tau_ready") as ready:
        ready.is_set.return_value = True
        data = _data(getapprovalpreview.execute(
            "getapprovalpreview " + _draft(500, {18: AUTH}), None))
    assert data["required_slots"] == [] and data["needs_no_approval"] is True


def test_the_preview_reports_an_unsatisfiable_policy(temp_database):
    """"Your own rule will never let this through" is exactly what a wallet wants
    to know before parking funds."""
    _activate()
    _persist()
    with patch("tau_manager.communicate_with_tau_multi",
               side_effect=lambda **k: {5: "0"}), \
         patch("tau_manager.tau_ready") as ready:
        ready.is_set.return_value = True
        data = _data(getapprovalpreview.execute(
            "getapprovalpreview " + _draft(5000, {18: AUTH}), None))
    assert data["satisfiable"] is False and data["required_slots"] is None


def test_the_preview_refuses_to_guess_above_the_subset_cap(temp_database):
    _activate()
    _persist()
    too_many = {18 + i: ("%02x" % (i + 1)) * 48 for i in range(MAX_PREVIEW_SLOTS + 1)}
    data = _data(getapprovalpreview.execute(
        "getapprovalpreview " + _draft(5000, too_many), None))
    assert data["available"] is False
    assert str(MAX_PREVIEW_SLOTS) in data["reason"]


def test_the_preview_needs_the_engine(temp_database):
    _activate()
    _persist()
    with patch("tau_manager.tau_ready") as ready:
        ready.is_set.return_value = False
        assert _err(getapprovalpreview.execute(
            "getapprovalpreview " + _draft(5000, {18: AUTH}), None))["code"] \
            == "TAU_UNAVAILABLE"


# --- the preview under worker-backed authority ------------------------------

class _FakeContext:
    """Stands in for an admission context: records steps, answers o5 from a policy."""

    def __init__(self, policy=_fake_policy, fail=None):
        self.steps = []
        self.disposed = False
        self._policy = policy
        self._fail = fail

    def step(self, inputs):
        self.steps.append(dict(inputs))
        if self._fail is not None:
            raise self._fail
        return self._policy(input_stream_values=inputs)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.disposed = True
        return False


def _preview_under_authority(draft, *, context=None, open_error=None):
    ctx = context or _FakeContext()

    def _open(**kwargs):
        assert kwargs.get("label") == "approval_preview"
        if open_error is not None:
            raise open_error
        return ctx

    with patch("tau_admission.enabled", return_value=True), \
         patch("tau_admission.open_context", side_effect=_open), \
         patch("tau_manager.communicate_with_tau_multi",
               side_effect=AssertionError("in-process interpreter stepped")), \
         patch("tau_manager.tau_ready") as ready:
        ready.is_set.return_value = True
        resp = getapprovalpreview.execute("getapprovalpreview " + draft, None)
    return resp, ctx


def test_the_preview_steps_a_context_under_authority(temp_database):
    _activate()
    _persist()
    resp, ctx = _preview_under_authority(_draft(5000, {18: AUTH, 19: SCAN}))
    data = _data(resp)
    assert data["required_slots"] == [18], data
    assert data["required_approvers"] == {"18": AUTH}
    assert data["probes"] == len(ctx.steps) == 3
    assert ctx.disposed


def test_the_preview_under_authority_matches_the_in_process_answer(temp_database):
    _activate()
    _persist()
    for amount, approvers in ((5000, {18: AUTH, 19: SCAN}), (500, {18: AUTH}),
                              (5000, {18: AUTH})):
        draft = _draft(amount, approvers)
        authority, _ctx = _preview_under_authority(draft)
        with patch("tau_manager.communicate_with_tau_multi", side_effect=_fake_policy), \
             patch("tau_manager.tau_ready") as ready:
            ready.is_set.return_value = True
            in_process = getapprovalpreview.execute("getapprovalpreview " + draft, None)
        assert _data(authority) == _data(in_process)


def test_the_context_is_fed_the_inputs_an_admission_step_is(temp_database):
    _activate()
    _persist()
    _resp, ctx = _preview_under_authority(_draft(5000, {18: AUTH}))
    first, last = ctx.steps[0], ctx.steps[-1]
    assert first[3] == "{ #x" + A + " }:bv[384]"
    assert first[4] == "{ #x" + B + " }:bv[384]"
    assert first[12] == first[3]
    assert 5 in first
    for slot in tau_defs.approval_slot_indices():
        assert first[slot] == "0"
    assert last[18] == "{ #x" + AUTH + " }:bv[%d]" % tau_defs.APPROVAL_SLOT_BV_WIDTH


@pytest.mark.parametrize("balance", [
    0, 100000, tau_defs.MAX_TRANSFER_VALUE, tau_defs.MAX_TRANSFER_VALUE + 1, 10**30,
])
def test_the_preview_i2_is_the_admission_i2(temp_database, monkeypatch, balance):
    from commands.sendtx import _admission_i2

    _activate()
    _persist()
    monkeypatch.setitem(chain_state._balances, A, balance)
    assert chain_state.get_committed_spendable_balance(A) == balance
    _resp, ctx = _preview_under_authority(_draft(5000, {18: AUTH}))
    assert ctx.steps
    for step in ctx.steps:
        assert step[2] == _admission_i2(A)
        assert step[2] == str(min(balance, tau_defs.MAX_TRANSFER_VALUE))


def _draft_with_customs(customs):
    draft = json.loads(_draft(5000, {18: AUTH}))
    draft["custom_inputs"] = customs
    return json.dumps(draft)


_BELOW = "is below i26; lower streams are reserved or are approval slots"


def _not_an_index(key):
    return f"custom_inputs key {key!r} is not a stream index"


@pytest.mark.parametrize("customs,reason", [
    *[({key: "7"}, f"custom input i{int(key)} {_BELOW}") for key in (
        "0", "1", "2", "3", "5", "6", "11", "12", "13", "14", "16", "17",
        "18", "25")],
    *[({key: "7"}, _not_an_index(key)) for key in ("012", "-3")],
    ({str(26 + i): "7" for i in range(9)}, "more than 8 custom inputs"),
    ({"26": "x" * 257}, "custom input i26 exceeds 256 bytes"),
    ({"26": "x" * 257, "13": "7"}, f"custom input i13 {_BELOW}"),
    ({"4294967295": "7"}, "custom input i4294967295 is above i4294967294"),
])
def test_the_preview_refuses_what_a_request_refuses(temp_database, customs, reason):
    _activate()
    _persist()
    resp, ctx = _preview_under_authority(_draft_with_customs(customs))
    error = _err(resp)
    assert error["code"] == "INVALID_PARAMS"
    assert error["message"] == reason
    assert ctx.steps == []


_BAD_VALUE = "custom_inputs value of stream 26 must be an integer or a string"
_VALUES = [True, False, None, 1.5, [1], {"x": 1}, 7, -7, "7", "", "x" * 256, "x" * 257]


@pytest.mark.parametrize("customs,reason", [
    *[(customs, _BAD_VALUE) for customs in (
        {"26": True}, {"26": None}, {"26": 1.5}, {"26": [1]}, {"26": {"x": 1}},
        {"27": "7", "26": None})],
    ({"026": False}, _not_an_index("026")),
])
def test_the_preview_refuses_a_custom_input_value_a_request_refuses(
        temp_database, customs, reason):
    _activate()
    _persist()
    resp, ctx = _preview_under_authority(_draft_with_customs(customs))
    error = _err(resp)
    assert error["code"] == "INVALID_PARAMS"
    assert error["message"] == reason
    assert ctx.steps == []


@pytest.mark.parametrize("customs,answer", [
    ({"26": "a", "026": "b"}, _not_an_index("026")),
    ([], "custom_inputs must be an object"),
    ([["26", "1"]], "custom_inputs must be an object"),
    (None, None), ({}, None),
])
def test_the_preview_reads_the_custom_input_map_as_a_request(
        temp_database, customs, answer):
    _activate()
    _persist()
    resp, ctx = _preview_under_authority(_draft_with_customs(customs))
    if answer is None:
        assert _data(resp)["required_slots"] == [18]
    else:
        error = _err(resp)
        assert (error["code"], error["message"]) == ("INVALID_PARAMS", answer)
        assert ctx.steps == []


@pytest.mark.parametrize("value", _VALUES, ids=repr)
def test_the_preview_and_a_request_take_the_same_custom_input_values(
        temp_database, value):
    from consensus.approvals import parse_approval_request, validate_request_shape

    tx = {"tx_type": "approval_request", "sender_pubkey": A, "sequence_number": 1,
          "recipient_pubkey": B, "amount": 5000, "expire_at_height": 900,
          "approvers": {"18": AUTH}, "custom_inputs": {"26": value}}
    request = parse_approval_request(tx)
    request_takes = (request is not None
                     and validate_request_shape(request, next_height=100) is None)
    _activate()
    _persist()
    resp, ctx = _preview_under_authority(_draft_with_customs({"26": value}))
    assert (json.loads(resp)["status"] == "ok") is request_takes


@pytest.mark.parametrize("customs", [
    {"26": "7"}, {"26": 7}, {"1000": 7}, {"26": "x" * 256},
    {str(26 + i): "7" for i in range(8)},
])
def test_the_preview_feeds_a_request_custom_input(temp_database, customs):
    _activate()
    _persist()
    resp, ctx = _preview_under_authority(_draft_with_customs(customs))
    assert _data(resp)["required_slots"] == [18]
    assert ctx.steps
    for key, value in customs.items():
        assert all(step[int(key)] == str(value) for step in ctx.steps)


def test_the_preview_checks_the_feature_before_the_custom_inputs(temp_database):
    _persist()
    resp, ctx = _preview_under_authority(_draft_with_customs({"3": "7"}))
    assert _err(resp)["code"] == "FEATURE_INACTIVE"
    assert ctx.steps == []


def test_the_preview_refuses_a_bad_custom_input_value_in_the_draft_parse(temp_database):
    _persist()
    resp, ctx = _preview_under_authority(_draft_with_customs({"26": True}))
    error = _err(resp)
    assert (error["code"], error["message"]) == ("INVALID_PARAMS", _BAD_VALUE)
    assert ctx.steps == []


def test_the_preview_under_authority_reports_a_blocking_policy(temp_database):
    _activate()
    _persist()
    ctx = _FakeContext(policy=lambda **k: {5: "0"})
    data = _data(_preview_under_authority(_draft(5000, {18: AUTH}), context=ctx)[0])
    assert data["satisfiable"] is False and data["required_slots"] is None


@pytest.mark.parametrize("make_exc", [
    lambda: tau_admission.AdmissionUnavailable("every context is busy"),
    lambda: tau_admission.AdmissionTimeout("budget ran out"),
])
def test_an_unavailable_context_is_no_answer_not_a_wrong_one(temp_database, make_exc):
    _activate()
    _persist()
    resp, _ctx = _preview_under_authority(
        _draft(5000, {18: AUTH}), open_error=make_exc())
    data = _data(resp)
    assert data["advisory"] is True and data["available"] is False
    assert "reason" in data and "required_slots" not in data


@pytest.mark.parametrize("make_exc", [
    lambda: tau_admission.AdmissionTimeout("budget ran out"),
    lambda: tau_admission.StepRefused("inputs refused"),
])
def test_a_step_failure_in_the_context_is_no_answer(temp_database, make_exc):
    _activate()
    _persist()
    ctx = _FakeContext(fail=make_exc())
    resp, ctx = _preview_under_authority(_draft(5000, {18: AUTH}), context=ctx)
    data = _data(resp)
    assert data["advisory"] is True and data["available"] is False
    assert ctx.disposed


def test_the_in_process_step_refuses_under_authority():
    with patch("tau_admission.enabled", return_value=True):
        with pytest.raises(RuntimeError):
            getapprovalpreview._step({1: "1"})


# --- gossip routing ---------------------------------------------------------
#
# Publishing to the wrong topic silently drops the transaction at EVERY peer,
# because each topic's handler enforces its own allow-list. That is exactly what
# used to happen to consensus_rule_vote. So the routing table and the snapshot
# set are asserted rather than assumed.

def test_approval_types_route_to_their_own_topic():
    from network.protocols import TAU_GOSSIP_TOPIC_APPROVALS
    from network.service import NetworkService

    for tx_type in ("approval_request", "transfer_vote"):
        assert NetworkService.topic_for_tx_type(tx_type) == TAU_GOSSIP_TOPIC_APPROVALS


def test_existing_routing_is_unchanged():
    from network.protocols import (
        TAU_GOSSIP_TOPIC_GOVERNANCE,
        TAU_GOSSIP_TOPIC_RULES,
        TAU_GOSSIP_TOPIC_TRANSACTIONS,
    )
    from network.service import NetworkService

    assert NetworkService.topic_for_tx_type("user_tx") == TAU_GOSSIP_TOPIC_TRANSACTIONS
    assert NetworkService.topic_for_tx_type("rule_offer") == TAU_GOSSIP_TOPIC_RULES
    assert NetworkService.topic_for_tx_type("consensus_rule_vote") == TAU_GOSSIP_TOPIC_GOVERNANCE
    assert NetworkService.topic_for_tx_type(None) == TAU_GOSSIP_TOPIC_TRANSACTIONS


def test_approval_types_are_in_the_mempool_snapshot_set():
    """Missing from here and a newly connected peer never learns about a parked
    request until it is mined -- which for a vote is too late to matter."""
    from network.service import _SNAPSHOT_TX_TYPES

    assert {"approval_request", "transfer_vote"} <= _SNAPSHOT_TX_TYPES


def test_the_approvals_topic_has_its_own_byte_caps_and_quota():
    from network import protocols

    assert protocols.TAU_MAX_APPROVAL_REQUEST_BYTES > 0
    assert protocols.TAU_MAX_TRANSFER_VOTE_BYTES > 0
    # A vote is small; a request carries an approver map and custom inputs.
    assert protocols.TAU_MAX_TRANSFER_VOTE_BYTES < protocols.TAU_MAX_APPROVAL_REQUEST_BYTES
    assert protocols.TAU_MEMPOOL_SNAPSHOT_MAX_APPROVAL_TXS > 0


def test_the_gossip_handler_exists_and_is_bound_to_the_topic():
    import inspect

    from network.service import NetworkService

    assert hasattr(NetworkService, "_on_approval_gossip")
    src = inspect.getsource(NetworkService)
    # Joined at startup, or the node publishes to a topic nobody listens on.
    assert "join_topic(TAU_GOSSIP_TOPIC_APPROVALS, self._on_approval_gossip, validator=decode_tx_payload)" in src
