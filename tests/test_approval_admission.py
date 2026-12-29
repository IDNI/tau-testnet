"""Mempool admission for the co-signature transaction types.

Every check is a deterministic function of the transaction plus the tip tables,
so admission and block apply reach the same verdict on the same input -- the
stateless half is literally the same function (`validate_request_shape`), which
is why a shape corpus is asserted against both paths at the end.

NOTE on the fixture: `MagicMock(spec=TipAdmissionView)` returns a truthy Mock for
any attribute left unset, so `approval_slots_active` is set EXPLICITLY here. A
test that forgets would silently run as if the feature were activated.
"""
import pytest
from unittest.mock import MagicMock

import tau_defs
from consensus.admission import (
    TipAdmissionView,
    TipKeyModes,
    validate_approval_request_payload,
    validate_mempool_admission,
    validate_transfer_vote_payload,
    validate_user_tx_reserved_domains,
)
from consensus.approvals import (
    MAX_PENDING_REQUESTS_PER_APPROVER,
    MAX_PENDING_REQUESTS_PER_SENDER,
    STATUS_EXECUTED,
    STATUS_OPEN,
    ApprovalRequest,
    ApprovalRequestLifecycleManager,
    validate_request_shape,
)

from bls_keys import pubkey_hex

A = pubkey_hex(0x1A)          # sender
B = pubkey_hex(0x2B)          # recipient
AUTH = pubkey_hex(0xAA)
SCAN = pubkey_hex(0xBB)
PARTNER = pubkey_hex(0xCC)
STRANGER = pubkey_hex(0xDE)
NEXT_HEIGHT = 50
EXPIRE = 500


@pytest.fixture
def tip_view():
    view = MagicMock(spec=TipAdmissionView)
    view.active_validators = {A}
    view.next_block_height = NEXT_HEIGHT
    view.eligibility_mode = ""
    view.approval_slots_active = True
    view.get_approval_request.return_value = None
    view.open_requests_for_sender.return_value = 0
    view.open_requests_for_approver.return_value = 0
    return view


def _request(**over):
    kwargs = dict(sender_pubkey=A, recipient_pubkey=B, amount=200000,
                  sequence_number=1, expire_at_height=EXPIRE,
                  approvers={18: AUTH, 19: SCAN, 20: PARTNER}, custom_inputs={})
    kwargs.update(over)
    return ApprovalRequest(**kwargs)


def request_tx(**over):
    req = _request(**{k: v for k, v in over.items() if k in {
        "sender_pubkey", "recipient_pubkey", "amount", "sequence_number",
        "expire_at_height", "approvers", "custom_inputs"}})
    tx = {
        "tx_type": "approval_request",
        "sender_pubkey": req.sender_pubkey,
        "sequence_number": req.sequence_number,
        "recipient_pubkey": req.recipient_pubkey,
        "amount": req.amount,
        "expire_at_height": req.expire_at_height,
        "approvers": {str(k): v for k, v in req.approvers.items()},
        "custom_inputs": {str(k): v for k, v in req.custom_inputs.items()},
    }
    for k, v in over.items():
        if k not in {"approvers", "custom_inputs"}:
            tx[k] = v
    return tx


def vote_tx(request_id=None, voter=AUTH, approve=True, **over):
    tx = {
        "tx_type": "transfer_vote",
        "expire_at_height": 5000,
        "sender_pubkey": voter,
        "request_id": request_id or _request().request_id_hex,
        "approve": approve,
    }
    tx.update(over)
    return tx


def _open_row(request=None, voted=None, declined=None, status=STATUS_OPEN,
              expire=EXPIRE):
    req = request or _request()
    return {
        "request_id": req.request_id_hex,
        "sender_pubkey": req.sender_pubkey,
        "recipient_pubkey": req.recipient_pubkey,
        "amount": req.amount,
        "expire_at_height": expire,
        "approvers": dict(req.approvers),
        "custom_inputs": dict(req.custom_inputs),
        "voted": voted or {},
        "declined": declined or [],
        "status": status,
    }


# --- the activation gate -----------------------------------------------------

@pytest.mark.parametrize("tx_builder", [request_tx, vote_tx])
def test_both_types_are_refused_before_activation(tip_view, tx_builder):
    tip_view.approval_slots_active = False
    result = validate_mempool_admission(tx_builder(), tip_view)
    assert result.is_valid is False
    assert result.code == "FEATURE_INACTIVE"


@pytest.mark.parametrize("tip_active, read_active, admitted", [
    (False, None, False), (True, None, True), (True, False, False), (False, True, True),
])
def test_a_request_screens_the_slot_mode_of_the_caller_read(
    tip_view, tip_active, read_active, admitted
):
    """A caller with no read of its own gets the slot mode of the tip."""
    tip_view.approval_slots_active = tip_active
    key_modes = None if read_active is None else TipKeyModes("", read_active)
    result = validate_approval_request_payload(request_tx(), tip_view, key_modes)
    assert result.is_valid is admitted, result.error
    if not admitted:
        assert result.code == "FEATURE_INACTIVE"


# --- request admission -------------------------------------------------------

def test_a_well_formed_request_is_admitted(tip_view):
    result = validate_mempool_admission(request_tx(), tip_view)
    assert result.is_valid is True, result.error
    assert result.data["request_id"] == _request().request_id_hex
    assert result.data["approvers"] == {18: AUTH, 19: SCAN, 20: PARTNER}


@pytest.mark.parametrize("over,fragment", [
    ({"approvers": {}}, "at least one approver"),
    ({"approvers": {17: AUTH}}, "not an approval slot"),
    ({"approvers": {18: AUTH, 19: AUTH}}, "distinct accounts"),
    ({"approvers": {18: A}}, "their own approver"),
    ({"amount": 0}, "amount must be in"),
    ({"custom_inputs": {13: "x"}}, "below i26"),
    # The generic height check runs before the per-type validators, so this
    # condition is now reported once, in one wording, for every tx type.
    ({"expire_at_height": NEXT_HEIGHT}, "at or before the next block height"),
])
def test_shape_errors_are_surfaced(tip_view, over, fragment):
    result = validate_mempool_admission(request_tx(**over), tip_view)
    assert result.is_valid is False
    assert fragment in result.error


def test_malformed_request_is_refused(tip_view):
    result = validate_approval_request_payload(
        {"tx_type": "approval_request", "sender_pubkey": A, "sequence_number": 1}, tip_view)
    assert result.is_valid is False and "Malformed approval_request" in result.error


def test_a_nested_payload_is_not_the_request(tip_view):
    """Fields under payload are unsigned. The admitted request is the root one,
    and a request whose fields exist only under payload is malformed."""
    tx = request_tx()
    tx["payload"] = {
        "sender_pubkey": STRANGER,
        "recipient_pubkey": STRANGER,
        "amount": 1,
        "expire_at_height": EXPIRE,
        "approvers": {"18": SCAN},
    }
    result = validate_approval_request_payload(tx, tip_view)
    assert result.is_valid is True, result.error
    assert result.data["recipient_pubkey"] == B
    assert result.data["amount"] == 200000
    assert result.data["approvers"] == {18: AUTH, 19: SCAN, 20: PARTNER}

    nested_only = {
        "tx_type": "approval_request",
        "sequence_number": 1,
        "payload": {
            "sender_pubkey": A,
            "recipient_pubkey": B,
            "amount": 200000,
            "expire_at_height": EXPIRE,
            "approvers": {"18": AUTH},
        },
    }
    result = validate_approval_request_payload(nested_only, tip_view)
    assert result.is_valid is False
    assert "Malformed approval_request" in result.error


def test_a_nested_payload_is_not_the_vote(tip_view):
    tip_view.get_approval_request.return_value = _open_row()
    tx = vote_tx(approve=False)
    tx["payload"] = {
        "sender_pubkey": STRANGER,
        "request_id": "ab" * 32,
        "approve": True,
    }
    result = validate_transfer_vote_payload(tx, tip_view)
    assert result.is_valid is True, result.error

    nested_only = {
        "tx_type": "transfer_vote",
        "payload": {"sender_pubkey": AUTH, "request_id": _request().request_id_hex,
                    "approve": True},
    }
    result = validate_transfer_vote_payload(nested_only, tip_view)
    assert result.is_valid is False
    assert "Malformed transfer_vote" in result.error


def test_duplicate_request_is_refused(tip_view):
    tip_view.get_approval_request.return_value = _open_row()
    result = validate_mempool_admission(request_tx(), tip_view)
    assert result.is_valid is False and result.code == "DUPLICATE_REQUEST"


def test_per_sender_cap_is_enforced(tip_view):
    tip_view.open_requests_for_sender.return_value = MAX_PENDING_REQUESTS_PER_SENDER
    result = validate_mempool_admission(request_tx(), tip_view)
    assert result.is_valid is False and result.code == "TOO_MANY_REQUESTS"


def test_per_approver_cap_is_enforced(tip_view):
    tip_view.open_requests_for_approver.return_value = MAX_PENDING_REQUESTS_PER_APPROVER
    result = validate_mempool_admission(request_tx(), tip_view)
    assert result.is_valid is False and result.code == "TOO_MANY_REQUESTS"


# --- vote admission ---------------------------------------------------------

def test_a_declared_approvers_vote_is_admitted(tip_view):
    tip_view.get_approval_request.return_value = _open_row()
    result = validate_mempool_admission(vote_tx(), tip_view)
    assert result.is_valid is True, result.error
    assert result.data["slot"] == 18 and result.data["approve"] is True


def test_a_decline_is_admitted_too(tip_view):
    """A decline is a legitimate vote -- it just does not fill its slot."""
    tip_view.get_approval_request.return_value = _open_row()
    result = validate_mempool_admission(
        vote_tx(voter=PARTNER, approve=False, reason="unknown recipient"), tip_view)
    assert result.is_valid is True, result.error
    assert result.data["slot"] == 20 and result.data["approve"] is False


def test_vote_on_unknown_request_is_refused(tip_view):
    tip_view.get_approval_request.return_value = None
    result = validate_mempool_admission(vote_tx(), tip_view)
    assert result.is_valid is False and result.code == "UNKNOWN_REQUEST"


def test_vote_on_resolved_request_is_refused(tip_view):
    tip_view.get_approval_request.return_value = _open_row(status=STATUS_EXECUTED)
    result = validate_mempool_admission(vote_tx(), tip_view)
    assert result.is_valid is False and result.code == "REQUEST_RESOLVED"


def test_vote_at_the_expiry_height_is_refused(tip_view):
    """The sweep runs AFTER the transaction loop, so admission must catch this."""
    tip_view.get_approval_request.return_value = _open_row(expire=NEXT_HEIGHT)
    result = validate_mempool_admission(vote_tx(), tip_view)
    assert result.is_valid is False and result.code == "REQUEST_EXPIRED"

    tip_view.get_approval_request.return_value = _open_row(expire=NEXT_HEIGHT + 1)
    assert validate_mempool_admission(vote_tx(), tip_view).is_valid is True


def test_an_undeclared_account_may_not_vote(tip_view):
    tip_view.get_approval_request.return_value = _open_row()
    result = validate_mempool_admission(vote_tx(voter=STRANGER), tip_view)
    assert result.is_valid is False and result.code == "NOT_AN_APPROVER"


def test_one_vote_per_approver(tip_view):
    tip_view.get_approval_request.return_value = _open_row(voted={18: AUTH})
    assert validate_mempool_admission(vote_tx(voter=AUTH), tip_view).code == "ALREADY_VOTED"
    tip_view.get_approval_request.return_value = _open_row(declined=[19])
    assert validate_mempool_admission(vote_tx(voter=SCAN), tip_view).code == "ALREADY_VOTED"


def test_malformed_vote_is_refused(tip_view):
    for bad in ({"request_id": "nothex"}, {"request_id": "ab"}, {"approve": 1}):
        tx = vote_tx()
        tx.update(bad)
        assert validate_transfer_vote_payload(tx, tip_view).is_valid is False


# --- the write/read split on the slot streams -------------------------------

def _user_tx(**over):
    tx = {"tx_type": "user_tx", "sender_pubkey": A, "operations": {"1": []}}
    tx.update(over)
    return tx


def test_a_sender_may_not_write_an_approval_slot(tip_view):
    """Without this the sender forges their own approval and the whole feature
    is decorative."""
    for slot in tau_defs.approval_slot_indices():
        tx = _user_tx(operations={str(slot): "1"})
        result = validate_user_tx_reserved_domains(tx, tip_view)
        assert result.is_valid is False, f"operations[{slot}] must be refused"
        assert "reserved" in result.error


@pytest.mark.parametrize("key", [str(i) for i in range(6, 12)])
def test_admission_names_the_consensus_streams(tip_view, key):
    result = validate_user_tx_reserved_domains(_user_tx(operations={key: "1"}), tip_view)
    assert result.is_valid is False
    assert result.error == (
        f"Invalid operation target '{key}'. Streams 6-11 are reserved for "
        "consensus ABI inputs."
    )


def _reserved(key, stream):
    return (
        f"Invalid operation target '{key}'. Stream {stream} is reserved "
        "(i12 sender pubkey; i14/i15 consensus stake/mode inputs; "
        "i13 consensus proposer pubkey under tau_validator_set; "
        "i18-i25 co-signature approval slots, which only the node may write)."
    )


@pytest.mark.parametrize("key,answer", [
    ("12", _reserved("12", 12)),
    ("012", "Invalid operation target '012': a stream index is a plain decimal "
            "of at most 10 digits."),
    ("14", _reserved("14", 14)), ("15", _reserved("15", 15)),
    ("18", _reserved("18", 18)), ("25", _reserved("25", 25)),
], ids=["12-12", "012-12", "14-14", "15-15", "18-18", "25-25"])
def test_admission_names_a_reserved_stream(tip_view, key, answer):
    result = validate_user_tx_reserved_domains(_user_tx(operations={key: "1"}), tip_view)
    assert result.is_valid is False
    assert result.error == answer


@pytest.mark.parametrize("key", ["2", "3", "4", "5", "17", "26"])
def test_the_admission_screen_leaves_the_other_keys(tip_view, key):
    """Keys 2 to 5 stop at the custom input parse of sendtx and at block apply."""
    result = validate_user_tx_reserved_domains(_user_tx(operations={key: "1"}), tip_view)
    assert result.is_valid is True


class _MovingTip:
    """A tip whose modes change after the first read, as when a block commits."""

    def __init__(self, first, later):
        self._modes = [first, later]
        self.reads = {"eligibility_mode": 0, "approval_slots_active": 0}

    def _read(self, name, index):
        self.reads[name] += 1
        return self._modes[min(self.reads[name] - 1, 1)][index]

    @property
    def eligibility_mode(self):
        return self._read("eligibility_mode", 0)

    @property
    def approval_slots_active(self):
        return self._read("approval_slots_active", 1)


_SLOT_RULE = ("always ( (i18[t]:bv[384] = { #x" + AUTH + " }:bv[384]) -> "
              "(o12[t]:bv[24] = { #x000001 }:bv[24]) ).")


@pytest.mark.parametrize("operations", [{"18": "1"}, {"0": _SLOT_RULE}])
def test_admission_reads_the_tip_modes_once(operations):
    tip = _MovingTip(("", False), ("tau_validator_set", True))
    result = validate_user_tx_reserved_domains(_user_tx(operations=operations), tip)
    assert result.is_valid is True, result.error
    assert tip.reads == {"eligibility_mode": 1, "approval_slots_active": 1}


@pytest.mark.parametrize("key,modes,valid", [
    ("18", ("", False), True),
    ("18", ("", True), False),
    ("13", ("tau_validator_set", False), False),
])
def test_admission_screens_with_the_given_tip_modes(tip_view, key, modes, valid):
    from consensus.admission import TipKeyModes

    tip_view.eligibility_mode = ""
    tip_view.approval_slots_active = not modes[1]
    tx = _user_tx(operations={key: "1"}, expire_at_height=EXPIRE)
    key_modes = TipKeyModes(*modes)
    assert validate_user_tx_reserved_domains(
        tx, tip_view, key_modes=key_modes).is_valid is valid
    assert validate_mempool_admission(
        tx, tip_view, key_modes=key_modes).is_valid is valid


def test_slots_are_writable_before_activation(tip_view):
    """They were ordinary custom streams, so pre-activation behaviour is
    unchanged -- that is what makes the cut safe for an existing chain."""
    tip_view.approval_slots_active = False
    tx = _user_tx(operations={"18": "1"})
    assert validate_user_tx_reserved_domains(tx, tip_view).is_valid is True


def test_a_non_policy_rule_may_not_type_a_slot(tip_view):
    """A rule that is NOT an o5 policy is never routed, so it hits the ordinary
    reserved-input screen. Only a registered clause may read a slot."""
    rule = ("always ( (i18[t]:bv[384] = { #x" + AUTH + " }:bv[384]) -> "
            "(o12[t]:bv[24] = { #x000001 }:bv[24]) ).")
    result = validate_user_tx_reserved_domains(_user_tx(operations={"0": rule}), tip_view)
    assert result.is_valid is False
    assert "reserved consensus input stream" in result.error


def test_a_user_rule_may_not_write_a_transfer_verdict_stream(tip_view):
    """o1 is shared by every sender; a rule that writes it, even behind a sender
    guard, displaces the builtin and stalls every transfer on the network."""
    for stream in ("o0", "o1", "o2", "o3", "o4"):
        rule = ("always ( (i12[t]:bv[384] = { #x" + A + " }:bv[384]) -> "
                "(" + stream + "[t]:bv[24] = { #x000000 }:bv[24]) ).")
        result = validate_user_tx_reserved_domains(_user_tx(operations={"0": rule}), tip_view)
        assert result.is_valid is False, stream
        assert f"reserved consensus output stream '{stream}'" in result.error


def test_a_user_rule_may_write_free_output_streams(tip_view):
    for stream in ("o10", "o12"):
        rule = ("always ( (i12[t]:bv[384] = { #x" + A + " }:bv[384]) -> "
                "(" + stream + "[t]:bv[24] = { #x000000 }:bv[24]) ).")
        result = validate_user_tx_reserved_domains(_user_tx(operations={"0": rule}), tip_view)
        assert result.is_valid is True, result.error


def test_a_guarded_o5_rule_is_refused_by_routing_not_by_the_slot_screen(tip_view):
    """Ordering matters here and a live node proved it. An o5 rule is ROUTED
    before any user-rule screen runs, because the two are screened by opposite
    rules: the user context forbids reading the slots a clause exists to read,
    and demands an i12 guard a clause must not carry. With the screens first,
    every co-signature policy was rejected as "references reserved consensus
    input stream 'i18'" -- which is both wrong and unactionable."""
    rule = ("always ( (i12[t]:bv[384] = { #x" + A + " }:bv[384] && "
            "i18[t]:bv[384] = { #x" + AUTH + " }:bv[384]) -> "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) ).")
    result = validate_user_tx_reserved_domains(_user_tx(operations={"0": rule}), tip_view)
    assert result.is_valid is False
    assert result.code == "CLAUSE_SHAPE", result.error
    assert "UNGUARDED" in result.error


def test_an_unguarded_o5_clause_reading_a_slot_is_accepted(tip_view):
    """The case the whole feature needs to work."""
    rule = ("always ( ( (i1[t]:bv[24] > { #x0003e8 }:bv[24] && "
            "!(i18[t]:bv[384] = { #x" + AUTH + " }:bv[384])) "
            "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
            ": (o5[t]:bv[24] = { #x000001 }:bv[24]) ) ).")
    tip_view.clause_for.return_value = None
    result = validate_user_tx_reserved_domains(_user_tx(operations={"0": rule}), tip_view)
    assert result.is_valid is True, result.error
    assert result.data["o5_clause_action"] == "declare"


# --- admission and apply must reject the same inputs ------------------------

SHAPE_CORPUS = [
    _request(approvers={}),
    _request(approvers={17: AUTH}),
    _request(approvers={18: AUTH, 19: AUTH}),
    _request(approvers={18: A}),
    _request(amount=0),
    _request(amount=tau_defs.MAX_TRANSFER_VALUE + 1),
    _request(custom_inputs={13: "x"}),
    _request(custom_inputs={25: "x"}),
    _request(expire_at_height=NEXT_HEIGHT),
    _request(expire_at_height=NEXT_HEIGHT + 10 ** 9),
    _request(),                      # the one valid entry
]


def test_admission_and_apply_agree_on_the_shape_corpus():
    """The stateless half is one function, so this is a guard against someone
    later re-implementing it on one side."""
    manager = ApprovalRequestLifecycleManager()
    for req in SHAPE_CORPUS:
        shape_ok = validate_request_shape(req, NEXT_HEIGHT) is None
        apply_ok = manager.can_admit_request(req, NEXT_HEIGHT)[0]
        assert shape_ok == apply_ok, f"divergence on {req.approvers} {req.amount}"
    assert validate_request_shape(SHAPE_CORPUS[-1], NEXT_HEIGHT) is None


# --- the signing preimage ---------------------------------------------------
#
# These transactions are applied LATER, from hash-bound state, by a DIFFERENT
# transaction. So any field omitted from the preimage is a field a proposer can
# rewrite between submission and execution -- redirecting funds the sender never
# agreed to send. The first version of this feature omitted all of them.

def test_every_request_field_is_signed():
    from consensus.tx_signing import signing_message_bytes

    req = {"sender_pubkey": A, "sequence_number": 1, "expiration_time": 1,
           "fee_limit": "0", "tx_type": "approval_request", "recipient_pubkey": B,
           "amount": 5000, "expire_at_height": 900,
           "approvers": {"18": AUTH}, "custom_inputs": {"26": "rent"}}
    base = signing_message_bytes(req)
    for field, tampered in [
        ("amount", 999999),
        ("recipient_pubkey", STRANGER),
        ("expire_at_height", 5),
        ("approvers", {"18": SCAN}),
        ("custom_inputs", {"26": "something else"}),
    ]:
        assert signing_message_bytes(dict(req, **{field: tampered})) != base, (
            f"{field} is not covered by the signature; a proposer could rewrite it"
        )


def test_request_approver_map_keys_sign_identically_as_int_or_str():
    """Wallets differ on whether JSON object keys come back as ints; the
    signature must not depend on which."""
    from consensus.tx_signing import signing_message_bytes

    req = {"sender_pubkey": A, "sequence_number": 1, "expiration_time": 1,
           "fee_limit": "0", "tx_type": "approval_request", "recipient_pubkey": B,
           "amount": 5000, "expire_at_height": 900, "approvers": {"18": AUTH},
           "custom_inputs": {}}
    assert (signing_message_bytes(req)
            == signing_message_bytes(dict(req, approvers={18: AUTH})))


def test_every_vote_field_is_signed():
    from consensus.tx_signing import signing_message_bytes

    vote = {"sender_pubkey": AUTH, "sequence_number": 0, "expiration_time": 1,
            "fee_limit": "0", "tx_type": "transfer_vote", "request_id": "ab" * 32,
            "approve": True, "reason": "looks fine"}
    base = signing_message_bytes(vote)
    for field, tampered in [("request_id", "cd" * 32), ("approve", False),
                            ("reason", "words the approver never wrote")]:
        assert signing_message_bytes(dict(vote, **{field: tampered})) != base, (
            f"{field} is not covered by the signature"
        )


# --- o5/o8 reject-unless-annotated bv[24] -----------------------------------

def _unit(body):
    return f"always ( {body} )."


def test_bv16_policy_rule_is_refused_at_admission(tip_view):
    tip_view.approval_slots_active = False
    result = validate_user_tx_reserved_domains(
        _user_tx(operations={"0": _unit("o5[t]:bv[16] = { #x000001 }:bv[16]")}),
        tip_view,
    )
    assert result.is_valid is False
    assert result.code == "WIDTH_MISMATCH"
    assert result.details["stream"] == "o5"
    assert result.details["expected"] == 24
    assert result.details["found"] == 16


def test_untyped_o5_is_refused_at_admission(tip_view):
    tip_view.approval_slots_active = False
    result = validate_user_tx_reserved_domains(
        _user_tx(operations={"0": _unit("o5[t] = 1")}), tip_view)
    assert result.is_valid is False
    assert result.code == "RULE_FRAGMENT"


def test_bv24_unit_is_admitted(tip_view):
    tip_view.approval_slots_active = False
    result = validate_user_tx_reserved_domains(
        _user_tx(operations={"0": _unit("o5[t]:bv[24] = { #x000001 }:bv[24]")}),
        tip_view,
    )
    assert result.is_valid is True, result.error


def test_o5_named_only_in_a_comment_is_not_a_width_hazard(tip_view):
    tip_view.approval_slots_active = False
    result = validate_user_tx_reserved_domains(
        _user_tx(operations={"0": "always (o13[t]:bv[16] = {1}:bv[16]). # o5[t]:bv[16] = 1"}),
        tip_view,
    )
    assert result.is_valid is True, result.error


def test_clause_body_bv16_is_refused_by_routing(tip_view):
    """Unguarded bodies go through _screen_clause_domains, which now carries
    the same o5 width screen. A bv[16] clause must not type the interpreter."""
    rule = ("always ( ( (i1[t]:bv[24] > { #x0003e8 }:bv[24] && "
            "!(i18[t]:bv[384] = { #x" + AUTH + " }:bv[384])) "
            "? (o5[t]:bv[16] = { #x000000 }:bv[16]) "
            ": (o5[t]:bv[16] = { #x000001 }:bv[16]) ) ).")
    tip_view.clause_for.return_value = None
    result = validate_user_tx_reserved_domains(_user_tx(operations={"0": rule}), tip_view)
    assert result.is_valid is False
    assert result.code == "WIDTH_MISMATCH"
    assert result.details["stream"] == "o5"

