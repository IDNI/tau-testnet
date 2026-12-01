"""Field bounds that admission and block apply share: the custom input index
bound below the guard, and one spelling for each signature, sender key and map
key, so that a signed transaction has one form."""
import json

import pytest

import tau_defs
from bls_keys import SK_ALICE, sign_payload
from consensus.approvals import parse_rule_change_request_checked
from consensus.tx_signing import verify_tx_signature
from test_fee_admission_lifecycle_types import _payload, node  # noqa: F401  (fixture)
import test_approval_apply as apply_case

INDEX_ABOVE_U32 = 2 ** 32
GUARD_INDEX = tau_defs.RULE_CHANGE_GUARD_INDEX
TOP_INDEX = 0xFFFFFFFE


def _sign_variants(sig):
    mid = len(sig) // 2
    return {
        "upper": sig.upper(),
        "space-middle": sig[:mid] + " " + sig[mid:],
        "space-each-byte": " ".join(sig[i:i + 2] for i in range(0, len(sig), 2)),
        "leading-space": " " + sig,
        "trailing-newline": sig + "\n",
        "tab-and-cr": "\t" + sig + "\r",
    }


SIGNATURE_FORMS = list(_sign_variants("ab" * 96))
BAD_KEYS = ["030", " 30", "30 ", "+30", "-30", "3_0", "３０", "1" * 11, "1" * 4301]
BAD_KEY_IDS = ["leading-zero", "leading-space", "trailing-space", "plus", "minus",
               "underscore", "fullwidth", "11-digits", "4301-digits"]


def test_the_largest_custom_input_is_below_the_guard():
    assert tau_defs.REQUEST_CUSTOM_INPUT_MAX == TOP_INDEX
    assert TOP_INDEX < GUARD_INDEX


# --- admission --------------------------------------------------------------

def _queue(sendtx, payload):
    sign_payload(payload, SK_ALICE)
    return sendtx.queue_transaction(json.dumps(payload), propagate=False)


def _request_with_customs(customs):
    payload = _payload("approval_request", "1000")
    payload["custom_inputs"] = customs
    return payload


@pytest.mark.parametrize("index", [INDEX_ABOVE_U32, GUARD_INDEX], ids=["2**32", "guard"])
def test_admission_refuses_a_custom_input_above_the_bound(node, index):
    sendtx, _ = node
    result = _queue(sendtx, _request_with_customs({str(index): "x"}))
    assert result["ok"] is False, result
    assert result["code"] == "TX_REJECTED", result
    assert f"custom input i{index} is above i{TOP_INDEX}" in result["message"]


def test_admission_queues_the_largest_custom_input(node):
    sendtx, _ = node
    result = _queue(sendtx, _request_with_customs({str(TOP_INDEX): "x"}))
    assert result["ok"], result


@pytest.mark.parametrize("key", BAD_KEYS, ids=BAD_KEY_IDS)
def test_admission_refuses_a_key_that_is_not_plain_decimal(node, key):
    sendtx, _ = node
    result = _queue(sendtx, _request_with_customs({key: "x"}))
    assert result["ok"] is False, result
    assert "Malformed approval_request" in result["message"]


def test_admission_queues_a_plain_decimal_key(node):
    sendtx, _ = node
    assert _queue(sendtx, _request_with_customs({"30": "x"}))["ok"]


@pytest.mark.parametrize("form", SIGNATURE_FORMS)
def test_admission_refuses_a_non_canonical_signature(node, form):
    sendtx, _ = node
    payload = sign_payload(_request_with_customs({}), SK_ALICE)
    payload["signature"] = _sign_variants(payload["signature"])[form]
    result = sendtx.queue_transaction(json.dumps(payload), propagate=False)
    assert result["ok"] is False, result
    assert result["code"] == "INVALID_SIGNATURE", result


def test_admission_queues_the_canonical_signature(node):
    sendtx, _ = node
    payload = sign_payload(_request_with_customs({}), SK_ALICE)
    assert verify_tx_signature(payload) == (True, "")
    assert sendtx.queue_transaction(json.dumps(payload), propagate=False)["ok"]


def _key_variants(key):
    mid = len(key) // 2
    return {
        "upper": key.upper(),
        "leading-space": " " + key,
        "space-middle": key[:mid] + " " + key[mid:],
        "trailing-newline": key + "\n",
    }


KEY_FORMS = list(_key_variants("ab" * 48))
# The envelope key check runs first and refuses each whitespace form.
KEY_FORM_ADMISSION_CODE = {"upper": "INVALID_SIGNATURE", "leading-space": "TX_INVALID",
                           "space-middle": "TX_INVALID", "trailing-newline": "TX_INVALID"}


@pytest.mark.parametrize("form", KEY_FORMS)
def test_admission_refuses_a_non_canonical_sender_key(node, form):
    sendtx, _ = node
    payload = _request_with_customs({})
    payload["sender_pubkey"] = _key_variants(payload["sender_pubkey"])[form]
    sign_payload(payload, SK_ALICE)
    assert verify_tx_signature(payload) == (False, "sender_pubkey is not 96 lowercase hex digits")
    result = sendtx.queue_transaction(json.dumps(payload), propagate=False)
    assert result["ok"] is False, result
    assert result["code"] == KEY_FORM_ADMISSION_CODE[form], result


@pytest.mark.parametrize("index", [INDEX_ABOVE_U32, GUARD_INDEX], ids=["2**32", "guard"])
def test_the_id_calculator_reports_the_bound(index):
    from commands import getrequestid

    payload = _payload("approval_request", "0")
    payload["custom_inputs"] = {str(index): "x"}
    response = json.loads(getrequestid.execute("getrequestid " + json.dumps(payload), None))
    if index > 0xFFFFFFFF:
        assert response["error"]["code"] == "INVALID_PARAMS"
        assert f"is above i{TOP_INDEX}" in response["error"]["message"]
    else:
        assert f"is above i{TOP_INDEX}" in response["data"]["shape_error"]


def test_a_rule_change_request_refuses_a_key_that_is_not_plain_decimal():
    tx = {"tx_type": "rule_change_request", "sender_pubkey": apply_case.ALICE,
          "sequence_number": 0, "kind": tau_defs.RULE_CHANGE_KIND_REVOKE_POLICY,
          "expire_at_height": 500, "approvers": {"018": apply_case.AUTH}}
    request, reason = parse_rule_change_request_checked(tx)
    assert request is None
    assert "'018' is not a stream index" in reason
    tx["approvers"] = {"18": apply_case.AUTH}
    assert parse_rule_change_request_checked(tx)[0] is not None


# --- apply ------------------------------------------------------------------

def _apply_with(tx):
    """Apply `tx`, with sequence 1, after a valid request, so the block must stay valid."""
    other = apply_case._request(seq=0)
    result, lm, _ = apply_case._apply([apply_case.request_tx(other), tx])
    assert result.next_snapshot is not None
    assert lm.approval_requests.get_request(other.request_id) is not None
    return result, lm


@pytest.mark.parametrize("replay_mode", [False, True], ids=["live", "replay"])
@pytest.mark.parametrize("index", [INDEX_ABOVE_U32, GUARD_INDEX], ids=["2**32", "guard"])
def test_apply_refuses_a_custom_input_above_the_bound(index, replay_mode, monkeypatch):
    if replay_mode:
        real = apply_case.TauConsensusEngine.apply_block

        def replay(self, *args, **kwargs):
            return real(self, *args, **dict(kwargs, replay_mode=True))

        monkeypatch.setattr(apply_case.TauConsensusEngine, "apply_block", replay)
    tx = apply_case.request_tx(apply_case._request(seq=1, customs={index: "x"}))
    result, lm = _apply_with(tx)
    assert len(lm.approval_requests.open_requests) == 1
    assert (f"Approval request ignored (custom input i{index} is above i{TOP_INDEX})"
            in apply_case._logs(result))


def test_apply_parks_the_largest_custom_input():
    req = apply_case._request(seq=1, customs={TOP_INDEX: "x"})
    _, lm = _apply_with(apply_case.request_tx(req))
    assert lm.approval_requests.get_request(req.request_id) is not None


def _request_tx_with_raw_customs(customs):
    tx = apply_case.request_tx(apply_case._request(seq=1))
    tx["custom_inputs"] = customs
    return apply_case._sign(tx, apply_case.SK_ALICE)


@pytest.mark.parametrize("key", BAD_KEYS, ids=BAD_KEY_IDS)
def test_apply_refuses_a_key_that_is_not_plain_decimal(key):
    result, lm = _apply_with(_request_tx_with_raw_customs({key: "x"}))
    assert len(lm.approval_requests.open_requests) == 1
    assert "Invalid approval request format" in apply_case._logs(result)


def test_apply_parks_a_plain_decimal_key():
    _, lm = _apply_with(_request_tx_with_raw_customs({"30": "x"}))
    assert len(lm.approval_requests.open_requests) == 2


@pytest.mark.parametrize("form", SIGNATURE_FORMS)
def test_apply_refuses_a_non_canonical_signature(form):
    tx = apply_case.request_tx(apply_case._request(seq=1))
    tx["signature"] = _sign_variants(tx["signature"])[form]
    result, lm = _apply_with(tx)
    assert len(lm.approval_requests.open_requests) == 1
    assert "signature is not 192 lowercase hex digits" in apply_case._logs(result)


@pytest.mark.parametrize("form", KEY_FORMS)
def test_apply_refuses_a_non_canonical_sender_key(form):
    tx = apply_case.request_tx(apply_case._request())
    tx["sender_pubkey"] = _key_variants(tx["sender_pubkey"])[form]
    apply_case._sign(tx, apply_case.SK_ALICE)
    control = apply_case._request(seq=0, amount=6000)
    result, lm, _ = apply_case._apply([tx, apply_case.request_tx(control)])
    outcome = next(o for o in result.outcomes if o.tx_id == tx["tx_id"])
    assert outcome.reason == "invalid_signature"
    assert "sender_pubkey is not 96 lowercase hex digits" in apply_case._logs(result)
    assert list(lm.approval_requests.open_requests) == [control.request_id]


def _empty_user_tx(tx_id, sender):
    tx = {"tx_id": tx_id, "tx_type": "user_tx", "sender_pubkey": sender,
          "sequence_number": 0, "expiration_time": 9999999999,
          "expire_at_height": 5000, "fee_limit": "100", "operations": {}}
    return apply_case._sign(tx, apply_case.SK_ALICE)


# A user_tx without transfers has no other check of the sender key at apply.
@pytest.mark.parametrize("form", ["upper", "leading-space", "trailing-newline"])
def test_apply_refuses_a_user_tx_with_a_non_canonical_sender_key(form):
    tx = _empty_user_tx("bad-key", _key_variants(apply_case.ALICE)[form])
    control = _empty_user_tx("control", apply_case.ALICE)
    result, _, _ = apply_case._apply([tx, control])
    outcome = next(o for o in result.outcomes if o.tx_id == "bad-key")
    assert outcome.reason == "invalid_signature"
    assert result.accepted_tx_ids == ["control"]
