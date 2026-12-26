"""Each public key in a transaction is 96 lowercase hex digits, at admission and at apply.

Balances use the key text as the account name, so another spelling of a key
names another account. Admission and apply check the raw field with one
function, so they give the same verdict.
"""
import json
from unittest.mock import patch

import pytest

from consensus.admission import TipAdmissionView
from bls_keys import SK_ALICE, sign_payload
from test_fee_admission_lifecycle_types import (  # noqa: F401  (node is a fixture)
    APPROVER, FAR, NEXT_HEIGHT, RECIPIENT, SENDER, _payload, node,
)
import test_approval_apply as apply_case


def _one_letter_upper(key):
    i = next(i for i, c in enumerate(key) if c.isalpha())
    return key[:i] + key[i].upper() + key[i + 1:]


BAD_FORMS = {
    "upper": str.upper,
    "one-letter-upper": _one_letter_upper,
    "leading-space": lambda key: " " + key,
    "trailing-newline": lambda key: key + "\n",
}
FORMS = {"canonical": lambda key: key, **BAD_FORMS}
FIELDS = ["transfer-to", "offer-recipient", "request-recipient", "request-approver",
          "park-recipient"]


def _tau_passes(**kwargs):
    values = kwargs.get("input_stream_values") or {}
    return {1: str(values.get(1, "0")), 5: "1", 8: "0", 9: "10"}


# --- admission --------------------------------------------------------------

def _admission_payload(field, spell):
    if field == "transfer-to":
        return {"sender_pubkey": SENDER, "sequence_number": 1, "expiration_time": FAR,
                "expire_at_height": NEXT_HEIGHT + 100, "fee_limit": "100",
                "operations": {"1": [[SENDER, spell(RECIPIENT), "5"]]}}
    if field == "offer-recipient":
        payload = _payload("rule_offer", "1000")
        payload["recipient_pubkey"] = spell(RECIPIENT)
        return payload
    if field.startswith("request-"):
        payload = _payload("approval_request", "1000")
        if field == "request-recipient":
            payload["recipient_pubkey"] = spell(RECIPIENT)
        else:
            payload["approvers"] = {"18": spell(APPROVER)}
        return payload
    return {"tx_type": "retractable_transfer", "sender_pubkey": SENDER, "sequence_number": 1,
            "expiration_time": FAR, "expire_at_height": NEXT_HEIGHT + 20, "fee_limit": "100",
            "recipient_pubkey": spell(RECIPIENT), "amount": 100,
            "release_at_height": NEXT_HEIGHT + 30}


def _admit(sendtx, field, form):
    payload = sign_payload(_admission_payload(field, FORMS[form]), SK_ALICE)
    if field.startswith("request-"):
        # The fixture policy blocks, so the request is what the sender needs.
        return sendtx.queue_transaction(json.dumps(payload), propagate=False)
    with patch("tau_manager.communicate_with_tau_multi", side_effect=_tau_passes), \
         patch.object(TipAdmissionView, "get_retractable", return_value=None):
        return sendtx.queue_transaction(json.dumps(payload), propagate=False)


ADMISSION_ERROR = {
    "transfer-to": "Transfer #1: Invalid 'to' address: must be a 96-character hex",
    "offer-recipient": "Invalid recipient_pubkey: must be a 96-character hex",
    "request-recipient": "approval_request rejected: Invalid recipient_pubkey",
    "request-approver": "approval_request rejected: Invalid approver",
    "park-recipient": "Malformed retractable_transfer: recipient_pubkey must be 96 lowercase",
}


@pytest.mark.parametrize("form", list(BAD_FORMS))
@pytest.mark.parametrize("field", FIELDS)
def test_admission_refuses_a_key_that_is_not_lowercase_hex(node, field, form):
    sendtx, _ = node
    result = _admit(sendtx, field, form)
    assert result["ok"] is False, result
    assert ADMISSION_ERROR[field] in result["message"], result


@pytest.mark.parametrize("field", FIELDS)
def test_admission_queues_the_canonical_key(node, field):
    sendtx, _ = node
    result = _admit(sendtx, field, "canonical")
    assert result["ok"], result


# --- apply ------------------------------------------------------------------

def _control():
    """A valid transfer of another sender, so the block must stay valid."""
    tx = {"tx_id": "control", "tx_type": "user_tx", "sender_pubkey": apply_case.AUTH,
          "sequence_number": 0, "expiration_time": FAR, "expire_at_height": 5000,
          "fee_limit": "0", "operations": {"1": [[apply_case.AUTH, apply_case.SCAN, "1"]]}}
    return apply_case._sign(tx, apply_case.SK_AUTH)


def _apply_tx(field, spell):
    base = {"tx_id": "probe", "sender_pubkey": apply_case.ALICE, "sequence_number": 0,
            "expiration_time": FAR, "expire_at_height": 500, "fee_limit": "0"}
    if field == "transfer-to":
        tx = dict(base, tx_type="user_tx",
                  operations={"1": [[apply_case.ALICE, spell(apply_case.BOB), "5"]]})
    elif field == "offer-recipient":
        tx = dict(base, tx_type="rule_offer", recipient_pubkey=spell(apply_case.BOB),
                  rule_text="always ( o5[t]:bv[24] = { #x000003 }:bv[24] ).")
    elif field.startswith("request-"):
        tx = apply_case.request_tx(apply_case._request())
        tx["tx_id"] = "probe"
        if field == "request-recipient":
            tx["recipient_pubkey"] = spell(apply_case.BOB)
        else:
            tx["approvers"] = {"18": spell(apply_case.AUTH), "19": apply_case.SCAN}
    else:
        tx = dict(base, tx_type="retractable_transfer", recipient_pubkey=spell(apply_case.BOB),
                  amount=100, release_at_height=400)
    tx.pop("signature", None)
    return apply_case._sign(tx, apply_case.SK_ALICE)


def _apply(field, form):
    txs = [_apply_tx(field, FORMS[form]), _control()]
    result, _, _ = apply_case._apply(txs)
    outcome = next(o for o in result.outcomes if o.tx_id == "probe")
    return result, outcome


APPLY_REASON = {"transfer-to": "invalid_transfer"}


@pytest.mark.parametrize("form", list(BAD_FORMS))
@pytest.mark.parametrize("field", FIELDS)
def test_apply_refuses_a_key_that_is_not_lowercase_hex(field, form):
    result, outcome = _apply(field, form)
    assert outcome.reason == APPLY_REASON.get(field, "invalid_recipient_key")
    assert result.accepted_tx_ids == ["control"]


@pytest.mark.parametrize("field", FIELDS)
def test_apply_accepts_the_canonical_key(field):
    result, outcome = _apply(field, "canonical")
    assert outcome.reason is None, apply_case._logs(result)
    assert result.accepted_tx_ids == ["probe", "control"]


@pytest.mark.parametrize("form", list(FORMS))
def test_every_account_name_is_lowercase_hex_after_the_block(form):
    result, _ = _apply("transfer-to", form)
    names = list(apply_case._balances(result))
    assert names == [name.lower() for name in names]
    assert all(len(name) == 96 for name in names)
