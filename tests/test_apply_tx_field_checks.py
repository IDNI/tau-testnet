"""Field checks that admission and block apply share, so that one bad field of a
signed transaction refuses that transaction and not the whole block.

Each payload gets a refusal of the transaction at admission and at apply. The
verdicts must not depend on the digit limit of the node, so the cases with 4301
digits also run with that limit off.
"""
import json
import os
import subprocess
import sys
from unittest.mock import PropertyMock, patch

import pytest

import test_approval_apply as ap
import test_fee_admission_lifecycle_types as ad
from test_fee_admission_lifecycle_types import node  # noqa: F401  (fixture)
from bls_keys import SK_ALICE as AD_SK_ALICE, SK_BOB as AD_SK_BOB, sign_payload
from consensus.admission import TipAdmissionView
from consensus.rule_offers import RuleOffer
from consensus.tx_checks import lone_surrogate_error

BIG = "1" * 4301
SURR = "\ud800"
POLICY = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] )."
LONG_OUT = "always ( o" + BIG + "[t]:bv[24] = { #x000000 }:bv[24] )."
NO_DIGIT_LIMIT = "ATVE_NO_DIGIT_LIMIT"


def _user(ops):
    return {"tx_type": "user_tx", "operations": ops}


def _fields(name, sender, recipient, approver, offer_id):
    zero_id = "00" * 32
    return {
        "user-key-superscript": _user({"²": "1"}),
        "user-key-4301-digits": _user({BIG: "1"}),
        "user-key-leading-zero": _user({"030": "1"}),
        "user-key-fullwidth": _user({"３０": "1"}),
        "user-ops-list": _user(["x"]),
        "user-ops-null": _user(None),
        "user-rule-o-4301-digits": _user({"0": LONG_OUT}),
        "user-rule-width-4301-digits": _user(
            {"0": "always ( o2[t]:bv[16] = i30[t]:bv[" + BIG + "] )."}),
        "user-rule-constant-4301-digits": _user(
            {"0": "always ( o2[t]:bv[16] = { " + BIG + " }:bv[16] )."}),
        "approval-approver-key-4301-digits": {
            "tx_type": "approval_request", "recipient_pubkey": recipient,
            "amount": 5000, "approvers": {BIG: approver}, "custom_inputs": {}},
        "approval-custom-key-4301-digits": {
            "tx_type": "approval_request", "recipient_pubkey": recipient,
            "amount": 5000, "approvers": {"18": approver}, "custom_inputs": {BIG: "x"}},
        "approval-custom-value-surrogate": {
            "tx_type": "approval_request", "recipient_pubkey": recipient,
            "amount": 5000, "approvers": {"18": approver}, "custom_inputs": {"30": SURR}},
        "vote-reason-surrogate": {
            "tx_type": "transfer_vote", "request_id": zero_id, "approve": True,
            "reason": SURR},
        "offer-text-surrogate": {
            "tx_type": "rule_offer", "recipient_pubkey": recipient,
            "rule_text": POLICY + SURR},
        "offer-text-o-4301-digits": {
            "tx_type": "rule_offer", "recipient_pubkey": recipient, "rule_text": LONG_OUT},
        "offer-accept-text-surrogate": {
            "tx_type": "rule_offer_accept", "offer_id": offer_id,
            "rule_text": POLICY + SURR},
        "rule-change-approver-key-4301-digits": {
            "tx_type": "rule_change_request", "kind": 2, "rule_text": "", "offer_id": "",
            "approvers": {BIG: approver}},
        "rule-change-text-o-4301-digits": {
            "tx_type": "rule_change_request", "kind": 1, "rule_text": LONG_OUT,
            "offer_id": "", "approvers": {}},
        "rule-update-revision-not-text": {
            "tx_type": "consensus_rule_update", "rule_revisions": [123],
            "activate_at_height": 1000},
        "rule-update-revision-surrogate": {
            "tx_type": "consensus_rule_update",
            "rule_revisions": ["always (o6[t]:bv[16] = i10[t]:bv[16]). # " + SURR],
            "activate_at_height": 1000},
    }[name]


# Each case: the admission code, and a text of the apply receipt.
CASES = {
    "user-key-superscript": ("TX_REJECTED", "a stream index is a plain decimal"),
    "user-key-4301-digits": ("TX_REJECTED", "a stream index is a plain decimal"),
    "user-key-leading-zero": ("TX_REJECTED", "a stream index is a plain decimal"),
    "user-key-fullwidth": ("TX_REJECTED", "a stream index is a plain decimal"),
    "user-ops-list": ("INVALID_PARAMS", "Missing or invalid 'operations' in user_tx."),
    "user-ops-null": ("INVALID_PARAMS", "Missing or invalid 'operations' in user_tx."),
    "user-rule-o-4301-digits": ("RULE_FRAGMENT", "rule references unknown stream"),
    "user-rule-width-4301-digits": ("RULE_FRAGMENT", "bit width must be between 1 and 384"),
    "user-rule-constant-4301-digits": ("RULE_FRAGMENT", "does not fit in bv[16]"),
    "approval-approver-key-4301-digits": ("TX_REJECTED", "Invalid approval request format"),
    "approval-custom-key-4301-digits": ("TX_REJECTED", "Invalid approval request format"),
    "approval-custom-value-surrogate": ("INVALID_PARAMS", "Invalid transaction text"),
    "vote-reason-surrogate": ("INVALID_PARAMS", "Invalid transaction text"),
    "offer-text-surrogate": ("INVALID_PARAMS", "Invalid transaction text"),
    "offer-text-o-4301-digits": ("TX_REJECTED", "Offer ignored (rule body writes no output stream)"),
    "offer-accept-text-surrogate": ("INVALID_PARAMS", "Invalid transaction text"),
    "rule-change-approver-key-4301-digits": ("INVALID_RULE_CHANGE_REQUEST", "is not a stream index"),
    "rule-change-text-o-4301-digits": ("INVALID_RULE_CHANGE_REQUEST",
                                       "a policy rule must write o5 and nothing else"),
    "rule-update-revision-not-text": ("TX_REJECTED", "Invalid update format"),
    "rule-update-revision-surrogate": ("INVALID_PARAMS", "Invalid transaction text"),
}
NAMES = list(CASES)
FORGED = ["user-key-superscript", "user-key-4301-digits", "user-ops-list"]


# --- apply ------------------------------------------------------------------

_OFFER = RuleOffer(offerer_pubkey=ap.BOB, recipient_pubkey=ap.ALICE,
                   rule_text=POLICY, expire_at_height=ap.HEIGHT + 100)


def _apply_tx(name, forged=False):
    tx = {
        "tx_id": "probe",
        "sender_pubkey": ap.ALICE,
        "sequence_number": 7 if forged else 0,
        "expiration_time": 9999999999,
        "expire_at_height": ap.HEIGHT + 100,
        "fee_limit": "100",
    }
    tx.update(_fields(name, ap.ALICE, ap.BOB, ap.AUTH, _OFFER.offer_id_hex))
    return ap._sign(tx, ap.SK_STRANGER if forged else ap.SK_ALICE)


def _control():
    tx = {
        "tx_id": "control", "tx_type": "user_tx", "sender_pubkey": ap.AUTH,
        "sequence_number": 0, "expiration_time": 9999999999,
        "expire_at_height": ap.HEIGHT + 100, "fee_limit": "0",
        "operations": {"1": [[ap.AUTH, ap.BOB, "1"]]},
    }
    return ap._sign(tx, ap.SK_AUTH)


def _apply_block(tx):
    """Apply [control, tx]. The block must stay valid and the control must apply."""
    if os.environ.get(NO_DIGIT_LIMIT):
        assert sys.get_int_max_str_digits() == 0
    lm = ap._lm()
    lm.rule_offers.submit_offer(_OFFER)
    result, lm, _ = ap._apply([_control(), tx], lm=lm)
    assert result.next_snapshot is not None
    assert "control" in result.accepted_tx_ids
    assert ap._balances(result)[ap.BOB] == 1
    return result, lm


def _outcome(result, tx_id):
    return next(o for o in result.outcomes if o.tx_id == tx_id)


@pytest.mark.parametrize("name", NAMES)
def test_apply_refuses_the_tx_and_keeps_the_block(name):
    result, _ = _apply_block(_apply_tx(name))
    assert "probe" not in result.accepted_tx_ids, _outcome(result, "probe")
    assert CASES[name][1] in " | ".join(_outcome(result, "probe").receipt_logs)


@pytest.mark.parametrize("name", FORGED)
def test_apply_refuses_a_forged_tx_and_keeps_the_block(name):
    result, _ = _apply_block(_apply_tx(name, forged=True))
    assert "probe" not in result.accepted_tx_ids


def test_digit_limit_does_not_change_the_apply_verdicts():
    if os.environ.get(NO_DIGIT_LIMIT):
        pytest.skip("runs in the parent only")
    selected = [n for n in NAMES + FORGED if "4301" in n]
    env = dict(os.environ, PYTHONINTMAXSTRDIGITS="0", **{NO_DIGIT_LIMIT: "1"})
    child = subprocess.run(
        [sys.executable, "-m", "pytest", __file__, "-q", "-p", "no:cacheprovider",
         "-k", "test_apply_refuses and 4301"],
        env=env, capture_output=True, text=True, timeout=1200,
    )
    assert child.returncode == 0, child.stdout[-4000:] + child.stderr[-2000:]
    assert f"{len(selected)} passed" in child.stdout, child.stdout[-4000:]


# --- apply: host_contract_patch ---------------------------------------------

def _update_tx(patch_value, tx_id="update"):
    tx = {
        "tx_id": tx_id, "tx_type": "consensus_rule_update", "sender_pubkey": ap.ALICE,
        "sequence_number": 0, "expiration_time": 9999999999,
        "expire_at_height": ap.HEIGHT + 100, "fee_limit": "0",
        "rule_revisions": [], "activate_at_height": 1000,
        "host_contract_patch": patch_value,
    }
    return ap._sign(tx, ap.SK_ALICE)


BAD_PATCHES = {
    "quorum-text": ({"vote_quorum": "x"}, "Unsupported vote_quorum"),
    "unknown-key": ({"zzz": 1}, "Unknown host_contract_patch key(s): zzz"),
    "delta-not-a-list": ({"validator_additions": "x"}, "validator_additions must be a list"),
    "removal-not-a-key": ({"validator_removals": ["zz"]}, "validator_removals: validator pubkey"),
    "eligibility-mode": ({"eligibility_mode": "pos"}, "Unsupported eligibility_mode"),
    "fee-beneficiary": ({"fee_beneficiary": 5}, "Unsupported fee_beneficiary"),
    "max-rule-txs": ({"max_rule_txs_per_block": "x"}, "Unsupported max_rule_txs_per_block"),
    "shared-rule-limits": ({"shared_rule_limits": {}}, "Unsupported shared_rule_limits"),
    "slots-off": ({"approval_slots_active": False}, "approval_slots_active: must be true"),
    "proof-scheme": ({"proof_scheme": "x"}, "Unsupported proof_scheme"),
    "fork-choice": ({"fork_choice_scheme": "x"}, "Unsupported fork_choice_scheme"),
    "contract-version": ({"input_contract_version": 2}, "Unsupported input_contract_version"),
}


@pytest.mark.parametrize("case", list(BAD_PATCHES))
def test_apply_refuses_an_update_with_a_bad_patch(case):
    patch_value, error = BAD_PATCHES[case]
    result, lm = _apply_block(_update_tx(patch_value))
    assert "update" not in result.accepted_tx_ids
    log = " | ".join(_outcome(result, "update").receipt_logs)
    assert "Update rejected (host_contract_patch: " in log and error in log
    assert not lm.pending_updates


def test_apply_stores_an_update_with_a_good_patch():
    result, lm = _apply_block(_update_tx({"vote_quorum": "majority"}))
    assert "update" in result.accepted_tx_ids
    assert len(lm.pending_updates) == 1


def test_apply_does_not_read_the_local_tip_for_the_patch():
    with patch("consensus.admission._tip_effective_spec_texts",
               side_effect=AssertionError("apply read the local tip")):
        lm = ap._lm(active=False)
        result, lm, _ = ap._apply([_update_tx({"approval_slots_active": True})], lm=lm)
    assert "update" in result.accepted_tx_ids
    assert len(lm.pending_updates) == 1


# --- admission --------------------------------------------------------------

def _admission_tx(name):
    sender, sk = ad.SENDER, AD_SK_ALICE
    if name.startswith("offer-accept"):
        sender, sk = ad.RECIPIENT, AD_SK_BOB
    recipient = ad.RECIPIENT if sender == ad.SENDER else ad.SENDER
    fields = _fields(name, sender, recipient, ad.APPROVER, ad._offer().offer_id_hex)
    tx = ad._envelope(fields.get("tx_type"), sender, "1000")
    tx.update(fields)
    return sign_payload(tx, sk)


@pytest.mark.parametrize("name", NAMES)
def test_admission_refuses_with_a_refusal_code(node, name):  # noqa: F811
    sendtx, _ = node
    with patch.object(TipAdmissionView, "get_offer", return_value=ad._offer_row()), \
            patch.object(TipAdmissionView, "active_validators",
                         new_callable=PropertyMock, return_value={ad.SENDER}):
        result = sendtx.queue_transaction(json.dumps(_admission_tx(name)), propagate=False)
    assert result["ok"] is False, result
    assert result["code"] == CASES[name][0], result


SURROGATE_NAMES = [name for name in NAMES if name.endswith("-surrogate")]


@pytest.mark.parametrize("name", SURROGATE_NAMES)
def test_a_draft_gets_the_text_refusal_of_the_signed_tx(node, name):  # noqa: F811
    sendtx, _ = node
    draft = _admission_tx(name)
    del draft["signature"]
    with patch.object(TipAdmissionView, "get_offer", return_value=ad._offer_row()), \
            patch.object(TipAdmissionView, "active_validators",
                         new_callable=PropertyMock, return_value={ad.SENDER}):
        result = sendtx.queue_transaction(
            json.dumps(draft), propagate=False, dry_run=True,
            skip_tau_eval=True, draft=True)
    assert result["ok"] is False, result
    assert result["code"] == "INVALID_PARAMS", result
    assert "Invalid transaction text" in result["message"], result


GOOD_REVISION = "always (o6[t]:bv[16] = i10[t]:bv[16])."


@pytest.mark.parametrize("case", list(BAD_PATCHES))
def test_admission_refuses_an_update_with_a_bad_patch(node, case):  # noqa: F811
    sendtx, _ = node
    patch_value, error = BAD_PATCHES[case]
    tx = ad._envelope("consensus_rule_update", ad.SENDER, "1000",
                      rule_revisions=[GOOD_REVISION], activate_at_height=1000,
                      host_contract_patch=patch_value)
    with patch.object(TipAdmissionView, "active_validators",
                      new_callable=PropertyMock, return_value={ad.SENDER}):
        result = sendtx.queue_transaction(
            json.dumps(sign_payload(tx, AD_SK_ALICE)), propagate=False)
    assert result["ok"] is False, result
    assert result["code"] == "TX_REJECTED", result
    assert error in result["message"], result


# --- vote_quorum count:N has one form ---------------------------------------

QUORUM_FORMS = [("count:3", True), ("count:3\n", False)]


@pytest.mark.parametrize("policy,ok", QUORUM_FORMS)
def test_apply_takes_only_one_form_of_a_count_quorum(policy, ok):
    patch_value = {"vote_quorum": policy, "validator_additions": [ap.BOB, ap.AUTH]}
    result, lm = _apply_block(_update_tx(patch_value))
    assert ("update" in result.accepted_tx_ids) is ok, _outcome(result, "update")
    assert len(lm.pending_updates) == (1 if ok else 0)
    if not ok:
        log = " | ".join(_outcome(result, "update").receipt_logs)
        assert "Update rejected (host_contract_patch: Unsupported vote_quorum" in log


@pytest.mark.parametrize("policy,ok", QUORUM_FORMS)
def test_admission_takes_only_one_form_of_a_count_quorum(node, policy, ok):  # noqa: F811
    sendtx, _ = node
    patch_value = {"vote_quorum": policy, "validator_additions": [ad.RECIPIENT, ad.APPROVER]}
    tx = ad._envelope("consensus_rule_update", ad.SENDER, "1000",
                      rule_revisions=[GOOD_REVISION], activate_at_height=1000,
                      host_contract_patch=patch_value)
    with patch.object(TipAdmissionView, "active_validators",
                      new_callable=PropertyMock, return_value={ad.SENDER}):
        result = sendtx.queue_transaction(
            json.dumps(sign_payload(tx, AD_SK_ALICE)), propagate=False)
    assert result["ok"] is ok, result
    if not ok:
        assert result["code"] == "TX_REJECTED", result
        assert "Unsupported vote_quorum inside host_contract_patch" in result["message"], result


def test_activation_refuses_a_count_quorum_with_a_newline():
    lm = ap._lm()
    with pytest.raises(ValueError, match="vote_quorum"):
        lm.apply_host_contract_patch({"vote_quorum": "count:1\n"})
    assert lm.quorum_policy == ""


# --- rule text screens: an index or a width that no node may int() ----------

@pytest.mark.parametrize("digits", [11, 4301])
def test_the_text_screens_ignore_a_long_index(digits):
    from consensus import approvals
    n = "1" * digits
    for screen in (approvals.screen_slot_widths, approvals.screen_policy_widths,
                   approvals.screen_stream_widths):
        assert screen(f"(i{n}[t]:bv[16] = o{n}[t]:bv[16])") is None, screen


def test_the_text_screens_refuse_a_long_width():
    from consensus import approvals
    assert "i18" in approvals.screen_slot_widths("(i18[t]:bv[" + BIG + "] = 0)")
    assert approvals.screen_policy_widths("(o5[t]:bv[" + BIG + "] = 0)") is not None
    assert approvals.screen_policy_widths(
        "(o5[t]:bv[24] = { 0 }:bv[" + BIG + "])") is not None
    assert "i30" in approvals.screen_stream_widths("(i30[t]:bv[" + BIG + "] = 0)")


def test_the_conflict_report_ignores_a_long_index_or_width():
    from commands import getruleconflict
    text = f"(i{BIG}[t]:bv[16] = i30[t]:bv[{BIG}]) && (i31[t]:bv[16] = 0)"
    assert getruleconflict._stream_widths(text) == {"i31": {16}}


def test_apply_ignores_a_revision_with_a_long_index():
    revision = "always (o" + BIG + "[t]:bv[16] = i10[t]:bv[16])."
    tx = _update_tx(None)
    tx["rule_revisions"] = [revision]
    del tx["host_contract_patch"]
    result, lm = _apply_block(ap._sign(tx, ap.SK_ALICE))
    log = " | ".join(_outcome(result, "update").receipt_logs)
    assert "Update ignored (consensus rule revision: " in log
    assert not lm.pending_updates


def test_a_long_key_names_only_its_first_12_characters():
    from consensus.approvals import parse_rule_change_request_checked
    tx = {"tx_type": "rule_change_request", "sender_pubkey": ap.ALICE,
          "sequence_number": 0, "kind": 2, "rule_text": "", "offer_id": "",
          "expire_at_height": 500, "approvers": {BIG: ap.AUTH}}
    request, reason = parse_rule_change_request_checked(tx)
    assert request is None
    assert "'111111111111' is not a stream index" in reason
    assert len(reason) < 200


# --- the shared check -------------------------------------------------------

def test_the_surrogate_check_reads_keys_and_deep_values():
    assert lone_surrogate_error({"a": [{"b": "ok"}]}) is None
    assert lone_surrogate_error({"a": {SURR: 1}}) is not None
    deep = "x"
    for _ in range(5000):
        deep = [deep]
    assert lone_surrogate_error({"a": deep}) is None
    assert lone_surrogate_error({"a": [deep, SURR]}) is not None
    # A pair of surrogates in JSON decodes to one character, which is valid.
    assert lone_surrogate_error(json.loads('{"a": "\\ud83d\\ude00"}')) is None
