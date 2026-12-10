"""Payout rules behind a rule-change guard (#63): kinds 12, 13 and 14.

An account with a guard cannot install, replace or revoke its payout rule
directly; it files a rule-change request that releases on co-signatures or after
the time escape, exactly like an o5 change. This is what turns a payout rule
into an escrow: o5 blocks signed transfers, the payout rule decides the
outflows, and the guard keeps both from being swapped by one stolen key.
"""
import json

import pytest

import tau_defs
from bls_keys import FAR_FUTURE, SK_ALICE, sign_tx
from consensus import sender_policy
from consensus.admission import validate_mempool_admission
from consensus.approvals import (
    STATUS_EXECUTED,
    STATUS_FAILED,
    STATUS_OPEN,
    parse_rule_change_request,
)
from consensus.network_binding import chain_genesis_hash
from consensus.payout import payout_rule_body, payout_spec_text
from consensus.policy_mock import MockPolicyEvaluator
from consensus.rule_offers import clause_body_v1

from test_rule_change_requests import (
    ALICE,
    BOB,
    GUARD_BODY,
    GUARD_KEY,
    HEIGHT,
    POLICY_KEY,
    SET_TEXT,
    _lm,
    _logs,
    _request,
    _tx,
    _view,
)
from test_rule_change_release import D, KIND_SET, LATE, SET_BODY, Chain, _guarded, _vote

KIND_SET_PAYOUT = tau_defs.RULE_CHANGE_KIND_SET_PAYOUT
KIND_REVOKE_PAYOUT = tau_defs.RULE_CHANGE_KIND_REVOKE_PAYOUT
KIND_UPDATE_PAYOUT = tau_defs.RULE_CHANGE_KIND_UPDATE_PAYOUT
RULE = "always ( o30[t]:bv[24] = i40[t]:bv[24] )."
BODY = payout_rule_body(RULE)
CAROL_KEY = "ab" * 48


def spec(**over):
    fields = {"rule_text": RULE, "slots": [BOB], "cap_per_execution": 100,
              "cap_per_period": 300, "period_blocks": 10, "expires_at": HEIGHT + 5000}
    fields.update(over)
    return payout_spec_text({k: v for k, v in fields.items() if v is not None})


@pytest.fixture(autouse=True)
def evaluators():
    """The guard allows a change only once slot i18 holds a pubkey."""
    evs = {}
    for pool in ("apply", "admission", "payout_apply", "payout_admission"):
        evs[pool] = MockPolicyEvaluator(pool=pool)
        evs[pool].set_verdict(
            GUARD_BODY, lambda inputs: "0" if inputs.get("i18", "0") == "0" else "1")
        sender_policy.set_evaluator(pool, evs[pool])
    yield evs
    for pool in evs:
        sender_policy.set_evaluator(pool, None)


def _parked(kind, text="", seq=0, offer_id=""):
    req = _request(kind, text=text, seq=seq, offer_id=offer_id, expire=LATE)
    chain = Chain(_guarded())
    chain.block(_tx(req))
    return chain, req


def _payout_events(result):
    return result.next_snapshot.metadata["payout_events"]


def test_a_request_body_carries_the_spec_and_its_sequence():
    req = parse_rule_change_request(_tx(_request(KIND_SET_PAYOUT, text=spec(), seq=4)))
    assert req is not None
    assert json.loads(req.body)["sequence_number"] == 4
    assert parse_rule_change_request(_tx(_request(KIND_SET_PAYOUT, text="{}"))) is None
    assert parse_rule_change_request(
        _tx(_request(KIND_SET_PAYOUT, text=spec().replace(",", ", ")))) is None


def test_an_install_parks_then_releases_on_the_co_signature():
    chain, req = _parked(KIND_SET_PAYOUT, spec())
    assert chain.entry(req).status == STATUS_OPEN
    assert chain.lm.payout_rules.get(ALICE) is None
    result = chain.block(_vote(req.request_id))
    assert chain.entry(req).status == STATUS_EXECUTED
    terms = chain.lm.payout_rules.get(ALICE)
    assert terms is not None and terms.body == BODY and terms.sequence_number == 0
    assert chain.lm.payout_rules.state_of(ALICE, terms.rule_id).anchor == HEIGHT + 1
    assert [e["outcome"] for e in _payout_events(result)] == ["installed"]


def test_an_install_releases_by_the_time_escape():
    chain, req = _parked(KIND_SET_PAYOUT, spec())
    chain.block(height=HEIGHT + D - 1)
    assert chain.lm.payout_rules.get(ALICE) is None
    chain.block(height=HEIGHT + D)
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.lm.payout_rules.get(ALICE) is not None


def test_a_revoke_releases_like_any_change():
    chain, install = _parked(KIND_SET_PAYOUT, spec())
    chain.block(_vote(install.request_id))
    revoke = _request(KIND_REVOKE_PAYOUT, seq=1, expire=LATE)
    chain.block(_tx(revoke))
    assert chain.lm.payout_rules.get(ALICE) is not None
    result = chain.block(_vote(revoke.request_id, seq=1))
    assert chain.entry(revoke).status == STATUS_EXECUTED
    assert chain.lm.payout_rules.get(ALICE) is None
    assert [e["outcome"] for e in _payout_events(result)] == ["revoked"]


def test_a_rule_that_ended_before_release_fails_the_request():
    chain, req = _parked(KIND_SET_PAYOUT, spec(expires_at=HEIGHT + 3))
    chain.block(height=HEIGHT + 5)
    chain.block(_vote(req.request_id))
    assert chain.entry(req).status == STATUS_FAILED
    assert chain.lm.payout_rules.get(ALICE) is None


def test_a_rule_that_does_not_build_at_release_fails_and_writes_nothing(evaluators):
    chain, req = _parked(KIND_SET_PAYOUT, spec())
    evaluators["payout_apply"].fail_build(BODY, "nope")
    chain.block(_vote(req.request_id))
    assert chain.entry(req).status == STATUS_FAILED
    assert chain.lm.payout_rules.is_empty()


def test_a_revoke_request_needs_a_rule():
    chain = Chain(_guarded())
    req = _request(KIND_REVOKE_PAYOUT, expire=LATE)
    result = chain.block(_tx(req))
    assert req.request_id.hex() not in str(chain.book.rule_change_requests.keys())
    assert "payout" in " | ".join(str(x) for o in result.outcomes for x in (o.receipt_logs or []))


def test_an_update_request_body_carries_the_spec_and_the_version_it_replaces():
    chain, install = _parked(KIND_SET_PAYOUT, spec())
    chain.block(_vote(install.request_id))
    old = chain.lm.payout_rules.get(ALICE)
    req = parse_rule_change_request(_tx(_request(
        KIND_UPDATE_PAYOUT, text=spec(cap_per_execution=500), seq=1,
        offer_id=old.rule_id.hex(), expire=LATE)))
    assert req is not None
    assert json.loads(req.body)["sequence_number"] == 1
    assert req.offer_id == old.rule_id.hex()
    assert parse_rule_change_request(_tx(_request(
        KIND_UPDATE_PAYOUT, text=spec(), seq=1, offer_id="zz" * 32, expire=LATE))) is None


def test_an_update_parks_then_releases_on_the_co_signature():
    chain, install = _parked(KIND_SET_PAYOUT, spec())
    chain.block(_vote(install.request_id))
    old = chain.lm.payout_rules.get(ALICE)
    assert old is not None
    update = _request(KIND_UPDATE_PAYOUT,
                      text=spec(cap_per_execution=500, cap_per_period=2000), seq=1,
                      offer_id=old.rule_id.hex(), expire=LATE)
    chain.block(_tx(update))
    assert chain.entry(update).status == STATUS_OPEN
    assert chain.lm.payout_rules.get(ALICE).rule_id == old.rule_id
    result = chain.block(_vote(update.request_id, seq=1))
    assert chain.entry(update).status == STATUS_EXECUTED
    new = chain.lm.payout_rules.get(ALICE)
    assert new is not None and new.cap_per_execution == 500
    assert new.sequence_number == 1 and new.version == old.version + 1
    assert chain.lm.payout_rules.get(ALICE, old.rule_id) is None
    assert chain.lm.payout_rules.current_id(old.rule_id) == new.rule_id
    events = _payout_events(result)
    assert [e["outcome"] for e in events] == ["updated"]
    assert events[0]["replaces"] == old.rule_id.hex()


def test_an_update_request_for_a_missing_rule_is_refused():
    chain = Chain(_guarded())
    req = _request(KIND_UPDATE_PAYOUT, text=spec(), seq=0, offer_id="00" * 32,
                   expire=LATE)
    result = chain.block(_tx(req))
    assert req.request_id.hex() not in str(chain.book.rule_change_requests.keys())
    assert "payout" in " | ".join(str(x) for o in result.outcomes for x in (o.receipt_logs or []))


def test_an_update_request_from_a_sealed_account_is_refused():
    chain, install = _parked(KIND_SET_PAYOUT, spec(sealed=True))
    chain.block(_vote(install.request_id))
    old = chain.lm.payout_rules.get(ALICE)
    assert old is not None and chain.lm.payout_rules.sealed(ALICE)
    update = _request(KIND_UPDATE_PAYOUT,
                      text=spec(cap_per_execution=500, cap_per_period=2000), seq=1,
                      offer_id=old.rule_id.hex(), expire=LATE)
    result = chain.block(_tx(update))
    assert update.request_id.hex() not in str(chain.book.rule_change_requests.keys())
    assert "sealed" in " | ".join(str(x) for o in result.outcomes for x in (o.receipt_logs or []))


def test_a_request_outside_the_abi_is_refused_up_front():
    chain = Chain(_guarded())
    bad = spec(rule_text="always ( o30[t]:bv[16] = i40[t]:bv[16] ).")
    req = _request(KIND_SET_PAYOUT, text=bad, expire=LATE)
    chain.block(_tx(req))
    assert chain.book.get_rule_change(req.request_id) is None


# --- §7.2 test 9: one combined guard covers o5 and payout kinds ---------------

def _guard_text(sentinel):
    """A clause-shaped guard body; the mock reads the kind and slots, not the text."""
    return (
        "always ( (i18[t]:bv[384] = { #x" + sentinel * 48 + " }:bv[384]) ? "
        "(o5[t]:bv[24] = { #x000001 }:bv[24]) "
        ": (o5[t]:bv[24] = { #x000000 }:bv[24]) )."
    )


PAYOUT_ONLY_BODY = clause_body_v1(_guard_text("cd"))
O5_ONLY_BODY = clause_body_v1(_guard_text("ef"))
COMBINED_BODY = clause_body_v1(_guard_text("12"))

# i1 is the kind as a plain string; i18 is "#x<approver>" once a vote fills it.
_PAYOUT_KINDS = ("12", "13", "14")
_O5_KINDS = ("1", "2")


def _o5_direct_tx(seq=0):
    """A direct o5 install: a user_tx whose op-0 rule writes o5."""
    return sign_tx({
        "tx_id": f"o5-direct-{seq}", "tx_type": "user_tx", "sender_pubkey": ALICE,
        "sequence_number": seq, "expiration_time": FAR_FUTURE,
        "expire_at_height": 1000, "fee_limit": "0",
        "operations": {"0": SET_TEXT},
    }, SK_ALICE)


def _payout_direct_tx(seq=0):
    """A direct payout install, carrying the network binding a bound type signs."""
    return sign_tx({
        "tx_id": f"payout-direct-{seq}", "tx_type": "payout_rule_set",
        "sender_pubkey": ALICE, "sequence_number": seq,
        "expiration_time": FAR_FUTURE, "expire_at_height": 1000,
        "fee_limit": "100", "rule_text": RULE, "slots": [BOB],
        "cap_per_execution": 100, "cap_per_period": 300,
        "period_blocks": 10, "expires_at": HEIGHT + 5000,
        "genesis_hash": chain_genesis_hash(),
    }, SK_ALICE)


def _lm_with_guard(body):
    lm = _lm()
    lm.rule_offers.accepted_clauses[GUARD_KEY] = body
    return lm


def _admit_guarded(tx, lm):
    """Admission against `lm`: the guard needs a timestamp, the payout book
    needs the lifecycle manager's own book."""
    view = _view(lm)
    view.next_block_timestamp = 1234567890
    view.payout_book = lambda: lm.payout_rules
    return validate_mempool_admission(tx, view)


def _parked_with_guard(body, kind, text=None, seq=0):
    req = _request(kind, text=text, seq=seq, expire=LATE)
    chain = Chain(_lm_with_guard(body))
    chain.block(_tx(req))
    return chain, req


def test_a_combined_guard_covers_o5_and_payout_kinds(evaluators):
    for pool in ("apply", "admission"):
        evaluators[pool].set_verdict(
            PAYOUT_ONLY_BODY,
            lambda inputs: "1" if inputs.get("i1") in _PAYOUT_KINDS else "0")
        evaluators[pool].set_verdict(
            O5_ONLY_BODY,
            lambda inputs: "1" if inputs.get("i1") in _O5_KINDS else "0")
        evaluators[pool].set_verdict(
            COMBINED_BODY,
            lambda inputs: "1" if inputs.get("i1") in _O5_KINDS + _PAYOUT_KINDS
            and inputs.get("i18", "0") != "0" else "0")

    # (i) An o5 change with a 12/13/14-only guard is refused at both doors.
    lm = _lm_with_guard(PAYOUT_ONLY_BODY)
    o5 = _o5_direct_tx()
    refused = _admit_guarded(o5, lm)
    assert not refused.is_valid
    assert refused.code == "RULE_CHANGE_NEEDS_APPROVAL"
    chain = Chain(lm)
    result = chain.block(o5)
    assert o5["tx_id"] not in result.accepted_tx_ids
    assert "o5 clause ignored (rule-change guard blocks" in _logs(result)
    assert chain.clause(POLICY_KEY) is None

    # (ii) A payout change with a 1/2-only guard is refused.
    lm = _lm_with_guard(O5_ONLY_BODY)
    payout = _payout_direct_tx()
    refused = _admit_guarded(payout, lm)
    assert not refused.is_valid
    assert refused.code == "RULE_CHANGE_NEEDS_APPROVAL"
    chain = Chain(lm)
    result = chain.block(payout)
    assert payout["tx_id"] not in result.accepted_tx_ids
    assert "Payout rule ignored: rule-change guard blocks" in _logs(result)
    assert chain.lm.payout_rules.get(ALICE) is None

    # (iii) A combined 1/2/12/13/14 guard refuses both doors without approval...
    lm = _lm_with_guard(COMBINED_BODY)
    o5 = _o5_direct_tx()
    refused = _admit_guarded(o5, lm)
    assert not refused.is_valid
    assert refused.code == "RULE_CHANGE_NEEDS_APPROVAL"
    chain = Chain(lm)
    result = chain.block(o5)
    assert o5["tx_id"] not in result.accepted_tx_ids
    assert "o5 clause ignored (rule-change guard blocks" in _logs(result)
    assert chain.clause(POLICY_KEY) is None

    lm = _lm_with_guard(COMBINED_BODY)
    payout = _payout_direct_tx()
    refused = _admit_guarded(payout, lm)
    assert not refused.is_valid
    assert refused.code == "RULE_CHANGE_NEEDS_APPROVAL"
    chain = Chain(lm)
    result = chain.block(payout)
    assert payout["tx_id"] not in result.accepted_tx_ids
    assert "Payout rule ignored: rule-change guard blocks" in _logs(result)
    assert chain.lm.payout_rules.get(ALICE) is None

    # ...and allows both with approval: a co-signature fills slot i18, the
    # request parks, the vote releases it in that block.
    chain, req = _parked_with_guard(COMBINED_BODY, KIND_SET)
    assert chain.entry(req).status == STATUS_OPEN and not chain.entry(req).ready
    chain.block(_vote(req.request_id))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(POLICY_KEY) == SET_BODY

    chain, req = _parked_with_guard(COMBINED_BODY, KIND_SET_PAYOUT, text=spec())
    assert chain.entry(req).status == STATUS_OPEN and not chain.entry(req).ready
    chain.block(_vote(req.request_id))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.lm.payout_rules.get(ALICE) is not None
