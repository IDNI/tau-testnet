"""Regression tests for `clause_sha256` on `getapprovalslots` (issue #67).

Covers all five acceptance cases end to end through `TauConsensusEngine.apply_block`
and the persisted clause table, plus normalisation guarantees, restart
determinism, unreadable clauses, and the unchanged `--kind` / `--request-id`
paths.
"""
import hashlib
import itertools
import json
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_defs
from block import Block
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex, sign_payload
from commands import getapprovalslots
from consensus.admission import validate_o5_clause_routing
from consensus.approvals import ApprovalRequestLifecycleManager, RuleChangeRequest
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from consensus.facade import TipAdmissionView
from consensus.governance import ConsensusLifecycleManager
from consensus.rule_offers import (
    NEUTRAL_O5_CLAUSE_BODY,
    RuleOffer,
    clause_body_v1,
)
from consensus.state import TauStateSnapshot

pytestmark = pytest.mark.usefixtures(
    "temp_database", "isolated_chain_state", "mock_policy_evaluators"
)

A = pubkey_hex(SK_ALICE)
B = pubkey_hex(SK_BOB)
AUTH = pubkey_hex(SK_CAROL)
SCAN = "bb" * 48
_SK = {A: SK_ALICE, B: SK_BOB}

HEIGHT = 20
EXPIRE = 500
_TX_SEQ = itertools.count()

RULE_A_SUBMITTED = (
    "# wallet policy with comment and directive\n"
    "tau policy_v1\n"
    "always (\n"
    "  (i1[t]:bv[24] > { #x0003e8 }:bv[24] &&\n"
    "   !(i18[t]:bv[384] = { #x" + AUTH + " }:bv[384]))\n"
    "    ? (o5[t]:bv[24] = { #x000000 }:bv[24])\n"
    "    : (o5[t]:bv[24] = { #x000001 }:bv[24])\n"
    ")  .\n"
)

RULE_B_OFFERED = (
    "always ( (i1[t]:bv[24] > { #x002710 }:bv[24] "
    "&& !(i19[t]:bv[384] = { #x" + SCAN + " }:bv[384])) "
    "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )."
)

RULE_A_SECOND_CLIENT = (
    "always ( (i1[t]:bv[24] > { #x001388 }:bv[24] "
    "&& !(i18[t]:bv[384] = { #x" + AUTH + " }:bv[384])) "
    "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )."
)

NEUTRAL_RULE = f"always ( {NEUTRAL_O5_CLAUSE_BODY} )."


def _sha256_utf8(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _data(resp: str) -> dict:
    parsed = json.loads(resp)
    assert parsed.get("status") == "ok", parsed
    return parsed["data"]


def _err(resp: str) -> dict:
    parsed = json.loads(resp)
    assert parsed.get("status") == "error", parsed
    return parsed["error"]


def _rule_tx(rule_text: str, *, sender: str = A, seq: int = 0) -> dict:
    return sign_payload({
        "tx_id": f"rule-{next(_TX_SEQ)}",
        "tx_type": "user_tx",
        "sender_pubkey": sender,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "fee_limit": "100",
        "operations": {"0": rule_text},
    }, _SK[sender])


def _offer_tx(offer: RuleOffer, *, seq: int = 0) -> dict:
    return sign_payload({
        "tx_id": f"offer-{next(_TX_SEQ)}",
        "tx_type": "rule_offer",
        "sender_pubkey": offer.offerer_pubkey,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "recipient_pubkey": offer.recipient_pubkey,
        "rule_text": offer.rule_text,
        "expire_at_height": offer.expire_at_height,
        "fee_limit": "0",
    }, _SK[offer.offerer_pubkey])


def _accept_tx(offer: RuleOffer, *, seq: int = 0) -> dict:
    return sign_payload({
        "tx_id": f"accept-{next(_TX_SEQ)}",
        "tx_type": "rule_offer_accept",
        "sender_pubkey": offer.recipient_pubkey,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "offer_id": offer.offer_id_hex,
        "rule_text": offer.rule_text,
        "fee_limit": "0",
    }, _SK[offer.recipient_pubkey])


def _make_lm(*, active: bool = True) -> ConsensusLifecycleManager:
    lm = ConsensusLifecycleManager(active_validators=[A])
    lm.quorum_policy = "majority"
    lm.eligibility_mode = ""
    lm.recompute_approval_threshold()
    if active:
        lm.activate_approval_slots()
    return lm


def _apply_and_commit(
    txs: list,
    *,
    lm: ConsensusLifecycleManager,
    sequences: dict,
    height: int,
) -> tuple[ConsensusLifecycleManager, dict]:
    parent_snapshot = TauStateSnapshot(
        state_hash="0" * 64,
        tau_bytes=b"always (o0[t]=1).",
        metadata={
            "balances": {A: 100_000, B: 100_000},
            "sequence_numbers": dict(sequences),
            "lifecycle_manager": lm,
            "consensus_rules_state": "always (o6[t]:bv[16] = i10[t]:bv[16]).",
            "active_consensus_id": "",
        },
    )
    active_view = ActiveConsensusView(
        target_height=height,
        consensus_rules=parent_snapshot.metadata["consensus_rules_state"],
        active_validators=[bytes.fromhex(A)],
        mechanism_specific_metadata={"poa": True},
    )
    block_obj = Block.create(
        block_number=height,
        previous_hash="00" * 32,
        transactions=txs,
        proposer_pubkey=A,
        timestamp=1234567890 + height,
    )
    engine = TauConsensusEngine()
    with patch("tau_manager.communicate_with_tau", return_value="T"), \
         patch("tau_manager.communicate_with_tau_multi", return_value={8: "0", 9: "0"}), \
         patch("tau_manager.tau_ready") as ready:
        ready.is_set.return_value = True
        result = engine.apply_block(active_view, block_obj, parent_snapshot)

    assert not result.invalid_tx_ids, [o.receipt_logs for o in result.outcomes]
    post_lm = result.next_snapshot.metadata["lifecycle_manager"]
    post_seqs = dict(result.next_snapshot.metadata["sequence_numbers"])

    chain_state._balances.clear()
    chain_state._balances.update(result.next_snapshot.metadata["balances"])
    chain_state._sequence_numbers.clear()
    chain_state._sequence_numbers.update(post_seqs)
    chain_state._application_rules_state = "always (o0[t]=1)."
    chain_state._consensus_rules_state = parent_snapshot.metadata["consensus_rules_state"]
    chain_state._active_consensus_id = ""
    chain_state._lifecycle_manager = post_lm
    chain_state.commit_state_to_db(f"head-{height}", height)
    return post_lm, post_seqs


# --- Issue #67 acceptance cases (1)-(5) --------------------------------------

def test_case_1_account_switches_rule_on_returns_clause_sha256():
    """Case 1: switching a rule on yields has_clause=True and sha256(clause_body_v1)."""
    lm = _make_lm(active=True)
    seqs = {}
    tx = _rule_tx(RULE_A_SUBMITTED, sender=A, seq=0)

    # Confirm parity with admission's validate_o5_clause_routing output.
    chain_state._lifecycle_manager = lm
    routing = validate_o5_clause_routing(tx, TipAdmissionView(), RULE_A_SUBMITTED)
    assert routing is not None and routing.is_valid
    expected_body = routing.data["o5_clause_body"]
    assert expected_body == clause_body_v1(RULE_A_SUBMITTED)

    _apply_and_commit([tx], lm=lm, sequences=seqs, height=HEIGHT)
    raw = getapprovalslots.execute(f"getapprovalslots {A}", None)
    data = _data(raw)

    expected_hash = _sha256_utf8(expected_body)
    assert data["advisory"] is True
    assert data["has_clause"] is True
    assert data["clause_sha256"] == expected_hash
    assert len(data["clause_sha256"]) == 64
    assert data["clause_sha256"] == data["clause_sha256"].lower()
    assert data["slots"] == {"18": AUTH}
    assert expected_body not in raw, "policy text must not leave the node"


def test_cases_1_to_4_full_lifecycle_set_accept_replace_revoke():
    """Cases 1 -> 2 -> 3 -> 4: own rule, accepted offer, second device, revocation."""
    lm = _make_lm(active=True)
    seqs = {}

    # (1) Account A switches on its own rule.
    lm, seqs = _apply_and_commit(
        [_rule_tx(RULE_A_SUBMITTED, sender=A, seq=0)],
        lm=lm, sequences=seqs, height=HEIGHT,
    )
    d1 = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))
    h1 = _sha256_utf8(clause_body_v1(RULE_A_SUBMITTED))
    assert d1["has_clause"] is True
    assert d1["clause_sha256"] == h1
    assert d1["slots"] == {"18": AUTH}

    # (2) B offers a rule to A, and A accepts it; clause_sha256 changes to B's rule.
    offer = RuleOffer(
        offerer_pubkey=B,
        recipient_pubkey=A,
        rule_text=RULE_B_OFFERED,
        expire_at_height=EXPIRE,
    )
    lm, seqs = _apply_and_commit(
        [_offer_tx(offer, seq=0), _accept_tx(offer, seq=seqs.get(A, 0))],
        lm=lm, sequences=seqs, height=HEIGHT + 1,
    )
    d2 = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))
    h2 = _sha256_utf8(clause_body_v1(RULE_B_OFFERED))
    assert d2["has_clause"] is True
    assert d2["clause_sha256"] == h2
    assert d2["clause_sha256"] != h1
    assert d2["slots"] == {"19": SCAN}

    # (3) A second client holding A's key sends another policy unit; hash changes again.
    lm, seqs = _apply_and_commit(
        [_rule_tx(RULE_A_SECOND_CLIENT, sender=A, seq=seqs.get(A, 0))],
        lm=lm, sequences=seqs, height=HEIGHT + 2,
    )
    d3 = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))
    h3 = _sha256_utf8(clause_body_v1(RULE_A_SECOND_CLIENT))
    assert d3["has_clause"] is True
    assert d3["clause_sha256"] == h3
    assert d3["clause_sha256"] not in (h1, h2)
    assert d3["slots"] == {"18": AUTH}

    # (4) A revokes with the neutral clause: has_clause=False, clause_sha256=null.
    lm, seqs = _apply_and_commit(
        [_rule_tx(NEUTRAL_RULE, sender=A, seq=seqs.get(A, 0))],
        lm=lm, sequences=seqs, height=HEIGHT + 3,
    )
    raw4 = getapprovalslots.execute(f"getapprovalslots {A}", None)
    d4 = _data(raw4)
    assert d4["has_clause"] is False
    assert d4["clause_sha256"] is None
    assert d4["slots"] == {}
    assert d4["unreadable"] is False
    assert '"clause_sha256":null' in raw4


def test_case_5_approval_slots_inactive_returns_feature_inactive():
    """Case 5: inactive approval slots keep returning FEATURE_INACTIVE even with a clause."""
    lm = _make_lm(active=False)
    _apply_and_commit(
        [_rule_tx(RULE_A_SUBMITTED, sender=A, seq=0)],
        lm=lm, sequences={}, height=HEIGHT,
    )
    err = _err(getapprovalslots.execute(f"getapprovalslots {A}", None))
    assert err["code"] == "FEATURE_INACTIVE"


# --- Determinism across restarts & normalisation guarantees ------------------

def test_clause_sha256_is_deterministic_across_db_restart():
    """The stored body is hashed verbatim, so a full reload yields the identical digest."""
    lm = _make_lm(active=True)
    _apply_and_commit(
        [_rule_tx(RULE_A_SUBMITTED, sender=A, seq=0)],
        lm=lm, sequences={}, height=HEIGHT,
    )
    before = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))
    expected_hash = _sha256_utf8(clause_body_v1(RULE_A_SUBMITTED))
    assert before["clause_sha256"] == expected_hash

    # Simulate a full node restart: close SQLite, clobber in-memory state, reload.
    db._db_conn.close()
    db._db_conn = None
    db.init_db()
    chain_state._lifecycle_manager = ConsensusLifecycleManager(active_validators=[A])
    assert chain_state.load_state_from_db() is True

    after = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))
    assert after["has_clause"] is True
    assert after["clause_sha256"] == before["clause_sha256"] == expected_hash
    assert after == before


def test_normalization_rules_and_no_reparse_of_stored_body():
    """Equivalent formatting yields the same hash; stored spelling is never re-parsed."""
    compact = (
        "always ((i1[t]:bv[24] > { #x0003e8 }:bv[24] && "
        "!(i18[t]:bv[384] = { #x" + AUTH + " }:bv[384])) "
        "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
        ": (o5[t]:bv[24] = { #x000001 }:bv[24]))."
    )
    # RULE_A_SUBMITTED has comments, a `tau ` directive, newlines, extra spaces,
    # and spaces before `.` — all normalized away by clause_body_v1.
    assert clause_body_v1(RULE_A_SUBMITTED) == clause_body_v1(compact)

    lm = _make_lm(active=True)
    lm, seqs = _apply_and_commit(
        [_rule_tx(RULE_A_SUBMITTED, sender=A, seq=0)],
        lm=lm, sequences={}, height=HEIGHT,
    )
    h_commented = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))["clause_sha256"]

    lm, seqs = _apply_and_commit(
        [_rule_tx(compact, sender=A, seq=seqs.get(A, 0))],
        lm=lm, sequences=seqs, height=HEIGHT + 1,
    )
    h_compact = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))["clause_sha256"]
    assert h_commented == h_compact == _sha256_utf8(clause_body_v1(compact))

    # Changing hex literal case or extra inner parens changes the stored string;
    # because getapprovalslots hashes the stored string without re-parsing, the hash changes.
    upper_hex = compact.replace("#x0003e8", "#x0003E8")
    assert clause_body_v1(upper_hex) != clause_body_v1(compact)
    lm, seqs = _apply_and_commit(
        [_rule_tx(upper_hex, sender=A, seq=seqs.get(A, 0))],
        lm=lm, sequences=seqs, height=HEIGHT + 2,
    )
    h_upper = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))["clause_sha256"]
    assert h_upper == _sha256_utf8(clause_body_v1(upper_hex))
    assert h_upper != h_compact


def test_unreadable_clause_and_guard_only_and_kind_paths():
    """Unreadable o5 clause hashes normally; guard-only is null; --kind/--request-id untouched."""
    lm = _make_lm(active=True)
    chain_state._lifecycle_manager = lm

    unreadable_body = "(o5[t]:bv[24] = { #x000000 }:bv[24])"
    guard_body = (
        f"(i18[t]:bv[384] = {{ #x{AUTH} }}:bv[384]) "
        "? (o5[t]:bv[24] = { #x000001 }:bv[24]) "
        ": (o5[t]:bv[24] = { #x000000 }:bv[24])"
    )
    req = RuleChangeRequest(
        sender_pubkey=A, sequence_number=0, kind=1, part=1,
        rule_text=RULE_A_SUBMITTED, offer_id="",
        approvers={18: AUTH}, expire_at_height=EXPIRE,
    )
    mgr = ApprovalRequestLifecycleManager()
    mgr.submit_rule_change(req, HEIGHT)

    # 1) Unreadable o5 clause + R1 guard
    db.save_canonical_state_atomically(
        head_hash="h1", head_num=HEIGHT, balances={A: 100_000}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[],
        rule_clauses=[
            {"acceptor_pubkey": A, "target_stream": 5, "clause_body": unreadable_body},
            {
                "acceptor_pubkey": A,
                "target_stream": tau_defs.authority_index(1),
                "clause_body": guard_body,
            },
        ],
        rule_change_requests=mgr.snapshot_rule_change_requests(),
        approval_slots_active=True,
    )

    default_data = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))
    assert default_data["has_clause"] is True
    assert default_data["unreadable"] is True
    assert default_data["slots"] == {}
    assert default_data["clause_sha256"] == _sha256_utf8(unreadable_body)

    # --kind and --request-id paths remain focused on the judging authority rule
    kind_data = _data(getapprovalslots.execute(f"getapprovalslots {A} --kind 1", None))
    assert kind_data["judge_status"] == "judge"
    assert [j["level"] for j in kind_data["judges"]] == [1]
    assert kind_data["slots"] == {"18": AUTH}
    assert "clause_sha256" not in kind_data
    assert "has_clause" not in kind_data

    req_data = _data(getapprovalslots.execute(
        f"getapprovalslots {A} --request-id {req.request_id_hex}", None))
    assert req_data == kind_data

    # 2) Guard-only account (no o5 clause) -> has_clause=False, clause_sha256=None
    db.save_canonical_state_atomically(
        head_hash="h2", head_num=HEIGHT + 1, balances={A: 100_000}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[],
        rule_clauses=[
            {
                "acceptor_pubkey": A,
                "target_stream": tau_defs.authority_index(1),
                "clause_body": guard_body,
            },
        ],
        approval_slots_active=True,
    )
    guard_only = _data(getapprovalslots.execute(f"getapprovalslots {A}", None))
    assert guard_only["has_clause"] is False
    assert guard_only["clause_sha256"] is None
    assert [r["level"] for r in guard_only["authority_rules"]] == [1]
