"""Authority chain foundation: level/kind/index helpers, request shape by kind,
and judge selection."""
import itertools

import pytest

import tau_defs
from bls_keys import SK_ALICE, pubkey_hex
from consensus import sender_policy
from consensus.approvals import (
    TX_TYPE_RULE_CHANGE_REQUEST,
    RuleChangeRequest,
    parse_rule_change_request_checked,
)
from consensus.rule_offers import clause_body_v1

ALICE = pubkey_hex(SK_ALICE)
CLAUSE = "always ( o5[t]:bv[24] = { #x000002 }:bv[24] )."
OFFER_ID = "ab" * 32
GUARD = tau_defs.RULE_CHANGE_GUARD_INDEX

BODY_REQUIRED = {1, 3, 4, 6, 8, 10}
NORMALISED = {1, 4, 6, 8, 10}
RAW = {3}
ABSENT = {2, 5, 7, 9, 11}


def _tx(kind, text=None, offer_id=None):
    tx = {
        "tx_type": TX_TYPE_RULE_CHANGE_REQUEST,
        "sender_pubkey": ALICE,
        "sequence_number": 7,
        "kind": kind,
        "expire_at_height": 123,
        "approvers": {},
    }
    if text is not None:
        tx["rule_text"] = text
    if offer_id is not None:
        tx["offer_id"] = offer_id
    return tx


def test_index_level_round_trip():
    for level in range(1, 5):
        index = tau_defs.authority_index(level)
        assert tau_defs.authority_level(index) == level
        assert tau_defs.is_authority_index(index)
    assert tau_defs.authority_index(1) == tau_defs.RULE_CHANGE_GUARD_INDEX
    assert tau_defs.authority_index(4) == GUARD - 3
    for bad in (0, 5, -1, True):
        with pytest.raises(ValueError):
            tau_defs.authority_index(bad)
    assert tau_defs.authority_level(GUARD - 4) is None
    assert tau_defs.authority_level(5) is None
    assert tau_defs.authority_level(None) is None
    assert tau_defs.authority_level(True) is None
    assert not tau_defs.is_authority_index(5)


def test_kind_target_round_trip_and_bounds():
    assert tau_defs.kind_target(1) == (0, "set")
    assert tau_defs.kind_target(2) == (0, "revoke")
    assert tau_defs.kind_target(3) == (0, "accept")
    assert tau_defs.kind_target(tau_defs.RULE_CHANGE_KIND_SET_GUARD) == (1, "set")
    assert tau_defs.kind_target(tau_defs.RULE_CHANGE_KIND_REVOKE_GUARD) == (1, "revoke")
    for level in range(1, 5):
        assert tau_defs.kind_target(tau_defs.authority_kind("set", level)) == (level, "set")
        assert tau_defs.kind_target(tau_defs.authority_kind("revoke", level)) == (level, "revoke")
    assert tau_defs.authority_kind("set", 1) == 4
    assert tau_defs.authority_kind("revoke", 4) == 11
    # Payout kinds sit above the authority range and are judged by the
    # account's R1 rule-change guard (target level 1), not the chain.
    assert tau_defs.kind_target(tau_defs.RULE_CHANGE_KIND_SET_PAYOUT) == (1, "set")
    assert tau_defs.kind_target(tau_defs.RULE_CHANGE_KIND_REVOKE_PAYOUT) == (1, "revoke")
    assert tau_defs.kind_target(tau_defs.RULE_CHANGE_KIND_UPDATE_PAYOUT) == (1, "set")
    for bad in (0, 15, -1, True, None):
        with pytest.raises(ValueError):
            tau_defs.kind_target(bad)
    for args in (("set", 0), ("set", 5), ("accept", 1)):
        with pytest.raises(ValueError):
            tau_defs.authority_kind(*args)


def test_authority_kind_predicate():
    assert [k for k in range(0, 13) if tau_defs.is_authority_kind(k)] == list(range(4, 12))


def test_escape_eligible_follows_target_level():
    for kind in range(1, 6):
        assert tau_defs.escape_eligible(kind)
    for kind in range(6, 12):
        assert not tau_defs.escape_eligible(kind)


@pytest.mark.parametrize("kind", range(1, 12))
def test_request_shape_by_kind(kind):
    needs_body = kind in BODY_REQUIRED
    offer = OFFER_ID if kind == 3 else None
    text = CLAUSE if needs_body else None

    req, why = parse_rule_change_request_checked(_tx(kind, text, offer))
    assert req is not None, why
    if kind in NORMALISED:
        assert req.body == clause_body_v1(CLAUSE)
    elif kind in RAW:
        assert req.body == CLAUSE
    else:
        assert req.body == ""

    if needs_body:
        assert parse_rule_change_request_checked(_tx(kind, "  ", offer))[0] is None
        assert parse_rule_change_request_checked(_tx(kind, None, offer))[0] is None
    else:
        assert parse_rule_change_request_checked(_tx(kind, CLAUSE, offer))[0] is None

    if kind == 3:
        assert parse_rule_change_request_checked(_tx(kind, text, None))[0] is None
        assert parse_rule_change_request_checked(_tx(kind, text, "zz"))[0] is None
    else:
        assert parse_rule_change_request_checked(_tx(kind, text, OFFER_ID))[0] is None


def test_kinds_outside_range_refused_at_parse():
    for kind in (0, 15, 100, -1):
        req, why = parse_rule_change_request_checked(_tx(kind, CLAUSE))
        assert req is None and "kind" in why


def test_set_policy_and_set_guard_keep_their_checks():
    assert parse_rule_change_request_checked(_tx(1, "always ( o6[t]:bv[16] = { #x0001 }:bv[16] )."))[0] is None
    assert parse_rule_change_request_checked(_tx(6, "always ( o6[t]:bv[16] = { #x0001 }:bv[16] )."))[0] is not None


# Ids computed at the pre-change tree: sender ab*48, seq 7, expire 123,
# approvers {18: cd*48}.
PINNED_IDS = {
    1: "eed9053313d822ae14149fcad94a0ea247d4b708e7b94c2be895ebd30659b63d",
    2: "ccc22a4b21828c8f9c5472625e28ee7fd67eba00797f3a54baf6ae1578e9f301",
    3: "d7dfc63a8764fc087f2ca7e4dde8122f000215eceea40ab6edf73fd89b18082d",
    4: "8c28fd8352a39b9afad6c3861a37ecb5697963aaaac6f84a04a6bc6014dbe28b",
    5: "6d1a6c807bbfb7d58431052e88b179ca7bf4e457558b0f7c14f7c15cb2d989bb",
}


@pytest.mark.parametrize("kind", sorted(PINNED_IDS))
def test_request_ids_unchanged_for_original_kinds(kind):
    text = "always (o5[t]:bv[24] = { #x1 }:bv[24])." if kind in (1, 3, 4) else ""
    offer = "cd" * 32 if kind == 3 else ""
    req = RuleChangeRequest("ab" * 48, 7, kind, text, offer, {18: "cd" * 48}, 123)
    assert req.request_id_hex == PINNED_IDS[kind]


class _Chain:
    """clause_for over levels 1..top; records every lookup."""

    def __init__(self, top, r0=False):
        self.top = top
        self.r0 = r0
        self.lookups = []

    def __call__(self, sender, index):
        self.lookups.append(index)
        level = tau_defs.authority_level(index)
        if level is not None and level <= self.top:
            return f"body{level}"
        if index == tau_defs.USER_POLICY_STREAM_INDEX and self.r0:
            return "r0"
        return None


def _expected(top, target, op):
    if op == "set" and target > top + 1:
        return "invalid"
    if op == "revoke" and target > 0 and target != top:
        return "invalid"
    if top == 0:
        return "none"
    return min(target + 1, top)


def _kind(target, op):
    if target == 0:
        return {"set": 1, "revoke": 2, "accept": 3}[op]
    return tau_defs.authority_kind(op, target)


CELLS = [
    (top, target, op)
    for top, target in itertools.product(range(5), range(5))
    for op in (("set", "revoke", "accept") if target == 0 else ("set", "revoke"))
]


@pytest.mark.parametrize("top,target,op", CELLS)
def test_judge_matrix(top, target, op):
    chain = _Chain(top)
    choice = sender_policy.rule_change_judge(chain, ALICE, _kind(target, op))
    want = _expected(top, target, op)
    if want == "invalid":
        assert choice.status == sender_policy.JUDGE_INVALID and choice.reason
    elif want == "none":
        assert choice.status == sender_policy.JUDGE_NONE
    else:
        assert choice.status == sender_policy.JUDGE_PRESENT
        assert choice.level == want
        assert choice.body == f"body{want}"
    assert len(chain.lookups) <= tau_defs.MAX_AUTHORITY_LEVELS + 1


@pytest.mark.parametrize("kind", [0, 15, 99])
def test_invalid_kind_is_invalid_without_lookups(kind):
    chain = _Chain(2)
    choice = sender_policy.rule_change_judge(chain, ALICE, kind)
    assert choice.status == sender_policy.JUDGE_INVALID
    assert chain.lookups == []


@pytest.mark.parametrize("top,target,op", CELLS)
def test_blocked_decides_invalid_before_evaluating(top, target, op, monkeypatch):
    calls = []

    def boom(body, values, **kw):
        calls.append(body)
        return False, ""

    monkeypatch.setattr(sender_policy, "clause_blocks", boom)
    chain = _Chain(top)
    blocked, detail = sender_policy.rule_change_blocked(
        chain, ALICE, _kind(target, op), 0, pool="t")
    want = _expected(top, target, op)
    if want == "invalid":
        assert blocked and detail and calls == []
    elif want == "none":
        assert (blocked, detail) == (False, "") and calls == []
    else:
        assert calls == [f"body{want}"] and not blocked


def test_scan_stops_at_first_missing_level():
    def clause_for(sender, index):
        return "x" if index in (tau_defs.authority_index(1), tau_defs.authority_index(3)) else None

    assert sender_policy.authority_top(clause_for, ALICE) == 1


def test_direct_door_judged_by_r1_when_present():
    chain = _Chain(1)
    choice = sender_policy.rule_change_judge(chain, ALICE, 1)
    assert (choice.status, choice.level, choice.body) == (sender_policy.JUDGE_PRESENT, 1, "body1")
