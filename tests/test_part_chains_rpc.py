"""What the node tells a client about a rule change: its judges, the conflicts
between their approvers, the escape delays and the warnings."""
import json

import pytest

import db
import tau_defs
from commands import (
    getapprovalpreview,
    getapprovalrequests,
    getapprovalslots,
    getruleoffers,
)
from consensus.approvals import (
    STATUS_EXECUTED,
    ApprovalRequestLifecycleManager,
    RuleChangeRequest,
)
from consensus.rule_offers import clause_body_v1

from test_rule_change_rpc import (  # noqa: F401  (_tip, evaluator, container are fixtures)
    ALICE,
    BOB,
    CAROL,
    HEIGHT,
    KIND_REVOKE,
    KIND_SET,
    MALLORY,
    SET_TEXT,
    _data,
    _err,
    _tip,
    container,
    evaluator,
)

ACCOUNT = tau_defs.ACCOUNT_CHAIN
SET_R1 = tau_defs.authority_kind("set", 1)
SET_R2 = tau_defs.authority_kind("set", 2)


def _text(*pairs):
    """A rule that reads the given (slot, key) pairs."""
    cond = " && ".join(
        "(i%d[t]:bv[384] = { #x%s }:bv[384])" % (slot, key) for slot, key in pairs
    ) or "(i1[t]:bv[24] = { #x000001 }:bv[24])"
    return ("always ( (%s) ? (o5[t]:bv[24] = { #x000001 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) )." % cond)


def _body(*pairs):
    return clause_body_v1(_text(*pairs))


def _request(kind, part, *, seq=0, escape="", approvers=None, text=None):
    if text is None:
        text = (SET_TEXT if kind == KIND_SET
                else _text((18, BOB)) if tau_defs.is_authority_set_kind(kind) else "")
    return RuleChangeRequest(ALICE, seq, kind, part, text, "",
                             {} if approvers is None else approvers, 500, escape)


def _store(rules=None, parts=(), delays=None, requests=(), executed=()):
    """`rules` maps (chain, level) to the (slot, key) pairs that rule reads."""
    entries = {tau_defs.authority_index(level, chain): _body(*pairs)
               for (chain, level), pairs in (rules or {}).items()}
    entries.update({tau_defs.policy_part_index(p): _body() for p in parts})
    entries.update({tau_defs.escape_delay_index(*key): value
                    for key, value in (delays or {}).items()})
    mgr = ApprovalRequestLifecycleManager()
    for request in requests:
        mgr.submit_rule_change(request, 12)
    for request in executed:
        mgr.resolve_rule_change(request.request_id, STATUS_EXECUTED)
    db.save_canonical_state_atomically(
        head_hash="h", head_num=HEIGHT, balances={ALICE: 100000}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[], rule_offers=[],
        rule_clauses=[{"acceptor_pubkey": ALICE, "target_stream": index,
                       "clause_body": body} for index, body in entries.items()],
        rule_change_requests=mgr.snapshot_rule_change_requests(),
        approval_slots_active=True,
    )


def _slots(*extra):
    return getapprovalslots.execute(
        " ".join(("getapprovalslots", ALICE) + extra), None)


def _preview(kind, **draft):
    draft = {"request_type": "rule_change", "sender_pubkey": ALICE, "kind": kind,
             "approvers": {}, **draft}
    if (kind == KIND_SET or tau_defs.is_authority_set_kind(kind)) \
            and "rule_text" not in draft:
        draft["rule_text"] = SET_TEXT if kind == KIND_SET else _text((18, BOB))
    return _data(getapprovalpreview.execute(
        "getapprovalpreview " + json.dumps(draft), None))


def _row(request):
    return _data(getapprovalrequests.execute(
        f"getapprovalrequests {ALICE} out", None))["outgoing"][0]


TWO = {(1, 1): [(18, BOB)], (ACCOUNT, 1): [(22, CAROL)]}


def _all_three(request):
    """The judges as the three replies report them."""
    return [
        _data(_slots("--request-id", request.request_id_hex)),
        _row(request),
        _preview(request.kind, part=request.part),
    ]


def test_two_judges_the_parts_first():
    req = _request(KIND_SET, 1)
    _store(TWO, parts=(1,), requests=[req])
    for reply in _all_three(req):
        assert reply["judge_status"] == "judge" and "judge_level" not in reply
        assert [(j["chain"], j["level"], j["name"]) for j in reply["judges"]] == [
            (1, 1, "part 1 R1"), (0, 1, "account-wide R1")]
        assert reply["judges"][0]["slots"] == {"18": BOB}
        assert reply["judges"][0]["unreadable"] is False
    assert _data(_slots("--kind", "1"))["slots"] == {"18": BOB, "22": CAROL}


@pytest.mark.parametrize("rules,status,names", [
    ({(1, 1): [(18, BOB)]}, "judge", ["part 1 R1"]),
    ({}, "none", []),
    ({(2, 1): [(18, BOB)]}, "wait", []),
])
def test_one_judge_none_and_wait(rules, status, names):
    req = _request(KIND_SET, 1)
    _store(rules, parts=(1,), requests=[req])
    for reply in _all_three(req):
        assert reply["judge_status"] == status
        assert [j["name"] for j in reply["judges"]] == names


def test_an_invalid_change_and_a_resolved_row_have_no_judges():
    req = _request(SET_R2, ACCOUNT)
    _store({}, requests=[req])
    assert _row(req)["judge_status"] == "invalid" and _row(req)["judges"] == []
    preview = _preview(SET_R2)
    assert preview["judge_status"] == "invalid" and preview["judges"] == []
    assert _err(_slots("--kind", str(SET_R2)))["code"] == "INVALID_PARAMS"

    _store(TWO, parts=(1,), requests=[req], executed=[req])
    row = _row(req)
    assert row["judge_status"] is None and row["judges"] == []
    assert row["escape_eligible"] is False
    assert row["escape_height"] is None and row["escape_delay_blocks"] is None


def test_one_slot_with_two_keys_is_a_conflict_and_is_left_out():
    _store({(1, 1): [(18, BOB)], (ACCOUNT, 1): [(18, CAROL), (23, MALLORY)]})
    data = _data(_slots("--kind", "1"))
    assert data["slot_conflicts"] == [
        {"slot": 18, "approvers": {"part 1 R1": BOB, "account-wide R1": CAROL}}]
    assert data["slots"] == {"23": MALLORY}


def test_one_key_in_two_slots_is_a_conflict_and_both_are_left_out():
    _store({(1, 1): [(18, BOB), (19, CAROL)], (ACCOUNT, 1): [(22, BOB)]})
    data = _data(_slots("--kind", "1"))
    assert data["slot_conflicts"] == [
        {"approver": BOB, "slots": {"part 1 R1": 18, "account-wide R1": 22}}]
    assert data["slots"] == {"19": CAROL}


@pytest.mark.parametrize("account", [[(18, BOB)], [(18, BOB), (19, BOB)]])
def test_the_same_key_in_a_shared_slot_is_no_conflict(account):
    _store({(1, 1): [(18, BOB)], (ACCOUNT, 1): account})
    data = _data(_slots("--kind", "1"))
    assert data["slot_conflicts"] == [] and data["slots"]["18"] == BOB


def test_kind_takes_part_or_chain_and_the_defaults_stay():
    _store({(1, 1): [(18, BOB)], (2, 1): [(19, CAROL)], (ACCOUNT, 1): [(22, MALLORY)]})

    def names(*extra):
        return [j["name"] for j in _data(_slots(*extra))["judges"]]

    assert names("--kind", "1") == ["part 1 R1", "account-wide R1"]
    assert names("--kind", "1", "--part", "2") == ["part 2 R1", "account-wide R1"]
    assert names("--kind", str(SET_R1)) == ["account-wide R1"]
    assert names("--kind", str(SET_R1), "--chain", "2") == [
        "part 2 R1", "account-wide R1"]
    assert names("--kind", str(SET_R1), "--chain", "0") == ["account-wide R1"]


@pytest.mark.parametrize("extra,why", [
    (("--kind", "1", "--chain", "1"), "kind 1 takes --part"),
    (("--kind", "4", "--part", "1"), "kind 4 takes --chain"),
    (("--kind", "1", "--part", "0"), "--part must be an integer 1..8"),
    (("--kind", "1", "--part", "9"), "--part must be an integer 1..8"),
    (("--kind", "4", "--chain", "9"), "--chain must be an integer 0..8"),
    (("--kind", "4", "--chain", "x"), "--chain must be an integer 0..8"),
    (("--part", "1"), "Usage"),
    (("--request-id", "ab" * 32, "--part", "1"), "Usage"),
])
def test_a_wrong_or_out_of_range_scope_is_refused(extra, why):
    _store(TWO)
    error = _err(_slots(*extra))
    assert error["code"] == "INVALID_PARAMS" and why in error["message"]


def test_the_default_slots_reply_lists_every_chain():
    _store({(2, 1): [], (ACCOUNT, 1): [], (ACCOUNT, 2): [], (2, 2): []})
    rules = _data(_slots())["authority_rules"]
    assert [(r["chain"], r["level"]) for r in rules] == [(0, 1), (0, 2), (2, 1), (2, 2)]


@pytest.mark.parametrize("delays,escape,asked,in_force", [
    ({}, "", None, 1000),
    ({(1, 0): "50"}, "700", 700, 50),
    ({(1, 0): "never"}, "never", "never", None),
])
def test_the_delay_asked_for_and_the_delay_in_force(delays, escape, asked, in_force):
    req = _request(KIND_SET, 1, escape=escape)
    _store({(1, 1): [(18, BOB)]}, parts=(1,), delays=delays, requests=[req])
    draft = {} if not escape else {
        "escape_blocks": escape if escape == "never" else int(escape)}
    for reply in (_row(req), _preview(KIND_SET, **draft)):
        assert reply["escape_blocks"] == asked
        assert reply["escape_delay_blocks"] == in_force
        assert reply["escape_eligible"] is (in_force is not None)


def test_an_unjudged_change_reports_the_default_whatever_is_registered():
    req = _request(KIND_SET, 2)
    _store({(1, 1): [(18, BOB)]}, parts=(2,), delays={(2, 0): "never"}, requests=[req])
    assert _row(req)["escape_delay_blocks"] == tau_defs.RULE_CHANGE_DELAY_BLOCKS


def test_getruleoffers_shows_the_delay_of_every_rule(container):
    _store({(1, 1): [], (ACCOUNT, 1): [], (ACCOUNT, 2): []}, parts=(1, 2),
           delays={(1, 0): "50", (ACCOUNT, 1): "never"})
    data = _data(getruleoffers.execute("getruleoffers " + ALICE, container))
    assert [r["escape_blocks"] for r in data["policy_parts"]] == [50, 1000]
    assert [r["escape_blocks"] for r in data["authority_rules"]] == [
        "never", "never", 1000]


# --- warnings -----------------------------------------------------------------------

def test_an_account_that_needs_no_warning_gets_none():
    _store(TWO, parts=(1,))
    data = _preview(KIND_SET)
    assert data["warnings"] == [] and data["new_body_slot_conflicts"] == []


def test_asking_for_never_warns():
    _store(TWO, parts=(1,))
    (warning,) = _preview(KIND_SET, escape_blocks="never")["warnings"]
    assert "delay of policy part 1 to never" in warning and "nobody" in warning


def test_conflicting_judges_warn():
    _store({(1, 1): [(18, BOB), (19, MALLORY)],
            (ACCOUNT, 1): [(18, CAROL), (22, MALLORY)]}, parts=(1,))
    slot, key = _preview(KIND_SET)["warnings"]
    assert "Slot i18" in slot and "part 1 R1" in slot and "account-wide R1" in slot
    assert MALLORY[:16] in key and "slot i19" in key and "slot i22" in key
    assert "may never be able to release" in slot and "may never" in key


@pytest.mark.parametrize("parts,account,warned", [
    ((), {}, True),
    (tuple(range(1, 9)), {}, False),
    ((), {(ACCOUNT, 1): [(22, CAROL)]}, False),
])
def test_an_empty_part_under_no_account_guard_warns(parts, account, warned):
    _store(account, parts=parts)
    warnings = _preview(SET_R1, chain=2)["warnings"]
    assert any("empty part after 1000 blocks" in w for w in warnings) is warned
    assert not any("empty part" in w for w in _preview(SET_R1)["warnings"])


def test_a_new_part_rule_is_compared_with_the_account_wide_r1():
    _store({(ACCOUNT, 1): [(18, CAROL)]})
    data = _preview(SET_R1, chain=2, rule_text=_text((18, BOB)))
    assert data["new_body_slot_conflicts"] == [
        {"slot": 18, "approvers": {"part 2 R1": BOB, "account-wide R1": CAROL}}]
    assert any("Slot i18" in w for w in data["warnings"])


def test_a_new_account_wide_r1_is_compared_with_every_part_rule():
    _store({(1, 1): [(18, BOB)], (3, 1): [], (3, 2): [(19, MALLORY)]})
    data = _preview(SET_R1, rule_text=_text((18, CAROL), (22, MALLORY)))
    assert data["new_body_slot_conflicts"] == [
        {"slot": 18, "approvers": {"account-wide R1": CAROL, "part 1 R1": BOB}},
        {"approver": MALLORY,
         "slots": {"account-wide R1": 22, "part 3 R2": 19}}]
    assert _preview(SET_R2, rule_text=_text((18, CAROL)))["new_body_slot_conflicts"] == []


# --- probe --------------------------------------------------------------------------

SUBSET_FIELDS = ("executes_immediately", "required_slots", "required_approvers",
                 "allowing_subsets", "satisfiable")


def test_probe_false_evaluates_nothing_and_has_no_candidate_limit(evaluator):
    _store(TWO, parts=(1,))
    many = {str(slot): "%02x" % slot * 48
            for slot in tau_defs.approval_slot_indices()}
    data = _preview(KIND_SET, approvers=many, probe=False)
    assert data["available"] is True and data["probes"] == 0
    assert all(data[name] is None for name in SUBSET_FIELDS)
    assert [j["name"] for j in data["judges"]] == ["part 1 R1", "account-wide R1"]
    assert data["screen"]["ok"] is True
    for ev in evaluator.values():
        assert ev.verdict_calls == [] and ev.validate_calls == []


def test_probe_defaults_to_true_and_must_be_a_boolean(evaluator):
    _store(TWO, parts=(1,))
    assert _preview(KIND_SET)["probes"] > 0
    reply = getapprovalpreview.execute("getapprovalpreview " + json.dumps(
        {"request_type": "rule_change", "sender_pubkey": ALICE, "kind": KIND_REVOKE,
         "probe": "no"}), None)
    assert _err(reply)["code"] == "INVALID_PARAMS"
