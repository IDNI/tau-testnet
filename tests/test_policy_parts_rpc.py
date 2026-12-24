"""Policy parts on the client surfaces: read RPCs, the CLI, the approver bots and
the cutover audit. The consensus side is covered by tests/test_policy_parts.py."""
import dataclasses
import json
import re
import sys
import types
from pathlib import Path

import pytest

import db
import tau_defs
from commands import (
    getapprovalrequest,
    getapprovalrequests,
    getapprovalslots,
    getruleconflict,
    getruleoffers,
)
from consensus import sender_policy
from consensus.approvals import (
    ApprovalRequestLifecycleManager,
    parse_rule_change_request_checked,
)
from consensus.policy_mock import MockPolicyEvaluator
from consensus.tx_signing import verify_tx_signature
from tau_testnet_cli import cli, tx as tx_mod

from test_cli_policy import (  # noqa: F401  (alice is a fixture)
    APPROVER,
    GUARD,
    POLICY,
    SENT,
    SEQ,
    _ok,
    _rc_row,
    _run,
    _sent,
    alice,
)
from test_rule_change_rpc import (  # noqa: F401  (container and _tip are fixtures)
    ALICE,
    BOB,
    CAROL,
    EXPIRE,
    GUARD_BODY,
    HEIGHT,
    KIND_REVOKE,
    KIND_REVOKE_GUARD,
    KIND_SET,
    KIND_SET_GUARD,
    OFFER_ID,
    OFFER_TEXT,
    MALLORY,
    _draft,
    _data,
    _persist,
    _preview,
    _req,
    _tip,
    container,
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import approval_bot_common as common  # noqa: E402

PART2 = tau_defs.policy_part_index(2)
PART3 = tau_defs.policy_part_index(3)

SLOT_X = "a1" * 48
SLOT_Y = "b2" * 48
SLOT_Z = "c3" * 48


def _slot_body(slot, pubkey, value=1):
    return (
        f"(i1[t]:bv[24] > {{ #x0003e8 }}:bv[24] && !(i{slot}[t]:bv[384] = "
        f"{{ #x{pubkey} }}:bv[384])) ? (o5[t]:bv[24] = {{ #x000000 }}:bv[24]) "
        f": (o5[t]:bv[24] = {{ #x00000{value} }}:bv[24])"
    )


BODY_18 = _slot_body(18, SLOT_X)
BODY_19 = _slot_body(19, SLOT_Y)
BODY_18_OTHER = _slot_body(18, SLOT_Z)


def _save(clauses=(), mgr=None, offer=False):
    mgr = mgr or ApprovalRequestLifecycleManager()
    offers = []
    if offer:
        offers.append({"offer_id": OFFER_ID, "offerer_pubkey": MALLORY,
                       "recipient_pubkey": ALICE, "rule_text": OFFER_TEXT,
                       "expire_at_height": EXPIRE, "status": "offered"})
    db.save_canonical_state_atomically(
        head_hash="h", head_num=HEIGHT, balances={ALICE: 100000}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[],
        rule_offers=offers,
        rule_clauses=[
            {"acceptor_pubkey": ALICE, "target_stream": stream, "clause_body": body}
            for stream, body in clauses
        ],
        approval_requests=mgr.snapshot_requests(),
        rule_change_requests=mgr.snapshot_rule_change_requests(),
        approval_slots_active=True,
    )
    return mgr


# --- getapprovalrequests ------------------------------------------------------

def test_rows_carry_the_part_of_a_kind_one_to_three_request_and_none_otherwise():
    set_two = dataclasses.replace(_req(KIND_SET), part=2)
    revoke = _req(KIND_REVOKE, approvers={})
    guard = _req(KIND_SET_GUARD, approvers={})
    mgr = ApprovalRequestLifecycleManager()
    for request in (set_two, revoke, guard):
        mgr.submit_rule_change(request, 12)
    _persist(mgr)

    rows = _data(getapprovalrequests.execute(
        "getapprovalrequests " + ALICE + " out", None))["outgoing"]
    parts = {row["request_id"]: row["part"] for row in rows}
    assert parts == {
        set_two.request_id_hex: 2,
        revoke.request_id_hex: 1,
        guard.request_id_hex: None,
    }
    one = _data(getapprovalrequest.execute(
        "getapprovalrequest " + set_two.request_id_hex, None))
    assert one["part"] == 2


def test_the_inbox_rows_carry_the_part_too():
    request = dataclasses.replace(_req(KIND_SET, approvers={18: BOB}), part=3)
    mgr = ApprovalRequestLifecycleManager()
    mgr.submit_rule_change(request, 12)
    _persist(mgr)
    rows = _data(getapprovalrequests.execute(
        "getapprovalrequests " + BOB + " in", None))["incoming"]
    assert [row["part"] for row in rows] == [3]


def test_a_mempool_row_carries_the_part(monkeypatch):
    queued = {"tx_type": "rule_change_request", "sender_pubkey": ALICE,
              "kind": 1, "part": 2, "approvers": {}}
    legacy = {"tx_type": "rule_change_request", "sender_pubkey": ALICE,
              "kind": 4, "approvers": {}}
    monkeypatch.setattr(db, "get_mempool_txs", lambda: [
        "json:" + json.dumps(queued), "json:" + json.dumps(legacy)])
    _persist()
    pending = _data(getapprovalrequests.execute(
        "getapprovalrequests " + ALICE + " out", None))["mempool"]
    assert [(row["kind"], row.get("part")) for row in pending] == [(1, 2), (4, None)]


# --- getapprovalslots ---------------------------------------------------------

def test_two_parts_with_disjoint_slots_give_the_union_and_two_entries():
    _save([(5, BODY_18), (PART2, BODY_19)])
    data = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert data["slots"] == {"18": SLOT_X, "19": SLOT_Y}
    assert data["slot_conflicts"] == []
    assert data["has_clause"] is True and data["unreadable"] is False
    assert data["parts"] == [
        {"part": 1, "clause_sha256": getapprovalslots._clause_sha256(BODY_18),
         "slots": {"18": SLOT_X}, "unreadable": False},
        {"part": 2, "clause_sha256": getapprovalslots._clause_sha256(BODY_19),
         "slots": {"19": SLOT_Y}, "unreadable": False},
    ]
    assert data["clause_sha256"] == getapprovalslots._clause_sha256(
        BODY_18 + "\n" + BODY_19)


def test_the_same_account_in_the_same_slot_of_two_parts_is_not_a_conflict():
    _save([(5, BODY_18), (PART2, BODY_18 + " ")])
    data = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert data["slots"] == {"18": SLOT_X} and data["slot_conflicts"] == []


def test_a_slot_two_parts_give_to_different_accounts_is_reported_not_guessed():
    _save([(5, BODY_18), (PART2, BODY_18_OTHER), (PART3, BODY_19)])
    data = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert "18" not in data["slots"]
    assert data["slots"] == {"19": SLOT_Y}
    assert data["slot_conflicts"] == [
        {"slot": 18, "approvers": {"1": SLOT_X, "2": SLOT_Z}}]
    assert data["unreadable"] is False


def test_an_account_with_only_part_one_keeps_todays_values():
    _save([(5, BODY_18)])
    data = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert data["clause_sha256"] == "19de4b7994dce3236304635d317a5fec66b6d0de2c9ff798aeb5d001d635b541"
    assert data["slots"] == {"18": SLOT_X}
    assert data["unreadable"] is False and data["has_clause"] is True
    assert [p["part"] for p in data["parts"]] == [1]
    assert data["slot_conflicts"] == []


def test_the_single_part_hash_is_the_sha256_of_the_body_bytes():
    import hashlib

    _save([(5, BODY_18)])
    data = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert data["clause_sha256"] == hashlib.sha256(BODY_18.encode("utf-8")).hexdigest()


def test_only_part_two_registered_is_reported():
    _save([(PART2, BODY_19)])
    data = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert data["has_clause"] is True
    assert data["slots"] == {"19": SLOT_Y}
    assert [p["part"] for p in data["parts"]] == [2]
    assert data["clause_sha256"] == getapprovalslots._clause_sha256(BODY_19)


def test_no_part_registered_reports_no_clause():
    _save([])
    data = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert data["has_clause"] is False and data["clause_sha256"] is None
    assert data["parts"] == [] and data["slots"] == {} and data["unreadable"] is False


def test_a_part_with_no_readable_slot_is_marked_unreadable_beside_a_readable_one():
    unreadable = "(o5[t]:bv[24] = { #x000001 }:bv[24])"
    _save([(5, BODY_18), (PART2, unreadable)])
    data = _data(getapprovalslots.execute("getapprovalslots " + ALICE, None))
    assert [p["unreadable"] for p in data["parts"]] == [False, True]
    assert data["unreadable"] is False and data["slots"] == {"18": SLOT_X}


# --- getapprovalpreview -------------------------------------------------------

def test_the_preview_reports_the_part_of_a_kind_one_draft():
    _persist(guard=False)
    assert _data(_preview(_draft(KIND_SET, part=2)))["part"] == 2
    assert _data(_preview(_draft(KIND_SET)))["part"] == 1


def test_the_preview_reports_no_part_for_a_guard_kind():
    _persist(guard=False)
    assert _data(_preview(_draft(KIND_SET_GUARD)))["part"] is None


# --- getruleoffers ------------------------------------------------------------

def test_accepted_clauses_hold_real_streams_only_and_parts_list_every_part():
    _save([(5, BODY_18), (PART2, BODY_19),
           (tau_defs.RULE_CHANGE_GUARD_INDEX, GUARD_BODY)])
    data = _data(getruleoffers.execute("getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert data["accepted_clauses"] == [{"target_stream": 5, "clause_body": BODY_18}]
    assert data["policy_parts"] == [
        {"part": 1, "body": BODY_18, "escape_blocks": 1000},
        {"part": 2, "body": BODY_19, "escape_blocks": 1000}]
    assert data["authority_rules"] == [
        {"chain": 0, "level": 1, "body": GUARD_BODY, "escape_blocks": 1000}]


def test_an_account_with_only_part_two_has_no_accepted_clause_but_one_part():
    _save([(PART2, BODY_19)])
    data = _data(getruleoffers.execute("getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert data["accepted_clauses"] == []
    assert data["policy_parts"] == [
        {"part": 2, "body": BODY_19, "escape_blocks": 1000}]


def test_policy_parts_are_empty_without_a_clause():
    _save([])
    data = _data(getruleoffers.execute("getruleoffers " + ALICE, types.SimpleNamespace(db=db)))
    assert data["policy_parts"] == []


# --- getruleconflict ----------------------------------------------------------

def _collision(clauses):
    _save(clauses, offer=True)
    data = _data(getruleconflict.execute(
        "getruleconflict " + OFFER_ID, types.SimpleNamespace(db=db)))
    return next(layer for layer in data["layers"] if layer["layer"] == "registry_collision")


SENTENCE = ("Accepting replaces policy part 1 only; the other parts stay in force "
            "and a transfer must pass every part.")


def test_the_collision_layer_names_the_other_parts_the_acceptor_holds():
    layer = _collision([(5, BODY_18), (PART2, BODY_19), (PART3, BODY_19)])
    assert layer["other_parts"] == [2, 3]
    assert layer["detail"].endswith(SENTENCE)
    assert layer["status"] == "warn"
    assert "REPLACES" in layer["detail"]


def test_the_collision_layer_names_other_parts_even_without_a_part_one():
    layer = _collision([(PART2, BODY_19)])
    assert layer["other_parts"] == [2]
    assert layer["detail"] == SENTENCE
    assert layer["status"] == "ok"


def test_the_collision_layer_has_no_part_note_when_only_part_one_is_held():
    layer = _collision([(5, BODY_18)])
    assert "other_parts" not in layer
    assert SENTENCE not in layer.get("detail", "")


# --- the CLI ------------------------------------------------------------------

def _request_argv(*extra):
    return ["policy", "change", "request", "--key", "alice", *extra]


def test_part_two_reaches_the_signed_payload_and_the_request_id(alice):
    recorded = []
    rc, out, err = _run(
        _request_argv("--kind", "set", "--body", POLICY, "--part", "2"),
        [SEQ, SENT], recorded)
    assert rc == 0, err
    tx = _sent(recorded)
    assert tx["part"] == 2
    assert verify_tx_signature(tx)[0]
    request, why = parse_rule_change_request_checked(tx)
    assert request is not None, why
    assert request.part == 2
    assert f"request id: {request.request_id.hex()}" in out


@pytest.mark.parametrize("argv", [
    ["--kind", "set", "--body", POLICY],
    ["--kind", "revoke"],
])
def test_without_a_part_the_payload_says_part_one(alice, argv):
    recorded = []
    rc, _, err = _run(_request_argv(*argv), [SEQ, SENT], recorded)
    assert rc == 0, err
    assert _sent(recorded)["part"] == 1


def test_a_revoke_names_its_part(alice):
    recorded = []
    rc, _, err = _run(_request_argv("--kind", "revoke", "--part", "3"), [SEQ, SENT], recorded)
    assert rc == 0, err
    assert _sent(recorded)["part"] == 3


def test_an_accept_names_its_part(alice):
    recorded = []
    rc, _, err = _run(
        _request_argv("--kind", "accept", "--offer-id", "ab" * 32, "--part", "2"),
        [_ok({"rule_text": POLICY}), SEQ, SENT], recorded)
    assert rc == 0, err
    assert _sent(recorded)["part"] == 2


@pytest.mark.parametrize("value", ["9", "0", "-1", "x"])
def test_a_part_outside_one_to_eight_is_refused_before_anything_is_sent(alice, value):
    recorded = []
    with pytest.raises(SystemExit):
        _run(_request_argv("--kind", "set", "--body", POLICY, "--part", value),
             [], recorded)
    assert recorded == []


def test_the_guard_commands_send_the_account_wide_chain(alice):
    recorded = []
    rc, _, err = _run(["policy", "guard", "revoke", "--key", "alice"], [SEQ, SENT], recorded)
    assert rc == 0, err
    assert _sent(recorded)["chain"] == 0 and "part" not in _sent(recorded)


@pytest.mark.parametrize("kind", [4, 5, 6, 7, 8, 9, 10, 11])
def test_the_builder_refuses_a_part_for_a_kind_that_carries_none(kind):
    body = {"rule_text": GUARD} if kind % 2 == 0 else {}
    base = dict(sender_pubkey=ALICE, sequence_number=1, expiration_time=1,
                expire_at_height=10, kind=kind, **body)
    tx = tx_mod.build_rule_change_request_tx(**base)
    assert tx["chain"] == 0 and "part" not in tx
    with pytest.raises(ValueError, match="this kind carries no part"):
        tx_mod.build_rule_change_request_tx(**base, part=2)


@pytest.mark.parametrize("part", [0, 9, True, False, "2", 2.0, None])
def test_the_builder_refuses_a_part_that_is_not_one_to_eight(part):
    with pytest.raises(ValueError, match="part must be 1..8"):
        tx_mod.build_rule_change_request_tx(
            sender_pubkey=ALICE, sequence_number=1, expiration_time=1,
            expire_at_height=10, kind=1, rule_text=POLICY, part=part)


def test_the_builder_always_puts_the_part_in_the_payload():
    tx = tx_mod.build_rule_change_request_tx(
        sender_pubkey=ALICE, sequence_number=1, expiration_time=1,
        expire_at_height=10, kind=2)
    assert tx["part"] == 1


def test_the_preview_draft_names_the_part(alice):
    recorded = []
    rc, _, err = _run(
        _request_argv("--kind", "revoke", "--part", "2", "--preview"),
        [_ok({"kind_name": "revoke_policy", "judge_status": "none", "judges": [],
              "escape_eligible": True, "executes_immediately": True, "available": True,
              "escape_delay_blocks": 1000})], recorded)
    assert rc == 0, err
    draft = json.loads(recorded[0][len("getapprovalpreview "):])
    assert draft["part"] == 2 and draft["kind"] == 2


def test_a_row_prints_its_part_after_the_kind():
    lines = cli.render_rule_change_row({**_rc_row(), "part": 2})
    kind_at = next(i for i, line in enumerate(lines) if "kind:" in line)
    assert lines[kind_at + 1].strip() == "part: 2"


def test_a_row_without_a_part_prints_none():
    assert not any("part:" in line for line in cli.render_rule_change_row(
        {**_rc_row(), "part": None}))
    assert not any("part:" in line for line in cli.render_rule_change_row(_rc_row()))


PARTS_OFFERS = _ok({"policy_parts": [
    {"part": 1, "body": BODY_18}, {"part": 2, "body": "y" * 600}]})
PARTS_SLOTS = _ok({
    "parts": [
        {"part": 1, "clause_sha256": "11" * 32, "slots": {"18": SLOT_X}, "unreadable": False},
        {"part": 2, "clause_sha256": "22" * 32, "slots": {}, "unreadable": True},
    ],
    "slot_conflicts": [{"slot": 19, "approvers": {"1": SLOT_X, "2": SLOT_Y}}],
})


def test_policy_parts_prints_each_part_and_the_conflicts(alice):
    recorded = []
    rc, out, err = _run(["policy", "parts", APPROVER], [PARTS_OFFERS, PARTS_SLOTS], recorded)
    assert rc == 0, err
    assert recorded == [f"getruleoffers {APPROVER} all", f"getapprovalslots {APPROVER}"]
    assert f"part 1 for {APPROVER}:" in out and BODY_18 in out
    assert f"slot 18: {SLOT_X}" in out
    assert "part 2" in out and "600 chars" in out and "22" * 32 in out
    assert "y" * 600 not in out
    assert "slots: none readable" in out
    assert "slot 19 conflict:" in out
    assert f"part 1: {SLOT_X}" in out and f"part 2: {SLOT_Y}" in out


def test_policy_parts_json(alice):
    rc, out, err = _run(["policy", "parts", APPROVER, "--json"], [PARTS_OFFERS, PARTS_SLOTS])
    assert rc == 0, err
    data = json.loads(out)
    assert data["address"] == APPROVER
    assert [p["part"] for p in data["parts"]] == [1, 2]
    assert data["parts"][0] == {
        "part": 1, "body": BODY_18, "clause_sha256": "11" * 32, "slots": {"18": SLOT_X}}
    assert data["slot_conflicts"] == [
        {"slot": 19, "approvers": {"1": SLOT_X, "2": SLOT_Y}}]


def test_policy_parts_without_a_part(alice):
    rc, out, _ = _run(
        ["policy", "parts", APPROVER], [_ok({"policy_parts": []}), _ok({"parts": []})])
    assert rc == 0
    assert "no policy parts" in out


CONFLICT_SLOTS = _ok({
    "slots": {"18": SLOT_X},
    "slot_conflicts": [{"slot": 19, "approvers": {"1": SLOT_X, "2": SLOT_Y}}],
})


def test_auto_refuses_on_a_slot_conflict(alice):
    recorded = []
    rc, _, err = _run(
        ["approval", "request", "--key", "alice", "--to", "dd" * 48,
         "--amount", "5", "--auto"],
        [SEQ, CONFLICT_SLOTS], recorded)
    assert rc != 0
    assert "slot 19" in err and "parts 1, 2" in err and "--approver" in err
    assert not any(c.startswith(("sendtx", "getapprovalpreview")) for c in recorded)


def test_the_approval_preview_warns_and_goes_on(alice):
    recorded = []
    rc, out, err = _run(
        ["approval", "preview", "--key", "alice", "--to", "dd" * 48, "--amount", "5"],
        [CONFLICT_SLOTS, _ok({"available": True})], recorded)
    assert rc == 0
    assert "slot 19" in err and "parts 1, 2" in err
    assert recorded[-1].startswith("getapprovalpreview ")
    assert json.loads(recorded[-1][len("getapprovalpreview "):])["approvers"] == {"18": SLOT_X}


def test_the_approval_preview_is_silent_without_a_conflict(alice):
    rc, _, err = _run(
        ["approval", "preview", "--key", "alice", "--to", "dd" * 48, "--amount", "5"],
        [_ok({"slots": {"18": SLOT_X}}), _ok({"available": True})])
    assert rc == 0 and err == ""


# --- the approver bots --------------------------------------------------------

def _described(**over):
    return common.describe_rule_change({
        "request_id": "ab" * 32, "kind": 1, "kind_name": "set_policy",
        "sender_pubkey": "cd" * 48, "body": POLICY, "expire_at_height": 900, **over})


def test_a_bot_shows_the_part_of_a_kind_one_request():
    text = _described(part=2)
    lines = text.splitlines()
    assert lines[1].lstrip().startswith("kind")
    assert lines[2].split() == ["part", "2"]


def test_a_bot_shows_no_part_line_for_a_guard_kind():
    assert "part" not in _described(kind=4, kind_name="set_guard", part=None)
    assert not re.search(r"^\s+part\s", _described(kind=4, kind_name="set_guard"), re.M)


# --- the cutover audit --------------------------------------------------------

@pytest.fixture
def audit():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "audit_authority_cutover",
        Path(__file__).resolve().parent.parent / "scripts" / "audit_authority_cutover.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def apply_pool():
    ev = MockPolicyEvaluator(pool="apply")
    sender_policy.set_evaluator("apply", ev)
    yield ev
    sender_policy.set_evaluator("apply", None)


def _pairs(*items):
    return [{"kind": k, "part": p} for k, p in items]


def test_an_r1_that_blocks_part_two_only_reports_that_pair_blocked(audit, apply_pool):
    apply_pool.set_verdict(
        GUARD_BODY,
        lambda inputs: "0" if (inputs["i1"], inputs["i2"]) == ("1", "2") else "1")
    result = audit.classify_account({1: GUARD_BODY}, 1_700_000_000)
    assert result["blocked"] == _pairs((1, 2))
    assert {"kind": 1, "part": 1} in result["allowed"]
    assert {"kind": 1, "part": 3} in result["allowed"]
    assert {"kind": 1, "part": 4} in result["allowed"]
    assert {"kind": 1, "part": 8} in result["allowed"]
    for kind in (2, 3):
        parts = [p["part"] for p in result["allowed"] if p["kind"] == kind]
        assert parts == [1, 2, 3, 4, 5, 6, 7, 8]
    assert result["verdict"] == audit.VERDICT_UNSAFE


def test_the_audit_feeds_each_part_to_the_guard(audit, apply_pool):
    apply_pool.set_verdict(GUARD_BODY, "1")
    audit.classify_account({1: GUARD_BODY}, 1_700_000_000)
    seen = {(c["i1"], c["i2"]) for body, c in apply_pool.verdict_calls}
    assert {("1", str(p)) for p in range(1, 5)} <= seen
    assert {("2", str(p)) for p in range(1, 5)} <= seen
    assert {("3", str(p)) for p in range(1, 5)} <= seen
    assert ("4", "0") in seen and ("5", "0") in seen


def test_authority_kinds_are_judged_once_with_no_part(audit, apply_pool):
    apply_pool.set_verdict(GUARD_BODY, "1")
    result = audit.classify_account({1: GUARD_BODY}, 1_700_000_000)
    guard_pairs = [p for p in result["allowed"] if p["kind"] >= 4]
    assert guard_pairs and all(p["part"] is None for p in guard_pairs)
    assert len(guard_pairs) == len({p["kind"] for p in guard_pairs})


def test_the_authority_verdicts_do_not_depend_on_the_parts(audit, apply_pool):
    set_r2 = tau_defs.authority_kind("set", 2)
    apply_pool.set_verdict(
        GUARD_BODY, lambda inputs: "1" if inputs["i1"] == str(set_r2) else "0")
    result = audit.classify_account({1: GUARD_BODY}, 1_700_000_000)
    assert result["verdict"] == audit.VERDICT_UNSAFE
    assert result["allowed"] == _pairs((set_r2, None))
    assert result["self_replaceable"] is False


def test_an_open_guard_is_self_replaceable_and_open(audit, apply_pool):
    apply_pool.set_verdict(GUARD_BODY, "1")
    result = audit.classify_account({1: GUARD_BODY}, 1_700_000_000)
    assert result["blocked"] == []
    assert result["self_replaceable"] is True
    assert result["verdict"] == audit.VERDICT_OPEN


def test_the_report_prints_the_pairs(audit):
    report = {
        "replay": {"ok": True, "stopped_at_block": 3, "reason": ""},
        "historical": [], "exit_code": 0,
        "accounts": [{
            "account": ALICE, "levels": [1], "top": 1, "verdict": "SAFE",
            "allowed": _pairs((1, 1), (4, None)), "blocked": _pairs((1, 2)),
        }],
    }
    text = audit.render(report)
    assert "kind 1 part 1, kind 4" in text
    assert "blocked: kind 1 part 2" in text
