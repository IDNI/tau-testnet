"""Client side of the authority chain: slot discovery per judge, the preview,
request rows, the CLI, the bot summary and the web wallet."""
import json
import os
import re
import shutil
import subprocess
import sys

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
    ApprovalRequestLifecycleManager,
    RuleChangeRequest,
)
from consensus.facade import TipAdmissionView

from test_rule_change_rpc import (  # noqa: F401  (autouse tip + evaluator fixtures)
    ALICE,
    BOB,
    CAROL,
    EXPIRE,
    HEIGHT,
    _OFF,
    _ON,
    _data,
    _err,
    _needs,
    _tip,
    container,
    evaluator,
)
from test_cli_policy import (  # noqa: F401
    APPROVER,
    SENT,
    SEQ,
    _ok,
    _run,
    _sent,
    alice,
)

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import approval_bot_common as common  # noqa: E402

KEYS = {0: "12" * 48, 1: "ab" * 48, 2: "cd" * 48, 3: "ef" * 48}


def _reads(slot, key):
    return f"(i{slot}[t]:bv[384] = {{ #x{key} }}:bv[384]) ? {_ON} : {_OFF}"


def _body(level, slot=18):
    return _reads(slot, KEYS[level])


def _text(level, slot=18):
    return f"always ( {_body(level, slot)} )."


def _persist(levels=(), *, policy=False, requests=None):
    clauses = [
        {"acceptor_pubkey": ALICE, "target_stream": tau_defs.authority_index(level),
         "clause_body": _body(level)}
        for level in levels
    ]
    if policy:
        clauses.append({"acceptor_pubkey": ALICE, "target_stream": 5,
                        "clause_body": _reads(19, KEYS[0])})
    mgr = ApprovalRequestLifecycleManager()
    for req in requests or []:
        mgr.submit_rule_change(req, 12)
    db.save_canonical_state_atomically(
        head_hash="h", head_num=HEIGHT, balances={ALICE: 100000}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[],
        rule_offers=[], rule_clauses=clauses,
        approval_requests=mgr.snapshot_requests(),
        rule_change_requests=mgr.snapshot_rule_change_requests(),
        approval_slots_active=True,
    )


def _request(kind, *, text="", approvers=None):
    return RuleChangeRequest(
        sender_pubkey=ALICE, sequence_number=0, kind=kind, rule_text=text,
        offer_id="", approvers={18: BOB} if approvers is None else approvers,
        expire_at_height=EXPIRE,
    )


def _slots(*extra):
    return getapprovalslots.execute(
        " ".join(("getapprovalslots", ALICE) + extra), None)


SET = {level: tau_defs.authority_kind("set", level) for level in range(1, 5)}
REVOKE = {level: tau_defs.authority_kind("revoke", level) for level in range(1, 5)}


# --- slot discovery: one judge, never merged -----------------------------------

def test_a_transfer_uses_the_policy_slots():
    _persist([1, 2], policy=True)
    assert _data(_slots())["slots"] == {"19": KEYS[0]}


def test_kind_1_with_r1_present_uses_r1_slots():
    _persist([1])
    data = _data(_slots("--kind", "1"))
    assert data["slots"] == {"18": KEYS[1]}
    assert data["judge_level"] == 1 and data["judge_status"] == "judge"
    assert data["kind"] == 1


def test_replacing_r1_under_r2_uses_r2_slots():
    _persist([1, 2])
    data = _data(_slots("--kind", str(SET[1])))
    assert data["slots"] == {"18": KEYS[2]}
    assert data["judge_level"] == 2


def test_creating_r2_is_judged_by_r1():
    _persist([1])
    data = _data(_slots("--kind", str(SET[2])))
    assert data["slots"] == {"18": KEYS[1]} and data["judge_level"] == 1


def test_the_same_slot_holds_different_keys_per_judge():
    _persist([1, 2])
    r0_change = _data(_slots("--kind", "1"))["slots"]
    r1_change = _data(_slots("--kind", str(SET[1])))["slots"]
    assert r0_change == {"18": KEYS[1]} and r1_change == {"18": KEYS[2]}


def test_request_id_resolves_the_kind():
    req = _request(SET[1], text=_text(1))
    _persist([1, 2], requests=[req])
    data = _data(_slots("--request-id", req.request_id_hex))
    assert data["kind"] == SET[1]
    assert data["slots"] == {"18": KEYS[2]} and data["judge_level"] == 2


def test_request_id_of_another_sender_or_unknown_is_an_error():
    req = _request(SET[1], text=_text(1))
    _persist([1, 2], requests=[req])
    other = getapprovalslots.execute(
        f"getapprovalslots {BOB} --request-id {req.request_id_hex}", None)
    assert "different sender" in _err(other)["message"]
    assert "Unknown" in _err(_slots("--request-id", "ee" * 32))["message"]


def test_an_invalid_kind_is_an_error_with_the_reason():
    _persist([1, 2])
    err = _err(_slots("--kind", str(REVOKE[1])))
    assert err["code"] == "INVALID_PARAMS" and "R2" in err["message"]


def test_no_judge_gives_empty_slots():
    _persist([])
    data = _data(_slots("--kind", "1"))
    assert data["slots"] == {} and data["judge_level"] is None
    assert data["judge_status"] == "none"


def test_slots_list_every_authority_rule_in_ascending_order():
    _persist([1, 2, 3])
    rules = _data(_slots())["authority_rules"]
    assert [r["level"] for r in rules] == [1, 2, 3]


def test_getruleoffers_lists_authority_rules_by_level(container):
    _persist([2, 1])
    data = _data(getruleoffers.execute("getruleoffers " + ALICE, container))
    assert [r["level"] for r in data["authority_rules"]] == [1, 2]
    assert data["accepted_clauses"] == []


# --- preview --------------------------------------------------------------------

def _draft(kind, text=None, **over):
    d = {"request_type": "rule_change", "sender_pubkey": ALICE, "kind": kind,
         "approvers": {"18": KEYS[1]}}
    if kind in (1, 3) or tau_defs.is_authority_set_kind(kind):
        d["rule_text"] = text if text is not None else _text(1)
    d.update(over)
    return d


def _preview(draft):
    return _data(getapprovalpreview.execute(
        "getapprovalpreview " + json.dumps(draft), None))


def _verdicts(evs, level, key):
    for ev in evs.values():
        ev.set_verdict(_body(level), _needs(key))


def test_revoking_r1_with_only_r1_is_judged_by_r1(evaluator):
    _persist([1])
    _verdicts(evaluator, 1, KEYS[1])
    data = _preview(_draft(REVOKE[1]))
    assert data["judge_status"] == "judge" and data["judge_level"] == 1
    assert data["screen"] == {"ok": True, "error": None}
    assert data["required_slots"] == [18] and data["satisfiable"] is True


def test_creating_r2_is_judged_by_r1_and_has_no_escape(evaluator):
    _persist([1])
    _verdicts(evaluator, 1, KEYS[1])
    data = _preview(_draft(SET[2], _text(2, 19)))
    assert data["judge_level"] == 1 and data["target_level"] == 2
    assert data["escape_eligible"] is False
    assert data["escape_height"] is None and data["escape_delay_blocks"] is None
    assert data["required_slots"] == [18]


def test_an_r1_replacement_under_r2_is_judged_by_r2_and_escapes(evaluator):
    _persist([1, 2])
    _verdicts(evaluator, 2, KEYS[2])
    data = _preview(_draft(SET[1], approvers={"18": KEYS[2]}))
    assert data["judge_level"] == 2 and data["target_level"] == 1
    assert data["escape_eligible"] is True
    assert data["escape_delay_blocks"] == tau_defs.RULE_CHANGE_DELAY_BLOCKS
    assert data["escape_height"] == (
        TipAdmissionView().next_block_height + tau_defs.RULE_CHANGE_DELAY_BLOCKS)
    assert data["required_approvers"] == {"18": KEYS[2]}


def test_a_body_reading_the_balance_is_refused_by_the_screen(evaluator):
    _persist([1])
    _verdicts(evaluator, 1, KEYS[1])
    bad = f"always ( (i2[t]:bv[24] = {{ #x000001 }}:bv[24]) ? {_ON} : {_OFF} )."
    data = _preview(_draft(SET[2], bad))
    assert data["screen"]["ok"] is False and "i2" in data["screen"]["error"]


def test_new_body_slots_are_reported_apart_from_the_approvers(evaluator):
    _persist([1])
    _verdicts(evaluator, 1, KEYS[1])
    data = _preview(_draft(SET[2], _text(2, 19)))
    assert data["new_body_slots"] == {"19": KEYS[2]}
    assert "future" in data["new_body_slots_note"]
    assert data["required_approvers"] == {"18": KEYS[1]}


def test_a_non_authority_set_reports_no_new_body_slots(evaluator):
    _persist([1])
    _verdicts(evaluator, 1, KEYS[1])
    assert "new_body_slots" not in _preview(_draft(REVOKE[1]))


def test_an_invalid_change_reports_the_error_and_does_not_enumerate(evaluator):
    _persist([1, 2])
    data = _preview(_draft(REVOKE[1]))
    assert data["judge_status"] == "invalid" and data["judge_level"] is None
    assert data["screen"]["ok"] is False and "R2" in data["screen"]["error"]
    assert data["probes"] == 0 and data["satisfiable"] is False


def test_no_authority_rules_executes_immediately():
    _persist([])
    data = _preview(_draft(1, _text(0)))
    assert data["judge_status"] == "none" and data["executes_immediately"] is True


# --- request rows ---------------------------------------------------------------

def test_kind_names_cover_every_kind():
    names = getapprovalrequests.KIND_NAMES
    # Kinds 1..14: the authority range ends at RULE_CHANGE_KIND_MAX (11);
    # payout kinds 12/13/14 sit above it (tau_defs.RULE_CHANGE_KIND_*_PAYOUT).
    assert sorted(names) == list(range(1, tau_defs.RULE_CHANGE_KIND_UPDATE_PAYOUT + 1))
    assert names[4] == "set_guard" and names[5] == "revoke_guard"
    assert names[6] == "set_guard_r2" and names[11] == "revoke_guard_r4"
    assert names[12] == "set_payout_rule" and names[13] == "revoke_payout_rule"
    assert names[14] == "update_payout_rule"
    assert len(set(names.values())) == len(names)


def test_rows_carry_levels_and_null_escape_above_r1():
    req = _request(SET[2], text=_text(2, 19))
    low = _request(SET[1], text=_text(1))
    low = RuleChangeRequest(
        sender_pubkey=ALICE, sequence_number=1, kind=SET[1], rule_text=_text(1),
        offer_id="", approvers={18: BOB}, expire_at_height=EXPIRE)
    _persist([1], requests=[req, low])
    rows = {r["kind"]: r for r in _data(getapprovalrequests.execute(
        f"getapprovalrequests {ALICE} out", None))["outgoing"]}
    high, near = rows[SET[2]], rows[SET[1]]
    assert high["target_level"] == 2 and high["judge_level"] == 1
    assert high["escape_eligible"] is False and high["escape_height"] is None
    assert near["target_level"] == 1 and near["escape_eligible"] is True
    assert near["escape_height"] == 12 + tau_defs.RULE_CHANGE_DELAY_BLOCKS


def test_a_row_with_no_authority_rules_has_no_judge():
    req = _request(1, text=_text(0))
    _persist([], requests=[req])
    row = _data(getapprovalrequests.execute(
        f"getapprovalrequests {ALICE} out", None))["outgoing"][0]
    assert row["judge_level"] is None and row["target_level"] == 0
    assert row["judge_status"] == "none"


def test_an_open_row_that_cannot_be_applied_is_invalid():
    req = _request(REVOKE[1], text="")
    _persist([1, 2], requests=[req])
    row = _data(getapprovalrequests.execute(
        f"getapprovalrequests {ALICE} out", None))["outgoing"][0]
    assert row["judge_status"] == "invalid" and row["judge_level"] is None


def test_an_open_row_reports_its_judge():
    req = _request(SET[2], text=_text(2, 19))
    _persist([1], requests=[req])
    row = _data(getapprovalrequests.execute(
        f"getapprovalrequests {ALICE} out", None))["outgoing"][0]
    assert row["judge_status"] == "judge" and row["judge_level"] == 1


def test_a_resolved_row_has_null_judge_fields():
    from consensus.approvals import STATUS_EXPIRED

    view = getapprovalrequests._rule_change_view({
        "request_id": "ab" * 32, "sender_pubkey": ALICE, "kind": SET[2],
        "body": _text(2, 19), "approvers": {18: BOB}, "created_height": 12,
        "expire_at_height": EXPIRE, "status": STATUS_EXPIRED,
    })
    assert view["judge_status"] is None and view["judge_level"] is None


# --- CLI ------------------------------------------------------------------------

@pytest.mark.parametrize("level", [1, 2, 3, 4])
def test_guard_level_maps_to_the_authority_kinds(alice, level):
    recorded = []
    rc, _, err = _run(
        ["policy", "guard", "set", "--key", "alice", "--level", str(level),
         "--body", _text(1)], [SEQ, SENT], recorded)
    assert rc == 0, err
    assert _sent(recorded)["kind"] == SET[level]
    recorded = []
    rc, _, err = _run(
        ["policy", "guard", "revoke", "--key", "alice", "--level", str(level)],
        [SEQ, SENT], recorded)
    assert rc == 0, err
    assert _sent(recorded)["kind"] == REVOKE[level]


def test_guard_level_is_range_checked(alice):
    for bad in ("0", str(tau_defs.MAX_AUTHORITY_LEVELS + 1)):
        with pytest.raises(SystemExit):
            _run(["policy", "guard", "revoke", "--key", "alice", "--level", bad])


def test_guard_show_lists_every_level(alice):
    rc, out, _ = _run(
        ["policy", "guard", "show", APPROVER],
        [_ok({"authority_rules": [{"level": 1, "body": "body-one"},
                                  {"level": 2, "body": "body-two"}]})])
    assert rc == 0
    assert "R1 for" in out and "body-one" in out
    assert "R2 for" in out and "body-two" in out


def test_the_escape_warning_only_shows_for_eligible_requests(alice):
    _, _, err_low = _run(
        ["policy", "guard", "revoke", "--key", "alice", "--level", "1",
         "--expire-in", "10"], [SEQ, SENT])
    _, _, err_high = _run(
        ["policy", "guard", "revoke", "--key", "alice", "--level", "2",
         "--expire-in", "10"], [SEQ, SENT])
    assert "time escape" in err_low
    assert "time escape" not in err_high


def test_approval_slots_accepts_a_kind(alice):
    recorded = []
    rc, _, _ = _run(["approval", "slots", APPROVER, "--kind", "6"],
                    [_ok({"slots": {}})], recorded)
    assert rc == 0
    assert recorded == [f"getapprovalslots {APPROVER} --kind 6"]


def test_preview_prints_the_judge_and_hides_the_escape_when_not_eligible(alice):
    rc, out, _ = _run(
        ["policy", "guard", "set", "--key", "alice", "--level", "2", "--preview",
         "--body", _text(2)],
        [_ok({"kind_name": "set_guard_r2", "available": True,
              "judge_status": "judge", "judge_level": 1, "escape_eligible": False,
              "escape_delay_blocks": None, "executes_immediately": False,
              "satisfiable": True, "required_approvers": {"18": APPROVER},
              "allowing_subsets": [[18]], "screen": {"ok": True, "error": None},
              "new_body_slots": {"19": APPROVER}})])
    assert rc == 0
    assert "judged by: R1" in out
    assert "time escape" not in out
    assert f"i19: {APPROVER}" in out and "future changes" in out


def test_preview_with_no_judge_says_it_executes_immediately(alice):
    _, out, _ = _run(
        ["policy", "guard", "revoke", "--key", "alice", "--preview"],
        [_ok({"kind_name": "revoke_guard", "available": True,
              "judge_status": "none", "judge_level": None, "escape_eligible": True,
              "escape_delay_blocks": 1000, "executes_immediately": True})])
    assert "no judge, executes immediately" in out


def _row(**over):
    row = {
        "request_type": "rule_change", "request_id": "cd" * 32, "kind": 6,
        "kind_name": "set_guard_r2", "sender_pubkey": "aa" * 48, "body": "b",
        "body_hash": "ee" * 32, "offer_id": "", "status": "open", "ready": False,
        "created_height": 10, "escape_height": None, "expire_at_height": 2010,
        "target_level": 2, "judge_status": "judge", "judge_level": 1,
        "escape_eligible": False,
        "approvers": {},
    }
    row.update(over)
    return row


def test_a_row_without_escape_prints_levels_and_no_time_escape():
    from tau_testnet_cli.cli import render_rule_change_row

    text = "\n".join(render_rule_change_row(_row()))
    assert "targets R2, judged by R1" in text
    assert "no time escape" in text
    assert "only the judge's approvals" in text


@pytest.mark.parametrize("over, wanted, unwanted", [
    ({"judge_status": "none", "judge_level": None}, "targets R2, no judge", "immediately"),
    ({"judge_status": "invalid", "judge_level": None},
     "targets R2, invalid for the account's current rules", "judged by"),
    ({"judge_status": None, "judge_level": None}, "targets R2\n", "judge"),
])
def test_a_row_words_its_judge_without_claiming_immediate_execution(over, wanted, unwanted):
    from tau_testnet_cli.cli import render_rule_change_row

    line = next(l for l in render_rule_change_row(_row(**over)) if "targets" in l)
    assert wanted in line + "\n"
    assert unwanted not in line


@pytest.mark.parametrize("over, wanted", [
    ({"judge_status": "none", "judge_level": None}, "targets    R2, no judge"),
    ({"judge_status": "invalid", "judge_level": None},
     "targets    R2, invalid for the account's current rules"),
    ({"judge_status": None, "judge_level": None}, "targets    R2\n"),
])
def test_the_bot_summary_words_its_judge(over, wanted):
    text = common.describe_rule_change(_row(**over))
    assert wanted in text
    assert "immediately" not in text


def test_a_row_with_escape_keeps_the_escape_line():
    from tau_testnet_cli.cli import render_rule_change_row

    text = "\n".join(render_rule_change_row(_row(
        kind=4, target_level=1, escape_height=1010, escape_eligible=True)))
    assert "time escape at height 1010" in text
    assert "releases at the time escape" in text


# --- approver bot summary -------------------------------------------------------

def test_the_bot_summary_shows_levels_and_escape():
    text = common.describe_rule_change(_row(escape_height=1010, kind=4, target_level=1))
    assert "targets    R1, judged by R1" in text
    assert "escape at  height 1010" in text


def test_the_bot_summary_says_when_there_is_no_escape():
    text = common.describe_rule_change(_row())
    assert "targets    R2, judged by R1" in text
    assert "no time escape" in text and "escape at" not in text


# --- web wallet -----------------------------------------------------------------

APP_JS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web-wallet", "app.js")
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _source():
    with open(APP_JS, encoding="utf-8") as fh:
        return fh.read()


def _function(src, name):
    m = re.search(rf"^function {name}\(.*?^\}}\n", src, re.S | re.M)
    assert m, name
    return m.group(0)


def _node(expr):
    src = _source()
    consts = re.search(r"^const RULE_CHANGE_KINDS = \{.*?^\};\n", src, re.S | re.M).group(0)
    script = (
        consts
        + "const RULE_CHANGE_DELAY_BLOCKS = 1000;\nconst MAX_AUTHORITY_LEVELS = 4;\n"
        + "".join(_function(src, n) for n in (
            "authorityKindFor", "authorityKindTarget", "ruleChangeEscapeEligible",
            "buildRuleChangeRequestBody", "formatRuleChangeSummary"))
        + f"process.stdout.write(JSON.stringify({expr}));\n"
    )
    res = subprocess.run(["node", "-e", script], capture_output=True, timeout=60)
    assert res.returncode == 0, res.stderr.decode()
    return json.loads(res.stdout)


@needs_node
def test_the_wallet_kind_table_covers_one_to_eleven():
    table = _node("RULE_CHANGE_KINDS")
    assert sorted(int(k) for k in table) == list(range(1, 12))
    assert table["6"] == "Set guard R2" and table["11"] == "Revoke guard R4"


@needs_node
def test_the_wallet_computes_kinds_from_levels():
    got = _node("[1,2,3,4].map(l => [authorityKindFor('set', l), authorityKindFor('revoke', l)])")
    assert got == [[SET[l], REVOKE[l]] for l in (1, 2, 3, 4)]


@needs_node
def test_the_wallet_body_rules_per_kind():
    ok = _node("[6, 8, 10].map(k => buildRuleChangeRequestBody({kind: k, rule_text: 'x'}).kind)")
    assert ok == [6, 8, 10]
    err = _node("""(() => {
        const out = [];
        for (const d of [{kind: 6}, {kind: 7, rule_text: 'x'}, {kind: 12}]) {
            try { buildRuleChangeRequestBody(d); out.push('ok'); }
            catch (e) { out.push(e.message); }
        }
        return out;
    })()""")
    assert err == ["This kind needs a rule text.", "This kind carries no rule text.",
                   "kind must be 1 to 11."]


@needs_node
def test_the_wallet_summary_shows_the_escape_only_at_r1_and_below():
    low = _node("formatRuleChangeSummary({kind: 4, approvers: {}}, 500, 700)")
    high = _node("formatRuleChangeSummary({kind: 6, approvers: {}}, 500, 700)")
    assert "Time escape: 1000 blocks" in low and "WARNING" in low
    assert "Time escape" not in high and "WARNING" not in high
    assert "only the judge's approvals" in high and "No time escape" in high


def test_the_weaker_template_allows_only_kinds_1_3_and_4_without_x():
    from wallet_templates import live_rule, shipped_guard_templates

    templates = shipped_guard_templates()
    weaker = next(t for n, t in templates.items() if "weaker" in n.lower())
    rule = live_rule(weaker)
    allowed = {int(k, 16) for k in re.findall(
        r"!\(i1\[t\]:bv\[24\] = \{ #x([0-9a-f]{6}) \}", rule)}
    assert allowed == {1, 3, 4}
    header = weaker.split("always", 1)[0]
    assert "R1" in header and "R2" in header and "creation" in header
