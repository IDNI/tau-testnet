"""Part chains and escape delays on the REAL Tau engine: each policy part's chain
judges that part only, the account-wide R1 judges them all, and a change releases
by time only as its own delay allows.

Direct verdicts use the policy worker; each chain case runs in a child process on
its own booted node (stream typing is process-global in the native engine and the
engine can segfault on teardown, so a child os._exit()s after emitting its
verdict). Run this file on its own.
"""
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import tau_defs
from consensus import sender_policy
from consensus.rule_offers import clause_body_v1
from stream_text import ref
from test_policy_parts_native import _PROLOGUE, _cap
from test_rule_change_guard_native import (
    REPO, SENTINEL, _env, _key, _native_available, real, SENDER, TIMESTAMP,
)

pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

MAX_CHILDREN = min(4, os.cpu_count() or 1)


# --- direct verdicts ---------------------------------------------------------------

def test_the_account_wide_rule_reads_the_part_of_a_part_change(real):
    key = _key("account")
    body = clause_body_v1(
        "always ( ((%s = { #x000002 }:bv[24]) && "
        "(%s = { #x%s }:bv[384])) ? "
        "(%s = { #x000001 }:bv[24]) : "
        "(%s = { #x000000 }:bv[24]) )."
        % (ref("transfer.balance"), ref("approvals.slot5"), key,
           ref("policy"), ref("policy")))

    def blocked(part):
        return sender_policy.rule_change_blocked(
            lambda who, idx: body if idx == tau_defs.RULE_CHANGE_GUARD_INDEX else None,
            SENDER, tau_defs.RULE_CHANGE_KIND_SET_POLICY, TIMESTAMP, part=part,
            pool="apply", voted={22: key})[0]

    assert not blocked(2)
    assert blocked(1)


# --- booted nodes ------------------------------------------------------------------

_HELPERS = r'''
import tau_defs
from tau_defs import authority_index, authority_kind, escape_delay_index, policy_part_index
from consensus.serialization import compute_clause_registry_root

pending = {}
out = {"pk": PK}

def is_part_kind(kind):
    return tau_defs.kind_target(kind)[0] == 0

def next_seq(name):
    n = pending.get(name, 0)
    pending[name] = n + 1
    return seq(name) + n

def envelope(name, **extra):
    return dict(sender_pubkey=PK[name], sequence_number=next_seq(name),
                expiration_time=int(time.time()) + 3600,
                expire_at_height=head() + 200, fee_limit="1000", **extra)

def send(name, payload):
    res = sendtx.queue_transaction(json.dumps(sign(name, payload)), propagate=False)
    if not res.get("ok"):
        pending[name] -= 1
    return {"ok": bool(res.get("ok")), "code": res.get("code"),
            "message": str(res.get("message") or res.get("error") or "")}

def mine():
    seal()
    pending.clear()

def cond(slot, who):
    return "(i%d[t]:bv[384] = { #x%s }:bv[384])" % (slot, PK[who])

def rule(expr):
    return ("always ( (%s) ? (%s = { #x000001 }:bv[24]) : "
            "(%s = { #x000000 }:bv[24]) )." % (expr, O5, O5))

def cap(limit):
    return rule("!(%s > { #x%06x }:bv[24])" % (I1, limit))

BLOCK_ALL = rule(I1 + " = { #x000000 }:bv[24]")

def draft(kind, text="", unit=1, approvers=None, escape=None, who="owner", expire=200):
    scope = {"part": unit} if is_part_kind(kind) else {"chain": unit}
    return cli_tx.build_rule_change_request_tx(
        sender_pubkey=PK[who], sequence_number=next_seq(who),
        expiration_time=int(time.time()) + 3600, expire_at_height=head() + expire,
        kind=kind, rule_text=text,
        approvers={s: PK[w] for s, w in (approvers or {}).items()},
        fee_limit="1000", escape_blocks=escape, **scope)

def submit_draft(p, who="owner"):
    res = send(who, p)
    if not res["ok"]:
        note("REJECTED " + json.dumps(res)[:300])
    return parse_rule_change_request(p).request_id.hex()

def req(*args, **kwargs):
    return submit_draft(draft(*args, **kwargs), kwargs.get("who", "owner"))

def vote(name, rid):
    res = send(name, cli_tx.build_transfer_vote_tx(
        sender_pubkey=PK[name], sequence_number=next_seq(name), request_id=rid,
        expiration_time=int(time.time()) + 3600, expire_at_height=head() + 200,
        approve=True))
    if not res["ok"]:
        note("REJECTED vote " + json.dumps(res)[:300])

def votes(rid, *names):
    """One block in which each of `names` approves `rid`."""
    for name in names:
        vote(name, rid)
    mine()
    return status(rid)

def get(rid):
    return book().get_rule_change(bytes.fromhex(rid))

def status(rid):
    entry_ = get(rid)
    return None if entry_ is None else entry_.status

def at(chain, level):
    """The body of R(level) on `chain`; level 0 is policy part `chain`."""
    index = policy_part_index(chain) if level == 0 else authority_index(level, chain)
    return clause("owner", index)

def delay(chain, level):
    return clause("owner", escape_delay_index(chain, level))

def rpc(command):
    from commands import getapprovalrequests
    return json.loads(getapprovalrequests.execute(command, None))["data"]

def set_kind(level):
    return 1 if level == 0 else authority_kind("set", level)

def registry_root():
    return compute_clause_registry_root(
        chain_state._lifecycle_manager.rule_offers.accepted_clauses).hex()

mine()
'''

# Cases 1 to 3: separate chains, replacing a part's R1, chains of 1 and 4 levels.
_SEPARATE = r'''
# No rule exists yet, so the first guards of three parts execute in one block.
one = req(4, rule(cond(18, "x")), 1)
two = req(4, rule(cond(19, "y")), 2)
four = req(4, rule(cond(18, "x")), 4)
mine()
out["first_guards"] = [status(one), status(two), status(four)]
part1_r2 = req(6, rule(cond(20, "z")), 1, {18: "x"})
mine()
out["part1_r2"] = votes(part1_r2, "x")
base_policy = req(1, cap(1000), 2, {19: "y"})
mine()
votes(base_policy, "y")
out["part2_before"] = [at(2, 0), at(2, 1), at(2, 2)]

everyone = {18: "x", 19: "y", 20: "z"}
policy = req(1, cap(2000), 2, everyone)
r1 = req(4, rule(cond(19, "y")), 2, everyone)
r2 = req(6, rule(cond(19, "y")), 2, everyone)
mine()
vote("x", policy); vote("x", r1); vote("x", r2)
mine()
vote("z", policy); vote("z", r1); vote("z", r2)
mine()
out["part1_approvers_on_part2"] = [status(policy), status(r1), status(r2)]
out["part2_after_part1_votes"] = [at(2, 0), at(2, 1), at(2, 2)]
out["policy_with_y"] = votes(policy, "y")
out["r1_with_y"] = votes(r1, "y")
r2_again = req(6, rule(cond(19, "y")), 2, {19: "y"})
mine()
out["r2_with_y"] = votes(r2_again, "y")

part2_r1_before = at(2, 1)
replace = req(4, rule(cond(18, "dest")), 1, everyone)
mine()
out["replace_after_x"] = votes(replace, "x")
out["replace_after_y"] = votes(replace, "y")
out["replace_after_z"] = votes(replace, "z")
out["part2_r1_same"] = at(2, 1) == part2_r1_before

keys = {2: "y", 3: "z", 4: "x"}
slots = {2: 19, 3: 20, 4: 21}
grown = []
for level in (2, 3, 4):
    # R(level) is judged by the rule below it, the present top.
    below = level - 1
    who = "x" if below == 1 else keys[below]
    slot = 18 if below == 1 else slots[below]
    rid = req(set_kind(level), rule(cond(slots[level], keys[level])), 4, {slot: who})
    mine()
    grown.append(votes(rid, who))
out["grown"] = grown
out["levels"] = [sum(at(c, n) is not None for n in range(1, 9)) for c in (1, 2, 4)]
low = req(4, rule(cond(18, "x")), 4, {18: "x", 19: "y", 20: "z"})
mine()
out["chain4_low_after_z"] = votes(low, "z")
out["chain4_low_after_y"] = votes(low, "y")
emit(out)
'''

# Cases 4 and 9: the account-wide R1 judges a part's changes beside the part.
_JUDGES = r'''
I2 = ref("transfer.balance")
account = rule("((%s = { #x000001 }:bv[24]) && %s) || "
               "((%s = { #x000000 }:bv[24]) && %s) || "
               "((%s = { #x000002 }:bv[24]) && %s)"
               % (I2, cond(22, "z"), I2, cond(23, "z"), I2, cond(18, "y")))
guard = req(4, account, 0)
mine()
part1 = req(4, rule(cond(18, "x")), 1, {22: "z"})
part2 = req(4, rule(cond(18, "y")), 2, {18: "y"})
mine()
vote("z", part1)
vote("y", part2)
mine()
out["setup"] = [status(guard), status(part1), status(part2)]

both = {18: "x", 22: "z"}
policy = req(1, cap(1000), 1, both)
mine()
out["policy_part_only"] = votes(policy, "x")
out["policy_both"] = votes(policy, "z")
policy2 = req(1, cap(900), 1, both)
mine()
out["policy_account_only"] = votes(policy2, "z")
out["policy_then_part"] = votes(policy2, "x")

r1 = req(4, rule(cond(18, "x")), 1, both)
mine()
out["r1_part_only"] = votes(r1, "x")
out["r1_both"] = votes(r1, "z")
r1b = req(4, rule(cond(18, "x")), 1, both)
mine()
out["r1_account_only"] = votes(r1b, "z")

# Both judges of part 2 read y in slot 18.
shared = req(1, cap(500), 2, {18: "y"})
mine()
out["shared_open"] = status(shared)
out["shared_one_vote"] = votes(shared, "y")
out["shared_voted"] = dict(get(shared).voted)
emit(out)
'''

# Cases 5 and 6: an open request releases at its own delay, or never.
_DELAYS = r'''
forever = "never"
p1 = req(4, rule(cond(18, "x")), 1, escape=forever)
p2 = req(4, rule(cond(18, "y")), 2)
p3 = req(4, BLOCK_ALL, 3, escape=forever)
# Two blocks must be sealed before `after`; scale with how slow this machine booted.
margin = max(20, int(4 * (time.time() - float(os.environ["CHILD_STARTED"]))))
after = int(time.time()) + margin
timed = rule("!(%s > { #x%016x }:bv[64])" % (ref("transfer.time"), after))
p4 = req(4, timed, 4, escape=forever)
mine()
out["setup"] = [status(r) for r in (p1, p2, p3, p4)]
# The time guard still allows: a change to part 4 runs at once.
early = req(1, cap(700), 4)
mine()
out["early"] = [status(early), int(time.time()) <= after]
out["margin"], out["slack"] = margin, after - int(time.time())

rule1 = req(1, cap(1000), 1, {18: "x"}, forever)
rule2 = req(1, cap(1000), 2, {18: "y"}, 4)
mine()
votes(rule1, "x")
votes(rule2, "y")
out["delays"] = [delay(1, 0), delay(1, 1), delay(2, 0), delay(2, 1), delay(3, 1)]
p3_body, p4_body = at(3, 1), at(4, 1)

while time.time() <= after + 1:
    time.sleep(0.5)
open1 = req(1, cap(1), 1, {18: "x"})
open2 = req(1, cap(2), 2, {18: "y"})
drop3 = req(5, "", 3)
drop4 = req(5, "", 4)
late = req(1, cap(3), 4)
mine()
created = get(open2).created_height
out["created"] = created
rows = {r["request_id"]: r for r in rpc("getapprovalrequests %s out" % PK["owner"])["outgoing"]}
out["heights"] = [rows[open1]["escape_height"], rows[open2]["escape_height"]]
executed_at = None
for _ in range(8):
    mine()
    if executed_at is None and status(open2) == 1:
        executed_at = head()
out["open2_executed_at"] = executed_at
out["final_height"] = head()
out["open"] = [status(open1), status(drop3), status(drop4), status(late)]
out["guards_same"] = [at(3, 1) == p3_body, at(4, 1) == p4_body]
out["part2_written"] = at(2, 0) is not None and "#x000002" in at(2, 0)
emit(out)
'''

# Case 7: nothing judges part 1, but the account has a chain.
_WAIT = r'''
other = req(4, rule(cond(19, "y")), 2)
mine()
out["other"] = status(other)
parked = req(1, cap(1000), 1)
mine()
row = next(r for r in rpc("getapprovalrequests %s out" % PK["owner"])["outgoing"]
           if r["request_id"] == parked)
out["row"] = {k: row[k] for k in ("judge_status", "judges", "status",
                                  "escape_delay_blocks", "escape_height",
                                  "created_height")}

out["op0"] = send("owner", cli_tx.build_user_tx(**envelope(
    "owner", operations={"0": cap(100)})))
offer = cli_tx.build_rule_offer_tx(**envelope("z", recipient_pubkey=PK["owner"],
                                              rule_text=cap(100)))
out["offered"] = send("z", offer)
mine()
from commands import getruleoffers
listed = json.loads(getruleoffers.execute("getruleoffers " + PK["owner"],
                                          type("C", (), {"db": db})()))["data"]
offer_id = listed["incoming"][0]["offer_id"]
out["accept"] = send("owner", cli_tx.build_rule_offer_accept_tx(
    **envelope("owner", offer_id=offer_id, rule_text=cap(100))))

send("owner", cli_tx.build_rule_change_cancel_tx(**envelope("owner", request_id=parked)))
mine()
out["cancelled"] = status(parked)
out["part1"] = at(1, 0)
emit(out)
'''

# Case 8: a transfer passes every registered part.
_EIGHT = r'''
rids = [req(1, cap(100 if part == 8 else 1000), part) for part in range(1, 9)]
mine()
out["set"] = [status(r) for r in rids]

def transfer(amount):
    return send("owner", cli_tx.build_user_tx(**envelope(
        "owner", operations={"1": [[PK["owner"], PK["dest"], str(amount)]]})))

out["refused"] = transfer(500)
out["allowed"] = transfer(50)
mine()
out["dest"] = int(chain_state.get_balance(PK["dest"]))
emit(out)
'''

# Case 10, first boot: chain 0, a part's chain and delay entries.
_BEFORE_RESTART = r'''
account = req(4, rule(cond(22, "z")), 0, escape=900)
mine()
part = req(4, rule(cond(18, "x")), 3, {22: "z"}, "never")
mine()
votes(part, "z")
policy = req(1, cap(1000), 3, {18: "x", 22: "z"}, "never")
mine()
votes(policy, "x", "z")
out["statuses"] = [status(part), status(account), status(policy)]
out["clauses"] = [at(0, 1), at(3, 1), at(3, 0), delay(0, 1), delay(3, 1), delay(3, 0)]
out["root"] = registry_root()
out["head"] = head()
emit(out)
'''

# Case 10, second boot: the same work directory, state from the database.
_RESTART_PROLOGUE = _PROLOGUE
for _old, _new in (
    ("subprocess.run(cmd, check=True, capture_output=True)", "pass"),
    ("chain_state.load_genesis(genesis_path)",
     "chain_state.initialize_persistent_state(genesis_path)"),
):
    assert _old in _RESTART_PROLOGUE
    _RESTART_PROLOGUE = _RESTART_PROLOGUE.replace(_old, _new)

_AFTER_RESTART = r'''
from tau_defs import authority_index, escape_delay_index, policy_part_index
from consensus.serialization import compute_clause_registry_root

def snapshot():
    book_ = chain_state._lifecycle_manager.rule_offers
    indices = (authority_index(1, 0), authority_index(1, 3), policy_part_index(3),
               escape_delay_index(0, 1), escape_delay_index(3, 1), escape_delay_index(3, 0))
    return {"clauses": [book_.clause_for(PK["owner"], i) for i in indices],
            "root": compute_clause_registry_root(book_.accepted_clauses).hex(),
            "head": int(db.get_canonical_head_block()["header"]["block_number"])}

loaded = snapshot()
rebuilt_ok = bool(chain_state.rebuild_state_from_blockchain(start_block=0).ok)
emit({"loaded": loaded, "rebuilt_ok": rebuilt_ok, "rebuilt": snapshot()})
'''

# Authority writes released in one block run in request id order, so each pair is
# sent with the ids both ways round, each time by an account with no rule yet.
_ONE_BLOCK = r'''
def ordered_pair(who, first, second, first_lower):
    """(status of first, status of second) after one block holding both."""
    for expire in range(150, 300):
        pending.clear()
        a = draft(*first, who=who)
        b = draft(*second, who=who, expire=expire)
        if (parse_rule_change_request(a).request_id
                < parse_rule_change_request(b).request_id) == first_lower:
            break
    ra, rb = submit_draft(a, who), submit_draft(b, who)
    mine()
    return [status(ra), status(rb)]

part_rule = (1, cap(1000), 1)
part_guard = (4, rule(cond(18, "dest")), 1)
account_guard = (4, rule(cond(22, "dest")), 0)
out["rule_then_guard"] = ordered_pair("owner", part_rule, part_guard, True)
out["guard_then_rule"] = ordered_pair("x", part_guard, part_rule, True)
out["account_then_part"] = ordered_pair("y", account_guard, part_guard, True)
out["part_then_account"] = ordered_pair("z", part_guard, account_guard, True)
emit(out)
'''

SCENARIOS = {
    "separate": _SEPARATE, "judges": _JUDGES, "delays": _DELAYS, "wait": _WAIT,
    "eight": _EIGHT, "one_block": _ONE_BLOCK,
}


def _child(work, source):
    script = work / "child.py"
    script.write_text(source)
    env = _env()
    env.update({"RULE_CHANGE_WORK": str(work), "CHILD_STARTED": str(time.time())})
    proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True,
                          env=env, cwd=REPO, timeout=900)
    line = next((l for l in proc.stdout.splitlines() if l.startswith(SENTINEL)), None)
    if line is None:
        return {"failed": f"child produced no verdict\nSTDOUT:\n{proc.stdout[-4000:]}"
                          f"\nSTDERR:\n{proc.stderr[-2000:]}"}
    return json.loads(line[len(SENTINEL):])


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    def booted(name):
        return _child(tmp_path_factory.mktemp(name), _PROLOGUE + _HELPERS + SCENARIOS[name])

    def restart():
        work = tmp_path_factory.mktemp("restart")
        before = _child(work, _PROLOGUE + _HELPERS + _BEFORE_RESTART)
        return {"before": before,
                "after": _child(work, _RESTART_PROLOGUE + _AFTER_RESTART)}

    with ThreadPoolExecutor(MAX_CHILDREN) as pool:
        futures = {name: pool.submit(booted, name) for name in SCENARIOS}
        futures["restart"] = pool.submit(restart)
        return {name: future.result() for name, future in futures.items()}


def _clean(result):
    assert "failed" not in result, result["failed"]
    bad = [n for n in result["notes"] if n.startswith(("REJECTED", "SEAL FAILED"))]
    assert not bad, bad
    return result


OPEN, EXECUTED, FAILED, CANCELLED = 0, 1, 3, 4


def test_first_guards_of_different_parts_execute_in_one_block(results):
    got = _clean(results["separate"])
    assert got["first_guards"] == [EXECUTED] * 3
    assert got["part1_r2"] == EXECUTED


def test_one_parts_approvers_cannot_release_a_change_to_another(results):
    got = _clean(results["separate"])
    assert got["part1_approvers_on_part2"] == [OPEN] * 3
    assert got["part2_after_part1_votes"] == got["part2_before"]
    assert [got["policy_with_y"], got["r1_with_y"], got["r2_with_y"]] == [EXECUTED] * 3


def test_replacing_a_parts_r1_needs_its_r2_alone(results):
    got = _clean(results["separate"])
    assert got["replace_after_x"] == OPEN
    assert got["replace_after_y"] == OPEN
    assert got["replace_after_z"] == EXECUTED
    assert got["part2_r1_same"]


def test_chains_of_different_length_on_one_account(results):
    got = _clean(results["separate"])
    assert got["grown"] == [EXECUTED] * 3
    assert got["levels"] == [2, 2, 4]
    # A change to R1 of the long chain is R2's to judge.
    assert got["chain4_low_after_z"] == OPEN
    assert got["chain4_low_after_y"] == EXECUTED


@pytest.mark.parametrize("change", ["policy", "r1"])
def test_a_change_under_an_account_wide_rule_needs_both_judges(results, change):
    got = _clean(results["judges"])
    assert got["setup"] == [EXECUTED] * 3
    assert got[change + "_part_only"] == OPEN
    assert got[change + "_both"] == EXECUTED
    assert got[change + "_account_only"] == OPEN


def test_the_judges_may_be_approved_in_either_order(results):
    assert _clean(results["judges"])["policy_then_part"] == EXECUTED


def test_one_vote_serves_both_judges_that_read_a_key_in_one_slot(results):
    got = _clean(results["judges"])
    assert got["shared_open"] == OPEN
    assert got["shared_one_vote"] == EXECUTED
    assert got["shared_voted"] == {"18": got["pk"]["y"]}


def test_an_open_change_is_written_at_its_height_or_never(results):
    got = _clean(results["delays"])
    assert got["setup"] == [EXECUTED] * 4
    assert got["delays"] == ["never", "never", "4", None, "never"]
    assert got["heights"] == [None, got["created"] + 4]
    assert got["open2_executed_at"] == got["created"] + 4
    assert got["part2_written"]
    assert got["final_height"] > got["created"] + 4
    assert got["open"][0] == OPEN


def test_a_blocking_top_guard_with_never_stays(results):
    got = _clean(results["delays"])
    assert got["early"] == [EXECUTED, True]
    # Removing either blocking guard, and a change the time guard now refuses.
    assert got["open"][1:] == [OPEN] * 3
    assert got["guards_same"] == [True, True]


def test_an_unjudged_change_waits_and_can_be_cancelled(results):
    got = _clean(results["wait"])
    row = got["row"]
    assert got["other"] == EXECUTED
    assert row["judge_status"] == "wait" and row["judges"] == [] and row["status"] == "open"
    assert row["escape_delay_blocks"] == tau_defs.RULE_CHANGE_DELAY_BLOCKS
    assert row["escape_height"] == row["created_height"] + tau_defs.RULE_CHANGE_DELAY_BLOCKS
    assert got["cancelled"] == CANCELLED and got["part1"] is None


def test_both_direct_doors_are_refused_while_a_change_must_wait(results):
    got = _clean(results["wait"])
    assert got["offered"]["ok"], got["offered"]
    for door in ("op0", "accept"):
        assert not got[door]["ok"], door
        assert got[door]["code"] == "RULE_CHANGE_NEEDS_APPROVAL", got[door]
        assert "No rule judges this change" in got[door]["message"]


def test_a_transfer_must_pass_eight_parts(results):
    got = _clean(results["eight"])
    assert got["set"] == [EXECUTED] * tau_defs.MAX_POLICY_PARTS
    assert not got["refused"]["ok"]
    assert got["refused"]["message"].rstrip().endswith("in policy part 8"), got["refused"]
    assert got["allowed"]["ok"], got["allowed"]
    assert got["dest"] == 50


def test_a_restart_keeps_the_chains_and_delays(results):
    before = _clean(results["restart"]["before"])
    after = _clean(results["restart"]["after"])
    assert before["statuses"] == [EXECUTED] * 3
    assert all(before["clauses"]), before["clauses"]
    assert after["rebuilt_ok"]
    for view in ("loaded", "rebuilt"):
        assert after[view]["clauses"] == before["clauses"], view
        assert after[view]["root"] == before["root"], view
        assert after[view]["head"] == before["head"], view


@pytest.mark.parametrize("pair,statuses", [
    # The part's rule first: both are written.
    ("rule_then_guard", [EXECUTED, EXECUTED]),
    ("guard_then_rule", [EXECUTED, FAILED]),
    ("account_then_part", [EXECUTED, FAILED]),
    ("part_then_account", [EXECUTED, EXECUTED]),
])
def test_what_one_block_writes_depends_on_the_request_ids(results, pair, statuses):
    assert _clean(results["one_block"])[pair] == statuses
