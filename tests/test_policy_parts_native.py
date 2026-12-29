"""Policy parts on the REAL Tau engine: the per-part guard template judges a change by
the part it names, a transfer must pass every registered part, and parts are set,
released and judged on a booted node.

Direct verdicts use the policy worker; the chain cases run in child processes (stream
typing is process-global in the native engine and the engine can segfault on teardown,
so a child os._exit()s after emitting its verdict). Run this file on its own.
"""
import hashlib
import json
import subprocess
import sys

import pytest

import tau_defs
from consensus import sender_policy
from consensus.rule_offers import clause_body_v1
from stream_text import ref
from test_rule_change_guard_native import (
    GUARDS, PER_PART, PLACEHOLDER_A, PLACEHOLDER_B, PLACEHOLDER_C, REPO, SENTINEL,
    _CHILD_SRC, _env, _guard_body, _key, _native_available, real, SENDER, TIMESTAMP,
)

pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

X, Y, Z = _key("part-x"), _key("part-y"), _key("part-z")
SET, REVOKE, ACCEPT, SET_GUARD = (
    tau_defs.RULE_CHANGE_KIND_SET_POLICY,
    tau_defs.RULE_CHANGE_KIND_REVOKE_POLICY,
    tau_defs.RULE_CHANGE_KIND_ACCEPT_OFFER,
    tau_defs.RULE_CHANGE_KIND_SET_GUARD,
)
PART_KINDS = (SET, REVOKE, ACCEPT)
OTHER_PARTS = tuple(range(3, tau_defs.MAX_POLICY_PARTS + 1))


def _cap(limit):
    """A policy body that blocks a transfer above `limit` (amount on i1)."""
    return ("always ( (%s > { #x%06x }:bv[24]) ? "
            "(%s = { #x000000 }:bv[24]) : "
            "(%s = { #x000001 }:bv[24]) )."
            % (ref("transfer.amount"), limit, ref("policy"), ref("policy")))


def _template(x, y, z):
    return _guard_body(PER_PART, **{PLACEHOLDER_A: x, PLACEHOLDER_B: y, PLACEHOLDER_C: z})


def _blocked(body, kind, part, voted=None):
    return sender_policy.rule_change_blocked(
        lambda who, idx: body if idx == tau_defs.RULE_CHANGE_GUARD_INDEX else None,
        SENDER, kind, TIMESTAMP, part=part, pool="apply", voted=voted)[0]


# --- direct verdicts ---------------------------------------------------------------

def test_the_per_part_template_builds_and_steps(real):
    body = _template(X, Y, Z)
    result = real.validate(body)
    assert result.ok, result.error
    assert isinstance(_blocked(body, SET, 1), bool)


def test_part_1_needs_its_approver_and_the_account_wide_one(real):
    body = _template(X, Y, Z)
    assert not _blocked(body, SET, 1, {18: X, 20: Z})
    assert _blocked(body, SET, 1, {19: Y, 20: Z})
    assert _blocked(body, SET, 1, {18: X})
    assert _blocked(body, SET, 1)


def test_part_2_needs_its_approver_and_the_account_wide_one(real):
    body = _template(X, Y, Z)
    assert not _blocked(body, SET, 2, {19: Y, 20: Z})
    assert _blocked(body, SET, 2, {18: X, 20: Z})
    assert _blocked(body, SET, 2, {19: Y})


@pytest.mark.parametrize("part", OTHER_PARTS)
@pytest.mark.parametrize("kind", PART_KINDS)
def test_parts_above_2_need_the_account_wide_approver_alone(real, kind, part):
    body = _template(X, Y, Z)
    assert not _blocked(body, kind, part, {20: Z})
    assert _blocked(body, kind, part, {18: X, 19: Y})
    assert _blocked(body, kind, part)


@pytest.mark.parametrize("kind", PART_KINDS)
def test_every_kind_of_part_1_and_2_is_judged_by_the_part(real, kind):
    body = _template(X, Y, Z)
    assert not _blocked(body, kind, 1, {18: X, 20: Z})
    assert _blocked(body, kind, 1, {19: Y, 20: Z})
    assert not _blocked(body, kind, 2, {19: Y, 20: Z})
    assert _blocked(body, kind, 2, {18: X, 20: Z})


def test_replacing_the_guard_needs_the_account_wide_approver_alone(real):
    body = _template(X, Y, Z)
    assert not _blocked(body, SET_GUARD, 0, {20: Z})
    assert _blocked(body, SET_GUARD, 0, {18: X, 19: Y})
    assert _blocked(body, SET_GUARD, 0)


def test_a_transfer_must_pass_every_part_and_the_refusal_names_the_part(real):
    parts = [(1, clause_body_v1(_cap(1000))), (2, clause_body_v1(_cap(100)))]

    def verdict(amount):
        return sender_policy.policy_blocks(parts, {1: str(amount)}, pool="apply")

    assert verdict(50) == (False, "")
    blocked, detail = verdict(500)
    assert blocked and detail.endswith("in policy part 2"), detail
    blocked, detail = verdict(5000)
    assert blocked and "in policy part" not in detail, detail


# --- block apply on a booted node --------------------------------------------------

def _pk(name):
    from py_ecc.bls import G2Basic as bls
    sk = bls.KeyGen(hashlib.sha256(("rule-change-native-" + name).encode()).digest())
    return bls.SkToPk(sk).hex()


CHILD_ACTORS = ("miner", "owner", "x", "y", "z", "dest")
_PROLOGUE = _CHILD_SRC.split("GUARD_TEXT = os.environ")[0]
for _old, _new in (
    ('ACTORS = ("miner", "alice", "bob")', 'ACTORS = %r' % (CHILD_ACTORS,)),
    ('for name in ("alice", "bob"):', 'for name in ("owner", "x", "y", "z"):'),
):
    assert _old in _PROLOGUE
    _PROLOGUE = _PROLOGUE.replace(_old, _new)

_TAIL = r'''
TEXTS = json.loads(os.environ["PARTS_TEXTS"])
GUARD_TEXT = os.environ["PARTS_GUARD_TEXT"]
APPROVERS = {18: PK["x"], 19: PK["y"], 20: PK["z"]}
out = {"pk": PK}

def req(kind, text="", part=1, expire=50):
    p = cli_tx.build_rule_change_request_tx(
        sender_pubkey=PK["owner"], sequence_number=seq("owner"),
        expiration_time=int(time.time()) + 3600, expire_at_height=head() + expire,
        kind=kind, rule_text=text, approvers=APPROVERS, fee_limit="1000", part=part)
    res = submit(sign("owner", p))
    return res, parse_rule_change_request(p).request_id.hex()

def part_body(p):
    from tau_defs import policy_part_index
    return clause("owner", policy_part_index(p))

def vote_and_seal(name, rid):
    res = vote(name, rid)
    seal()
    return bool(res.get("ok"))

def transfer(amount):
    p = cli_tx.build_user_tx(
        sender_pubkey=PK["owner"], sequence_number=seq("owner"),
        expiration_time=int(time.time()) + 3600, expire_at_height=head() + 50,
        operations={"1": [[PK["owner"], PK["dest"], str(amount)]]}, fee_limit="1000")
    res = submit(sign("owner", p))
    return {"ok": bool(res.get("ok")), "code": res.get("code"), "message": res.get("message")}

seal()
res, guard_rid = req(4, GUARD_TEXT)
seal()
out["guard"] = entry(guard_rid)

res, a = req(1, TEXTS["cap1000"], part=1)
seal()
out["a_parked"] = entry(a)
vote_and_seal("x", a)
out["a_after_x"] = entry(a)
vote_and_seal("z", a)
out["a_final"] = entry(a)
out["p1_after_a"], out["p2_after_a"] = part_body(1), part_body(2)

res, b = req(1, TEXTS["cap100"], part=2)
out["b_admitted"] = bool(res.get("ok"))
seal()
vote_and_seal("x", b)
vote_and_seal("z", b)
out["b_open_without_y"] = entry(b)
vote_and_seal("y", b)
out["b_final"] = entry(b)
out["p1_after_b"], out["p2_after_b"] = part_body(1), part_body(2)

res, c = req(1, TEXTS["cap2000"], part=1)
seal()
vote_and_seal("x", c)
vote_and_seal("z", c)
out["c_final"] = entry(c)
out["p1_after_c"], out["p2_after_c"] = part_body(1), part_body(2)

before = len(notes)
out["refused_500"] = transfer(500)
del notes[before:]
out["allowed_50"] = transfer(50)
seal()
out["dest_balance"] = int(chain_state.get_balance(PK["dest"]))

res, d = req(4, TEXTS["replacement_guard"], part=1)
seal()
out["d_parked"] = entry(d)
vote_and_seal("z", d)
out["d_final"] = entry(d)
out["guard_replaced"] = clause("owner", int(os.environ["RULE_CHANGE_GUARD_INDEX"]))
emit(out)
'''

TEXTS = {
    "cap100": _cap(100), "cap1000": _cap(1000), "cap2000": _cap(2000),
    "replacement_guard": GUARDS["Guard: Any policy change needs co-signer X"].replace(
        PLACEHOLDER_A, _pk("z")),
}


def _run_child(tmp_path_factory):
    work = tmp_path_factory.mktemp("policy-parts-native")
    script = work / "child.py"
    script.write_text(_PROLOGUE + _TAIL)
    env = _env()
    env.update({
        "RULE_CHANGE_WORK": str(work),
        "RULE_CHANGE_GUARD_INDEX": str(tau_defs.RULE_CHANGE_GUARD_INDEX),
        "PARTS_TEXTS": json.dumps(TEXTS),
        "PARTS_GUARD_TEXT": GUARDS[PER_PART]
        .replace(PLACEHOLDER_A, _pk("x")).replace(PLACEHOLDER_B, _pk("y"))
        .replace(PLACEHOLDER_C, _pk("z")),
    })
    proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True,
                          env=env, cwd=REPO, timeout=900)
    line = next((l for l in proc.stdout.splitlines() if l.startswith(SENTINEL)), None)
    assert line is not None, (
        f"child produced no verdict\nSTDOUT:\n{proc.stdout[-4000:]}\nSTDERR:\n{proc.stderr[-2000:]}")
    result = json.loads(line[len(SENTINEL):])
    result["stdout"] = proc.stdout
    return result


@pytest.fixture(scope="module")
def chain(tmp_path_factory):
    return _run_child(tmp_path_factory)


def _body(name):
    return clause_body_v1(TEXTS[name])


def test_the_chain_run_had_no_rejection_or_seal_failure(chain):
    assert not any(n.startswith(("REJECTED", "SEAL FAILED")) for n in chain["notes"]), \
        chain["notes"]
    assert chain["guard"]["status"] == 1


def test_a_part_1_change_waits_for_its_approver_and_the_account_wide_one(chain):
    assert chain["a_parked"]["status"] == 0
    assert chain["a_after_x"]["status"] == 0
    assert chain["a_final"]["status"] == 1
    assert chain["p1_after_a"] == _body("cap1000")
    assert chain["p2_after_a"] is None


def test_a_part_2_change_stays_open_without_its_approver_then_releases(chain):
    assert chain["b_admitted"]
    assert chain["b_open_without_y"]["status"] == 0
    assert chain["b_final"]["status"] == 1
    assert chain["p2_after_b"] == _body("cap100")
    assert chain["p1_after_b"] == chain["p1_after_a"]


def test_a_part_1_change_leaves_part_2_unchanged(chain):
    assert chain["c_final"]["status"] == 1
    assert chain["p1_after_c"] == _body("cap2000")
    assert chain["p2_after_c"] == chain["p2_after_b"]


def test_a_transfer_is_refused_when_part_2_blocks_and_accepted_when_both_allow(chain):
    refused = chain["refused_500"]
    assert not refused["ok"] and refused["code"] == "TX_REJECTED", refused
    assert "own policy clause blocked" in refused["message"]
    assert refused["message"].rstrip().endswith("in policy part 2"), refused
    assert chain["allowed_50"]["ok"], chain["allowed_50"]
    assert chain["dest_balance"] == 50


def test_replacing_the_guard_is_released_by_the_account_wide_approver_alone(chain):
    assert chain["d_parked"]["status"] == 0
    assert chain["d_final"]["status"] == 1
    assert chain["d_final"]["voted"] == {"20": chain["pk"]["z"]}
    assert chain["guard_replaced"] == clause_body_v1(TEXTS["replacement_guard"])

