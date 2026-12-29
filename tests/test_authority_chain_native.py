"""Authority chains on the REAL Tau engine: change kinds up to 11 reach a body
as bv[24] values, two authority bodies of one account judge the right changes
when evaluated in alternation, and the cutover audit classifies real bodies.

Run this file on its own; the full native suite has a known flaky segfault.
"""
import hashlib
import importlib.util
import pathlib

import pytest

import tau_defs
import tau_policy
from consensus import sender_policy
from consensus.rule_offers import clause_body_v1
from stream_text import ref
from wallet_templates import shipped_guard_templates


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

REPO = str(pathlib.Path(__file__).resolve().parent.parent)
TIMEOUT = 120.0
TIMESTAMP = 1234567890
SENDER = "5" * 96


def _key(label):
    """96 hex digits, not all decimal (an all-digit key reads back as a number)."""
    digits = "".join(
        hashlib.sha256(label.encode() + bytes([i])).hexdigest() for i in range(2))[:96]
    assert not digits.isdigit()
    return digits


X, Y = _key("x"), _key("y")


def _load_audit():
    spec = importlib.util.spec_from_file_location(
        "audit_authority_cutover", pathlib.Path(REPO) / "scripts" / "audit_authority_cutover.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


@pytest.fixture
def real():
    """A real policy worker behind both consensus pools."""
    import os
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    ev = tau_policy.PolicyEvaluator(cwd=REPO, env=env, timeout=TIMEOUT)
    for pool in ("apply", "admission"):
        sender_policy.set_evaluator(pool, ev)
    yield ev
    for pool in ("apply", "admission"):
        sender_policy.set_evaluator(pool, None)
    ev.close()


def _bv24(n):
    return "{ #x%s }:bv[24]" % format(n, "06x")


def _slot18_is(key):
    return "(%s = { #x%s }:bv[384])" % (ref("approvals.slot1"), key)


def _o5(allow):
    return "(%s = %s)" % (ref("policy"), _bv24(1 if allow else 0))


def _kind_is(kind):
    return "(%s = %s)" % (ref("transfer.amount"), _bv24(kind))


def _body(text):
    return clause_body_v1("always ( " + text + " ).")


def _needs_x_at_18(key=X):
    return _body("%s ? %s : %s" % (_slot18_is(key), _o5(True), _o5(False)))


def _verdict_blocks(body, kind, voted=None):
    return sender_policy.clause_blocks(
        body, sender_policy.change_inputs(
            kind, TIMESTAMP, sender_policy.slot_literals(voted),
            part=1 if tau_defs.kind_target(kind)[0] == 0 else 0), pool="apply")[0]


def _judged_blocked(bodies, kind, voted=None):
    return sender_policy.rule_change_blocked(
        lambda who, idx: bodies.get(idx), SENDER, kind, TIMESTAMP,
        part=1 if tau_defs.kind_target(kind)[0] == 0 else 0, pool="apply", voted=voted)[0]


# --- kinds 1..11 reach a body ---------------------------------------------------------

def test_every_kind_up_to_eleven_reaches_a_body_as_its_own_value(real):
    free = 8
    needs_x = (6, 7, 9, 10, 11)
    allow_free = _kind_is(free)
    needs = " || ".join(_kind_is(k) for k in needs_x)
    body = _body(
        "%s ? %s : ((%s) ? (%s ? %s : %s) : %s)" % (
            allow_free, _o5(True), needs, _slot18_is(X), _o5(True), _o5(False), _o5(False)))
    assert real.validate(body).ok
    for kind in range(1, tau_defs.RULE_CHANGE_KIND_MAX + 1):
        if kind == free:
            assert not _verdict_blocks(body, kind), kind
            assert not _verdict_blocks(body, kind, {18: X}), kind
        elif kind in needs_x:
            assert _verdict_blocks(body, kind), f"kind {kind} with no vote"
            assert _verdict_blocks(body, kind, {18: Y}), f"kind {kind} with a stranger"
            assert not _verdict_blocks(body, kind, {18: X}), f"kind {kind} with X"
        else:
            assert _verdict_blocks(body, kind), f"kind {kind} falls to block"
            assert _verdict_blocks(body, kind, {18: X}), f"kind {kind} falls to block"


# --- dispatch between two authority bodies of one account --------------------------------

def test_two_authority_bodies_alternate_without_crossing_over(real):
    bodies = {
        tau_defs.authority_index(1): _needs_x_at_18(X),
        tau_defs.authority_index(2): _needs_x_at_18(Y),
    }
    set_r2, revoke_r2, set_r3 = (
        tau_defs.authority_kind("set", 2), tau_defs.authority_kind("revoke", 2),
        tau_defs.authority_kind("set", 3))
    set_r1 = tau_defs.authority_kind("set", 1)
    for _ in range(4):
        # kind 1 and kind 4 are judged by R1 and R2 respectively
        assert not _judged_blocked(bodies, 1, {18: X})
        assert _judged_blocked(bodies, 1, {18: Y})
        assert not _judged_blocked(bodies, set_r1, {18: Y})
        assert _judged_blocked(bodies, set_r1, {18: X})
        # replacing or revoking R2 and creating R3 are all judged by R2
        for kind in (set_r2, revoke_r2, set_r3):
            assert not _judged_blocked(bodies, kind, {18: Y}), kind
            assert _judged_blocked(bodies, kind, {18: X}), kind
            assert _judged_blocked(bodies, kind), kind
    assert _judged_blocked(bodies, tau_defs.authority_kind("revoke", 3), {18: Y})


# --- audit classification on real bodies ------------------------------------------------

def _classify(body):
    return audit.classify_account({1: body}, TIMESTAMP)


def test_the_old_style_weaker_guard_is_unsafe_at_top_one(real):
    body = _body(
        "((%s || %s) && !%s) ? %s : %s" % (
            _kind_is(2), _kind_is(5), _slot18_is(X), _o5(False), _o5(True)))
    result = _classify(body)
    assert result["verdict"] == audit.VERDICT_UNSAFE
    assert {"kind": tau_defs.authority_kind("set", 2), "part": None} in result["allowed"]
    assert all({"kind": 2, "part": part} in result["blocked"] for part in range(1, 9))
    assert {"kind": 5, "part": None} in result["blocked"]


def test_any_change_needs_x_is_safe(real):
    result = _classify(_needs_x_at_18())
    assert result["verdict"] == audit.VERDICT_SAFE
    assert result["allowed"] == []
    assert result["self_replaceable"] is False


def test_an_allow_everything_body_is_open(real):
    result = _classify(_body(
        "(%s > %s) ? %s : %s" % (ref("transfer.amount"), _bv24(0),
                                 _o5(True), _o5(False))))
    assert result["verdict"] == audit.VERDICT_OPEN
    assert result["blocked"] == []


def test_the_shipped_allow_list_weaker_template_is_safe_at_top_one(real):
    text = shipped_guard_templates()["Guard: Revoking needs a co-signer (weaker)"]
    body = clause_body_v1(text.replace("a" * 96, X))
    result = _classify(body)
    assert result["verdict"] == audit.VERDICT_SAFE
    assert result["allowed"] == (
        [{"kind": 1, "part": part} for part in range(1, 9)]
        + [{"kind": 3, "part": part} for part in range(1, 9)]
        + [{"kind": 4, "part": None}])
    assert result["self_replaceable"] is True
    assert {"kind": tau_defs.authority_kind("set", 2), "part": None} in result["blocked"]


def test_a_two_level_chain_classifies_its_top_body(real):
    levels = {1: _needs_x_at_18(X), 2: _needs_x_at_18(Y)}
    result = audit.classify_account(levels, TIMESTAMP)
    assert result["top"] == 2 and result["verdict"] == audit.VERDICT_SAFE
