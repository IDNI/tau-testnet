"""The sender's own o5 clause as a second, independent block condition.

Every call site (apply, admission, approval preview) goes through here so the
inputs, the failure mapping and the evaluator choice cannot drift apart.
"""
from __future__ import annotations

import atexit
import threading
from typing import NamedTuple

import tau_defs
import tau_manager
import tau_policy
from consensus.policy_mock import MockPolicyEvaluator
from tau_policy import PolicyBuildError, PolicyStepError
from tau_session import WorkerSession
from tau_speculation import _SESSION_DEFAULT

_lock = threading.Lock()
_overrides: dict = {}
_mocks: dict = {}
_atexit_registered = False


def set_evaluator(pool: str, evaluator) -> None:
    """Install `evaluator` for `pool`; None restores the default."""
    with _lock:
        if evaluator is None:
            _overrides.pop(pool, None)
        else:
            _overrides[pool] = evaluator


def evaluator(pool: str):
    global _atexit_registered
    with _lock:
        override = _overrides.get(pool)
        if override is not None:
            return override
        if tau_manager.is_force_test_enabled():
            if pool not in _mocks:
                _mocks[pool] = MockPolicyEvaluator(pool=pool)
            return _mocks[pool]
        if not _atexit_registered:
            atexit.register(tau_policy.close_policy_evaluators)
            _atexit_registered = True
    return tau_policy.get_policy_evaluator(pool)


def clause_inputs(values: dict) -> dict:
    """Per-transfer input map -> the bare, one-value-per-stream map the policy
    worker takes, keyed `iN`."""
    out = {}
    for key, value in (values or {}).items():
        name = key if isinstance(key, str) and key.startswith("i") else f"i{key}"
        out[name] = WorkerSession._bare(WorkerSession._single(value))
    return out


def change_inputs(kind: int, timestamp: int, slot_values: dict = None) -> dict:
    """Input map for a rule-change guard: i1 = change kind, i5 = block timestamp
    (as the transfer path feeds it), i18..i25 = approval slots, 0 when empty."""
    values = {1: str(kind)}
    values.update({idx: "0" for idx in tau_defs.approval_slot_indices()})
    for slot, value in (slot_values or {}).items():
        values[slot] = value
    values[5] = str(timestamp)
    return clause_inputs(values)


def slot_literals(voted: dict) -> dict:
    """slot -> approver pubkey, as the `{ #x.. }:bv[384]` literal the transfer path feeds."""
    return {
        int(slot): "{ #x" + str(pubkey) + " }:bv[%d]" % tau_defs.APPROVAL_SLOT_BV_WIDTH
        for slot, pubkey in (voted or {}).items()
    }


class JudgeChoice(NamedTuple):
    """Who judges a rule change: no judge (allow), a judge (level, body), or an
    invalid change (reason)."""

    status: str                       # "none" | "judge" | "invalid"
    level: int = 0
    body: str = ""
    reason: str = ""


JUDGE_NONE = "none"
JUDGE_PRESENT = "judge"
JUDGE_INVALID = "invalid"


def authority_top(clause_for, sender: str) -> int:
    """Highest present authority level; levels are contiguous, so the scan
    stops at the first missing one."""
    top = 0
    for level in range(1, tau_defs.MAX_AUTHORITY_LEVELS + 1):
        body = clause_for(sender, tau_defs.authority_index(level))
        if not isinstance(body, str) or not body:
            break
        top = level
    return top


def rule_change_judge(clause_for, sender: str, kind: int) -> JudgeChoice:
    """Select the authority rule that judges `kind`, after checking the
    change is valid against the present chain. Never evaluates a body.

    Payout kinds (12-14) are not authority changes: they are judged by the
    account's R1 rule-change guard, exactly as before the authority chain
    (the guard receives i1 = kind and decides)."""
    if kind in (tau_defs.RULE_CHANGE_KIND_SET_PAYOUT,
                tau_defs.RULE_CHANGE_KIND_REVOKE_PAYOUT,
                tau_defs.RULE_CHANGE_KIND_UPDATE_PAYOUT):
        body = clause_for(sender, tau_defs.RULE_CHANGE_GUARD_INDEX)
        if not isinstance(body, str) or not body:
            return JudgeChoice(JUDGE_NONE)
        return JudgeChoice(JUDGE_PRESENT, 1, body)
    try:
        target, op = tau_defs.kind_target(kind)
    except ValueError as exc:
        return JudgeChoice(JUDGE_INVALID, reason=str(exc))
    top = authority_top(clause_for, sender)
    if target > 0:
        if op == "set" and target > top + 1:
            return JudgeChoice(
                JUDGE_INVALID, reason=f"R{target} needs R{target - 1} first")
        if op == "revoke" and target != top:
            return JudgeChoice(
                JUDGE_INVALID, reason=f"only the top rule R{top} can be revoked")
    if top == 0:
        return JudgeChoice(JUDGE_NONE)
    level = min(target + 1, top)
    return JudgeChoice(
        JUDGE_PRESENT, level, clause_for(sender, tau_defs.authority_index(level)))


def rule_change_state_error(clause_for, sender: str, kind: int):
    """Why the sender's present rules cannot take this change, or None. Offer
    acceptance (kind 3) has its own checks against the offer book. Payout
    kinds (12-14) have their own state checks in the payout admission path
    (admission.py / engine.py), so there is nothing to add here."""
    if kind in (tau_defs.RULE_CHANGE_KIND_SET_PAYOUT,
                tau_defs.RULE_CHANGE_KIND_REVOKE_PAYOUT,
                tau_defs.RULE_CHANGE_KIND_UPDATE_PAYOUT):
        return None
    target, op = tau_defs.kind_target(kind)
    if target == 0:
        if op == "revoke" and not clause_for(sender, tau_defs.USER_POLICY_STREAM_INDEX):
            return "there is no registered o5 policy to revoke"
        return None
    if op == "revoke" and not clause_for(sender, tau_defs.authority_index(target)):
        name = "rule-change guard" if target == 1 else f"R{target} authority rule"
        return f"there is no registered {name} to revoke"
    choice = rule_change_judge(clause_for, sender, kind)
    return choice.reason if choice.status == JUDGE_INVALID else None


def rule_change_blocked(clause_for, sender: str, kind: int, timestamp: int, *,
                        pool: str, timeout=_SESSION_DEFAULT,
                        voted: dict = None) -> tuple[bool, str]:
    """(blocked, detail) from the authority rule judging the change; (False, "")
    when none applies. `voted` is slot -> approver pubkey for filled slots."""
    choice = rule_change_judge(clause_for, sender, kind)
    if choice.status == JUDGE_NONE:
        return False, ""
    if choice.status == JUDGE_INVALID:
        return True, choice.reason
    return clause_blocks(
        choice.body, change_inputs(kind, timestamp, slot_literals(voted)),
        pool=pool, timeout=timeout,
    )


def clause_blocks(body, values: dict, *, pool: str,
                  timeout=_SESSION_DEFAULT) -> tuple[bool, str]:
    """(blocked, detail) for `body` against one transfer's inputs.

    A clause that does not build, or that the engine refuses to step, blocks:
    every node reaches the same result.
    Loss of the evaluator propagates, because it says nothing about the transfer.
    """
    if not body:
        return False, ""
    try:
        verdict = evaluator(pool).verdict(
            body, clause_inputs(values), timeout=timeout
        )
    except (PolicyBuildError, PolicyStepError) as exc:
        return True, str(exc)
    return verdict.blocked, str(verdict.o5)


def clause_builds(body, *, pool: str, timeout=_SESSION_DEFAULT) -> tuple[bool, str]:
    """(ok, engine_error) for building `always ( body ).` in the pool's evaluator.

    Loss or timeout of the evaluator propagates: it says nothing about the clause.
    """
    result = evaluator(pool).validate(body, timeout=timeout)
    return result.ok, result.error


def payout_outputs(body, values: dict, *, pool: str,
                   timeout=_SESSION_DEFAULT) -> dict:
    """Every output of one payout-rule step, by stream name.

    A rule that does not build, or that the engine refuses to step, raises
    PayoutRefused: every node reaches the same refusal. Loss of the evaluator
    propagates, because it says nothing about the execution.
    """
    from consensus.payout import PayoutRefused

    try:
        return evaluator(pool).outputs(body, clause_inputs(values), timeout=timeout)
    except PolicyBuildError as exc:
        raise PayoutRefused(f"the payout rule does not build: {exc}") from exc
    except PolicyStepError as exc:
        raise PayoutRefused(f"the payout rule cannot be evaluated on these inputs: {exc}") from exc
