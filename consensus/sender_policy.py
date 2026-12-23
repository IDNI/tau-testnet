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
from consensus.rule_offers import clause_comparison_count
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


def change_inputs(kind: int, timestamp: int, slot_values: dict = None, *,
                  part: int) -> dict:
    """Input map for a rule-change guard: i1 = change kind, i2 = `part` (the
    part, or the chain for kinds 4+, 0 = account-wide), i5 = block timestamp
    (as the transfer path feeds it), i18..i25 = approval slots, 0 when empty."""
    values = {1: str(kind), tau_defs.RULE_CHANGE_PART_INPUT_INDEX: str(part)}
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


class Judge(NamedTuple):
    """One rule that judges a change: R(level) on `chain` (0 = account-wide)."""

    chain: int
    level: int
    body: str

    @property
    def name(self) -> str:
        owner = ("account-wide" if self.chain == tau_defs.ACCOUNT_CHAIN
                 else f"part {self.chain}")
        return f"{owner} R{self.level}"


class JudgeChoice(NamedTuple):
    """Who judges a rule change. "judge": every one of `judges` must allow, the
    part's first. "none": it runs at once. "wait": it runs only after the delay."""

    status: str                       # "none" | "wait" | "judge" | "invalid"
    judges: tuple = ()
    reason: str = ""


JUDGE_NONE = "none"
JUDGE_WAIT = "wait"
JUDGE_PRESENT = "judge"
JUDGE_INVALID = "invalid"

WAIT_DETAIL = ("no rule judges this change; it releases after "
               f"{tau_defs.RULE_CHANGE_DELAY_BLOCKS} blocks")


def _body_at(clause_for, sender: str, chain: int, level: int) -> str:
    body = clause_for(sender, tau_defs.authority_index(level, chain))
    return body if isinstance(body, str) else ""


def authority_top(clause_for, sender: str, chain: int) -> int:
    """Highest present level of one chain; levels are contiguous, so the scan
    stops at the first missing one."""
    top = 0
    for level in range(1, tau_defs.MAX_AUTHORITY_LEVELS + 1):
        if not _body_at(clause_for, sender, chain, level):
            break
        top = level
    return top


def _has_any_chain(clause_for, sender: str) -> bool:
    return any(_body_at(clause_for, sender, chain, 1)
               for chain in range(tau_defs.ACCOUNT_CHAIN, tau_defs.MAX_POLICY_PARTS + 1))


def rule_change_judges(clause_for, sender: str, kind: int, part: int) -> JudgeChoice:
    """Select the rules that judge `kind` on `part` (the chain for kinds 4+),
    after checking the change is valid against that chain. Never evaluates a body."""
    try:
        target, op = tau_defs.kind_target(kind)
        if target == 0:
            tau_defs.policy_part_index(part)
        top = authority_top(clause_for, sender, part)
    except ValueError as exc:
        return JudgeChoice(JUDGE_INVALID, reason=str(exc))
    where = "" if part == tau_defs.ACCOUNT_CHAIN else f" in the part {part} chain"
    if target > 0:
        if op == "set" and target > top + 1:
            return JudgeChoice(
                JUDGE_INVALID, reason=f"R{target} needs R{target - 1} first{where}")
        if op == "revoke" and target != top:
            return JudgeChoice(
                JUDGE_INVALID, reason=f"only the top rule R{top} can be revoked{where}")
    judges = []
    if top:
        level = min(target + 1, top)
        judges.append(Judge(part, level, _body_at(clause_for, sender, part, level)))
    if part != tau_defs.ACCOUNT_CHAIN:
        body = _body_at(clause_for, sender, tau_defs.ACCOUNT_CHAIN, 1)
        if body:
            judges.append(Judge(tau_defs.ACCOUNT_CHAIN, 1, body))
    if judges:
        return JudgeChoice(JUDGE_PRESENT, tuple(judges))
    if _has_any_chain(clause_for, sender):
        return JudgeChoice(JUDGE_WAIT, reason=WAIT_DETAIL)
    return JudgeChoice(JUDGE_NONE)


def policy_budget_error(clause_for, sender: str, part: int, body: str):
    """Why `body` as policy part `part` would pass the account's comparison
    limit, or None."""
    total = clause_comparison_count(body) + sum(
        clause_comparison_count(other)
        for number, other in policy_parts(clause_for, sender) if number != part)
    limit = tau_defs.MAX_ACCOUNT_POLICY_COMPARISONS
    if total <= limit:
        return None
    return (f"the policy parts of an account may hold {limit} comparisons in all; "
            f"with this change they would hold {total}")


def rule_change_state_error(clause_for, sender: str, kind: int, part: int,
                            body: str = ""):
    """Why the sender's present rules cannot take this change, or None. `body` is
    the clause a kind 1 or 3 change writes. Kind 3 has further offer-book checks."""
    target, op = tau_defs.kind_target(kind)
    if target == 0:
        try:
            index = tau_defs.policy_part_index(part)
        except ValueError as exc:
            return str(exc)
        if op == "revoke":
            if not clause_for(sender, index):
                return f"there is no registered policy part {part} to revoke"
            return None
        return policy_budget_error(clause_for, sender, part, body)
    try:
        index = tau_defs.authority_index(target, part)
    except ValueError as exc:
        return str(exc)
    if op == "revoke" and not clause_for(sender, index):
        name = "rule-change guard" if target == 1 else f"R{target} authority rule"
        if part != tau_defs.ACCOUNT_CHAIN:
            name = f"part {part} R{target} authority rule"
        return f"there is no registered {name} to revoke"
    choice = rule_change_judges(clause_for, sender, kind, part)
    return choice.reason if choice.status == JUDGE_INVALID else None


def rule_change_blocked(clause_for, sender: str, kind: int, timestamp: int, *,
                        part: int, pool: str, timeout=_SESSION_DEFAULT,
                        voted: dict = None) -> tuple[bool, str]:
    """(blocked, detail): every judge of the change must allow it; (False, "")
    when nothing does or has to. `voted` is slot -> approver pubkey for filled slots."""
    choice = rule_change_judges(clause_for, sender, kind, part)
    if choice.status == JUDGE_NONE:
        return False, ""
    if choice.status != JUDGE_PRESENT:
        return True, choice.reason
    inputs = change_inputs(kind, timestamp, slot_literals(voted), part=part)
    detail = ""
    for judge in choice.judges:
        blocked, detail = clause_blocks(judge.body, inputs, pool=pool, timeout=timeout)
        if blocked:
            return True, f"{judge.name}: {detail}"
    return False, detail


def policy_parts(clause_for, sender: str) -> list:
    """The sender's registered policy parts as ascending (part, body) pairs;
    at most MAX_POLICY_PARTS direct lookups."""
    parts = []
    for part in range(tau_defs.DEFAULT_POLICY_PART, tau_defs.MAX_POLICY_PARTS + 1):
        body = clause_for(sender, tau_defs.policy_part_index(part))
        if isinstance(body, str) and body:
            parts.append((part, body))
    return parts


def policy_blocks(parts, values: dict, *, pool: str,
                  timeout=_SESSION_DEFAULT) -> tuple[bool, str]:
    """(blocked, detail) over every part, ascending, stopping at the first block."""
    for part, body in parts:
        blocked, detail = clause_blocks(body, values, pool=pool, timeout=timeout)
        if blocked:
            if part != tau_defs.DEFAULT_POLICY_PART:
                detail = f"{detail} in policy part {part}"
            return True, detail
    return False, ""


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


def clause_unsat_core(body, *, pool: str, timeout=_SESSION_DEFAULT):
    """The unrealizable core of `always ( body ).` from the pool's evaluator,
    as a `tau_policy.PolicyCore`. Loss or timeout of the evaluator propagates."""
    return evaluator(pool).unsat_core(body, timeout=timeout)


def retire_evaluator(pool: str) -> None:
    """Drop the worker of the pool's evaluator; the next request spawns a fresh one."""
    evaluator(pool).retire()
