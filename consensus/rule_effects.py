"""Bounded, read-only comparisons of a rule against observed Tau specifications."""

from itertools import product
import re
import time

import tau_speculation


_LITERAL = r"\{\s*(?:[0-9]+|#x[0-9a-fA-F]+|#b[01]+)\s*\}:bv\[\d+\]"
_INPUT = r"i[12]\[t\]:bv\[\d+\]"
_COMPARISON = r"(?:!?[<>]=?|!=|=)"
_GUARD = re.compile(rf"(?:{_INPUT}\s*{_COMPARISON}\s*{_LITERAL}|{_LITERAL}\s*{_COMPARISON}\s*{_INPUT})")
_ASSIGNMENT = re.compile(rf"o[0-9]+\[t\]:bv\[\d+\]\s*=\s*{_LITERAL}")
_CHECK_SECONDS = 2.0


def _unwrap(text):
    text = text.strip()
    while text.startswith("(") and text.endswith(")"):
        level = 0
        for idx, char in enumerate(text):
            level += (char == "(") - (char == ")")
            if level == 0:
                break
        if idx != len(text) - 1:
            break
        text = text[1:-1].strip()
    return text


def _split(text, operator):
    """Split only at the current parenthesis depth."""
    start = depth = 0
    for idx, char in enumerate(text):
        depth += (char == "(") - (char == ")")
        if depth == 0 and idx >= start and text.startswith(operator, idx):
            yield text[start:idx]
            start = idx + len(operator)
    yield text[start:]


def _obligations(rule):
    if len(rule) > 2048 or not rule.startswith("always") or not rule.endswith("."):
        return []
    body = _unwrap(rule[len("always"):-1])
    obligations = []
    for conjunct in _split(body, "&&"):
        parts = [_unwrap(part) for part in _split(_unwrap(conjunct), "->")]
        if len(parts) == 1 and _ASSIGNMENT.fullmatch(parts[0]):
            obligations.append(("T", parts[0]))
        elif len(parts) == 2 and _GUARD.fullmatch(parts[0]) and _ASSIGNMENT.fullmatch(parts[1]):
            obligations.append(tuple(parts))
        else:
            return []
    return obligations if len(obligations) <= 4 else []


def _regions(guard, current):
    # Splitting on a predicate and its complement preserves the applicable set.
    # Two predicates bound this to four regions, even for a large specification.
    guards = list(dict.fromkeys(match.group() for match in _GUARD.finditer(current)))[:2]
    for senses in product((True, False), repeat=len(guards)):
        terms = [f"({g})" if positive else f"!({g})" for g, positive in zip(guards, senses)]
        yield " && ".join([f"({guard})", *terms]) if terms else guard


def classify(rule, applied_spec, current_spec, *, open_worker=tau_speculation.SpeculationSession):
    """Classify supported obligations by entailment, with no execution of user code."""
    obligations = _obligations(rule.strip())
    if not obligations:
        return {"status": "unresolved", "reason": "unsupported_rule_shape"}
    previous, current = applied_spec.strip().removesuffix("."), current_spec.strip().removesuffix(".")
    deadline = time.monotonic() + _CHECK_SECONDS
    findings = []
    try:
        with open_worker() as worker:
            def check(procedure, formula):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise tau_speculation.WorkerTimeout("rule comparison deadline")
                return worker.check_formula(procedure, formula + ".", timeout=remaining)

            if check("sat", previous) is not True or check("sat", current) is not True:
                return {"status": "unresolved", "reason": "unverified_specification"}
            for guard, obligation in obligations:
                for region in _regions(guard, current):
                    def implies(spec, expression):
                        return check("valid", f"({spec}) -> (always ({expression}))")

                    before = implies(previous, f"!({region})")
                    after = implies(current, f"!({region})")
                    if before is True and after is True:
                        continue  # The region has no applicable trace at either block.
                    effect = "unresolved"
                    if before is False and after is False:
                        previously_held = implies(previous, f"({region}) -> ({obligation})")
                        if previously_held is True:
                            if implies(current, f"({region}) -> ({obligation})") is True:
                                effect = "retained"
                            elif implies(current, f"({region}) -> !({obligation})") is True:
                                effect = "displaced"
                    findings.append({"guard": region, "obligation": obligation, "effect": effect})
    except (OSError, tau_speculation.WorkerLost, tau_speculation.SpeculationError):
        return {"status": "unresolved", "reason": "decision_unavailable", "obligations": findings}

    effects = {row["effect"] for row in findings}
    if effects == {"retained"}:
        status = "retained"
    elif effects == {"displaced"}:
        status = "replaced"
    elif {"retained", "displaced"} <= effects:
        status = "partly_replaced"
    else:
        status = "unresolved"
    return {"status": status, "obligations": findings}
