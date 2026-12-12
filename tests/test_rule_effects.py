"""Shared-rule comparisons preserve proof and unknown-result boundaries."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import tau_native
from tau_speculation_worker import _Session
from consensus.rule_effects import classify


FIRST = "o26[t]:bv[24] = {7}:bv[24]"
SECOND = "o27[t]:bv[24] = {9}:bv[24]"
CHANGED = "o26[t]:bv[24] = {3}:bv[24]"
SOURCE = f"always ({FIRST} && {SECOND})."
FINAL = f"always ({CHANGED} && {SECOND})."


def test_unknown_verdict_cannot_prove_replacement():
    worker = MagicMock()
    worker.__enter__.return_value.check_formula.return_value = None
    result = classify(SOURCE, SOURCE, FINAL, open_worker=lambda: worker)
    assert result == {"status": "unresolved", "reason": "unverified_specification"}


def test_worker_preserves_false_verdict_and_rejects_decision_on_running_evaluator():
    report = SimpleNamespace(errors=[], warnings=[], codes=[], has_error=False, awaiting_input=False)
    tau = SimpleNamespace(valid=lambda _: SimpleNamespace(value=False, report=report))
    session = _Session(tau, "test")
    assert session.check_formula("valid", "F.") == {"ok": True, "verdict": False}
    session.itp = object()
    assert session.check_formula("valid", "F.") == {"ok": False, "verdict": None}


def test_shared_effect_matches_native_formulas():
    try:
        tau_native.load_tau_module()
    except ImportError:
        pytest.skip("native Tau module not built")

    result = classify(SOURCE, SOURCE, FINAL)
    assert result["status"] == "partly_replaced", result
    assert {row["obligation"]: row["effect"] for row in result["obligations"]} == {
        FIRST: "displaced",
        SECOND: "retained",
    }
