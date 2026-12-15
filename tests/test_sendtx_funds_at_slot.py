"""sendtx checks the funds of a transfer at its slot, before the build.

The check asks for the sum of the transfers and no fee, so it never asks for
more than the funds check after the Tau steps.
"""
import json
import threading
from unittest.mock import patch

import pytest

import chain_state
import tau_admission
from commands import sendtx
from bls_keys import sign_payload
from tests.test_checktx_estimate import (
    BASE_FEE, CUSTOM_FEE, FEE_BEARING, RECIPIENT, SECRET_KEYS, SENDER,
    _check, _envelope, _payload, _Session, node,  # noqa: F401
)

FEE = BASE_FEE + CUSTOM_FEE
TRANSFERS = {"user_tx": 100, "two_legs": 150, "retractable_transfer": 100}
OTHERS = sorted(set(FEE_BEARING) - set(TRANSFERS)) + ["custom", "rule", "empty"]


def _tx(kind, fee_limit="1000"):
    operations = {
        "two_legs": {"1": [[SENDER, RECIPIENT, "100"], [SENDER, RECIPIENT, "50"]]},
        "custom": {"30": "7"},
        "rule": {"0": "always ( o20[t]:bv[24] = { #x000001 }:bv[24] )."},
        "empty": {"1": []},
    }.get(kind)
    if operations is not None:
        return _envelope("user_tx", SENDER, fee_limit, operations=operations)
    return _payload(kind, fee_limit)


def _send(kind, fee_limit="1000", **kwargs):
    tx = _tx(kind, fee_limit)
    sign_payload(tx, SECRET_KEYS[tx["sender_pubkey"]])
    return sendtx.queue_transaction(json.dumps(tx), propagate=False, **kwargs)


@pytest.fixture
def funds(node, monkeypatch):  # noqa: F811
    """Sets the balance of both keys of the node fixture."""
    def set_balance(balance):
        for address in (SENDER, RECIPIENT):
            monkeypatch.setitem(chain_state._balances, address, balance)
    return set_balance


@pytest.fixture
def free_network(monkeypatch):
    """No rule gives a fee."""
    def evaluate(self, inputs, *, multi, record):
        self.script["steps"].append(dict(inputs))
        return {1: str(inputs.get(1, "0")), 5: self.script["o5"]}
    monkeypatch.setattr(_Session, "evaluate", evaluate)


@pytest.fixture(autouse=True)
def all_slots_free_after():
    yield
    held = [tau_admission._slots.acquire(blocking=False)
            for _ in range(tau_admission.MAX_CONCURRENT)]
    for got in held:
        if got:
            tau_admission._slots.release()
    assert all(held), "a slot did not come back"


# --- the balance around the sum ---

@pytest.mark.parametrize("kind", TRANSFERS)
def test_one_unit_below_the_sum_is_refused_before_the_build(node, funds, kind):  # noqa: F811
    script, _ = node
    funds(TRANSFERS[kind] - 1)
    out = _send(kind)
    assert out["code"] == "INSUFFICIENT_FUNDS", out
    assert out["details"] == {"balance": TRANSFERS[kind] - 1, "required": TRANSFERS[kind]}
    assert script["built"] == 0 and script["steps"] == []


@pytest.mark.parametrize("kind", TRANSFERS)
def test_the_exact_sum_is_accepted_with_a_fee_of_0(node, funds, free_network, kind):  # noqa: F811
    script, _ = node
    funds(TRANSFERS[kind])
    out = _send(kind, fee_limit="0")
    assert out["ok"], out
    assert script["built"] == 1


@pytest.mark.parametrize("kind", TRANSFERS)
def test_one_unit_below_the_sum_is_refused_with_a_fee_of_0(  # noqa: F811
        node, funds, free_network, kind):
    script, _ = node
    funds(TRANSFERS[kind] - 1)
    assert _send(kind, fee_limit="0")["code"] == "INSUFFICIENT_FUNDS"
    assert script["built"] == 0


@pytest.mark.parametrize("kind", TRANSFERS)
def test_the_final_check_still_asks_for_the_fee(node, funds, kind):  # noqa: F811
    script, _ = node
    need = TRANSFERS[kind] + FEE * (2 if kind == "two_legs" else 1)
    funds(need - 1)
    out = _send(kind)
    assert out["code"] == "INSUFFICIENT_FUNDS", out
    assert out["details"]["required"] == need
    assert script["built"] == 1

    funds(need)
    out = _send(kind)
    assert out["ok"], out


@pytest.mark.parametrize("kind", OTHERS)
def test_a_type_with_no_transfer_takes_its_slot_with_no_funds(node, funds, kind):  # noqa: F811
    script, _ = node
    script["o5"] = "0" if kind == "approval_request" else "1"
    funds(0)
    out = _send(kind)
    assert out["code"] == "INSUFFICIENT_FUNDS", out
    assert out["details"]["required"] == FEE
    assert script["built"] == 1


# --- a credit while the request runs ---

def test_a_credit_in_the_wait_for_a_slot_is_accepted(node, funds):  # noqa: F811
    funds(0)
    waits = threading.Event()
    real = tau_admission._slots

    class Slots:
        def acquire(self, *args, **kwargs):
            waits.set()
            return real.acquire(*args, **kwargs)

        def release(self):
            real.release()

    held = [real.acquire(blocking=False) for _ in range(tau_admission.MAX_CONCURRENT)]
    assert all(held)
    result = []
    request = threading.Thread(target=lambda: result.append(_send("user_tx")), daemon=True)
    try:
        with patch.object(tau_admission, "_slots", Slots()):
            request.start()
            assert waits.wait(20)
            funds(1_000_000)
            real.release()
            held.pop()
            request.join(20)
    finally:
        for _ in held:
            real.release()
    assert result and result[0]["ok"], result


def test_a_credit_in_the_build_is_refused(node, funds):  # noqa: F811
    script, _ = node
    funds(0)
    build = tau_admission._build

    def credit_in_build(**kwargs):
        funds(1_000_000)
        return build(**kwargs)

    # The node fixture patches _build too, so this patch must end first.
    with patch.object(tau_admission, "_build", credit_in_build):
        out = _send("user_tx")
    assert not out["ok"], out
    assert out["code"] == "INSUFFICIENT_FUNDS", out
    assert script["built"] == 0


# --- the standby and the slot ---

def test_a_refused_transfer_leaves_the_standby(node, funds):  # noqa: F811
    _, standby = node
    funds(0)
    assert _send("user_tx")["code"] == "INSUFFICIENT_FUNDS"
    assert standby.taken == 0

    funds(1_000_000)
    assert _send("user_tx")["ok"]
    assert standby.taken == 1


class _Deadlines:
    """Records each deadline that open_context makes."""

    def __init__(self, monkeypatch):
        self.made = []
        real = tau_admission._Deadline

        def make(seconds):
            self.made.append(real(seconds))
            return self.made[-1]
        monkeypatch.setattr(tau_admission, "_Deadline", make)

    def all_cancelled(self):
        return bool(self.made) and all(d._timer.finished.is_set() for d in self.made)


def test_a_refusal_cancels_the_deadline(node, funds, monkeypatch):  # noqa: F811
    deadlines = _Deadlines(monkeypatch)
    funds(0)
    assert _send("user_tx")["details"]["required"] == 100
    assert deadlines.all_cancelled()


def test_an_exception_in_the_check_frees_the_slot_and_the_deadline(  # noqa: F811
        node, monkeypatch):
    script, standby = node
    deadlines = _Deadlines(monkeypatch)

    def broken(*args):
        raise RuntimeError("the balance could not be read")

    with patch.object(sendtx, "_funds_refusal", broken):
        for _ in range(tau_admission.MAX_CONCURRENT + 1):
            assert _send("user_tx")["code"] == "INTERNAL_ERROR"
    assert deadlines.all_cancelled()
    assert script["built"] == 0 and standby.taken == 0


# --- requests that keep their answers ---

def test_the_estimate_keeps_its_floor(node, funds):  # noqa: F811
    script, _ = node
    funds(100)
    env = _check(_payload("user_tx", "1000"))
    assert env["error"]["code"] == "INSUFFICIENT_FUNDS", env
    assert env["error"]["message"] == "Sender balance 100 cannot cover transfers and a fee."
    assert env["error"]["details"]["required"] == 101
    assert script["built"] == 0


def test_the_estimate_reads_no_funds_at_its_slot(node):  # noqa: F811
    with patch.object(tau_admission, "open_context",
                      wraps=tau_admission.open_context) as opened:
        assert "error" not in _check(_payload("user_tx", "1000"))
    assert opened.call_args.kwargs["estimate"] is True
    assert opened.call_args.kwargs["precheck"] is None


def test_a_context_with_no_check_opens_with_no_funds(node, funds):  # noqa: F811
    """The approval preview opens its context like this."""
    funds(0)
    with tau_admission.open_context(label="approval_preview") as context:
        assert context.step({1: "5"})[1] == "5"


def test_the_plain_checktx_gives_the_answer_of_sendtx(node, funds):  # noqa: F811
    script, _ = node
    funds(99)
    env = _check(_payload("user_tx", "1000"), estimate=False)
    sent = _send("user_tx")
    assert env["error"]["code"] == sent["code"] == "INSUFFICIENT_FUNDS"
    for key in ("balance", "required"):
        assert env["error"]["details"][key] == sent["details"][key]
    assert script["built"] == 0
