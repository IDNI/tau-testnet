"""The Tau input map of each place that builds a transfer step or a fee step.

Each case drives the real command and records the map that reaches Tau, with
the values and the key order. The shrink layer reads the keys in insertion
order, so each map is compared as a list of items.
"""
import contextlib
import json
from unittest.mock import PropertyMock, patch

import pytest

import chain_state
import db
import tau_defs
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex, sign_payload
from commands import checktx, createblock, getapprovalpreview
from consensus import sender_policy
from consensus.admission import TipAdmissionView
from consensus.governance import ConsensusLifecycleManager

SENDER = pubkey_hex(SK_ALICE)
RECIPIENT = pubkey_hex(SK_BOB)
APPROVER = pubkey_hex(SK_CAROL)
SECRET_KEYS = {SENDER: SK_ALICE, RECIPIENT: SK_BOB}
NEXT_HEIGHT = 50
NEXT_TS = 1_800_000_123
FAR = 9_999_999_999
# Above the 24-bit limit, so the clamp of admission shows in i2.
SENDER_BALANCE = 20_000_000
CLAMPED = str(tau_defs.MAX_TRANSFER_VALUE)
SLOTS = tuple(range(18, 26))


def lit(pubkey):
    return "{ #x" + pubkey + " }:bv[384]"


def items(values):
    return list(values.items())


# --- admission: commands/sendtx.py ------------------------------------------

class _Session:
    """A worker that records each step and answers with an echo and no fee."""

    def __init__(self, script):
        self.script = script

    def evaluate(self, inputs, *, multi, record):
        self.script["steps"].append(dict(inputs))
        return {1: str(inputs.get(1, "0")), 5: self.script["o5"], 8: "0", 9: "0"}

    def apply_rule(self, rule_text, *, target, record):
        pass

    def last_receipt(self):
        return {"accepted": True, "outcome": "ACCEPTED_CHANGED"}

    def dispose(self):
        pass


class _Standby:
    enabled = True

    def take(self, **kwargs):
        return None

    def refill(self, **kwargs):
        pass


def _admission(slots_active):
    script = {"steps": [], "o5": "1", "balances": {SENDER: SENDER_BALANCE, RECIPIENT: 1_000}}
    balances = script["balances"]

    def build(**kwargs):
        return _Session(script), {"journal_head": "h", "journal_sequence": 0,
                                  "epoch": 0, "high_water": 0}, None

    return script, [
        patch("tau_admission.enabled", return_value=True),
        patch("tau_admission._build", side_effect=build),
        patch("tau_admission._standby", _Standby()),
        patch("tau_manager.tau_ready"),
        patch("tau_manager.communicate_with_tau_multi",
              side_effect=AssertionError("the in-process evaluator was used")),
        patch("commands.sendtx.chain_state.get_committed_sequence_number", return_value=1),
        patch("chain_state.get_committed_spendable_balance",
              side_effect=lambda a: balances.get(a, 0)),
        patch("tau_native.compile_revisions_isolated_subprocess", return_value=None),
        patch.dict("os.environ", {"TAU_FORCE_TEST": "0"}),
        patch.object(TipAdmissionView, "next_block_height",
                     new_callable=PropertyMock, return_value=NEXT_HEIGHT),
        patch.object(TipAdmissionView, "next_block_timestamp",
                     new_callable=PropertyMock, return_value=NEXT_TS),
        patch.object(TipAdmissionView, "approval_slots_active",
                     new_callable=PropertyMock, return_value=slots_active),
    ]


@pytest.fixture(params=[True, False], ids=["slots-on", "slots-off"])
def admission(request, temp_database, mock_policy_evaluators, monkeypatch):
    script, patches = _admission(request.param)
    with contextlib.ExitStack() as stack:
        mocks = [stack.enter_context(p) for p in patches]
        mocks[3].is_set.return_value = True
        monkeypatch.setitem(chain_state._balances, SENDER, SENDER_BALANCE)
        monkeypatch.setitem(chain_state._balances, RECIPIENT, 1_000)
        yield script, request.param


def _estimate(tx_type, **fields):
    tx = {"tx_type": tx_type, "sender_pubkey": SENDER, "sequence_number": 1,
          "expiration_time": FAR, "expire_at_height": NEXT_HEIGHT + 20,
          "fee_limit": "0"}
    tx.update(fields)
    sign_payload(tx, SECRET_KEYS[SENDER])
    env = json.loads(checktx.execute("checktx estimate " + json.dumps(tx), None))
    assert "data" in env and env["data"]["tau_evaluated"] is True, env
    return env


def _slot_zeros(active):
    return [(s, "0") for s in SLOTS] if active else []


def _value_steps(script):
    return [items(s) for s in script["steps"] if 1 in s]


def test_admission_transfer_map(admission, monkeypatch):
    script, active = admission
    # The transfer check refuses a balance above the 24-bit range.
    script["balances"][SENDER] = 1_000_000
    monkeypatch.setitem(chain_state._balances, SENDER, 1_000_000)
    _estimate("user_tx", operations={
        "1": [[SENDER, RECIPIENT, "100"], [SENDER, APPROVER, "7"]], "26": "5"})
    # i2 is the head balance for each transfer, not the balance after the first.
    first = [(1, "100"), (2, "1000000"), (3, lit(SENDER)), (4, lit(RECIPIENT)),
             (12, lit(SENDER)), (26, ["5"])] + _slot_zeros(active) + [(5, str(NEXT_TS))]
    second = [(1, "7"), (2, "1000000"), (3, lit(SENDER)), (4, lit(APPROVER)),
              (12, lit(SENDER)), (26, ["5"])] + _slot_zeros(active) + [(5, str(NEXT_TS))]
    assert _value_steps(script) == [first, second]


def test_admission_transfer_map_with_custom_key_16(admission, monkeypatch):
    script, active = admission
    script["balances"][SENDER] = 1_000_000
    monkeypatch.setitem(chain_state._balances, SENDER, 1_000_000)
    _estimate("user_tx", operations={"1": [[SENDER, RECIPIENT, "100"]], "16": "4"})
    assert _value_steps(script) == [
        [(1, "100"), (2, "1000000"), (3, lit(SENDER)), (4, lit(RECIPIENT)),
         (12, lit(SENDER)), (16, ["4"])] + _slot_zeros(active) + [(5, str(NEXT_TS))]]


def test_admission_fee_query_map(admission):
    script, _active = admission
    _estimate("user_tx", operations={"26": "5"})
    assert _value_steps(script) == [[
        (1, "0"), (2, CLAMPED), (3, "0"), (4, "0"), (5, str(NEXT_TS)),
        (12, lit(SENDER)), (26, ["5"]),
    ]]


# An approval request needs active slots.
@pytest.mark.parametrize("admission", [True], ids=["slots-on"], indirect=True)
def test_admission_parked_transfer_map(admission):
    script, active = admission
    script["o5"] = "0"
    _estimate("approval_request", recipient_pubkey=RECIPIENT, amount=500,
              approvers={"18": APPROVER}, custom_inputs={"27": "9"})
    assert _value_steps(script) == [[
        (1, "500"), (2, CLAMPED), (3, lit(SENDER)), (4, lit(RECIPIENT)),
        (12, lit(SENDER)), (27, "9"),
    ] + _slot_zeros(active) + [(5, str(NEXT_TS))]]


# --- the miner warm loop: commands/createblock.py ---------------------------

class _ApplyResult:
    def __init__(self, snapshot):
        self.accepted_transactions = []
        self.snapshot = snapshot


def test_miner_warm_map(temp_database, monkeypatch):
    monkeypatch.setitem(chain_state._balances, SENDER, SENDER_BALANCE)
    tx = {"sender_pubkey": SENDER, "sequence_number": 0,
          "operations": {"1": [[SENDER, RECIPIENT, "3"]], "26": "5", "27": ["a", 2]}}
    seen = []

    def step(**kwargs):
        seen.append(items(kwargs["input_stream_values"]))
        return {}

    def apply(self, snapshot, *args, **kwargs):
        return _ApplyResult(snapshot)

    with patch("tau_manager.communicate_with_tau_multi", side_effect=step), \
         patch("consensus.engine.TauConsensusEngine.apply", apply):
        createblock.execute_batch([tx], [1], 1234)
    # The miner map has no i12, and the custom streams come after i5.
    assert seen == [[
        (1, "3"), (2, str(SENDER_BALANCE)), (3, lit(SENDER)), (4, lit(RECIPIENT)),
        (5, "1234"), (26, ["5"]), (27, ["a", "2"]),
    ]]


# --- the approval preview: commands/getapprovalpreview.py -------------------

@pytest.fixture
def preview(temp_database, monkeypatch):
    monkeypatch.setattr(chain_state, "_lifecycle_manager", ConsensusLifecycleManager())
    db.set_chain_state_value("approval_slots_active", "1")
    chain_state._lifecycle_manager.activate_approval_slots()

    def run(custom_inputs, approvers=None,
            clock=lambda: 1_700_000_000.5):
        seen = []

        def step(**kwargs):
            seen.append(items(kwargs["input_stream_values"]))
            return {5: "0"}

        draft = json.dumps({
            "sender_pubkey": SENDER, "recipient_pubkey": RECIPIENT, "amount": 5000,
            "approvers": approvers or {"18": APPROVER}, "custom_inputs": custom_inputs,
        })
        with patch("tau_manager.communicate_with_tau_multi", side_effect=step), \
             patch("tau_manager.tau_ready") as ready, \
             patch("chain_state.get_committed_spendable_balance",
                   return_value=SENDER_BALANCE), \
             patch("time.time", side_effect=clock):
            ready.is_set.return_value = True
            getapprovalpreview.execute("getapprovalpreview " + draft, None)
        return seen

    return run


def _preview_steps(base, time_value="1700000000"):
    return [
        base + [(s, "0") for s in SLOTS] + [(5, time_value)],
        base + [(18, lit(APPROVER))] + [(s, "0") for s in SLOTS[1:]]
        + [(5, time_value)],
    ]


def test_preview_map(preview):
    # The preview limits i2 as admission does, and the slots come before i5.
    base = [(1, "5000"), (2, CLAMPED), (3, lit(SENDER)),
            (4, lit(RECIPIENT)), (12, lit(SENDER)), (27, "9")]
    assert preview({"27": "9"}) == _preview_steps(base)


def test_preview_reads_the_clock_once_for_all_subsets(preview):
    ticks = iter(range(1_700_000_000, 1_700_000_100))
    steps = preview({}, approvers={"18": APPROVER, "19": RECIPIENT},
                    clock=lambda: next(ticks))
    assert len(steps) == 4
    assert {dict(step)[5] for step in steps} == {"1700000000"}


def _set_sender_balance(script, monkeypatch, balance):
    script["balances"][SENDER] = balance
    monkeypatch.setitem(chain_state._balances, SENDER, balance)


def _admission_steps(monkeypatch, operations):
    script, patches = _admission(True)
    with contextlib.ExitStack() as stack:
        mocks = [stack.enter_context(p) for p in patches]
        mocks[3].is_set.return_value = True
        _set_sender_balance(script, monkeypatch, 1_000_000)
        monkeypatch.setitem(chain_state._balances, RECIPIENT, 1_000)
        _estimate("user_tx", operations=operations)
    return _value_steps(script)


def keys(step):
    return [key for key, _value in step]


@pytest.mark.parametrize("customs", [{}, {"26": "4", "27": "9"}],
                         ids=["no-customs", "customs"])
def test_preview_key_order_equals_the_admission_key_order(
        preview, mock_policy_evaluators, monkeypatch, customs):
    [admitted] = _admission_steps(
        monkeypatch, {"1": [[SENDER, RECIPIENT, "5000"]], **customs})
    steps = preview(customs, approvers={"18": APPROVER, "19": RECIPIENT})
    assert len(steps) == 4
    for step in steps:
        assert keys(step) == keys(admitted)


# --- the rule-change guard: consensus/sender_policy.py ----------------------

def test_slot_literals():
    assert sender_policy.slot_literals({"18": APPROVER, 19: "ab"}) == {
        18: lit(APPROVER), 19: lit("ab")}
    assert sender_policy.slot_literals(None) == {}
