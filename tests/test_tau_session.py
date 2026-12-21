"""The session abstraction and its step log.

`InProcessSession` must be exactly what the engine did before -- the point of it
is to name the calls and record them, not to change them.
"""
from unittest.mock import MagicMock

import pytest

import tau_allocator
import tau_journal
import tau_reconstruction
import tau_session as ts
import tau_shrink


class _Manager:
    def __init__(self, receipt=None):
        self.tau_ready = MagicMock()
        self.tau_ready.is_set.return_value = True
        self.calls = []
        self._receipt = receipt

    def communicate_with_tau(self, **kwargs):
        self.calls.append(("single", kwargs))
        return "ok"

    def communicate_with_tau_multi(self, **kwargs):
        self.calls.append(("multi", kwargs))
        return {9: "7"}

    def get_last_revision_receipt(self):
        return self._receipt


def test_apply_rule_dispatches_exactly_as_before():
    m = _Manager()
    s = ts.InProcessSession(manager=m)
    assert s.apply_rule("always ( o5[t]:bv[24] = { #x1 }:bv[24] ).") == "ok"
    kind, kwargs = m.calls[0]
    assert kind == "single"
    assert kwargs["rule_text"].startswith("always")
    assert kwargs["target_output_stream_index"] == 0
    assert kwargs["apply_rules_update"] is True


def test_evaluate_dispatches_single_and_multi():
    m = _Manager()
    s = ts.InProcessSession(manager=m)
    s.evaluate({1: "5"}, target=5)
    s.evaluate({1: "5"}, multi=True)
    assert [k for k, _ in m.calls] == ["single", "multi"]


def test_the_log_records_order_and_payloads():
    m = _Manager(receipt={"outcome": "ACCEPTED_CHANGED"})
    s = ts.InProcessSession(manager=m)
    s.apply_rule("RULE")
    s.evaluate({1: "5"}, target=5)
    s.evaluate({12: "1"}, multi=True)
    trace = s.log.replay_trace()
    assert [e["kind"] for e in trace] == [ts.RULE, ts.EVAL, ts.EVAL]
    assert trace[0]["rule_text"] == "RULE"
    assert trace[1]["inputs"] == {1: "5"}
    assert s.log.entries()[0].outcome == "ACCEPTED_CHANGED"


def test_the_log_does_not_record_outputs():
    """A replay must RE-DERIVE outputs, not assume them -- otherwise it would
    confirm whatever it was told rather than reproducing the state."""
    m = _Manager()
    s = ts.InProcessSession(manager=m)
    s.evaluate({1: "5"}, target=5)
    assert "outputs" not in s.log.replay_trace()[0]


def test_advisory_reads_stay_out_of_the_log():
    """An unrecorded step desyncs a later replay, so anything that must not be
    part of the history says so explicitly."""
    m = _Manager()
    s = ts.InProcessSession(manager=m)
    s.evaluate({7: "1"}, target=7, record=False)
    assert len(s.log) == 0
    assert m.calls, "the call still happened; only the RECORD was suppressed"


def test_reset_clears_the_log_and_moves_the_anchor():
    m = _Manager()
    s = ts.InProcessSession(manager=m)
    s.apply_rule("RULE")
    s.log.reset(anchor="block-7")
    assert len(s.log) == 0 and s.log.anchor == "block-7"


def test_readiness_waits_then_reports():
    m = _Manager()
    m.tau_ready.is_set.side_effect = [False, True]
    s = ts.InProcessSession(manager=m)
    assert s.ready(timeout=0.01) is True
    m.tau_ready.wait.assert_called_once()


def test_the_default_session_is_replaceable():
    sentinel = object()
    ts.set_default_session(sentinel)
    try:
        assert ts.default_session() is sentinel
    finally:
        ts.reset_default_session()


# --- the engine drives the session it is given --------------------------------

def _apply_with(session, rule="always ( o13[t]:bv[24] = { #x000001 }:bv[24] )."):
    from unittest.mock import patch
    from bls_keys import SK_ALICE, pubkey_hex, sign_tx
    from consensus.engine import TauConsensusEngine
    from consensus.state import TauStateSnapshot

    engine = TauConsensusEngine(state_store=MagicMock())
    engine._state_store.commit.side_effect = lambda snap: snap
    sender = pubkey_hex(SK_ALICE)
    tx = sign_tx({
        "tx_id": "r1", "tx_type": "user_tx", "sender_pubkey": sender,
        "sequence_number": 0, "fee_limit": "1000", "operations": {"0": rule},
    })
    # The session's own dispatches go through its injected manager; the engine's
    # OTHER evaluator calls (fees, transfers) still go to tau_manager directly --
    # they are not on the session yet, which is exactly what this stage is.
    with patch("tau_manager.communicate_with_tau_multi", return_value={9: "7"}), \
         patch("tau_manager.communicate_with_tau", return_value="ok"), \
         patch("tau_manager.tau_ready") as ready, \
         patch("chain_state.get_application_rules_state", return_value=rule):
        ready.is_set.return_value = True
        return engine.apply(
            TauStateSnapshot(b"hash", b"rules", {}),
            [tx], 1700000000,
            target_balances={sender: 1000},
            target_sequences={},
            proposer_pubkey="bb" * 48,
            block_height=1,
            session=session,
        )


def test_apply_uses_the_supplied_session():
    m = _Manager(receipt={"outcome": "ACCEPTED_CHANGED", "accepted": True})
    session = ts.InProcessSession(manager=m)
    _apply_with(session)
    assert any(kind == "single" and kwargs.get("rule_text")
               for kind, kwargs in m.calls), m.calls


def test_apply_records_the_rule_in_the_step_log():
    """The log is what a fresh worker replays to reach this state, so a rule the
    engine applied has to be in it."""
    m = _Manager(receipt={"outcome": "ACCEPTED_CHANGED", "accepted": True})
    session = ts.InProcessSession(manager=m)
    rule = "always ( o13[t]:bv[24] = { #x000001 }:bv[24] )."
    _apply_with(session, rule=rule)
    rules = [e for e in session.log.entries() if e.kind == ts.RULE]
    assert rules, "the applied rule is missing from the step log"
    assert rules[0].rule_text.strip() == rule
    assert rules[0].outcome == "ACCEPTED_CHANGED"


def test_the_default_session_follows_a_substituted_manager():
    """Much of the suite drives apply by patching `consensus.engine.tau_manager`.
    A session that imported its own reference would evaluate against the real
    interpreter while the engine thought it had substituted one -- two evaluators
    disagreeing, which is the exact failure mode this refactor exists to remove.
    """
    from unittest.mock import patch
    import consensus.engine as engine

    fake = _Manager(receipt={"outcome": "ACCEPTED_CHANGED", "accepted": True})
    fake.tau_comm_lock = MagicMock()
    with patch.object(engine, "tau_manager", fake):
        session = ts.InProcessSession(manager=engine.tau_manager)
        session.apply_rule("RULE")
    assert fake.calls, "the substituted manager was bypassed"


def test_a_worker_receipt_exposes_accepted_as_a_key():
    """Callers read receipts with `.get("accepted")`. The worker's receipt has it
    as a PROPERTY, so an un-normalized receipt makes every accepted rule look
    rejected -- which is exactly what happened when apply first ran in proposal
    mode."""
    class _Spec:
        def revise(self, text, cid, **kwargs):
            import tau_speculation
            return tau_speculation.RevisionReceipt(
                {"outcome": "ACCEPTED_CHANGED", "ok": True})

        def step(self, inputs, **kwargs):
            return {"outputs": {}}

        def kill(self):
            pass

    session = ts.WorkerSession(_Spec())
    session.apply_rule("R")
    receipt = session.last_receipt()
    assert receipt["accepted"] is True
    assert receipt.get("accepted") is True


class _ResetSession:
    def __init__(self, outputs):
        self._outputs = outputs
        self.last_outcome = None

    def apply_rule(self, text, record=False, accumulate=True):
        self.last_outcome = {"outcome": "ACCEPTED_CHANGED",
                             "outputs": self._outputs[text]}

    def last_receipt(self):
        return {"accepted": True, "outcome": "ACCEPTED_CHANGED"}

    def dispose(self):
        pass


def test_a_reset_replay_does_not_check_the_unit_outputs():
    """The RESET fingerprint holds the unit count only, so a replay whose unit
    gives other outputs passes at the RESET itself."""
    import tau_journal as tj

    journal = tj.Journal(authoritative=False)
    entry = journal.record(tj.RESET, phase=tj.PHASE_SPECULATIVE,
                           units=[("rule-A", True)], outcome="RESET:1")
    for outputs in ({"rule-A": {"o5": "0"}}, {"rule-A": {"o5": "1"}}):
        session = ts.replay_entries(
            None, [entry], respawn=lambda: _ResetSession(outputs),
            expected=[(entry.seq, entry.result_fingerprint)])
        assert session.last_outcome["outputs"] == outputs["rule-A"]


# --- the values of a step ----------------------------------------------------

I13_AT_16 = "always ( o9[t]:bv[16] = i13[t]:bv[16] )."
I14_AT_16 = "always ( o9[t]:bv[16] = i14[t]:bv[16] )."
KEY_13 = "always ( i13[t]:bv[384] = { 5 }:bv[384] -> o9[t]:bv[24] = { 1 }:bv[24] )."


class _Engine:
    """Accepts each rule but `refused`, and keeps the inputs of each step."""

    def __init__(self, refused=None, answer=None):
        self.refused, self.steps = refused, []
        self.answer = answer or {"ok": True, "outputs": {}}

    def revise(self, text, cid, **kwargs):
        return {"outcome": "REJECTED" if text == self.refused else "ACCEPTED_CHANGED"}

    def step(self, inputs, **kwargs):
        self.steps.append(inputs)
        return self.answer

    def fork(self):
        return _Engine(self.refused, self.answer)

    def kill(self):
        pass


def _session(engine, *rules, plan=None):
    ids = tau_allocator.Allocator(tau_allocator.MappingSnapshot(epoch="e0"), width=8, label="test")
    session = ts.WorkerSession(engine, allocation=ids, plan=plan)
    for rule in rules:
        session.apply_rule(rule)
    return session


def test_the_engine_gets_the_number_of_a_value_on_a_stream_of_a_rule():
    engine = _Engine()
    session = _session(engine, I13_AT_16)
    session.evaluate({13: "{ 0x10 }:bv[16", 14: "{ 0x10 }:bv[16"})
    session.evaluate({"i13": ["#x10"]})
    encoded = tau_shrink.RuntimeEncoded("70000")
    session.evaluate({13: encoded})
    assert engine.steps == [{"i13": "16", "i14": "0x10"}, {"i13": "16"}, {"i13": "70000"}]


def test_a_value_that_its_stream_cannot_hold_is_refused_before_the_engine():
    engine = _Engine(refused=I14_AT_16)
    session = _session(engine, I13_AT_16, I14_AT_16)
    before = len(session.journal)
    for key in (13, "13", "i13"):
        with pytest.raises(ts.ValueRefused, match=r"the value of i13 is no bv\[16\] constant"):
            session.evaluate({14: "5", key: "65536"})
    assert engine.steps == [] and len(session.journal) == before
    # A refused rule gives its stream no width.
    session.evaluate({14: "65536"})
    assert engine.steps == [{"i14": "65536"}]


@pytest.mark.parametrize("key", ["i013", "i1_3", "i 13", "013", "1_3", "foo"])
def test_a_key_that_is_no_stream_gets_no_value_check(key):
    engine = _Engine()
    _session(engine, I13_AT_16).evaluate({key: "65536"})
    assert list(engine.steps[0].values()) == ["65536"]


def test_a_fork_keeps_the_widths_of_the_rules_and_adds_its_own():
    session = _session(_Engine(), I13_AT_16)
    fork = session.fork(allocation=session.allocation)
    fork.apply_rule(I14_AT_16)
    for stream in (13, 14):
        with pytest.raises(ts.ValueRefused):
            fork.evaluate({stream: "65536"})
    session.evaluate({14: "65536"})


def test_the_encoder_takes_the_width_of_the_rules_when_the_plan_has_none():
    engine = _Engine()
    plan = tau_reconstruction.RepresentationPlan(width=8, interned=frozenset({13}))
    session = _session(engine, KEY_13, plan=plan)
    session.evaluate({13: "300"})
    session.evaluate({13: "5"})
    # The rule has the first id for 5, and 300 gets the next one.
    assert engine.steps == [{"i13": "2"}, {"i13": "1"}]


def _replay_one_step(engine, value):
    journal = tau_journal.Journal(authoritative=False)
    journal.record(tau_journal.STEP, phase=tau_journal.PHASE_SPECULATIVE,
                   inputs={13: value}, result={})
    ts.replay_entries(_session(engine, I13_AT_16), journal.entries(), respawn=None)


def test_a_value_that_the_replay_refuses_contradicts_the_journal():
    with pytest.raises(tau_journal.DivergenceError,
                       match="replay refused a recorded step, entry .* the value of i13"):
        _replay_one_step(_Engine(), "65536")


def test_an_engine_refusal_in_the_replay_is_local():
    limit = {"ok": False, "diagnostics": "(Error) time limit reached"}
    with pytest.raises(ts.StepRefusedLocally, match="did not repeat .* time limit") as info:
        _replay_one_step(_Engine(answer=limit), "5")
    assert "discard" not in str(info.value)
