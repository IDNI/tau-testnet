"""Records which stream names the engine border feeds and reads.

Fixed inputs go through the native adapter, the manager key grammar, the
speculation worker, the policy worker and the advisory session. Each test
records which input keys reach the engine, which keys give a log line, and
which output names the border reads.
"""
from __future__ import annotations

import logging

import pytest

import tau_advisory
import tau_manager
import tau_native
import tau_policy_worker
import tau_speculation_worker
from engine_border_fakes import At, Engine, Itp, Result, native_interface


ASKED = ["i0", "i1", "i3", "i12", "i26", "i27", "i30"]
OUTPUTS = {"o0": "F", "o1": "7", "o5": "{ #x00 }:bv[24]", "o26": "3", "u": "T"}


# --- native adapter: input keys ---

@pytest.mark.parametrize("key,name", [
    (0, "i0"), (1, "i1"), (26, "i26"), ("26", "i26"), ("i26", "i26"),
    (" i26 ", "i26"), ("i0", "i0"), ("i007", "i007"), ("007", "i7"),
    (True, "i1"), (-1, "i-1"),
    ("o5", None), ("I12", None), ("x1", None), ("", None), ("i", None),
    (None, None), ("policy", None), ("u", None),
])
def test_native_input_key_names(key, name):
    assert tau_native.TauInterface._coerce_stream_name(key) == name


def test_native_unknown_key_is_a_log_line(caplog):
    caplog.set_level(logging.DEBUG, logger=tau_native.logger.name)
    queues = tau_native.TauInterface._build_input_queues(
        tau_native.TauInterface, {1: "5", "i26": "x", "bogus": "y", "policy": "1"}
    )
    assert list(queues) == ["i1", "i26"]
    lines = [r.getMessage() for r in caplog.records
             if "Ignoring non-input stream key" in r.getMessage()]
    assert lines == [
        "Ignoring non-input stream key for native assignment: 'bogus'",
        "Ignoring non-input stream key for native assignment: 'policy'",
    ]


def test_native_fallback_values():
    fallback = tau_native.TauInterface._fallback_value_for_stream
    assert [fallback(n) for n in ("i0", "i1", "i26", "o0", "u")] == ["F", "0", "0", "0", "0"]


def test_native_step_feeds_and_reads(tmp_path, monkeypatch):
    engine = Engine(ASKED, OUTPUTS)
    iface = native_interface(tmp_path, monkeypatch, engine)
    out = iface.communicate(
        rule_text="always (o5[t]:bv[24] = { #x01 }:bv[24]).",
        target_output_stream_index=5,
        input_stream_values={1: "9", "i26": "4", 27: ["5", "6"], "bogus": "x"},
    )
    assert out == "{ #x00 }:bv[24]"
    assert engine.fed[-1] == {
        "i0": "always (o5[t]:bv[24] = { #x01 }:bv[24]).",
        "i1": "9", "i3": "0", "i12": "0", "i26": "4", "i27": "5", "i30": "0",
    }
    receipt = iface.last_revision_receipt
    assert receipt["delivered"] is True
    assert receipt["outcome"] == tau_native.ACCEPTED_NOOP
    assert iface.communicate(target_output_stream_index=26) == "3"
    assert engine.fed[-1]["i0"] == "F"
    assert iface.communicate(target_output_stream_index=9) == "0"
    assert iface.communicate_multi() == {0: "F", 1: "7", 5: "{ #x00 }:bv[24]", 26: "3"}


def test_native_receipt_reads_o0():
    def outcome(o0):
        return tau_native._build_revision_receipt(
            delivered=True, outputs={At("o0", 0): o0, At("o5", 0): "F"},
            before=1, after=1, has_error=False,
        )["outcome"]
    assert outcome("F") == tau_native.ACCEPTED_NOOP
    assert outcome("T") == tau_native.REJECTED_NOT_ROUTED


def test_native_compile_routes_rules_on_i0(monkeypatch):
    engine = Engine(["i0", "i26"], {"o0": "F"})
    monkeypatch.setattr(tau_native, "tau", engine)
    monkeypatch.setattr(tau_native, "load_tau_module", lambda: engine)
    assert tau_native.TauInterface.compile_revisions_isolated(
        "always (o1[t] = i1[t]).", ["always (o2[t] = i1[t])."]
    ) is None
    assert engine.fed == [{"i0": "always (o2[t] = i1[t]).", "i26": "0"}]

    engine.outputs = {"o0": "T"}
    engine.fed.clear()
    assert tau_native.TauInterface.compile_revisions_isolated(
        "always (o1[t] = i1[t]).", ["always (o2[t] = i1[t])."]
    ) == "Tau staging compile error: engine did not route revision (o0=T)"


# --- manager key grammar ---

@pytest.mark.parametrize("key,index", [
    (0, 0), ("i0", 0), (26, 26), ("i26", 26), ("26", 26),
    ("policy", None), ("o5", None), ("u", None), ("bogus", None),
])
def test_manager_key_index(key, index):
    assert tau_manager.normalize_stream_key(key) == index


@pytest.mark.parametrize("target,suffix", [(5, " -> o5"), (None, "")])
def test_manager_dispatch_labels(monkeypatch, target, suffix):
    sent = []
    monkeypatch.setattr(tau_manager, "_print_tau_send",
                        lambda label, payload: sent.append((label, payload)))
    tau_manager._print_tau_dispatch(
        source="t", rule_text="r", target_output_stream_index=target,
        input_stream_values={1: "5", "007": "6", "i27": ["7", "8"], "bogus": "9"},
    )
    assert sent == [
        (f"source=t{suffix} i0", "r"), (f"source=t{suffix} i1", "5"),
        (f"source=t{suffix} i007", "6"), (f"source=t{suffix} i27[0]", "7"),
        (f"source=t{suffix} i27[1]", "8"), (f"source=t{suffix} bogus", "9"),
    ]


# --- speculation worker ---

def _session(engine):
    session = tau_speculation_worker._Session(engine, "fake")
    session.itp = Itp()
    return session


def test_speculation_step_feeds_and_reads():
    engine = Engine(ASKED, OUTPUTS)
    reply = _session(engine).step({"i1": "9", "i26": "4", "bogus": "x"})
    assert engine.fed == [{"i0": "F", "i1": "9", "i3": "0", "i12": "0",
                           "i26": "4", "i27": "0", "i30": "0"}]
    assert reply["outputs"] == OUTPUTS
    assert reply["asked"] == ASKED


def test_speculation_revise_waits_for_i0_and_reads_o0():
    engine = Engine(["i1"], {"o0": "F"})
    session = _session(engine)
    engine_asks = iter([["i1"], ["i1"], ["i0", "i1"]])

    def asked_names(itp):
        try:
            engine.asked = next(engine_asks)
        except StopIteration:
            pass
        return Result([At(n, itp.time_point) for n in engine.asked])

    engine.get_inputs_for_step = asked_names
    reply = session.revise("always (o2[t] = i1[t]).", "c1")
    assert [f for f in engine.fed] == [
        {"i1": "0"}, {"i0": "always (o2[t] = i1[t]).", "i1": "0"},
    ]
    assert reply["consumed"] is True
    assert reply["outcome"] == tau_speculation_worker.ACCEPTED_NOOP

    engine.outputs = {"o0": "T"}
    engine.asked = ["i0"]
    reply = session.revise("always (o2[t] = i1[t]).", "c2")
    assert reply["outcome"] == tau_speculation_worker.REJECTED_NOT_ROUTED
    assert reply["consumed"] is False


# --- policy worker ---

def test_policy_step_feeds_and_reads_o5():
    engine = Engine(["i1", "i26"], {"o5": "{ #x00 }:bv[24]", "o1": "1"})
    worker = tau_policy_worker._PolicyWorker(engine, capacity=4, pin_seconds=60.0)
    reply = worker.step("k", "o5[t]:bv[24] = { #x00 }:bv[24]", {"i26": 4, "bogus": "x"})
    assert engine.fed == [{"i1": "0", "i26": "4"}]
    assert reply["ok"] is True and reply["o5"] == "{ #x00 }:bv[24]"
    assert reply["asked"] == ["i1", "i26"]

    engine.outputs = {"o1": "1"}
    assert worker.step("k", "o5[t]:bv[24] = { #x00 }:bv[24]", {})["o5"] is None


# --- advisory session ---

def test_advisory_input_names(monkeypatch):
    import tau_session
    monkeypatch.setattr(tau_session.WorkerSession, "_bare", staticmethod(lambda v: v))
    named = tau_advisory.AdvisoryEvaluator._named(
        {1: "5", "i26": "x", 27: "y", "26x": "z", "bogus": "w"})
    assert named == {"i1": "5", "i26": "x", "i27": "y", "i26x": "z", "ibogus": "w"}


class _Steps:
    def __init__(self, outputs):
        self.outputs = outputs
        self.inputs = []

    def step(self, inputs):
        self.inputs.append(inputs)
        return {"ok": True, "outputs": self.outputs, "asked": list(inputs)}


def test_advisory_reads_numbered_outputs(monkeypatch):
    evaluator = tau_advisory.AdvisoryEvaluator.__new__(tau_advisory.AdvisoryEvaluator)
    import threading
    evaluator._lock = threading.Lock()
    session = _Steps({"o5": "1", "o6": "1", "o7": "0", "u": "T"})
    monkeypatch.setattr(evaluator, "_trace", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(evaluator, "_ensure", lambda spec: session, raising=False)
    monkeypatch.setattr(evaluator, "_ensure_consensus", lambda spec: session, raising=False)
    monkeypatch.setattr(evaluator, "_refused", lambda result: False, raising=False)
    monkeypatch.setattr(evaluator, "_named", lambda inputs: dict(inputs), raising=False)
    assert evaluator.evaluate("spec", {}, 5) == "1"
    assert evaluator.evaluate("spec", {}, 9) is None
    assert evaluator.evaluate_many("spec", {}, (5, 8)) == {5: "1", 8: None}
    assert evaluator.evaluate_consensus("rules", {}, (6, 7)) == {6: "1", 7: "0"}
