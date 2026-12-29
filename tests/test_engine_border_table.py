"""The engine border takes its stream names from the table of tau_defs."""
from __future__ import annotations

import logging
import sys

import pytest

import tau_advisory
import tau_defs
import tau_manager
import tau_native
from consensus import fees
from engine_border_fakes import Engine, native_interface

INPUT_ROWS = [s for s in tau_defs.STREAMS if s.direction == "in"]
OUTPUT_ROWS = [s for s in tau_defs.STREAMS if s.direction == "out"]


# --- table lookups ---

@pytest.mark.parametrize("name,direction,index", [
    ("i26", "in", 26), ("i0", "in", 0), ("o5", "out", 5), ("o26", "out", 26),
    ("o5", "in", None), ("i1", "out", None), ("u", "out", None), ("i", "in", None),
    ("x1", "in", None), ("i1a", "in", None), (5, "in", None), (None, "out", None),
])
def test_numbered_index(name, direction, index):
    assert tau_defs.numbered_index(name, direction) == index


def test_numbered_name_and_rows_agree():
    for row in tau_defs.STREAMS:
        if row.index is not None:
            assert tau_defs.numbered_name(row.index, row.direction) == row.engine_name
            assert tau_defs.numbered_index(row.engine_name, row.direction) == row.index
    assert tau_defs.numbered_name(26, "in") == "i26"


def test_input_stream_takes_only_input_keys():
    for row in INPUT_ROWS:
        assert tau_defs.input_stream(row.key) is row
    for row in OUTPUT_ROWS:
        assert tau_defs.input_stream(row.key) is None
    for key in ("i1", "bogus", "", None, 1):
        assert tau_defs.input_stream(key) is None


# --- each key of the table reaches the engine ---

@pytest.mark.parametrize("row", INPUT_ROWS, ids=lambda r: r.key)
def test_table_key_names_its_stream_on_each_border(row):
    assert tau_native.TauInterface._coerce_stream_name(row.key) == row.engine_name
    assert tau_native.TauInterface._coerce_stream_name(f" {row.key} ") == row.engine_name
    assert tau_manager.normalize_stream_key(row.key) == row.index
    assert tau_defs.worker_input_name(row.key) == row.engine_name


def test_each_table_key_reaches_the_engine(tmp_path, monkeypatch):
    asked = [row.engine_name for row in INPUT_ROWS]
    engine = Engine(asked, {"o0": "F"})
    iface = native_interface(tmp_path, monkeypatch, engine)
    values = {row.key: str(n + 100) for n, row in enumerate(INPUT_ROWS)}
    iface.communicate(target_output_stream_index=0, input_stream_values=values)
    assert engine.fed[-1] == {
        row.engine_name: str(n + 100) for n, row in enumerate(INPUT_ROWS)
    }


def test_table_key_and_number_are_one_stream():
    with pytest.raises(tau_manager.AmbiguousStreamKey, match="both name stream i12"):
        tau_manager._resolve_stream_keys({"transfer.signer": "a", 12: "b"})


class _Prep:
    def __init__(self, text):
        self.runtime_text = "runtime " + text
        self.canonical_text = "canonical " + text
        self.shrunk_streams = frozenset()
        self.shrink_enabled = False


@pytest.fixture
def fake_prepare(monkeypatch):
    monkeypatch.setattr(tau_manager, "_prepare_rule_for_tau", _Prep)


@pytest.mark.parametrize("key", ["rule_update", 0, "i0"])
def test_only_the_rule_stream_is_a_rule(key, fake_prepare):
    preps, by_slot = tau_manager._collect_i0_prepared({key: "A", 1: "B"})
    assert [p.runtime_text for p in preps] == ["runtime A"]
    assert list(by_slot) == [(key, 0)]
    assert tau_manager._normalize_inputs({key: "A", 7: "always B"}, frozenset()) == {
        key: "runtime A", 7: "always B"}


@pytest.mark.parametrize("target,inputs,answer", [
    (0, None, tau_defs.ACK_RULE_PROCESSED),
    (1, {1: "77"}, "77"), (1, {1: ["78", "79"]}, "78"),
    (1, {2: "5"}, tau_defs.TRANSACTION_VALIDATION_SUCCESS),
    (2, {1: "5", 2: "4"}, "0"), (2, {1: "4", 2: "4"}, "1"),
    (3, {3: "a", 4: "a"}, "0"), (3, {3: "a", 4: "b"}, "1"),
    (4, {1: "0"}, "0"), (4, {1: "3"}, "1"),
    (5, {1: "3"}, tau_defs.TAU_VALUE_ZERO),
])
def test_mock_mode_reads_the_table_streams(target, inputs, answer, monkeypatch):
    monkeypatch.setattr(tau_manager, "tau_test_mode", True)
    assert tau_manager.communicate_with_tau(
        target_output_stream_index=target, input_stream_values=inputs,
        wait_for_ready=False) == answer


class _Direct:
    last_revision_receipt = None

    def communicate(self, **kwargs):
        return "F"


@pytest.mark.parametrize("target,saved", [(0, ["canonical R"]), (5, [])])
def test_only_a_rule_ack_saves_the_rule(target, saved, fake_prepare, monkeypatch):
    calls = []
    monkeypatch.setattr(tau_manager, "tau_test_mode", False)
    monkeypatch.setattr(tau_manager, "tau_direct_interface", _Direct())
    monkeypatch.setattr(tau_manager, "_commit_runtime_spec", lambda *a, **k: None)
    monkeypatch.setattr(tau_manager, "_rules_handler", calls.append)
    tau_manager.communicate_with_tau(rule_text="R", target_output_stream_index=target,
                                     wait_for_ready=False)
    assert calls == saved


def test_custom_streams_still_pass(tmp_path, monkeypatch):
    engine = Engine(["i26", "i40"], {"o26": "1"})
    iface = native_interface(tmp_path, monkeypatch, engine)
    assert iface.communicate(target_output_stream_index=26,
                             input_stream_values={"i26": "3", 40: "4"}) == "1"
    assert engine.fed[-1] == {"i26": "3", "i40": "4"}


@pytest.mark.parametrize("key", ["policy", "u", "rule_ack", "bogus", "transfer", ""])
def test_unknown_key_stays_a_log_line(key, caplog, tmp_path, monkeypatch):
    caplog.set_level(logging.DEBUG, logger=tau_native.logger.name)
    engine = Engine(["i1"], {"o1": "1"})
    iface = native_interface(tmp_path, monkeypatch, engine)
    assert iface.communicate(target_output_stream_index=1,
                             input_stream_values={key: "9", 1: "2"}) == "1"
    assert engine.fed[-1] == {"i1": "2"}
    assert f"Ignoring non-input stream key for native assignment: {key!r}" in [
        r.getMessage() for r in caplog.records]
    assert tau_manager.normalize_stream_key(key) is None


def test_advisory_feeds_table_keys(monkeypatch):
    import tau_session
    monkeypatch.setattr(tau_session.WorkerSession, "_bare", staticmethod(lambda v: v))
    assert tau_advisory.AdvisoryEvaluator._named(
        {"transfer.amount": "5", "block.proof_ok": "1", 26: "x"}
    ) == {"i1": "5", "i10": "1", "i26": "x"}


# --- one literal decoder ---

@pytest.mark.parametrize("text,value", [
    ("42", 42), (" 42 ", 42), ("-3", -3), ("result: 7", 7),
    ("#x0a", 10), ("#b101", 5),
    ("{ #x0a }:bv[24]", 10), ("{ #b101 }:bv[8]", 5), ("{ 5 }:bv[64]", 5),
    ("{ #x01, }:bv[8]", 1), ("result: { #x10 }:bv[24]", 16),
])
def test_decoder_reads_literals(text, value):
    assert tau_defs.decode_tau_int(text) == value
    assert tau_manager.parse_tau_output(text) == value
    assert fees._parse_tau_int(text) == value


@pytest.mark.parametrize("text", [
    "zz", "#xZZ", "#b2", "{ }:bv[8]", "T", "F", "result:", "#x", "{ #x0a",
])
def test_bad_text_keeps_each_answer(text):
    with pytest.raises(ValueError):
        tau_defs.decode_tau_int(text)
    assert tau_manager.parse_tau_output(text) == 0
    assert fees._parse_tau_int(text) is None


@pytest.mark.skipif(sys.get_int_max_str_digits() == 0, reason="no int digit limit")
@pytest.mark.parametrize("form", ["{}", "result: {}", "{{ {} }}:bv[64]"])
def test_decimal_above_the_int_digit_limit_keeps_each_answer(form):
    text = form.format("1" * (sys.get_int_max_str_digits() + 1))
    with pytest.raises(ValueError):
        tau_defs.decode_tau_int(text)
    assert tau_manager.parse_tau_output(text) == 0
    assert fees._parse_tau_int(text) is None


def test_hex_above_the_int_digit_limit_decodes():
    digits = "f" * (max(sys.get_int_max_str_digits(), 4300) + 1)
    assert tau_defs.decode_tau_int("#x" + digits) == int(digits, 16)
    assert tau_manager.parse_tau_output("#x" + digits) == int(digits, 16)
    assert fees._parse_tau_int("#x" + digits) == int(digits, 16)


@pytest.mark.parametrize("text", ["", "   ", None])
def test_empty_text_keeps_each_answer(text):
    assert tau_manager.parse_tau_output(text) == 0
    assert fees._parse_tau_int(text) is None


def test_non_text_keeps_each_answer():
    with pytest.raises(AttributeError):
        tau_manager.parse_tau_output(5)
    assert fees._parse_tau_int(5) == 5
    assert tau_manager.parse_tau_output(b"5") == 0
    assert fees._parse_tau_int(b"5") is None
