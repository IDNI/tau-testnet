"""The rule-sharing read RPCs: getofferid, getruleoffers, getruleoffer,
getruleconflict.

getruleconflict is advisory and node-local by construction -- it never gates a
transaction -- so these tests assert the report's SHAPE and honesty (notably
that the unrealizable layer is never `clean` without an engine verdict), not
that any particular verdict is authoritative.
"""
import json
import types

import pytest

import db
from commands import getofferid, getruleconflict, getruleoffer, getruleoffers
from consensus.rule_offers import clause_body_v1
from consensus.serialization import compute_offer_id

A = "aa" * 48
B = "bb" * 48
C = "cc" * 48
RULE = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] )."
TARGET = 5
EXPIRE = 500


@pytest.fixture
def container(temp_database):
    return types.SimpleNamespace(db=db)


def _offer_id(offerer=A, recipient=B, text=RULE, expire=EXPIRE):
    return compute_offer_id(
        offerer_pubkey=offerer, recipient_pubkey=recipient,
        rule_text=text, expire_at_height=expire,
    ).hex()


def _seed(offers=None, clauses=None):
    db.save_canonical_state_atomically(
        "head", 1, {}, {}, "", "", "", [], [], [], [],
        rule_offers=offers or [], rule_clauses=clauses or [],
    )


def _offer_row(**over):
    row = {
        "offer_id": _offer_id(),
        "offerer_pubkey": A,
        "recipient_pubkey": B,
        "rule_text": RULE,
        "expire_at_height": EXPIRE,
        "status": "offered",
    }
    row.update(over)
    return row


def _call(handler, command, container):
    return json.loads(handler.execute(command, container))


# --- getofferid -------------------------------------------------------------

def test_getofferid_matches_the_canonical_derivation(container):
    payload = {"sender_pubkey": A, "recipient_pubkey": B,
               "rule_text": RULE, "expire_at_height": EXPIRE}
    res = _call(getofferid, "getofferid " + json.dumps(payload), container)
    assert res["status"] == "ok"
    assert res["data"]["offer_id"] == _offer_id()
    assert res["data"]["target_stream"] == TARGET


def test_getofferid_tolerates_quoted_json(container):
    payload = json.dumps({"sender_pubkey": A, "recipient_pubkey": B,
                          "rule_text": RULE, "expire_at_height": EXPIRE})
    res = _call(getofferid, f"getofferid '{payload}'", container)
    assert res["status"] == "ok"


def test_getofferid_reports_shape_without_failing(container):
    """The id is well defined even for a rule that would be refused, and a
    client may legitimately want it."""
    payload = {"sender_pubkey": A, "recipient_pubkey": B,
               "rule_text": "o5[t] = 1.", "expire_at_height": EXPIRE}
    res = _call(getofferid, "getofferid " + json.dumps(payload), container)
    assert res["status"] == "ok"
    assert res["data"]["offer_id"]
    assert "shape_error" in res["data"]
    assert res["data"]["target_stream"] is None


@pytest.mark.parametrize("payload,code", [
    ({"sender_pubkey": A, "recipient_pubkey": A, "rule_text": RULE,
      "expire_at_height": 5}, "INVALID_PARAMS"),
    ({"sender_pubkey": "short", "recipient_pubkey": B, "rule_text": RULE,
      "expire_at_height": 5}, "INVALID_PARAMS"),
    ({"sender_pubkey": A, "recipient_pubkey": B, "rule_text": "",
      "expire_at_height": 5}, "INVALID_PARAMS"),
    ({"sender_pubkey": A, "recipient_pubkey": B, "rule_text": RULE,
      "expire_at_height": 0}, "INVALID_PARAMS"),
    ({"sender_pubkey": A, "recipient_pubkey": B, "rule_text": RULE,
      "expire_at_height": True}, "INVALID_PARAMS"),
])
def test_getofferid_rejects_bad_payloads(container, payload, code):
    res = _call(getofferid, "getofferid " + json.dumps(payload), container)
    assert res["status"] == "error" and res["error"]["code"] == code


def test_getofferid_usage_and_parse_errors(container):
    assert _call(getofferid, "getofferid", container)["error"]["code"] == "INVALID_PARAMS"
    assert _call(getofferid, "getofferid {nope", container)["error"]["code"] == "PARSE_ERROR"


# --- getruleoffers ----------------------------------------------------------

def test_getruleoffers_splits_incoming_and_outgoing(container):
    _seed(offers=[_offer_row()])
    res = _call(getruleoffers, f"getruleoffers {B}", container)["data"]
    assert res["pending_incoming"] == 1
    assert len(res["incoming"]) == 1
    assert res["outgoing"] == []

    res = _call(getruleoffers, f"getruleoffers {A}", container)["data"]
    assert res["incoming"] == []
    assert len(res["outgoing"]) == 1


def test_getruleoffers_previews_rather_than_dumping_text(container):
    long_rule = RULE + " " + ("#" * 500)
    _seed(offers=[_offer_row(rule_text=long_rule)])
    entry = _call(getruleoffers, f"getruleoffers {B}", container)["data"]["incoming"][0]
    assert entry["rule_text_truncated"] is True
    assert len(entry["rule_text_preview"]) <= 200
    assert entry["rule_text_sha256"]
    assert entry["rule_text_bytes"] == len(long_rule.encode())


def test_getruleoffers_role_filter(container):
    _seed(offers=[_offer_row()])
    data = _call(getruleoffers, f"getruleoffers {B} in", container)["data"]
    assert "incoming" in data and "outgoing" not in data
    data = _call(getruleoffers, f"getruleoffers {A} out", container)["data"]
    assert "outgoing" in data and "incoming" not in data


def test_getruleoffers_lists_accepted_clauses(container):
    _seed(clauses=[{"acceptor_pubkey": B, "target_stream": TARGET,
                    "clause_body": clause_body_v1(RULE)}])
    data = _call(getruleoffers, f"getruleoffers {B}", container)["data"]
    assert data["accepted_clauses"] == [
        {"target_stream": TARGET, "clause_body": clause_body_v1(RULE)}
    ]
    # Another user's clauses are not attributed to this address.
    assert _call(getruleoffers, f"getruleoffers {C}", container)["data"]["accepted_clauses"] == []


def test_getruleoffers_surfaces_unmined_offers_from_the_mempool(container):
    """So a wallet can show a just-submitted offer before it is mined."""
    db.add_mempool_tx(json.dumps({
        "tx_type": "rule_offer", "sender_pubkey": A, "recipient_pubkey": B,
        "rule_text": RULE, "expire_at_height": EXPIRE,
        "expiration_time": 9999999999,
    }), "mp-1", 1000)
    data = _call(getruleoffers, f"getruleoffers {B}", container)["data"]
    assert len(data["mempool"]) == 1
    assert data["mempool"][0]["lifecycle"] == "mempool"
    assert data["mempool"][0]["tx_type"] == "rule_offer"


def test_getruleoffers_skips_mempool_rows_that_are_not_objects(container):
    db.add_mempool_tx(json.dumps([1, 2]), "mp-list", 1000)
    db.add_mempool_tx(json.dumps("text"), "mp-str", 1000)
    db.add_mempool_tx(json.dumps({"tx_type": "rule_offer", "sender_pubkey": 5}), "mp-int", 1000)
    db.add_mempool_tx(json.dumps({
        "tx_type": "rule_offer", "sender_pubkey": A, "recipient_pubkey": B,
        "rule_text": RULE, "expire_at_height": EXPIRE,
        "expiration_time": 9999999999,
    }), "mp-ok", 1000)
    res = _call(getruleoffers, f"getruleoffers {B}", container)
    assert res["status"] == "ok"
    assert [e["tx_type"] for e in res["data"]["mempool"]] == ["rule_offer"]


def test_getruleoffers_validates_input(container):
    assert _call(getruleoffers, "getruleoffers", container)["error"]["code"] == "INVALID_PARAMS"
    assert _call(getruleoffers, "getruleoffers nope", container)["error"]["code"] == "INVALID_PARAMS"
    assert _call(getruleoffers, f"getruleoffers {B} sideways", container)["error"]["code"] == "INVALID_PARAMS"


# --- getruleoffer -----------------------------------------------------------

def test_getruleoffer_returns_full_text_and_clause(container):
    _seed(offers=[_offer_row()])
    data = _call(getruleoffer, f"getruleoffer {_offer_id()}", container)["data"]
    assert data["rule_text"] == RULE
    assert data["clause_body"] == clause_body_v1(RULE)
    assert data["target_stream"] == TARGET


def test_getruleoffer_unknown_and_malformed(container):
    _seed(offers=[])
    res = _call(getruleoffer, f"getruleoffer {'ff' * 32}", container)
    assert res["error"]["code"] == "OFFER_UNKNOWN"
    assert _call(getruleoffer, "getruleoffer zz", container)["error"]["code"] == "INVALID_PARAMS"
    assert _call(getruleoffer, "getruleoffer abcd", container)["error"]["code"] == "INVALID_PARAMS"


def test_getruleoffer_reports_shape_error_for_stored_text(container):
    """A resolved row may have lost its text, and a stored offer can predate a
    shape rule; report rather than fail."""
    _seed(offers=[_offer_row(rule_text="o5[t] = 1.")])
    data = _call(getruleoffer, f"getruleoffer {_offer_id()}", container)["data"]
    assert data["clause_body"] is None
    assert "shape_error" in data


# --- getruleconflict --------------------------------------------------------

def _layers(data):
    return {layer["layer"]: layer for layer in data["layers"]}


def test_conflict_report_is_advisory_and_layered(container):
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    assert data["advisory"] is True
    layers = _layers(data)
    assert layers["shape"]["status"] == "ok"
    assert layers["reserved_domains"]["status"] == "ok"
    assert layers["bv_widths"]["status"] == "ok"
    assert layers["compile"]["status"] == "ok"
    assert set(data) == {
        "offer_id", "acceptor_pubkey", "target_stream", "status", "verdict",
        "advisory", "layers", "supported_target_streams",
    }


@pytest.fixture
def conflict_evaluator():
    from consensus import sender_policy
    from consensus.policy_mock import MockPolicyEvaluator

    evaluator = MockPolicyEvaluator(pool="conflict")
    sender_policy.set_evaluator("conflict", evaluator)
    getruleconflict._CACHE.clear()
    yield evaluator
    sender_policy.set_evaluator("conflict", None)
    getruleconflict._CACHE.clear()


def test_conflict_report_leaves_the_admission_pool_alone(container, conflict_evaluator):
    from consensus import sender_policy
    from consensus.policy_mock import MockPolicyEvaluator

    admission = MockPolicyEvaluator(pool="admission")
    sender_policy.set_evaluator("admission", admission)
    try:
        _seed(offers=[_offer_row()])
        _call(getruleconflict, f"getruleconflict {_offer_id()}", container)
    finally:
        sender_policy.set_evaluator("admission", None)
    assert admission.validate_calls == [] and admission.core_calls == []
    assert conflict_evaluator.validate_calls == [clause_body_v1(RULE)]
    assert conflict_evaluator.core_calls == [clause_body_v1(RULE)]


def test_conflict_report_builds_the_offered_clause_once(container, conflict_evaluator):
    _seed(offers=[_offer_row()])
    _call(getruleconflict, f"getruleconflict {_offer_id()}", container)
    assert conflict_evaluator.validate_calls == [clause_body_v1(RULE)]


def test_conflict_report_flags_a_clause_that_does_not_build(container, conflict_evaluator):
    conflict_evaluator.fail_build(clause_body_v1(RULE), "Incompatible type information")
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["compile"]
    assert layer["status"] == "conflict"
    assert "Incompatible type information" in layer["detail"]
    assert data["verdict"] == "conflict"


@pytest.mark.parametrize("name", ["WorkerTimeout", "WorkerLost"])
def test_conflict_report_is_unknown_when_the_evaluator_is_unavailable(
        container, conflict_evaluator, name):
    import tau_speculation

    def _fail(body, *, timeout=None):
        raise getattr(tau_speculation, name)("gone")

    conflict_evaluator.validate = _fail
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    assert _layers(data)["compile"]["status"] == "unknown"
    assert data["verdict"] == "warn"


def test_conflict_report_never_claims_satisfiability(container, conflict_evaluator):
    """`clean` needs a verdict: an engine with no verdict gives `unknown`."""
    conflict_evaluator.set_core(clause_body_v1(RULE), None)
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["unrealizable"]
    assert layer["status"] == "unknown"
    assert layer["detail"] == "The engine gave no verdict."
    assert data["verdict"] == "warn"


def test_unrealizable_layer_is_unknown_with_the_mock_default(container, conflict_evaluator):
    from consensus.policy_mock import MOCK_NO_VERDICT

    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layers = _layers(data)
    assert layers["compile"]["status"] == "ok"
    assert layers["unrealizable"] == {
        "layer": "unrealizable", "status": "unknown", "detail": MOCK_NO_VERDICT}
    assert data["verdict"] == "warn"


def test_unrealizable_layer_is_clean_on_an_empty_core(container, conflict_evaluator):
    conflict_evaluator.set_core(clause_body_v1(RULE), [])
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["unrealizable"]
    assert layer == {"layer": "unrealizable", "status": "clean", "warnings": []}
    assert data["verdict"] == "clean"
    assert conflict_evaluator.core_calls == [clause_body_v1(RULE)]


def test_unrealizable_layer_lists_the_core(container, conflict_evaluator):
    core = ["always o5[t]:bv[24] = { 1 }:bv[24]", "always o5[t]:bv[24] = { 0 }:bv[24]"]
    conflict_evaluator.set_core(clause_body_v1(RULE), core)
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["unrealizable"]
    assert layer["status"] == "conflict"
    assert layer["core"] == core
    assert layer["warnings"] == []
    assert all(c in layer["detail"] for c in core)
    assert data["verdict"] == "conflict"


@pytest.mark.parametrize("core,status,verdict,text", [
    ([], "clean", "clean", "warning on the check of the whole clause"),
    (["always o5[t]:bv[24] = { 0 }:bv[24]"], "conflict", "conflict",
     "may not be minimal"),
])
def test_unrealizable_layer_shows_an_engine_warning(
        container, conflict_evaluator, core, status, verdict, text):
    conflict_evaluator.set_core(clause_body_v1(RULE), core, ["sub-check timed out"])
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["unrealizable"]
    assert layer["status"] == status
    assert layer["warnings"] == ["sub-check timed out"]
    assert text in layer["detail"]
    assert ("may not be minimal" in layer["detail"]) == bool(core)
    assert "sub-check timed out" in layer["detail"]
    assert data["verdict"] == verdict


def test_unrealizable_layer_shows_the_engine_error(container, conflict_evaluator):
    from tau_policy import PolicyCore

    conflict_evaluator.unsat_core = lambda body, *, timeout=None: PolicyCore(
        core=None, error="\x1b[31mSyntax Error\x1b[0m")
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["unrealizable"]
    assert layer["status"] == "unknown"
    assert layer["detail"] == "Syntax Error"
    assert data["verdict"] == "warn"


@pytest.mark.parametrize("name", ["WorkerTimeout", "WorkerLost", "SpeculationError"])
def test_unrealizable_layer_is_unknown_when_the_evaluator_fails(
        container, conflict_evaluator, name):
    import tau_speculation

    def _fail(body, *, timeout=None):
        raise getattr(tau_speculation, name)("gone")

    conflict_evaluator.unsat_core = _fail
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layers = _layers(data)
    assert layers["compile"]["status"] == "ok"
    assert layers["unrealizable"]["status"] == "unknown"
    assert layers["unrealizable"]["detail"] == "gone"
    assert data["verdict"] == "warn"


def test_unrealizable_layer_names_the_core_of_a_clause_that_does_not_build(
        container, conflict_evaluator):
    core = ["always o5[t]:bv[24] = { 1 }:bv[24]", "always o5[t]:bv[24] = { 0 }:bv[24]"]
    conflict_evaluator.fail_build(clause_body_v1(RULE), "Tau specification is unsat")
    conflict_evaluator.set_core(clause_body_v1(RULE), core)
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layers = _layers(data)
    assert layers["compile"]["status"] == "conflict"
    assert layers["unrealizable"]["status"] == "conflict"
    assert layers["unrealizable"]["core"] == core
    assert data["verdict"] == "conflict"


@pytest.mark.parametrize("warnings", [[], ["sub-check timed out"]])
def test_an_empty_core_of_a_clause_that_does_not_build_names_another_cause(
        container, conflict_evaluator, warnings):
    conflict_evaluator.fail_build(clause_body_v1(RULE), "type mismatch")
    conflict_evaluator.set_core(clause_body_v1(RULE), [], warnings)
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layers = _layers(data)
    assert layers["compile"]["status"] == "conflict"
    layer = layers["unrealizable"]
    assert layer["status"] == "clean"
    assert layer["detail"].startswith(
        "The engine found no clashing conjuncts, so the compile error has another cause.")
    assert "may not be minimal" not in layer["detail"]
    assert ("whole clause: sub-check timed out" in layer["detail"]) == bool(warnings)
    assert data["verdict"] == "conflict"


def test_unrealizable_layer_is_unknown_when_the_compile_gets_no_answer(
        container, conflict_evaluator):
    from tau_speculation import WorkerLost

    def _fail(body, *, timeout=None):
        raise WorkerLost("gone")

    conflict_evaluator.validate = _fail
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["unrealizable"]
    assert layer["status"] == "unknown"
    assert "no compile answer" in layer["detail"]
    assert conflict_evaluator.core_calls == []
    assert data["verdict"] == "warn"


def test_unrealizable_layer_is_unknown_when_the_gate_is_busy(
        container, conflict_evaluator):
    assert getruleconflict._COMPILE_GATE.acquire(blocking=False)
    try:
        _seed(offers=[_offer_row()])
        data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    finally:
        getruleconflict._COMPILE_GATE.release()
    layers = _layers(data)
    assert layers["compile"]["status"] == "unknown"
    assert layers["unrealizable"]["status"] == "unknown"
    assert "retry" in layers["unrealizable"]["detail"]
    assert conflict_evaluator.core_calls == []
    assert data["verdict"] == "warn"


def test_unrealizable_layer_is_unknown_without_a_clause(container, conflict_evaluator):
    bad = "always ( o5[t] = 1 ). always ( o5[t] = 0 )."
    oid = _offer_id(text=bad)
    _seed(offers=[_offer_row(offer_id=oid, rule_text=bad)])
    data = _call(getruleconflict, f"getruleconflict {oid}", container)["data"]
    assert _layers(data)["unrealizable"]["status"] == "unknown"
    assert conflict_evaluator.core_calls == []
    assert conflict_evaluator.retire_calls == 0
    assert data["verdict"] == "conflict"


def _speculation_error(name):
    import tau_speculation

    return getattr(tau_speculation, name)("gone")


class _OneWorkerEvaluator:
    """The worker life of PolicyEvaluator: each request starts a worker, and a
    core call or `retire` ends it. A compile error leaves the worker running."""

    def __init__(self, compile_error=None, core_error=None):
        from consensus.policy_mock import MockPolicyEvaluator

        self.mock = MockPolicyEvaluator(pool="conflict")
        self.compile_error = compile_error
        self.core_error = core_error
        self.alive = False

    def validate(self, body, *, timeout=None):
        self.alive = True
        if self.compile_error is not None:
            raise self.compile_error
        return self.mock.validate(body, timeout=timeout)

    def unsat_core(self, body, *, timeout=None):
        self.alive = True
        try:
            if self.core_error is not None:
                raise self.core_error
            return self.mock.unsat_core(body, timeout=timeout)
        finally:
            self.alive = False

    def retire(self):
        self.alive = False


@pytest.mark.parametrize("name", [
    "SpeculationError", "SpeculationProtocolError", "RuntimeError"])
def test_a_check_with_no_compile_answer_leaves_no_worker(container, name):
    from consensus import sender_policy

    error = RuntimeError("gone") if name == "RuntimeError" else _speculation_error(name)
    evaluator = _OneWorkerEvaluator(compile_error=error)
    sender_policy.set_evaluator("conflict", evaluator)
    getruleconflict._CACHE.clear()
    try:
        _seed(offers=[_offer_row()])
        data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    finally:
        sender_policy.set_evaluator("conflict", None)
        getruleconflict._CACHE.clear()
    assert _layers(data)["compile"]["status"] == "unknown"
    assert _layers(data)["unrealizable"]["status"] == "unknown"
    assert evaluator.alive is False


@pytest.mark.parametrize("path", [
    "builds", "does_not_build", "no_verdict", "compile_lost", "compile_error",
    "core_lost", "core_error"])
def test_each_check_retires_the_conflict_worker_once(container, conflict_evaluator, path):
    body = clause_body_v1(RULE)

    def _raise(error):
        def _fail(body, *, timeout=None):
            raise error
        return _fail

    if path == "does_not_build":
        conflict_evaluator.fail_build(body, "type mismatch")
    elif path == "no_verdict":
        conflict_evaluator.set_core(body, None)
    elif path == "compile_lost":
        conflict_evaluator.validate = _raise(_speculation_error("WorkerTimeout"))
    elif path == "compile_error":
        conflict_evaluator.validate = _raise(_speculation_error("SpeculationProtocolError"))
    elif path == "core_lost":
        conflict_evaluator.unsat_core = _raise(_speculation_error("WorkerLost"))
    elif path == "core_error":
        conflict_evaluator.unsat_core = _raise(RuntimeError("gone"))
    _seed(offers=[_offer_row()])
    _call(getruleconflict, f"getruleconflict {_offer_id()}", container)
    assert conflict_evaluator.retire_calls == 1


def test_a_busy_gate_retires_no_worker(container, conflict_evaluator):
    assert getruleconflict._COMPILE_GATE.acquire(blocking=False)
    try:
        _seed(offers=[_offer_row()])
        _call(getruleconflict, f"getruleconflict {_offer_id()}", container)
    finally:
        getruleconflict._COMPILE_GATE.release()
    assert conflict_evaluator.retire_calls == 0


@pytest.mark.parametrize("name", ["RuntimeError", "WorkerLost"])
def test_a_failed_retire_still_answers_and_frees_the_gate(
        container, conflict_evaluator, name):
    error = RuntimeError("kill failed") if name == "RuntimeError" else _speculation_error(name)

    def _fail():
        raise error

    conflict_evaluator.retire = _fail
    conflict_evaluator.set_core(clause_body_v1(RULE), [])
    _seed(offers=[_offer_row()])
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    assert _layers(data)["unrealizable"]["status"] == "clean"
    assert getruleconflict._COMPILE_GATE.acquire(blocking=False)
    getruleconflict._COMPILE_GATE.release()


def _report(container, offer_id=None):
    oid = offer_id or _offer_id()
    return _call(getruleconflict, f"getruleconflict {oid}", container)["data"]


def _assert_real_result(data):
    layers = _layers(data)
    assert layers["compile"] == {"layer": "compile", "status": "ok"}
    assert layers["unrealizable"] == {
        "layer": "unrealizable", "status": "clean", "warnings": []}
    assert data["verdict"] == "clean"


def test_a_report_from_a_busy_gate_is_not_cached(container, conflict_evaluator):
    conflict_evaluator.set_core(clause_body_v1(RULE), [])
    _seed(offers=[_offer_row()])
    assert getruleconflict._COMPILE_GATE.acquire(blocking=False)
    try:
        first = _report(container)
    finally:
        getruleconflict._COMPILE_GATE.release()
    for name in ("compile", "unrealizable"):
        assert _layers(first)[name]["status"] == "unknown"
        assert _layers(first)[name]["retry"] is True
    assert getruleconflict._CACHE == {}
    _assert_real_result(_report(container))
    assert len(conflict_evaluator.validate_calls) == 1
    assert len(conflict_evaluator.core_calls) == 1


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(getruleconflict, "_now", lambda: now[0])
    return now


def test_a_timeout_report_is_kept_for_five_minutes():
    assert getruleconflict._TIMEOUT_REPORT_SECONDS == 300


@pytest.mark.parametrize("layer", ["compile", "unrealizable"])
def test_a_timeout_report_is_cached_for_a_short_time(
        container, conflict_evaluator, clock, layer):
    from tau_speculation import WorkerTimeout

    calls = []

    def _slow(body, *, timeout=None):
        calls.append(body)
        raise WorkerTimeout("worker gave no answer within 30s")

    method = "validate" if layer == "compile" else "unsat_core"
    conflict_evaluator.set_core(clause_body_v1(RULE), [])
    setattr(conflict_evaluator, method, _slow)
    _seed(offers=[_offer_row()])
    first = _report(container)
    assert _layers(first)[layer]["status"] == "unknown"
    assert _layers(first)[layer]["retry"] is True
    assert first["verdict"] == "warn"
    clock[0] += getruleconflict._TIMEOUT_REPORT_SECONDS - 1
    assert _report(container) == first
    assert calls == [clause_body_v1(RULE)]
    validated = len(conflict_evaluator.validate_calls)

    clock[0] += 1
    delattr(conflict_evaluator, method)
    _assert_real_result(_report(container))
    assert len(conflict_evaluator.validate_calls) == validated + 1
    assert len(getruleconflict._CACHE) == 1
    assert next(iter(getruleconflict._CACHE.values())).expires is None


@pytest.mark.parametrize("layer", ["compile", "unrealizable"])
@pytest.mark.parametrize("name", ["WorkerLost", "SpeculationError", "RuntimeError"])
def test_a_report_with_no_answer_of_the_worker_is_not_cached(
        container, conflict_evaluator, layer, name):
    error = RuntimeError("gone") if name == "RuntimeError" else _speculation_error(name)

    def _fail(body, *, timeout=None):
        raise error

    method = "validate" if layer == "compile" else "unsat_core"
    conflict_evaluator.set_core(clause_body_v1(RULE), [])
    setattr(conflict_evaluator, method, _fail)
    _seed(offers=[_offer_row()])
    first = _report(container)
    assert _layers(first)[layer]["status"] == "unknown"
    assert _layers(first)[layer]["retry"] is True
    if layer == "compile":
        assert _layers(first)["unrealizable"]["retry"] is True
        assert conflict_evaluator.core_calls == []
    assert first["verdict"] == "warn"
    assert getruleconflict._CACHE == {}
    delattr(conflict_evaluator, method)
    _assert_real_result(_report(container))


def test_a_report_with_no_engine_verdict_is_not_cached(container, conflict_evaluator):
    body = clause_body_v1(RULE)
    conflict_evaluator.set_core(body, None)
    _seed(offers=[_offer_row()])
    first = _report(container)
    assert _layers(first)["unrealizable"]["status"] == "unknown"
    assert _layers(first)["unrealizable"]["retry"] is True
    assert "retry" not in _layers(first)["compile"]
    assert getruleconflict._CACHE == {}
    conflict_evaluator.set_core(body, [])
    _assert_real_result(_report(container))


@pytest.mark.parametrize("case", ["clean", "conflict", "does_not_build", "warning"])
def test_a_report_with_a_verdict_is_cached(container, conflict_evaluator, case):
    body = clause_body_v1(RULE)
    core = ["always o5[t]:bv[24] = { 1 }:bv[24]", "always o5[t]:bv[24] = { 0 }:bv[24]"]
    if case == "clean":
        conflict_evaluator.set_core(body, [])
    elif case == "conflict":
        conflict_evaluator.set_core(body, core)
    elif case == "does_not_build":
        conflict_evaluator.fail_build(body, "type mismatch")
        conflict_evaluator.set_core(body, core)
    else:
        conflict_evaluator.set_core(body, core, ["sub-check timed out"])
    _seed(offers=[_offer_row()])
    first = _report(container)
    second = _report(container)
    assert second == first
    assert not any("retry" in layer for layer in first["layers"])
    assert conflict_evaluator.validate_calls == [body]
    assert conflict_evaluator.core_calls == [body]


def test_a_report_with_a_fixed_engine_no_verdict_is_cached(container, conflict_evaluator):
    from tau_policy import PolicyCore

    conflict_evaluator.unsat_core = lambda body, *, timeout=None: (
        conflict_evaluator.core_calls.append(body)
        or PolicyCore(core=None, error="Syntax Error"))
    _seed(offers=[_offer_row()])
    first = _report(container)
    assert _layers(first)["unrealizable"]["status"] == "unknown"
    assert "retry" not in _layers(first)["unrealizable"]
    assert _report(container) == first
    assert conflict_evaluator.core_calls == [clause_body_v1(RULE)]


CLASH_CORE = ["always o5[t]:bv[24] = { 1 }:bv[24]", "always o5[t]:bv[24] = { 0 }:bv[24]"]


@pytest.mark.parametrize("core,unrealizable,verdict", [
    ([], "clean", "warn"),
    (CLASH_CORE, "conflict", "conflict"),
    (None, "unknown", "warn"),
])
@pytest.mark.parametrize("error", ["Runtime error.", "Solver error."])
def test_a_compile_failure_from_an_engine_limit_is_not_cached(
        container, conflict_evaluator, error, core, unrealizable, verdict):
    from tau_policy import PolicyBuild

    body = clause_body_v1(RULE)

    def _limit(text, *, timeout=None):
        conflict_evaluator.validate_calls.append(text)
        return PolicyBuild(ok=False, error=f"\x1b[31m{error}\x1b[0m", retry=True)

    conflict_evaluator.validate = _limit
    conflict_evaluator.set_core(body, core)
    _seed(offers=[_offer_row()])
    first = _report(container)
    assert _layers(first)["compile"] == {
        "layer": "compile", "status": "unknown", "detail": error, "retry": True}
    assert _layers(first)["unrealizable"]["status"] == unrealizable
    assert first["verdict"] == verdict
    assert getruleconflict._CACHE == {}
    delattr(conflict_evaluator, "validate")
    conflict_evaluator.set_core(body, [])
    _assert_real_result(_report(container))
    assert conflict_evaluator.validate_calls == [body, body]


def test_a_compile_limit_with_no_error_text_names_no_verdict(container, conflict_evaluator):
    from tau_policy import PolicyBuild

    conflict_evaluator.validate = lambda text, *, timeout=None: PolicyBuild(
        ok=False, retry=True)
    conflict_evaluator.set_core(clause_body_v1(RULE), [])
    _seed(offers=[_offer_row()])
    layer = _layers(_report(container))["compile"]
    assert layer == {"layer": "compile", "status": "unknown",
                     "detail": "The engine gave no verdict.", "retry": True}


def test_a_compile_limit_with_a_core_timeout_is_not_cached(container, conflict_evaluator):
    from tau_policy import PolicyBuild
    from tau_speculation import WorkerTimeout

    def _slow(body, *, timeout=None):
        raise WorkerTimeout("worker gave no answer within 30s")

    conflict_evaluator.validate = lambda text, *, timeout=None: PolicyBuild(
        ok=False, error="Runtime error.", retry=True)
    conflict_evaluator.unsat_core = _slow
    _seed(offers=[_offer_row()])
    layers = _layers(_report(container))
    assert layers["compile"]["retry"] is True
    assert layers["unrealizable"]["retry"] is True
    assert getruleconflict._CACHE == {}


@pytest.mark.parametrize("error", [
    "Syntax Error: Unexpected ')' at 1:22 (22): always ( o5[t] = ((( )",
    "Incompatible type information in i1, expected :bv[8], found :sbf",
])
def test_a_compile_failure_from_the_clause_text_is_cached(
        container, conflict_evaluator, error):
    body = clause_body_v1(RULE)
    conflict_evaluator.fail_build(body, error)
    conflict_evaluator.set_core(body, [])
    _seed(offers=[_offer_row()])
    first = _report(container)
    assert _layers(first)["compile"] == {
        "layer": "compile", "status": "conflict", "detail": error}
    assert first["verdict"] == "conflict"
    assert _report(container) == first
    assert conflict_evaluator.validate_calls == [body]


def test_a_report_of_the_mock_with_no_verdict_is_cached(container, conflict_evaluator):
    _seed(offers=[_offer_row()])
    first = _report(container)
    assert _layers(first)["unrealizable"]["status"] == "unknown"
    assert "retry" not in _layers(first)["unrealizable"]
    assert _report(container) == first
    assert conflict_evaluator.core_calls == [clause_body_v1(RULE)]


def test_a_report_of_an_offer_with_no_clause_is_cached(container, conflict_evaluator):
    bad = "always ( o5[t] = 1 ). always ( o5[t] = 0 )."
    oid = _offer_id(text=bad)
    _seed(offers=[_offer_row(offer_id=oid, rule_text=bad)])
    first = _report(container, oid)
    assert _layers(first)["unrealizable"]["status"] == "unknown"
    assert "retry" not in _layers(first)["unrealizable"]
    assert [(e.data, e.expires) for e in getruleconflict._CACHE.values()] == [
        (first, None)]
    assert _report(container, oid) == first


def test_conflict_report_flags_a_bad_shape(container):
    _seed(offers=[_offer_row(rule_text="always ( o5[t] = 1 ). always ( o5[t] = 0 ).")])
    oid = _offer_id(text="always ( o5[t] = 1 ). always ( o5[t] = 0 ).")
    _seed(offers=[_offer_row(offer_id=oid,
                             rule_text="always ( o5[t] = 1 ). always ( o5[t] = 0 ).")])
    data = _call(getruleconflict, f"getruleconflict {oid}", container)["data"]
    assert data["verdict"] == "conflict"
    assert _layers(data)["shape"]["status"] == "conflict"


def test_conflict_report_flags_a_reserved_domain(container):
    bad = "always ( o9[t]:bv[24] = { #x000001 }:bv[24] )."
    oid = _offer_id(text=bad)
    _seed(offers=[_offer_row(offer_id=oid, rule_text=bad)])
    data = _call(getruleconflict, f"getruleconflict {oid}", container)["data"]
    assert data["verdict"] == "conflict"
    # o9 is caught by the shape screen (not a permitted target stream).
    assert _layers(data)["shape"]["status"] == "conflict"


def test_conflict_report_warns_about_replacing_your_own_clause(container):
    """Accepting replaces an existing clause on the same stream, and there is no
    separate retraction -- the recipient has to be told."""
    _seed(
        offers=[_offer_row()],
        clauses=[{"acceptor_pubkey": B, "target_stream": TARGET,
                  "clause_body": "o5[t]:bv[24] = { #x000001 }:bv[24]"}],
    )
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["registry_collision"]
    assert layer["status"] == "warn"
    assert "REPLACES" in layer["detail"]
    assert data["verdict"] in ("warn", "conflict")


def test_conflict_report_lists_other_acceptors(container):
    _seed(
        offers=[_offer_row()],
        clauses=[{"acceptor_pubkey": C, "target_stream": TARGET,
                  "clause_body": "o5[t]:bv[24] = { #x000001 }:bv[24]"}],
    )
    data = _call(getruleconflict, f"getruleconflict {_offer_id()}", container)["data"]
    layer = _layers(data)["registry_collision"]
    assert layer["other_acceptors"] == [C]


def test_conflict_report_detects_a_width_clash_statically(container):
    """Compared statically on purpose: probing the engine would permanently
    type streams in the live interpreter, which serves consensus."""
    import chain_state

    clashing = "always ( o5[t]:bv[8] = { #x01 }:bv[8] )."
    oid = _offer_id(text=clashing)
    _seed(offers=[_offer_row(offer_id=oid, rule_text=clashing)])
    original = chain_state._application_rules_state
    try:
        chain_state._application_rules_state = (
            "always ( o5[t]:bv[24] = { #x000001 }:bv[24] )."
        )
        data = _call(getruleconflict, f"getruleconflict {oid}", container)["data"]
    finally:
        chain_state._application_rules_state = original

    layer = _layers(data)["bv_widths"]
    assert layer["status"] == "conflict"
    assert layer["findings"][0]["stream"] == "o5"
    assert data["verdict"] == "conflict"


def test_conflict_report_unknown_offer(container):
    _seed(offers=[])
    res = _call(getruleconflict, f"getruleconflict {'ff' * 32}", container)
    assert res["error"]["code"] == "OFFER_UNKNOWN"


def test_conflict_report_validates_the_id(container):
    assert _call(getruleconflict, "getruleconflict", container)["error"]["code"] == "INVALID_PARAMS"
    assert _call(getruleconflict, "getruleconflict abcd", container)["error"]["code"] == "INVALID_PARAMS"
