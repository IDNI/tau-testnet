"""The unrealizable layer of getruleconflict, and the stream widths that policy
builds leave in a worker, against the real engine."""
import json
import os
import types

import pytest

import db
import tau_policy
from commands import getruleconflict
from consensus import sender_policy
from consensus.serialization import compute_offer_id
from stream_text import bare, ref


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TIMEOUT = 120.0

I1_16, O5_16 = ref("transfer.amount", width=16), ref("policy", width=16)
GUARD = f"({I1_16} > {{100}}:bv[16] -> {O5_16} = {{1}}:bv[16])"
CLASH = f"{GUARD} && {O5_16} = {{0}}:bv[16]"
NO_CLASH = f"{GUARD} && {ref('block_valid')} = {{0}}:bv[16]"
# The engine prints this core: a pin of its text, so it keeps its fixed text.
CLASH_CORE = (
    "always (i1[t]:bv[16] > { 100 }:bv[16] -> o5[t]:bv[16] = { 1 }:bv[16])",
    "always o5[t]:bv[16] = { 0 }:bv[16]",
)
WIDE_RULE = (f"({ref('transfer.amount')} > {{ #x000000 }}:bv[24]) ? "
             f"({ref('policy')} = {{ #x000000 }}:bv[24]) : "
             f"({ref('policy')} = {{ #x000001 }}:bv[24])")
A = "aa" * 48
B = "bb" * 48


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _evaluator(pool):
    return tau_policy.PolicyEvaluator(pool=pool, cwd=REPO, env=_env(), timeout=TIMEOUT)


@pytest.fixture
def evaluator():
    ev = _evaluator("conflict")
    yield ev
    ev.close()


@pytest.fixture
def admission():
    ev = _evaluator("admission")
    yield ev
    ev.close()


def test_the_issue_clash_gives_both_conjuncts(evaluator):
    result = evaluator.unsat_core(CLASH, timeout=TIMEOUT)
    assert result.core == CLASH_CORE
    assert result.warnings == ()


def test_the_same_spec_on_another_stream_has_no_clash(evaluator):
    result = evaluator.unsat_core(NO_CLASH, timeout=TIMEOUT)
    assert result.core == ()
    assert result.warnings == ()


def test_a_core_call_leaves_no_stream_width_for_the_next_build(evaluator):
    # The next conflict check builds its clause in the same pool, so a bv[16]
    # core call must not stop a later bv[24] clause from building there.
    assert evaluator.unsat_core(CLASH, timeout=TIMEOUT).core == CLASH_CORE
    build = evaluator.validate(WIDE_RULE, timeout=TIMEOUT)
    assert build.ok, build.error
    assert build.built


@pytest.mark.parametrize("warm", [False, True])
def test_a_failed_build_leaves_no_stream_width_for_the_next_build(admission, warm):
    # The bv[16] clause fails to build in the admission worker. Later bv[24]
    # clauses of the same pool must still build, also in a worker with no
    # good build before.
    if warm:
        assert admission.validate(WIDE_RULE, timeout=TIMEOUT).built
    assert not admission.validate(CLASH, timeout=TIMEOUT).ok
    for rule in (WIDE_RULE.replace("#x000001", "#x000003"),
                 WIDE_RULE.replace("#x000001", "#x000004")):
        build = admission.validate(rule, timeout=TIMEOUT)
        assert build.ok, build.error
        assert build.built


def test_a_spec_that_does_not_parse_gets_no_verdict(evaluator):
    result = evaluator.unsat_core("o5[t] = (((", timeout=TIMEOUT)
    assert result.core is None
    assert "Syntax Error" in result.error
    assert result.retry is False


def _seed_offer(body):
    rule = f"always ( {body} )."
    offer_id = compute_offer_id(
        offerer_pubkey=A, recipient_pubkey=B, rule_text=rule, expire_at_height=500,
    ).hex()
    db.save_canonical_state_atomically(
        "head", 1, {}, {}, "", "", "", [], [], [], [],
        rule_offers=[{"offer_id": offer_id, "offerer_pubkey": A,
                      "recipient_pubkey": B, "rule_text": rule,
                      "expire_at_height": 500, "status": "offered"}],
        rule_clauses=[],
    )
    return offer_id


def _ask(offer_id):
    resp = json.loads(getruleconflict.execute(
        f"getruleconflict {offer_id}", types.SimpleNamespace(db=db)))
    return resp["data"]


def _check_the_clash(evaluators):
    offer_id = _seed_offer(CLASH)
    for pool, ev in evaluators.items():
        sender_policy.set_evaluator(pool, ev)
    getruleconflict._CACHE.clear()
    try:
        return _ask(offer_id)
    finally:
        for pool in evaluators:
            sender_policy.set_evaluator(pool, None)
        getruleconflict._CACHE.clear()


@pytest.mark.parametrize("body", [CLASH, f"{O5_16} = {bare('transfer.amount')}:sbf"])
def test_a_clause_that_does_not_build_by_its_text_gives_a_cached_conflict(
        temp_database, evaluator, body):
    offer_id = _seed_offer(body)
    sender_policy.set_evaluator("conflict", evaluator)
    getruleconflict._CACHE.clear()
    try:
        first = _ask(offer_id)
        spawns = evaluator.stats()["spawns"]
        second = _ask(offer_id)
        assert evaluator.stats()["spawns"] == spawns
    finally:
        sender_policy.set_evaluator("conflict", None)
        getruleconflict._CACHE.clear()
    compile_layer = next(x for x in first["layers"] if x["layer"] == "compile")
    assert compile_layer["status"] == "conflict"
    assert not any("retry" in layer for layer in first["layers"])
    assert first["verdict"] == "conflict"
    assert second == first


def _assert_the_clash(data):
    layers = {layer["layer"]: layer for layer in data["layers"]}
    assert layers["compile"]["status"] == "conflict"
    assert layers["unrealizable"]["status"] == "conflict"
    assert tuple(layers["unrealizable"]["core"]) == CLASH_CORE
    assert data["verdict"] == "conflict"


def test_getruleconflict_reports_the_clash(temp_database, evaluator):
    _assert_the_clash(_check_the_clash({"conflict": evaluator}))


def test_a_conflict_check_leaves_the_admission_worker_as_it_was(
        temp_database, evaluator, admission):
    assert admission.validate(WIDE_RULE, timeout=TIMEOUT).built
    pid, before = admission.worker_pid(), admission.stats()
    _assert_the_clash(_check_the_clash({"conflict": evaluator, "admission": admission}))
    after = admission.stats()
    assert admission.worker_pid() == pid
    for field in ("live", "builds", "spawns", "recycles", "widths"):
        assert after[field] == before[field], field
    assert evaluator.stats()["spawns"] >= 1
    other = WIDE_RULE.replace("#x000001", "#x000002")
    build = admission.validate(other, timeout=TIMEOUT)
    assert build.ok, build.error
    assert build.built
