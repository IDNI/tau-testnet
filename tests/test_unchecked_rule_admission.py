"""No rule text enters the mempool unchecked.

A rule needs a compile before admission. When Tau is not ready, `sendtx` and
`checktx` refuse it with ADMISSION_UNAVAILABLE. Only the test switch
(`tau_manager.is_force_test_enabled()`) skips the compile.
"""
from __future__ import annotations

import hashlib
import importlib
import itertools
import json
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from py_ecc.bls import G2Basic as bls

import chain_state
import config
import db
import tau_admission
import tau_defs
import tau_manager
import tau_native
from commands import checktx, sendtx
from consensus import admission, sender_policy
from consensus.clause_registry import ClauseRegistry
from consensus.facade import TipAdmissionView
from consensus.governance import SharedRuleLimits
from consensus.rule_offers import RuleOffer

SK = bls.KeyGen(b"unchecked_rule_admission_sender")
SENDER = bls.SkToPk(SK).hex()
RULE = "always (o30[t]:bv[24] = i31[t]:bv[24])."
BAD_RULE = "always (o30[t]:bv[24] = i31[t]:bv[16])."
NEW_RULE = "always (o40[t]:bv[24] = i41[t]:bv[24])."
COMPILE_ERROR = "Tau staging compile error: Incompatible type information in o30"


@pytest.fixture
def node(tmp_path, monkeypatch):
    importlib.reload(sendtx)
    prev_path, prev_conn = config.STRING_DB_PATH, db._db_conn
    config.set_database_path(str(tmp_path / "unchecked_rule.sqlite"))
    db._db_conn = None
    db.init_db()
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state.load_genesis("data/genesis.json")
    db.clear_mempool()
    chain_state._balances[SENDER] = 1000
    monkeypatch.setattr(sendtx, "validate_bls_pubkey", lambda *_: None)
    was_ready = tau_manager.tau_ready.is_set()
    yield
    if was_ready:
        tau_manager.tau_ready.set()
    else:
        tau_manager.tau_ready.clear()
    if db._db_conn is not None:
        db._db_conn.close()
    db._db_conn = prev_conn
    config.set_database_path(prev_path)


@pytest.fixture
def switch_off(monkeypatch):
    monkeypatch.setenv("TAU_FORCE_TEST", "0")
    monkeypatch.setattr(tau_manager, "tau_test_mode", False)


def _tx(rule):
    tx = {
        "tx_type": "user_tx",
        "sender_pubkey": SENDER,
        "sequence_number": chain_state.get_sequence_number(SENDER),
        "expiration_time": int(time.time()) + 1000,
        "expire_at_height": 5000,
        "operations": {"0": rule},
        "fee_limit": "50",
    }
    digest = hashlib.sha256(sendtx._get_signing_message_bytes(tx)).digest()
    tx["signature"] = bls.Sign(SK, digest).hex()
    return tx


def _send(tx):
    return sendtx.queue_transaction(json.dumps(tx), propagate=False)


def _check(tx):
    return json.loads(checktx.execute(f"checktx {json.dumps(tx)}", None))


def _check_code(tx):
    env = _check(tx)
    return None if env["status"] == "ok" else env["error"]["code"]


def test_rule_is_refused_while_tau_is_not_ready(node, switch_off):
    tau_manager.tau_ready.clear()
    with patch.object(tau_native, "compile_revisions_isolated_subprocess") as compile_:
        sent = _send(_tx(RULE))
        checked = _check_code(_tx(RULE))
    assert (sent["ok"], sent["code"]) == (False, "ADMISSION_UNAVAILABLE")
    assert checked == "ADMISSION_UNAVAILABLE"
    compile_.assert_not_called()
    assert db.count_mempool_txs() == 0


def test_checktx_runs_the_sendtx_compile_and_gives_its_code(node, switch_off):
    tau_manager.tau_ready.set()
    with patch.object(tau_native, "compile_revisions_isolated_subprocess",
                      return_value=COMPILE_ERROR) as compile_:
        checked = _check(_tx(BAD_RULE))
        sent = _send(_tx(BAD_RULE))
    assert checked["status"] == "error"
    assert checked["error"]["code"] == sent["code"] == "TX_REJECTED"
    assert checked["error"]["message"] == sent["message"]
    assert COMPILE_ERROR in sent["message"]
    assert compile_.call_count == 2
    assert all(call.args[1] == [BAD_RULE] for call in compile_.call_args_list)
    assert db.count_mempool_txs() == 0


def test_test_mode_flag_alone_does_not_skip_the_compile(node, switch_off, monkeypatch):
    tau_manager.tau_ready.set()
    monkeypatch.setattr(tau_manager, "tau_test_mode", True)
    with patch.object(tau_native, "compile_revisions_isolated_subprocess",
                      return_value=COMPILE_ERROR) as compile_:
        sent = _send(_tx(BAD_RULE))
    assert sent["code"] == "TX_REJECTED"
    compile_.assert_called_once()
    assert db.count_mempool_txs() == 0


def test_test_switch_keeps_the_mock_path(node):
    assert tau_manager.is_force_test_enabled()
    tau_manager.tau_ready.clear()
    with patch.object(tau_native, "compile_revisions_isolated_subprocess") as compile_:
        sent = _send(_tx(RULE))
    assert sent["ok"], sent
    compile_.assert_not_called()
    assert db.count_mempool_txs() == 1


def _revisions():
    view = MagicMock(spec=TipAdmissionView)
    view.current_consensus_rules = "o6\no7\n"
    tx = {"rule_revisions": ["always ( o6[t]:bv[16] = { 0 }:bv[16] )."]}
    return admission.stage_and_validate_consensus_revisions(tx, view)


def test_consensus_revision_is_refused_while_tau_is_not_ready(switch_off):
    with patch.object(tau_manager.tau_ready, "is_set", return_value=False), \
            patch.object(tau_native, "compile_revisions_isolated_subprocess") as compile_:
        result = _revisions()
    assert (result.is_valid, result.code) == (False, "ADMISSION_UNAVAILABLE")
    compile_.assert_not_called()


def test_consensus_revision_test_switch_keeps_the_skip():
    assert tau_manager.is_force_test_enabled()
    with patch.object(tau_manager.tau_ready, "is_set", return_value=False), \
            patch.object(tau_native, "compile_revisions_isolated_subprocess") as compile_:
        result = _revisions()
    assert result.is_valid
    compile_.assert_not_called()


def test_consensus_revision_compiles_when_tau_is_ready(switch_off):
    with patch.object(tau_manager.tau_ready, "is_set", return_value=True), \
            patch.object(tau_native, "compile_revisions_isolated_subprocess",
                         return_value="bad revision") as compile_:
        result = _revisions()
    assert not result.is_valid
    assert "bad revision" in result.error
    compile_.assert_called_once()


# --- a new block during the check of a rule text ---

CLAUSE_RULE = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] )."
OTHER_SK = bls.KeyGen(b"unchecked_rule_admission_other__")
OTHER = bls.SkToPk(OTHER_SK).hex()
OFFER = RuleOffer(offerer_pubkey=OTHER, recipient_pubkey=SENDER,
                  rule_text=CLAUSE_RULE, expire_at_height=100)
KINDS = {
    "user_rule": ("user_tx", {"operations": {"0": RULE}}),
    "o5_rule": ("user_tx", {"operations": {"0": CLAUSE_RULE}}),
    "consensus_rule_update": ("consensus_rule_update", {
        "rule_revisions": ["always ( o9[t]:bv[24] = { #x000001 }:bv[24] )."],
        "activate_at_height": 200}),
    "rule_offer": ("rule_offer", {"recipient_pubkey": OTHER, "rule_text": CLAUSE_RULE,
                                  "expire_at_height": 100}),
    "rule_offer_accept": ("rule_offer_accept", {"offer_id": OFFER.offer_id_hex,
                                                "rule_text": CLAUSE_RULE}),
    "rule_change_request": ("rule_change_request", {
        "kind": 1, "rule_text": CLAUSE_RULE, "approvers": {"18": OTHER},
        "expire_at_height": 100}),
}


def _kind_tx(kind, **fields):
    tx_type, own = KINDS[kind]
    tx = _tx("")
    del tx["operations"]
    tx.update({"tx_type": tx_type, **own, **fields})
    digest = hashlib.sha256(sendtx._get_signing_message_bytes(tx)).digest()
    tx["signature"] = bls.Sign(SK, digest).hex()
    return tx


@pytest.fixture
def checks(node, switch_off, monkeypatch):
    """Each rule check of an admission runs the next step, then gives its answer.

    A step is a callable. Its result is the error of the check, or None. The
    last step repeats. `timeouts` holds the time limit of each check.
    """
    state = SimpleNamespace(count=0, steps=[lambda: None], timeouts=[])

    def run(timeout):
        step = state.steps[min(state.count, len(state.steps) - 1)]
        state.count += 1
        state.timeouts.append(timeout)
        return step()

    def builds(_body, *, pool, timeout):
        error = run(timeout)
        return error is None, error or ""

    state.run = run
    tau_manager.tau_ready.set()
    monkeypatch.setattr(tau_native, "compile_revisions_isolated_subprocess",
                        lambda _spec, _revisions, timeout: run(timeout))
    monkeypatch.setattr(sender_policy, "clause_builds", builds)
    monkeypatch.setattr(sendtx, "_preflight_prepared_rule", lambda _rule: None)
    monkeypatch.setattr(TipAdmissionView, "active_validators", property(lambda _self: {SENDER}))
    monkeypatch.setattr(TipAdmissionView, "approval_slots_active", property(lambda _self: True))
    monkeypatch.setattr(TipAdmissionView, "get_offer", lambda _self, _id: {
        "offer_id": OFFER.offer_id_hex, "offerer_pubkey": OTHER, "recipient_pubkey": SENDER,
        "rule_text": CLAUSE_RULE, "expire_at_height": 100, "status": "offered"})
    return state


@pytest.fixture
def new_block(monkeypatch):
    """Publish a new head. `rule` is a rule that the block adds."""
    heads = itertools.count(1)

    def publish(rule=None):
        with chain_state.admission_window():
            if rule is not None:
                monkeypatch.setattr(chain_state, "_application_rules_state",
                                    chain_state._application_rules_state + "\n" + rule)
            monkeypatch.setattr(chain_state, "_canonical_head_hash", f"block-{next(heads)}")

    return publish


@pytest.mark.parametrize("kind", KINDS)
def test_a_block_with_the_same_rules_keeps_the_verdict(checks, new_block, kind):
    checks.steps = [new_block]
    sent = _send(_kind_tx(kind))
    assert sent["ok"], sent
    assert checks.count == 1
    assert db.count_mempool_txs() == 1


@pytest.mark.parametrize("kind", KINDS)
def test_a_block_that_changes_the_rules_starts_a_second_check(checks, new_block, kind):
    checks.steps = [lambda: new_block(NEW_RULE), lambda: None]
    sent = _send(_kind_tx(kind))
    assert sent["ok"], sent
    assert checks.count == 2
    assert db.count_mempool_txs() == 1


@pytest.mark.parametrize("kind", KINDS)
def test_the_new_rules_can_refuse_the_rule(checks, new_block, kind):
    checks.steps = [lambda: new_block(NEW_RULE), lambda: COMPILE_ERROR]
    sent = _send(_kind_tx(kind))
    assert (sent["ok"], sent["code"]) == (False, "TX_REJECTED"), sent
    assert COMPILE_ERROR in sent["message"]
    assert checks.count == 2
    assert db.count_mempool_txs() == 0


@pytest.mark.parametrize("kind", KINDS)
def test_a_new_rule_at_each_check_ends_the_admission(checks, new_block, kind):
    checks.steps = [lambda: new_block(NEW_RULE)]
    sent = _send(_kind_tx(kind))
    assert (sent["ok"], sent["code"]) == (False, "ADMISSION_UNAVAILABLE"), sent
    assert "rules changed" in sent["message"]
    assert checks.count == 3
    assert db.count_mempool_txs() == 0


def _state_change(name):
    lifecycle = chain_state._lifecycle_manager
    if name == "consensus_rules":
        return chain_state, "_consensus_rules_state", "always ( o9[t]:bv[24] = { 2 }:bv[24] )."
    if name == "activation_of_the_same_text":
        return chain_state, "_active_consensus_id", "0123456789abcdef"
    if name == "repeated_rule":
        return lifecycle, "shared_rule_count", lifecycle.shared_rule_count + 1
    if name == "rule_limits":
        return lifecycle, "shared_rule_limits", SharedRuleLimits(occurrences=1)
    if name == "eligibility_mode":
        return lifecycle, "eligibility_mode", "tau_validator_set"
    if name == "approval_slots":
        return lifecycle, "approval_slots_active", not lifecycle.approval_slots_active
    if name == "validators":
        return lifecycle, "active_validators", {OTHER}
    raise AssertionError(name)


@pytest.mark.parametrize("name", [
    "consensus_rules", "activation_of_the_same_text", "repeated_rule", "rule_limits",
    "eligibility_mode", "approval_slots", "validators"])
def test_each_input_of_the_verdict_starts_a_second_check(checks, new_block, monkeypatch, name):
    def change():
        monkeypatch.setattr(*_state_change(name))
        new_block()

    checks.steps = [change, lambda: None]
    sent = _send(_kind_tx("user_rule"))
    assert sent["ok"], sent
    assert checks.count == 2


def _new_clause(monkeypatch, owner, index):
    book = chain_state._lifecycle_manager.rule_offers
    clauses = dict(book.accepted_clauses.items())
    body = "300" if tau_defs.is_setting_index(index) else "o5[t]:bv[24] = { #x000001 }:bv[24]"
    clauses[(owner, index)] = body
    monkeypatch.setattr(book, "_accepted_clauses", ClauseRegistry(clauses))


@pytest.mark.parametrize("index", [
    tau_defs.policy_part_index(2), tau_defs.authority_index(1), tau_defs.authority_index(2, 3),
    tau_defs.escape_delay_index(0, 1), tau_defs.escape_delay_index(4, 0)])
@pytest.mark.parametrize("owner, count", [(SENDER, 2), (OTHER, 1)])
def test_only_a_clause_of_the_sender_starts_a_second_check(
        checks, new_block, monkeypatch, owner, count, index):
    def change():
        _new_clause(monkeypatch, owner, index)
        new_block()

    checks.steps = [change, lambda: None]
    sent = _send(_kind_tx("o5_rule"))
    assert sent["ok"], sent
    assert checks.count == count


def test_the_rule_check_lists_each_kind_of_account_entry():
    holds_a_rule = (tau_defs.policy_part, tau_defs.authority_slot, tau_defs.escape_delay_slot)
    starts = (0, tau_defs.ESCAPE_DELAY_INDEX_BASE, tau_defs.PART_CHAIN_INDEX_BASE,
              tau_defs.POLICY_PART_INDEX_BASE)
    expected = sorted(index for start in starts for index in range(start, start + 0x10000)
                      if any(slot(index) is not None for slot in holds_a_rule))
    assert sorted(chain_state._account_clause_indices()) == expected


@pytest.mark.parametrize("patch_, count", [({"approval_slots_active": True}, 2),
                                           ({"vote_quorum": "majority"}, 1)])
def test_the_slot_audit_depends_on_the_clauses_of_each_account(
        checks, new_block, monkeypatch, patch_, count):
    def change():
        _new_clause(monkeypatch, OTHER, tau_defs.policy_part_index(1))
        new_block()

    checks.steps = [change, lambda: None]
    sent = _send(_kind_tx("consensus_rule_update", host_contract_patch=patch_))
    assert sent["ok"], sent
    assert checks.count == count


def test_a_rebuild_during_the_check_starts_a_second_check(checks, new_block):
    """The check can read the state in the middle of the rebuild."""
    def rebuild():
        with chain_state._committed_state_held():
            pass
        new_block()

    checks.steps = [rebuild, lambda: None]
    sent = _send(_kind_tx("user_rule"))
    assert sent["ok"], sent
    assert checks.count == 2


# --- a rebuild that still runs ---

HELD_KINDS = [kind for kind in KINDS if kind != "user_rule"]


@pytest.fixture
def rebuild():
    """A rebuild that starts and ends at the calls of a test. `replay` starts
    one that did not swap yet, `start` one that is in its swap."""
    holds = []

    def replay():
        holds.append(chain_state._committed_state_held())
        holds[-1].__enter__()

    def start():
        replay()
        chain_state._block_rule_checks()

    def end():
        holds.pop().__exit__(None, None, None)

    yield SimpleNamespace(replay=replay, start=start, end=end)
    while holds:
        end()


@pytest.fixture
def isolated(checks, monkeypatch):
    """The rule check of a node with isolated admission: it reads the journal.
    The value is the real `step_multi`, which this fixture replaces."""
    def revise(self, _rule_text):
        error = checks.run(self.budget)
        return {"accepted": error is None, "diagnostics": error}

    real_step = sendtx._AdmissionTau.step_multi
    monkeypatch.setattr(tau_admission, "enabled", lambda: True)
    monkeypatch.setattr(sendtx._AdmissionTau, "revise", revise)
    monkeypatch.setattr(sendtx._AdmissionTau, "step_multi",
                        lambda *_a, **_kw: {1: "0", 5: "1", 8: "0", 9: "0"})
    return real_step


def _assert_refused_for_a_reorg(sent):
    assert (sent["ok"], sent["code"]) == (False, "ADMISSION_UNAVAILABLE"), sent
    assert "A reorg runs" in sent["message"] and "resubmit" in sent["message"]
    assert db.count_mempool_txs() == 0


@pytest.mark.parametrize("error, code", [(None, None), (COMPILE_ERROR, "TX_REJECTED")])
def test_a_replay_before_its_swap_keeps_the_verdict(checks, isolated, rebuild, error, code):
    """The stored journal stays at the held head until the swap."""
    checks.steps = [lambda: error]
    rebuild.replay()
    sent = _send(_kind_tx("user_rule"))
    assert sent.get("code") == code, sent
    assert checks.count == 1
    assert db.count_mempool_txs() == (code is None)


@pytest.mark.parametrize("ends", [False, True])
def test_a_replay_with_no_swap_during_the_check_keeps_the_verdict(
        checks, isolated, rebuild, ends):
    """A replay that aborts wrote nothing that the check reads."""
    def during():
        rebuild.replay()
        if ends:
            rebuild.end()

    checks.steps = [during]
    sent = _send(_kind_tx("user_rule"))
    assert sent["ok"], sent
    assert checks.count == 1


def test_a_check_from_the_replay_into_the_swap_gives_no_verdict(checks, isolated, rebuild):
    checks.steps = [lambda: chain_state._block_rule_checks()]
    rebuild.replay()
    _assert_refused_for_a_reorg(_send(_kind_tx("user_rule")))
    assert checks.count == 1


def test_a_rebuild_before_the_check_saves_the_replay(checks, isolated, rebuild):
    rebuild.start()
    _assert_refused_for_a_reorg(_send(_kind_tx("user_rule")))
    assert checks.count == 0

    rebuild.end()
    assert _send(_kind_tx("user_rule"))["ok"], "the same bytes pass after the reorg"
    assert checks.count == 1


@pytest.mark.parametrize("error", [None, COMPILE_ERROR])
def test_a_rebuild_that_starts_during_the_check_gives_no_verdict(
        checks, isolated, rebuild, error):
    def start():
        rebuild.start()
        return error

    checks.steps = [start]
    _assert_refused_for_a_reorg(_send(_kind_tx("user_rule")))
    assert checks.count == 1


@pytest.mark.parametrize("before", [True, False])
def test_a_rebuild_stops_the_preflight_on_the_in_process_engine(
        checks, rebuild, monkeypatch, before):
    """The replay itself runs on that engine, so no swap is needed. The compile
    on the held text runs first, and its refusal is a verdict."""
    preflights = []
    monkeypatch.setattr(sendtx, "_preflight_prepared_rule", preflights.append)
    if before:
        rebuild.replay()
    else:
        checks.steps = [rebuild.replay]
    _assert_refused_for_a_reorg(_send(_kind_tx("user_rule")))
    assert (checks.count, preflights) == (1, [])

    checks.steps = [lambda: COMPILE_ERROR]
    assert _send(_kind_tx("user_rule"))["code"] == "TX_REJECTED"


def test_a_rebuild_that_starts_during_the_preflight_gives_no_verdict(
        checks, rebuild, monkeypatch):
    monkeypatch.setattr(sendtx, "_preflight_prepared_rule", lambda _rule: rebuild.replay())
    _assert_refused_for_a_reorg(_send(_kind_tx("user_rule")))


def test_a_second_rebuild_after_one_that_ended_gives_no_verdict(checks, isolated, rebuild):
    def one_ends_and_one_starts():
        rebuild.start()
        rebuild.end()
        rebuild.start()

    checks.steps = [one_ends_and_one_starts]
    _assert_refused_for_a_reorg(_send(_kind_tx("user_rule")))
    assert checks.count == 1


@pytest.mark.parametrize("error, code", [(None, None), (COMPILE_ERROR, "TX_REJECTED")])
def test_a_refusal_across_a_rebuild_that_ended_is_checked_again(
        checks, isolated, rebuild, error, code):
    def across():
        rebuild.start()
        rebuild.end()
        return COMPILE_ERROR

    checks.steps = [across, lambda: error]
    sent = _send(_kind_tx("user_rule"))
    assert sent.get("code") == code, sent
    assert checks.count == 2


@pytest.mark.parametrize("kind", HELD_KINDS)
@pytest.mark.parametrize("before", [True, False])
def test_a_rule_check_on_the_held_state_ignores_a_running_rebuild(checks, rebuild, kind, before):
    """A refusal of the rule check stays. The fee query of a kind that pays a
    fee needs the journal, so only a revision enters the mempool."""
    if before:
        rebuild.start()

    def refuse():
        if not before:
            rebuild.start()
        return COMPILE_ERROR

    checks.steps = [refuse, lambda: None]
    assert _send(_kind_tx(kind))["code"] == "TX_REJECTED"
    assert checks.count == 1
    sent = _send(_kind_tx(kind))
    assert checks.count == 2
    if kind == "consensus_rule_update":
        assert sent["ok"], sent
        assert db.count_mempool_txs() == 1
    else:
        _assert_refused_for_a_reorg(sent)


@pytest.mark.parametrize("kind", HELD_KINDS)
def test_a_rebuild_that_ended_starts_a_second_check_of_each_kind(checks, rebuild, kind):
    """Another rebuild runs at the window of a revision, and the first one still
    counts. It would refuse the fee query of each other kind."""
    def one_ends_and_one_starts():
        rebuild.start()
        rebuild.end()
        if kind == "consensus_rule_update":
            rebuild.start()

    checks.steps = [one_ends_and_one_starts, lambda: None]
    sent = _send(_kind_tx(kind))
    assert sent["ok"], sent
    assert checks.count == 2


STEP_OPERATIONS = {
    "transfer": {"1": [[SENDER, OTHER, "100"]]},
    "custom input": {"17": "7"},
    "fee only": {},
}


@pytest.fixture
def steps(isolated, monkeypatch):
    """The Tau steps of a node with isolated admission. `run` gives the fee of a step."""
    state = SimpleNamespace(count=0, run=lambda: "3")

    def step(inputs, recheck):
        state.count += 1
        return {1: str(inputs.get(1, "0")), 5: "1", 8: "0", 9: state.run()}

    monkeypatch.setattr(sendtx._AdmissionTau, "step_multi", isolated)
    monkeypatch.setattr(sendtx._AdmissionTau, "_ctx", lambda _self: SimpleNamespace(step=step))
    monkeypatch.setattr(sendtx, "_sender_clause_blocks", lambda *_a: (False, ""))
    return state


@pytest.mark.parametrize("name", STEP_OPERATIONS)
def test_a_rebuild_before_a_tau_step_saves_the_step(steps, rebuild, name):
    tx = _kind_tx("user_rule", operations=STEP_OPERATIONS[name])
    rebuild.start()
    _assert_refused_for_a_reorg(_send(tx))
    assert steps.count == 0
    rebuild.end()
    assert _send(tx)["ok"], "the same bytes pass after the reorg"


@pytest.mark.parametrize("fee", ["3", "60"])
@pytest.mark.parametrize("name", STEP_OPERATIONS)
def test_a_rebuild_that_starts_during_a_tau_step_gives_no_verdict(steps, rebuild, name, fee):
    def start():
        rebuild.start()
        return fee

    steps.run = start
    _assert_refused_for_a_reorg(
        _send(_kind_tx("user_rule", operations=STEP_OPERATIONS[name])))
    assert steps.count == 1


@pytest.mark.parametrize("first, last, code", [
    ("2", "3", None), ("60", "3", None), ("2", "60", "FEE_LIMIT_TOO_LOW")])
@pytest.mark.parametrize("name", STEP_OPERATIONS)
def test_a_rebuild_across_a_tau_step_starts_a_second_check(
        steps, rebuild, name, first, last, code):
    """The verdict and the fee of the row come from the last check."""
    def across():
        rebuild.start()
        rebuild.end()
        steps.run = lambda: last
        return first

    steps.run = across
    sent = _send(_kind_tx("user_rule", operations=STEP_OPERATIONS[name]))
    assert sent.get("code") == code, sent
    if code is None:
        assert db.get_mempool_entry(sent["tx_hash"])["estimated_fee"] == 3


@pytest.mark.parametrize("name", STEP_OPERATIONS)
def test_a_rebuild_stops_each_step_of_the_in_process_engine(checks, rebuild, monkeypatch, name):
    """The replay itself runs on that engine, so no swap is needed."""
    fed = []
    monkeypatch.setattr(tau_manager, "communicate_with_tau", lambda **kw: fed.append(kw))
    monkeypatch.setattr(tau_manager, "communicate_with_tau_multi", lambda **kw: fed.append(kw))
    rebuild.replay()
    _assert_refused_for_a_reorg(
        _send(_kind_tx("user_rule", operations=STEP_OPERATIONS[name])))
    assert fed == []


def test_the_plain_checktx_keeps_its_verdict_during_a_rebuild(checks, rebuild):
    """It compiles on the held rules text and reads no journal."""
    rebuild.start()
    assert _check_code(_kind_tx("user_rule")) is None
    checks.steps = [lambda: COMPILE_ERROR]
    assert _check_code(_kind_tx("user_rule")) == "TX_REJECTED"
    assert checks.count == 2


@pytest.mark.parametrize("rule", [None, NEW_RULE])
def test_a_block_that_takes_the_sequence_number_ends_the_admission(
        checks, new_block, monkeypatch, rule):
    def take():
        monkeypatch.setitem(chain_state._sequence_numbers, SENDER, 1)
        new_block(rule)

    checks.steps = [take]
    sent = _send(_kind_tx("user_rule"))
    assert (sent["ok"], sent["code"]) == (False, "INVALID_SEQUENCE"), sent
    assert "during admission" in sent["message"]
    assert checks.count == 1
    assert db.count_mempool_txs() == 0


def test_a_block_that_takes_the_balance_ends_the_admission(checks, new_block, monkeypatch):
    real_id = sendtx._compute_transaction_message_id

    def take_before_the_window(payload):
        monkeypatch.setitem(chain_state._balances, SENDER, 5)
        new_block()
        return real_id(payload)

    monkeypatch.setattr(sendtx, "_compute_transaction_message_id", take_before_the_window)
    monkeypatch.setattr(tau_manager, "communicate_with_tau_multi",
                        lambda **_kw: {1: "100", 5: "1", 8: "0", 9: "0"})
    monkeypatch.setattr(sendtx, "_sender_clause_blocks", lambda *_a: (False, ""))
    sent = _send(_kind_tx("user_rule", operations={
        "0": RULE, "1": [[SENDER, OTHER, "100"]]}))
    assert (sent["ok"], sent["code"]) == (False, "ADMISSION_UNAVAILABLE"), sent
    assert "chain head changed" in sent["message"]
    assert checks.count == 1
    assert db.count_mempool_txs() == 0


def test_no_second_check_starts_without_time_for_it(checks, new_block, monkeypatch):
    monkeypatch.setattr(config, "ADMISSION_BUDGET", 0.5)

    def slow():
        time.sleep(0.3)
        new_block(NEW_RULE)

    checks.steps = [slow, lambda: None]
    sent = _send(_kind_tx("user_rule"))
    assert (sent["ok"], sent["code"]) == (False, "ADMISSION_UNAVAILABLE"), sent
    assert checks.count == 1
    assert db.count_mempool_txs() == 0


@pytest.mark.parametrize("kind", KINDS)
def test_all_checks_of_one_admission_share_one_time_budget(checks, new_block, kind):
    def slow():
        time.sleep(0.2)
        new_block(NEW_RULE)

    checks.steps = [slow, slow, lambda: None]
    sent = _send(_kind_tx(kind))
    assert sent["ok"], sent
    full = tau_native.admission_compile_timeout()
    first, second, third = checks.timeouts
    assert first == full
    assert second <= full - 0.2
    assert third <= full - 0.4


def test_a_second_check_that_runs_out_of_time_does_not_blame_the_rule(checks, new_block):
    def out_of_time():
        raise tau_native.RuleCompileTimeout("late")

    checks.steps = [lambda: new_block(NEW_RULE), out_of_time]
    sent = _send(_kind_tx("user_rule"))
    assert (sent["ok"], sent["code"]) == (False, "ADMISSION_UNAVAILABLE"), sent
    assert checks.count == 2

    checks.count, checks.steps = 0, [out_of_time]
    assert _send(_kind_tx("user_rule"))["code"] == "ADMISSION_TIMEOUT"


def test_the_deadline_bounds_each_step_and_ends_with_the_check():
    full = tau_native.admission_compile_timeout()
    tau = sendtx._AdmissionTau()
    with tau_native.admission_deadline(time.monotonic() + full / 2):
        early = tau.budget
        time.sleep(0.1)
        assert 0 < tau.budget < early <= full / 2
    with tau_native.admission_deadline(time.monotonic() - 1):
        assert tau.budget == 0
    assert tau.budget == tau_native.admission_compile_timeout() == full


def test_the_preflight_of_the_prepared_rule_has_the_admission_bound(monkeypatch):
    import tau_preflight
    limits = []

    def preflight(_baseline, _rule, *, context, timeout):
        limits.append(timeout)
        return SimpleNamespace(verdict=tau_preflight.ADMIT)

    monkeypatch.setattr(tau_preflight, "preflight_rule", preflight)
    monkeypatch.setattr(sendtx, "_test_mode_was_requested", lambda: False)
    monkeypatch.setattr(tau_manager, "tau_direct_interface", object())
    monkeypatch.setattr(tau_manager, "last_known_tau_spec", RULE)
    monkeypatch.setattr(tau_manager, "_prepare_rule_for_tau",
                        lambda rule: SimpleNamespace(runtime_text=rule))
    assert sendtx._preflight_prepared_rule(RULE) is None
    with tau_native.admission_deadline(time.monotonic() + 5):
        assert sendtx._preflight_prepared_rule(RULE) is None
    assert limits[0] == tau_native.admission_compile_timeout()
    assert limits[1] <= 5


# --- a draft with a rule ---

def test_a_draft_with_a_rule_gets_the_compile_of_the_node(checks):
    draft = _kind_tx("user_rule")
    del draft["signature"]
    assert _check(draft)["status"] == "ok"
    checks.steps = [lambda: COMPILE_ERROR]
    env = _check(draft)
    assert env["error"]["code"] == "TX_REJECTED"
    assert COMPILE_ERROR in env["error"]["message"]
    assert "signature" in env["error"]["details"]["checks_skipped"]
    assert checks.count == 2
    assert db.count_mempool_txs() == 0


def test_transaction_with_no_rule_text_survives_a_moved_head(node, monkeypatch):
    tx = _tx("")
    monkeypatch.setattr(chain_state, "get_committed_head_hash",
                        iter(["old"] + ["moved"] * 10).__next__)
    sent = _send(tx)
    assert sent["ok"], sent
    assert db.count_mempool_txs() == 1


@pytest.mark.parametrize("tx_type, operations, data, carries", [
    ("user_tx", {"0": RULE}, {}, True),
    ("user_tx", {"0": "  "}, {}, False),
    ("user_tx", {"0": 5}, {}, False),
    ("user_tx", {"1": []}, {}, False),
    ("consensus_rule_update", {}, {}, True),
    ("consensus_rule_vote", {}, {}, False),
    (sendtx.TX_TYPE_RULE_OFFER, {}, {"clause_body": "always o5[t] = 0."}, True),
    (sendtx.TX_TYPE_RULE_OFFER_ACCEPT, {}, {"clause_body": "always o5[t] = 0."}, True),
    (sendtx.TX_TYPE_RULE_CHANGE_REQUEST, {}, {"clause_body": "always o5[t] = 0."}, True),
    (sendtx.TX_TYPE_RULE_CHANGE_REQUEST, {}, {}, False),
])
def test_carries_rule_text(tx_type, operations, data, carries):
    admission_eval = MagicMock(data=data)
    assert sendtx._carries_rule_text(tx_type, operations, admission_eval) is carries
