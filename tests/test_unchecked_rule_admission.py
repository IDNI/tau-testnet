"""No rule text enters the mempool unchecked.

A rule needs a compile before admission. When Tau is not ready, `sendtx` and
`checktx` refuse it with ADMISSION_UNAVAILABLE. Only the test switch
(`tau_manager.is_force_test_enabled()`) skips the compile.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import time
from unittest.mock import MagicMock, patch

import pytest
from py_ecc.bls import G2Basic as bls

import chain_state
import config
import db
import tau_manager
import tau_native
from commands import checktx, sendtx
from consensus import admission
from consensus.facade import TipAdmissionView

SK = bls.KeyGen(b"unchecked_rule_admission_sender")
SENDER = bls.SkToPk(SK).hex()
RULE = "always (o30[t]:bv[24] = i31[t]:bv[24])."
BAD_RULE = "always (o30[t]:bv[24] = i31[t]:bv[16])."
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


def _head_moves_at_compile(monkeypatch):
    """The committed head changes while the rule compiles."""
    moved = []
    head = chain_state.get_committed_head_hash()
    monkeypatch.setattr(chain_state, "get_committed_head_hash",
                        lambda: "moved" if moved else head)
    return MagicMock(side_effect=lambda *_a, **_k: moved.append(True))


def test_rule_checked_on_an_old_head_is_refused(node, switch_off, monkeypatch):
    tau_manager.tau_ready.set()
    compile_ = _head_moves_at_compile(monkeypatch)
    monkeypatch.setattr(sendtx, "_preflight_prepared_rule", lambda _rule: None)
    with patch.object(tau_native, "compile_revisions_isolated_subprocess", compile_):
        sent = _send(_tx(RULE))
    compile_.assert_called_once()
    assert (sent["ok"], sent["code"]) == (False, "ADMISSION_UNAVAILABLE")
    assert "chain head changed" in sent["message"]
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
