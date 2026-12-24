"""A read query that takes a public key as an address.

The node answers only for 96 lowercase hex digits, the form of a key in a
transaction. The clients strip and lowercase a typed address before the query.
"""
import json
import types
from unittest.mock import patch

import pytest

import chain_state
import db
from commands import (
    getaccountstate,
    getapprovalrequests,
    getapprovalslots,
    getbalance,
    getretractables,
    getruleoffers,
    getsequence,
    history,
)
from commands.address import ADDRESS_ERROR
from test_cli_tx import _run_cli
from test_signer_key_lowercase import _mixed
import wallet

KEY = "ab" * 48
OTHER = "cd" * 48
OK = '{"status":"ok","command":"x","data":{}}'

COMMANDS = {
    "getbalance": getbalance,
    "getsequence": getsequence,
    "getaccountstate": getaccountstate,
    "history": history,
    "getapprovalrequests": getapprovalrequests,
    "getapprovalslots": getapprovalslots,
    "getretractables": getretractables,
    "getruleoffers": getruleoffers,
}
SPELLINGS = {
    "upper": str.upper,
    "mixed": _mixed,
    "white-space": lambda key: key[:48] + " " + key[48:],
}


@pytest.fixture()
def container():
    return types.SimpleNamespace(db=db, chain_state=chain_state)


def _call(name, address, container):
    return json.loads(COMMANDS[name].execute(f"{name} {address}", container))


# --- the node ---------------------------------------------------------------

@pytest.mark.parametrize("form", list(SPELLINGS))
@pytest.mark.parametrize("name", list(COMMANDS))
def test_node_refuses_another_spelling_of_the_key(temp_database, container, name, form):
    resp = _call(name, SPELLINGS[form](KEY), container)
    assert resp["status"] == "error", resp
    assert resp["error"]["code"] == "INVALID_PARAMS"
    if form != "white-space":
        assert resp["error"]["message"] == ADDRESS_ERROR


def _account(monkeypatch):
    monkeypatch.setitem(chain_state._balances, KEY, 1000)
    monkeypatch.setitem(chain_state._sequence_numbers, KEY, 3)
    payload = {
        "tx_type": "user_tx", "sender_pubkey": KEY, "sequence_number": 3,
        "expiration_time": 9999999999, "expire_at_height": 5000,
        "operations": {"1": [[KEY, OTHER, "5"]]}, "fee_limit": "0",
        "signature": "00" * 48,
    }
    db.add_mempool_tx(json.dumps(payload), "tx1", 1_700_000_000_000)


def test_node_answers_the_account_of_the_lowercase_key(temp_database, container,
                                                        monkeypatch):
    _account(monkeypatch)
    assert _call("getbalance", KEY, container)["data"]["balance"] == "1000"
    assert _call("getsequence", KEY, container)["data"]["sequence_number"] == 4
    assert _call("getaccountstate", KEY, container)["data"]["chain_balance"] == "1000"
    for name in ("history", "getretractables", "getruleoffers"):
        resp = _call(name, KEY, container)
        assert resp["status"] == "ok", resp
        assert resp["data"]["address"] == KEY


@pytest.mark.parametrize("name", ["getapprovalrequests", "getapprovalslots"])
def test_node_approval_reads_take_the_lowercase_key(temp_database, container, name):
    # With approvals not active, the check after the address check refuses.
    resp = _call(name, KEY, container)
    assert resp["error"]["code"] == "FEATURE_INACTIVE", resp


# --- the CLI -----------------------------------------------------------------

CLI_QUERIES = {
    "balance": (["balance", "{}"], "getbalance {}"),
    "sequence": (["sequence", "{}"], "getsequence {}"),
    "history": (["history", "{}"], "history {}"),
    "approval-list": (["approval", "list", "{}"], "getapprovalrequests {} all"),
    "approval-slots": (["approval", "slots", "{}"], "getapprovalslots {}"),
    "approval-preview": (["approval", "preview", "{}", "--to", OTHER, "--amount", "5"],
                         "getapprovalslots {}"),
    "policy-guard-show": (["policy", "guard", "show", "{}"], "getruleoffers {} all"),
    "retractable-list": (["retractable", "list", "--address", "{}"],
                         "getretractables {} all"),
    "rule-list": (["rule", "list", "{}"], "getruleoffers {} all"),
}


@pytest.mark.parametrize("form", list(SPELLINGS) + ["outer-space"])
@pytest.mark.parametrize("query", list(CLI_QUERIES))
def test_cli_sends_the_lowercase_key(query, form):
    argv, expected = CLI_QUERIES[query]
    spell = {**SPELLINGS, "outer-space": lambda key: " \t" + key.upper() + " \n"}[form]
    typed = spell(KEY)
    recorded = []
    rc, _, err = _run_cli([a.format(typed) for a in argv],
                          send_responses=[OK, OK], recorded=recorded)
    if form == "white-space":
        assert rc == 4
        assert "address must be a public key of 96 hex digits" in err
        assert recorded == []
    else:
        assert rc == 0, err
        assert recorded[0] == expected.format(KEY)


@pytest.mark.parametrize("argv,label", [
    (["balance", "ab cd"], "address"),
    (["retractable", "list", "--address", "ab cd"], "--address"),
])
def test_cli_error_names_the_address_argument_that_the_user_typed(argv, label):
    recorded = []
    rc, _, err = _run_cli(argv, send_responses=[], recorded=recorded)
    assert rc == 4
    assert f"error: {label} must be a public key of 96 hex digits" in err
    assert recorded == []


# --- wallet.py ---------------------------------------------------------------

@pytest.mark.parametrize("cmd,expected", [
    (wallet.cmd_balance, "getbalance"), (wallet.cmd_history, "history"),
])
@pytest.mark.parametrize("form", ["upper", "mixed"])
def test_wallet_sends_the_lowercase_key(cmd, expected, form):
    args = types.SimpleNamespace(privkey=None, address=" " + SPELLINGS[form](KEY) + " ",
                                 host="localhost", port=65432)
    calls = []

    def rpc(command, host, port):
        calls.append(command)
        return OK

    with patch("wallet.rpc_command", side_effect=rpc), patch("builtins.print"):
        cmd(args)
    assert calls == [f"{expected} {KEY}\r\n"]


def test_wallet_refuses_a_bad_address_before_any_node_call():
    args = types.SimpleNamespace(privkey=None, address="nope", host="localhost", port=65432)
    calls = []
    with patch("wallet.rpc_command", side_effect=lambda *a: calls.append(a)), \
         pytest.raises(ValueError, match="^--address must be a public key of 96 hex digits"):
        wallet.cmd_balance(args)
    assert calls == []
