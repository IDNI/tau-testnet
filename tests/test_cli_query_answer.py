"""The exit code of each `tau-testnet` query command follows the node answer."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import pytest

from tau_testnet_cli import cli, keys as keys_mod

ADDRESS = "ab" * 48
OTHER = "bb" * 48
ID = "cd" * 32

SLOTS = '{"status":"ok","command":"getapprovalslots","data":{"slots":{}}}'

# The argv, the node command, and the answers that come before its answer.
QUERIES = {
    "balance": (["balance", ADDRESS], "getbalance", []),
    "sequence": (["sequence", ADDRESS], "getsequence", []),
    "history": (["history", ADDRESS], "history", []),
    "mempool": (["mempool"], "getmempool", []),
    "blocks-limit": (["blocks", "--limit", "3"], "getblocks", []),
    "blocks": (["blocks"], "getblocks", []),
    "accounts": (["accounts"], "getallaccounts", []),
    "tau-state": (["tau-state"], "gettaustate", []),
    "governance": (["governance"], "getgovernance", []),
    "gov-list": (["gov", "list"], "getgovernance", []),
    "update-id": (["update-id", "--inline", "{}"], "getupdateid", []),
    "gov-update-id": (["gov", "update-id", "--inline", "{}"], "getupdateid", []),
    "rule-list": (["rule", "list", ADDRESS], "getruleoffers", []),
    "rule-show": (["rule", "show", ID], "getruleoffer", []),
    "rule-check": (["rule", "check", ID], "getruleconflict", []),
    "rule-offer-id": (
        ["rule", "offer-id", "--from-pubkey", ADDRESS, "--to", OTHER,
         "--rule", "always.", "--expire-at-height", "9"], "getofferid", []),
    "approval-list": (["approval", "list", ADDRESS], "getapprovalrequests", []),
    "approval-show": (["approval", "show", ID], "getapprovalrequest", []),
    "approval-slots": (["approval", "slots", ADDRESS], "getapprovalslots", []),
    "approval-preview": (
        ["approval", "preview", ADDRESS, "--to", OTHER, "--amount", "1"],
        "getapprovalpreview", [SLOTS]),
    "approval-request-id": (
        ["approval", "request-id", "--from-pubkey", ADDRESS, "--to", OTHER,
         "--amount", "1", "--sequence", "0", "--expire-at-height", "9",
         "--approver", f"18={OTHER}"], "getrequestid", []),
    "policy-guard-show": (["policy", "guard", "show", ADDRESS], "getruleoffers", []),
    "policy-preview": (
        ["policy", "guard", "revoke", "--key", "alice", "--preview"],
        "getapprovalpreview", []),
    "retractable-list": (["retractable", "list", "--address", ADDRESS], "getretractables", []),
    "retractable-show": (["retractable", "show", ID], "getretractable", []),
}

# These print their own text for an ok envelope, not the answer.
OWN_TEXT = {"policy-guard-show", "policy-preview"}


def _run(query, answer, tmp_path, monkeypatch, *, json_mode):
    """Run one query command. Its node command gets `answer`, each time it is sent."""
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    argv, command, before = QUERIES[query]
    before = list(before)
    recorded = []

    def fake_send(sent, host, port, *, timeout=10.0, max_bytes=None):
        recorded.append(sent)
        return before.pop(0) if before else answer

    out, err = io.StringIO(), io.StringIO()
    with patch("tau_testnet_cli.rpc.send_command", side_effect=fake_send), \
         redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["--json", *argv] if json_mode else argv)
    # `blocks` asks again with no page arguments when an answer is not a page.
    fallback = query == "blocks" and '"error"' not in answer
    assert len(recorded) == len(QUERIES[query][2]) + 1 + fallback
    assert recorded[-1].split()[0] == command
    return rc, out.getvalue(), err.getvalue()


def _envelope(query, body):
    return json.dumps({"command": QUERIES[query][1], **body}, separators=(",", ":"))


JSON_MODE = pytest.mark.parametrize("json_mode", [False, True], ids=["plain", "json"])


@JSON_MODE
@pytest.mark.parametrize("query", QUERIES)
def test_ok_envelope_exits_0(query, json_mode, tmp_path, monkeypatch):
    answer = _envelope(query, {"status": "ok", "data": {}})
    rc, out, err = _run(query, answer, tmp_path, monkeypatch, json_mode=json_mode)
    assert rc == cli.EXIT_OK
    assert err == ""
    if query == "policy-guard-show" and json_mode:
        assert json.loads(out) == {"address": ADDRESS, "authority_rules": []}
    elif json_mode:
        assert out == json.dumps(json.loads(answer), indent=2) + "\n"
    elif query in OWN_TEXT:
        assert out and answer not in out
    else:
        assert out == answer + "\n"


@JSON_MODE
@pytest.mark.parametrize("query", QUERIES)
def test_error_envelope_exits_1(query, json_mode, tmp_path, monkeypatch):
    answer = _envelope(query, {"status": "error", "error": {"code": "BUSY", "message": "no"}})
    rc, out, err = _run(query, answer, tmp_path, monkeypatch, json_mode=json_mode)
    assert rc == cli.EXIT_APP_ERROR
    assert err == ""
    if json_mode:
        assert json.loads(out) == {"error": answer}
    else:
        assert out == answer + "\n"


@JSON_MODE
@pytest.mark.parametrize(
    "answer", ["", "Balance 5", '["ok"]', '{"data":{}}'],
    ids=["empty", "text", "json-array", "no-status"],
)
@pytest.mark.parametrize("query", QUERIES)
def test_unreadable_answer_exits_1(query, answer, json_mode, tmp_path, monkeypatch):
    rc, out, err = _run(query, answer, tmp_path, monkeypatch, json_mode=json_mode)
    assert rc == cli.EXIT_APP_ERROR
    assert err == f"error: the node gave no readable answer to {QUERIES[query][1]}\n"
    if not json_mode:
        assert out == answer + "\n"
    elif answer in ("", "Balance 5"):
        assert json.loads(out) == answer
    else:
        assert json.loads(out) == json.loads(answer)


PAGE = {"blocks": [], "total": 0, "next_start": None}


@JSON_MODE
def test_block_page_with_no_status_exits_1(json_mode, tmp_path, monkeypatch):
    answer = json.dumps({"data": PAGE})
    rc, out, err = _run("blocks", answer, tmp_path, monkeypatch, json_mode=json_mode)
    assert rc == cli.EXIT_APP_ERROR
    assert json.loads(out) == {"data": PAGE}
    assert err == "error: the node gave no readable answer to getblocks\n"


# The argv, and the node command whose answer the next request needs.
FIRST_READS = {
    "approval-preview": (QUERIES["approval-preview"][0], f"getapprovalslots {ADDRESS}"),
    "blocks-limit-150": (["blocks", "--limit", "150"], "getblocks 1"),
}

# A failed tip read of `blocks --limit` gives the line of `tx.get_tip_height`.
BLOCKS_TIP_READ_LINES = {
    "": "error: unexpected getblocks response: ''\n",
    "Balance 5": "error: unexpected getblocks response: 'Balance 5'\n",
    '["ok"]': "error: unexpected getblocks response: '[\"ok\"]'\n",
    '{"data":{}}': "error: the node gave no readable answer to getblocks\n",
}


def _run_first_read(read, answer, *, json_mode):
    """The first request gets `answer`, and each later request gets a good one."""
    argv, command = FIRST_READS[read]
    recorded = []

    def fake_send(sent, host, port, *, timeout=10.0, max_bytes=None):
        recorded.append(sent)
        return answer if len(recorded) == 1 else json.dumps({"status": "ok", "data": PAGE})

    out, err = io.StringIO(), io.StringIO()
    with patch("tau_testnet_cli.rpc.send_command", side_effect=fake_send), \
         redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["--json", *argv] if json_mode else argv)
    assert recorded == [command]
    return rc, out.getvalue(), err.getvalue()


@JSON_MODE
@pytest.mark.parametrize(
    "answer", ["", "Balance 5", '["ok"]', '{"data":{}}'],
    ids=["empty", "text", "json-array", "no-status"],
)
@pytest.mark.parametrize("read", FIRST_READS)
def test_unreadable_first_read_exits_1(read, answer, json_mode):
    rc, out, err = _run_first_read(read, answer, json_mode=json_mode)
    assert rc == cli.EXIT_APP_ERROR
    if read == "blocks-limit-150":
        assert (out, err) == ("", BLOCKS_TIP_READ_LINES[answer])
        return
    command = FIRST_READS[read][1].split()[0]
    assert err == f"error: the node gave no readable answer to {command}\n"
    if not json_mode:
        assert out == answer + "\n"


@JSON_MODE
@pytest.mark.parametrize("read", FIRST_READS)
def test_error_envelope_to_the_first_read_exits_1(read, json_mode):
    answer = '{"status":"error","error":{"code":"BUSY","message":"no"}}'
    rc, out, err = _run_first_read(read, answer, json_mode=json_mode)
    assert rc == cli.EXIT_APP_ERROR
    if read == "blocks-limit-150":
        assert (out, err) == ("", "error: node rejected getblocks: BUSY no\n")
        return
    assert err == ""
    if json_mode:
        assert json.loads(out) == {"error": answer}
    else:
        assert out == answer + "\n"


PARTS_ARGV = ["policy", "parts", ADDRESS]
ONE_PART = '{"status":"ok","data":{"policy_parts":[{"part":1,"body":"x"}]}}'
OFFERS_ERROR = '{"status":"error","error":{"code":"BUSY","message":"no"}}'


def _run_policy_parts(offers, slots, *, json_mode):
    """`policy parts` with the answers to its offers read and to its slots read."""
    recorded = []

    def fake_send(sent, host, port, *, timeout=10.0, max_bytes=None):
        recorded.append(sent)
        return offers if sent.startswith("getruleoffers ") else slots

    out, err = io.StringIO(), io.StringIO()
    with patch("tau_testnet_cli.rpc.send_command", side_effect=fake_send), \
         redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["--json", *PARTS_ARGV] if json_mode else PARTS_ARGV)
    return rc, out.getvalue(), err.getvalue(), recorded


@JSON_MODE
@pytest.mark.parametrize(
    "answer", ["", "Balance 5", '["ok"]', '{"data":{"policy_parts":[]}}', OFFERS_ERROR],
    ids=["empty", "text", "json-array", "no-status", "error"],
)
def test_policy_parts_unreadable_offers_answer_exits_1(answer, json_mode):
    rc, out, err, recorded = _run_policy_parts(answer, SLOTS, json_mode=json_mode)
    assert rc == cli.EXIT_APP_ERROR
    if answer == OFFERS_ERROR:
        assert err == ""
    else:
        assert err == "error: the node gave no readable answer to getruleoffers\n"
    assert recorded == [f"getruleoffers {ADDRESS} all"]
    if not json_mode:
        assert out == answer + "\n"
    elif answer == OFFERS_ERROR:
        assert json.loads(out) == {"error": answer}
    elif answer in ("", "Balance 5"):
        assert json.loads(out) == answer
    else:
        assert json.loads(out) == json.loads(answer)


@pytest.mark.parametrize(
    "answer", ["Balance 5", '["ok"]', '{"data":{"parts":[{"part":1,"slots":{"18":"aa"}}]}}'],
    ids=["text", "json-array", "no-status"],
)
def test_policy_parts_slots_read_needs_ok_status_and_stays_advisory(answer):
    rc, out, err, _recorded = _run_policy_parts(ONE_PART, answer, json_mode=False)
    assert (rc, err) == (cli.EXIT_OK, "")
    assert out == f"part 1 for {ADDRESS}:\n  body: x\n  slots: none readable\n"
