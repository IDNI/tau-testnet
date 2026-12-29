"""A failed `getsequence` or `getblocks` tip read stops the CLI with one error line,
and nothing is sent."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import pytest

import tau_defs
from tau_testnet_cli import cli
from tau_testnet_cli import tx as tx_mod
from bls_keys import getnetwork_response

PRIVKEY = "1" * 64
NO_TIP = '{"status":"ok","command":"getsequence","data":{"address":"x","sequence_number":0}}'
GETBLOCKS_ERROR = json.dumps(
    {"status": "error", "command": "getblocks", "error": {"code": "INTERNAL_ERROR", "message": "disk gone"}}
)
BAD_ANSWERS = {
    "error-answer": (GETBLOCKS_ERROR, "error: node rejected getblocks: INTERNAL_ERROR disk gone\n"),
    "not-json": ("ERROR: unknown command", "error: unexpected getblocks response: 'ERROR: unknown command'\n"),
}

COMMANDS = {
    "blocks": ["blocks", "--limit", str(cli.BLOCK_PAGE_HEIGHTS + 50)],
    "tx-send": ["tx", "send", "--privkey", PRIVKEY, "--to", "ab" * 48, "--amount", "1"],
    "gov-vote": ["gov", "vote", "--privkey", PRIVKEY, "--update-id", "ab" * 32],
    "retractable-retract": ["retractable", "retract", "--privkey", PRIVKEY, "ab" * 32],
    "release-point": ["retractable", "send", "--privkey", PRIVKEY, "--to", "ab" * 48,
                      "--amount", "5", "--release-in", "3", "--expire-at-height", "9000"],
}


_real_loads = json.loads


class _TooDeepToShow:
    """Stands for a list that `json.loads` accepts but `repr` and `str` cannot show."""

    def __repr__(self):
        raise RecursionError("maximum recursion depth exceeded")

    __str__ = __repr__


def _loads(text, *args, **kwargs):
    if text == TOO_DEEP:
        raise RecursionError("maximum recursion depth exceeded")
    if text == DEEP_ERROR:
        return {"status": "error", "error": _TooDeepToShow()}
    if text == DEEP_CODE:
        return {"status": "error", "error": {"code": _TooDeepToShow(), "message": "m"}}
    return _real_loads(text, *args, **kwargs)


def _run_cli(argv, getblocks_answer, getsequence_answer=NO_TIP):
    recorded = []

    def fake_send(command, host, port, *, timeout=10.0, max_bytes=None):
        recorded.append(command)
        if command.startswith("getsequence "):
            return getsequence_answer
        if command == "getblocks 1":
            return getblocks_answer
        raise AssertionError(f"sent after a failed tip read: {command!r}")

    out, err = io.StringIO(), io.StringIO()
    with patch("tau_testnet_cli.rpc.send_command", side_effect=fake_send), \
         patch.object(tx_mod.json, "loads", _loads), \
         redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, err.getvalue(), recorded


@pytest.mark.parametrize("answer, line", BAD_ANSWERS.values(), ids=BAD_ANSWERS.keys())
@pytest.mark.parametrize("argv", COMMANDS.values(), ids=COMMANDS.keys())
def test_a_failed_tip_read_gives_one_error_line(argv, answer, line):
    rc, err, recorded = _run_cli(argv, answer)
    assert rc == cli.EXIT_APP_ERROR
    assert err == line
    assert recorded[-1] == "getblocks 1"


def _tip_from(answer):
    with patch("tau_testnet_cli.rpc.send_command", return_value=answer):
        return tx_mod.get_tip_height(host="127.0.0.1", port=1)


def test_an_ok_answer_with_no_blocks_gives_tip_0():
    assert _tip_from('{"status":"ok","command":"getblocks","data":{"blocks":[]}}') == 0


@pytest.mark.parametrize("answer", ["[1,2]", '{"status":"ok","data":[1]}'], ids=["list", "data-list"])
def test_an_answer_that_is_not_an_object_raises(answer):
    with pytest.raises(RuntimeError, match="unexpected getblocks response"):
        _tip_from(answer)


def _ok(data):
    return json.dumps({"status": "ok", "command": "getblocks", "data": data})


def _error(error):
    return json.dumps({"status": "error", "command": "getblocks", "error": error})


def _row(number):
    return {"header": {"block_number": number}}


#: `_run_cli` makes `json.loads` raise RecursionError on this text,
#: so the test does not depend on the stack size.
TOO_DEEP = '{"too": "deep"}'
#: On these texts `_loads` gives an `error` or a `code`
#: that `repr` and `str` cannot show.
DEEP_ERROR = '{"deep": "error"}'
DEEP_CODE = '{"deep": "code"}'
DEEP_LINE = "error: node rejected {} with an unreadable error: the nesting is too deep\n"

LONG_TEXT = "ERROR: " + "x" * 10_000
LONG_LIST = json.dumps(list(range(3_000)))

NOT_A_LIST = "error: unexpected getblocks response: `blocks` is not a list\n"
NO_NUMBER = "error: unexpected getblocks response: a block has no readable block_number\n"
SHAPES = {
    "error-text": (_error("boom"), "error: node rejected getblocks with an unreadable error: 'boom'\n"),
    "error-number": (_error(5), "error: node rejected getblocks with an unreadable error: 5\n"),
    "error-list": (_error([1]), "error: node rejected getblocks with an unreadable error: [1]\n"),
    "error-null": (_error(None), "error: node rejected getblocks: ERROR\n"),
    "data-text": (_ok("x"), "error: unexpected getblocks response: '{\"status\": \"ok\", \"command\": \"getblocks\", \"data\": \"x\"}'\n"),
    "data-number": (_ok(5), "error: unexpected getblocks response: '{\"status\": \"ok\", \"command\": \"getblocks\", \"data\": 5}'\n"),
    "data-list": (_ok([1]), "error: unexpected getblocks response: '{\"status\": \"ok\", \"command\": \"getblocks\", \"data\": [1]}'\n"),
    "data-zero": (_ok(0), "error: unexpected getblocks response: '{\"status\": \"ok\", \"command\": \"getblocks\", \"data\": 0}'\n"),
    "blocks-number": (_ok({"blocks": 7}), NOT_A_LIST),
    "blocks-text": (_ok({"blocks": "abc"}), NOT_A_LIST),
    "blocks-object": (_ok({"blocks": {"header": {"block_number": 3}}}), NOT_A_LIST),
    "blocks-null": (_ok({"blocks": None}), NOT_A_LIST),
    "blocks-missing": (_ok({}), NOT_A_LIST),
    "too-deep": (TOO_DEEP, "error: unexpected getblocks response: the JSON nesting is too deep\n"),
    "number-above-u64": (_ok({"blocks": [_row(2**64)]}), NO_NUMBER),
    "big-wrong-shape": (_ok("x" * 10_000), "error: unexpected getblocks response: "
                        + repr(_ok("x" * 10_000))[:200] + "\n"),
    "message-control-chars": (_error({"code": "BAD\x07", "message": "disk\ngone\x1b[31m"}),
                              "error: node rejected getblocks: BAD\\x07 disk\\ngone\\x1b[31m\n"),
    "plain-message": (GETBLOCKS_ERROR, "error: node rejected getblocks: INTERNAL_ERROR disk gone\n"),
    "escape-at-cut": (_error({"code": "C", "message": "a" * 198 + "\x1b" + "b"}),
                      "error: node rejected getblocks: C " + "a" * 198 + "\n"),
    "message-200-chars": (_error({"code": "C", "message": "m" * 200 + "n"}),
                          "error: node rejected getblocks: C " + "m" * 200 + "\n"),
    "code-control-only": (_error({"code": "\x01\x02", "message": "m"}),
                          "error: node rejected getblocks: \\x01\\x02 m\n"),
    "error-too-deep-to-show": (DEEP_ERROR, DEEP_LINE.format("getblocks")),
    "code-too-deep-to-show": (DEEP_CODE, DEEP_LINE.format("getblocks")),
    "long-not-json": (LONG_TEXT, f"error: unexpected getblocks response: {LONG_TEXT!r:.200}\n"),
    "long-list": (LONG_LIST, f"error: unexpected getblocks response: {LONG_LIST!r:.200}\n"),
    "only-unreadable-rows": (_ok({"blocks": [{"x": 1}, "y", None, _row("z")]}), NO_NUMBER),
    "one-unreadable-row": (_ok({"blocks": [{"x": 1}, _row(42)]}), NO_NUMBER),
    "number-is-text": (_ok({"blocks": [_row("12")]}), NO_NUMBER),
    "number-is-bool": (_ok({"blocks": [_row(True)]}), NO_NUMBER),
    "number-is-float": (_ok({"blocks": [_row(4.7)]}), NO_NUMBER),
    "number-is-negative": (_ok({"blocks": [_row(-3)]}), NO_NUMBER),
    "empty-but-total": (_ok({"blocks": [], "total": 3, "truncated": True}),
                        "error: unexpected getblocks response: no blocks, but total is 3\n"),
}
SEND_COMMANDS = {
    "tx-send": COMMANDS["tx-send"],
    "tx-send-json": ["--json"] + COMMANDS["tx-send"],
    "retractable-retract": COMMANDS["retractable-retract"],
    "retractable-retract-json": ["--json"] + COMMANDS["retractable-retract"],
}


@pytest.mark.parametrize("answer, line", SHAPES.values(), ids=SHAPES.keys())
@pytest.mark.parametrize("argv", SEND_COMMANDS.values(), ids=SEND_COMMANDS.keys())
def test_an_unreadable_tip_answer_gives_one_error_line_and_sends_nothing(argv, answer, line):
    rc, err, recorded = _run_cli(argv, answer)
    assert rc == cli.EXIT_APP_ERROR
    assert err == line
    assert recorded[-1] == "getblocks 1"


@pytest.mark.parametrize("answer, tip", [
    (_ok({"blocks": [_row(41), _row(42)]}), 42),
    (_ok({"blocks": [_row(42), _row(41)]}), 42),
    (_ok({"blocks": [{"header": {"block_number": 7, "previous_hash": "ab"}, "transactions": []}],
          "total": 8, "truncated": True}), 7),
    (_ok({"blocks": [_row(0)], "total": 1, "truncated": False}), 0),
    (_ok({"blocks": [], "total": 0, "truncated": False}), 0),
    (_ok({"blocks": [_row(2**64 - 1)]}), 2**64 - 1),
], ids=["ascending", "descending", "node-shape", "only-block-0", "no-block", "max-u64"])
def test_a_readable_answer_gives_the_highest_block_number(answer, tip):
    assert _tip_from(answer) == tip


def _sequence(data):
    return json.dumps({"status": "ok", "command": "getsequence", "data": data})


def _sequence_error(error):
    return json.dumps({"status": "error", "command": "getsequence", "error": error})


def _unexpected_sequence(answer):
    return f"error: unexpected getsequence response: {answer!r:.200}\n"


BAD_SEQUENCE = {
    "error-text": (_sequence_error("boom"), "error: node rejected getsequence with an unreadable error: 'boom'\n"),
    "error-number": (_sequence_error(5), "error: node rejected getsequence with an unreadable error: 5\n"),
    "error-list": (_sequence_error([1]), "error: node rejected getsequence with an unreadable error: [1]\n"),
    "data-text": (_sequence("x"), _unexpected_sequence(_sequence("x"))),
    "data-number": (_sequence(5), _unexpected_sequence(_sequence(5))),
    "data-list": (_sequence([1]), _unexpected_sequence(_sequence([1]))),
    "data-zero": (_sequence(0), _unexpected_sequence(_sequence(0))),
    "data-missing": ('{"status":"ok","command":"getsequence"}',
                     _unexpected_sequence('{"status":"ok","command":"getsequence"}')),
    "too-deep": (TOO_DEEP, "error: unexpected getsequence response: the JSON nesting is too deep\n"),
    "sequence-bool": (_sequence({"sequence_number": True}), _unexpected_sequence(_sequence({"sequence_number": True}))),
    "sequence-negative": (_sequence({"sequence_number": -1}), _unexpected_sequence(_sequence({"sequence_number": -1}))),
    "sequence-text": (_sequence({"sequence_number": "7"}), _unexpected_sequence(_sequence({"sequence_number": "7"}))),
    "sequence-missing": (_sequence({}), _unexpected_sequence(_sequence({}))),
    "tip-text": (_sequence({"sequence_number": 0, "tip_height": "9"}),
                 _unexpected_sequence(_sequence({"sequence_number": 0, "tip_height": "9"}))),
    "tip-bool": (_sequence({"sequence_number": 0, "tip_height": True}),
                 _unexpected_sequence(_sequence({"sequence_number": 0, "tip_height": True}))),
    "tip-negative": (_sequence({"sequence_number": 0, "tip_height": -9}),
                     _unexpected_sequence(_sequence({"sequence_number": 0, "tip_height": -9}))),
    "tip-above-u64": (_sequence({"sequence_number": 0, "tip_height": 2**64}),
                      _unexpected_sequence(_sequence({"sequence_number": 0, "tip_height": 2**64}))),
    "big-wrong-shape": (_sequence("x" * 10_000), _unexpected_sequence(_sequence("x" * 10_000))),
    "long-not-json": (LONG_TEXT, _unexpected_sequence(LONG_TEXT)),
    "long-list": (LONG_LIST, _unexpected_sequence(LONG_LIST)),
    "message-control-chars": (_sequence_error({"code": "BAD", "message": "no\nkey\x1b[0m"}),
                              "error: node rejected getsequence: BAD no\\nkey\\x1b[0m\n"),
    "error-too-deep-to-show": (DEEP_ERROR, DEEP_LINE.format("getsequence")),
    "code-too-deep-to-show": (DEEP_CODE, DEEP_LINE.format("getsequence")),
    "plain-message": (_sequence_error({"code": "BAD_PUBKEY", "message": "pubkey is not valid"}),
                      "error: node rejected getsequence: BAD_PUBKEY pubkey is not valid\n"),
}


@pytest.mark.parametrize("answer, line", BAD_SEQUENCE.values(), ids=BAD_SEQUENCE.keys())
@pytest.mark.parametrize("argv", SEND_COMMANDS.values(), ids=SEND_COMMANDS.keys())
def test_an_unreadable_sequence_answer_gives_one_error_line_and_sends_nothing(argv, answer, line):
    rc, err, recorded = _run_cli(argv, None, getsequence_answer=answer)
    assert rc == cli.EXIT_APP_ERROR
    assert err == line
    assert len(recorded) == 1 and recorded[0].startswith("getsequence ")


def test_a_long_wrong_answer_gives_a_short_line():
    rc, err, _ = _run_cli(SEND_COMMANDS["tx-send"], _ok("x" * 10_000))
    assert err.count("\n") == 1 and len(err) <= 250


@pytest.mark.parametrize("getsequence_answer, tip, reads_blocks", [
    (NO_TIP, 42, True),
    (_sequence({"sequence_number": 0, "tip_height": None}), 42, True),
    (_sequence({"sequence_number": 0, "tip_height": 70}), 70, False),
], ids=["tip-missing", "tip-null", "tip-given"])
@pytest.mark.parametrize("json_mode", [False, True], ids=["plain", "json"])
def test_a_send_counts_the_expiry_from_a_readable_tip(json_mode, getsequence_answer, tip, reads_blocks):
    recorded, sent = [], []

    def fake_send(command, host, port, *, timeout=10.0, max_bytes=None):
        recorded.append(command)
        if command == "getnetwork":
            return getnetwork_response()
        if command.startswith("getsequence "):
            return getsequence_answer
        if command == "getblocks 1":
            return _ok({"blocks": [_row(41), _row(42)], "total": 43, "truncated": True})
        sent.append(command)
        return '{"status":"ok","command":"sendtx","data":{}}'

    argv = (["--json"] if json_mode else []) + COMMANDS["retractable-retract"]
    with patch("tau_testnet_cli.rpc.send_command", side_effect=fake_send), \
         redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        assert cli.main(argv) == 0
    assert ("getblocks 1" in recorded) == reads_blocks
    assert len(sent) == 1 and sent[0].startswith("sendtx '")
    payload = json.loads(sent[0][len("sendtx '"):-1])
    assert payload["expire_at_height"] == tip + 1 + tau_defs.DEFAULT_TX_EXPIRY_BLOCKS
