"""A failed `getblocks` tip read stops the CLI with one error line, and nothing is sent."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import pytest

from tau_testnet_cli import cli
from tau_testnet_cli import tx as tx_mod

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


def _run_cli(argv, getblocks_answer):
    recorded = []

    def fake_send(command, host, port, *, timeout=10.0, max_bytes=None):
        recorded.append(command)
        if command.startswith("getsequence "):
            return NO_TIP
        if command == "getblocks 1":
            return getblocks_answer
        raise AssertionError(f"sent after a failed tip read: {command!r}")

    out, err = io.StringIO(), io.StringIO()
    with patch("tau_testnet_cli.rpc.send_command", side_effect=fake_send), \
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
