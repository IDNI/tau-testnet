"""The governance demo stops with one error line when the node cannot be reached."""

import json
import os
import socket
import sys

import pytest

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from bls_keys import getnetwork_response
from scripts import demo_governance as demo
from tau_testnet_cli import rpc as rpc_mod

PRIVKEY = "1"
UPDATE_ID = "ab" * 32
SHORT_TIMEOUT = 0.5


def _argv(cmd, port):
    args = {
        "update": ["--privkey", PRIVKEY, "--rule", "always o1[t] = 0.", "--activation", "5"],
        "vote": ["--privkey", PRIVKEY, "--update-id", UPDATE_ID],
        "mine": [],
        "state": ["--include-taustate"],
        "e2e": ["--privkey", PRIVKEY],
    }[cmd]
    return [cmd, *args, "--port", str(port)]


def _ok(data):
    return json.dumps({"status": "ok", "data": data})


def _assert_one_fatal_line(rc, err, expected):
    assert rc == 1
    assert "Traceback" not in err
    assert err.count("\n") == 1
    assert err.startswith("[FATAL] ")
    assert expected in err


@pytest.fixture
def closed_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def silent_port():
    """A port that accepts a connection into its backlog and never answers."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    yield sock.getsockname()[1]
    sock.close()


@pytest.fixture
def short_timeout(monkeypatch):
    real = rpc_mod.send_command

    def send(command, host, port, **_kwargs):
        return real(command, host, port, timeout=SHORT_TIMEOUT)

    monkeypatch.setattr(rpc_mod, "send_command", send)


COMMANDS = ["update", "vote", "mine", "state", "e2e"]


@pytest.mark.timeout(30)
@pytest.mark.parametrize("cmd", COMMANDS)
def test_a_refused_connection_gives_one_fatal_line(cmd, closed_port, capsys):
    rc = demo.main(_argv(cmd, closed_port))
    _assert_one_fatal_line(rc, capsys.readouterr().err, f"failed to connect to 127.0.0.1:{closed_port}")


@pytest.mark.timeout(30)
@pytest.mark.parametrize("cmd", COMMANDS)
def test_a_node_that_does_not_answer_in_time_gives_one_fatal_line(cmd, silent_port, short_timeout, capsys):
    rc = demo.main(_argv(cmd, silent_port))
    _assert_one_fatal_line(
        rc,
        capsys.readouterr().err,
        f"timed out reading response from 127.0.0.1:{silent_port} after {SHORT_TIMEOUT}s",
    )


@pytest.mark.timeout(30)
@pytest.mark.parametrize("cmd", ["update", "vote", "e2e"])
def test_a_failed_sendtx_after_a_good_read_gives_one_fatal_line(cmd, closed_port, monkeypatch, capsys):
    real = rpc_mod.send_command
    answers = {
        "getsequence": _ok({"sequence_number": 3, "tip_height": 10}),
        "getgovernance": _ok({"next_block_height": 11, "active_validator_count": 1}),
        "getnetwork": getnetwork_response(),
    }
    sent = []

    def node(command, host, port, **_kwargs):
        word = command.strip().partition(" ")[0]
        if word == "sendtx":
            sent.append(command)
            return real(command, host, port, timeout=SHORT_TIMEOUT)
        return answers[word]

    monkeypatch.setattr(rpc_mod, "send_command", node)
    rc = demo.main(_argv(cmd, closed_port))
    _assert_one_fatal_line(rc, capsys.readouterr().err, f"failed to connect to 127.0.0.1:{closed_port}")
    assert len(sent) == 1
