"""The governance demo signs nothing after a failed `getsequence` read."""

import json
import os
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
ERROR_ANSWER = json.dumps(
    {"status": "error", "error": {"code": "BAD_PUBKEY", "message": "pubkey is not valid"}}
)


def _ok(data):
    return json.dumps({"status": "ok", "data": data})


@pytest.fixture
def node(monkeypatch):
    """A fake node. `answers` maps a command word to its answer. `sent` records the sendtx blobs."""
    state = {"answers": {}, "sent": []}

    def fake(command, host=None, port=None, **_kwargs):
        word, _, rest = command.strip().partition(" ")
        if word == "sendtx":
            state["sent"].append(json.loads(rest.strip("'")))
            return _ok({"accepted": True})
        if word == "getnetwork":
            return getnetwork_response()
        return state["answers"][word]

    monkeypatch.setattr(demo, "rpc_command", fake)
    monkeypatch.setattr(rpc_mod, "send_command", fake)
    return state


@pytest.mark.parametrize(
    "answer, expected",
    [
        (ERROR_ANSWER, "node rejected getsequence: BAD_PUBKEY pubkey is not valid"),
        ("ERROR: no such command", "unexpected getsequence response"),
        (_ok({"sequence_number": "7", "tip_height": 10}), "unexpected getsequence response"),
    ],
    ids=["error-answer", "not-json", "sequence-not-int"],
)
def test_a_failed_read_raises_and_signs_nothing(node, answer, expected):
    node["answers"]["getsequence"] = answer
    with pytest.raises(RuntimeError, match=expected):
        demo.get_seq_and_tip("pk", "127.0.0.1", 1)
    with pytest.raises(RuntimeError, match=expected):
        demo.submit_vote("127.0.0.1", 1, PRIVKEY, UPDATE_ID)
    with pytest.raises(RuntimeError, match=expected):
        demo.submit_rule_update("127.0.0.1", 1, PRIVKEY, 5, ["always o1[t] = 0."])
    assert node["sent"] == []


def test_a_reported_tip_height_is_used_without_getblocks(node):
    node["answers"]["getsequence"] = _ok({"sequence_number": 3, "tip_height": 10})
    assert demo.get_seq_and_tip("pk", "127.0.0.1", 1) == (3, 10)


def test_a_missing_tip_height_asks_getblocks(node):
    node["answers"]["getsequence"] = _ok({"sequence_number": 3})
    node["answers"]["getblocks"] = _ok({"blocks": [{"header": {"block_number": 5000}}]})
    assert demo.get_seq_and_tip("pk", "127.0.0.1", 1) == (3, 5000)

    demo.submit_vote("127.0.0.1", 1, PRIVKEY, UPDATE_ID)
    [tx] = node["sent"]
    assert tx["sequence_number"] == 3
    assert tx["expire_at_height"] == 5000 + demo.EXPIRY_BLOCKS


@pytest.mark.parametrize(
    "answer, line",
    [
        (
            json.dumps({"status": "error", "error": {"code": "INTERNAL_ERROR", "message": "disk gone"}}),
            "[FATAL] node rejected getblocks: INTERNAL_ERROR disk gone\n",
        ),
        ("ERROR: unknown command", "[FATAL] unexpected getblocks response: 'ERROR: unknown command'\n"),
    ],
    ids=["error-answer", "not-json"],
)
def test_a_failed_getblocks_read_stops_the_demo(node, capsys, answer, line):
    node["answers"]["getsequence"] = _ok({"sequence_number": 3})
    node["answers"]["getblocks"] = answer
    rc = demo.main(["vote", "--privkey", PRIVKEY, "--update-id", UPDATE_ID, "--port", "1"])
    assert rc == 1
    assert capsys.readouterr().err == line
    assert node["sent"] == []


def test_the_demo_stops_with_one_error_line(node, capsys):
    node["answers"]["getsequence"] = ERROR_ANSWER
    rc = demo.main(["vote", "--privkey", PRIVKEY, "--update-id", UPDATE_ID, "--port", "1"])
    err = capsys.readouterr().err
    assert rc == 1
    assert err == "[FATAL] node rejected getsequence: BAD_PUBKEY pubkey is not valid\n"
    assert node["sent"] == []


def test_a_node_that_does_not_answer_gives_one_error_line(monkeypatch, capsys):
    def refuse(command, host=None, port=None, **_kwargs):
        raise rpc_mod.RpcConnectionError(f"failed to connect to {host}:{port}: refused")

    monkeypatch.setattr(demo, "rpc_command", refuse)
    monkeypatch.setattr(rpc_mod, "send_command", refuse)
    rc = demo.main(["vote", "--privkey", PRIVKEY, "--update-id", UPDATE_ID, "--port", "1"])
    assert rc == 1
    assert capsys.readouterr().err == "[FATAL] failed to connect to 127.0.0.1:1: refused\n"
