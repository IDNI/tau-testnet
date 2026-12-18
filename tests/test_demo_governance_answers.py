"""The governance demo stops with one stderr line when the node answer fails a check."""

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
E2E_RULE = "always ( o6[t]:bv[16] = { 0 }:bv[16] )."
ERROR_ANSWER = json.dumps({"status": "error", "error": {"code": "BAD_TX", "message": "rejected"}})
NOT_JSON = "ERROR: unknown command"


def _ok(data):
    return json.dumps({"status": "ok", "data": data})


# next_block_height 1 and 1 validator give the activation height 4.
E2E_ACTIVATION = 4
E2E_UID = demo.compute_update_id([E2E_RULE], E2E_ACTIVATION, None).hex()


def _e2e_states():
    entry = [{"update_id": E2E_UID}]
    return {
        "before": {"next_block_height": 1, "active_validator_count": 1},
        "proposal": {"lifecycle": {E2E_UID: "pending"}, "pending_updates": entry},
        "vote": {
            "lifecycle": {E2E_UID: "approved-and-scheduled"},
            "scheduled_updates": entry,
            "votes": entry,
            "head_number": E2E_ACTIVATION,
        },
        "activation": {
            "lifecycle": {E2E_UID: "activated"},
            "consensus_rules": E2E_RULE,
            "active_consensus_id": E2E_UID[:16],
            "head_number": E2E_ACTIVATION,
        },
    }


@pytest.fixture
def node(monkeypatch):
    """A fake node. `answers` maps a command word to its answer. `governance` lists the getgovernance answers."""
    state = {
        "answers": {
            "getsequence": _ok({"sequence_number": 3, "tip_height": 10}),
            "sendtx": _ok({"accepted": True}),
            "createblock": _ok({"block_number": 1}),
        },
        "governance": [],
    }

    def fake(command, host=None, port=None, **_kwargs):
        word = command.strip().partition(" ")[0]
        if word == "getgovernance":
            return _ok(state["governance"].pop(0))
        if word == "getnetwork":
            return state["answers"].get("getnetwork") or getnetwork_response()
        return state["answers"][word]

    monkeypatch.setattr(demo, "rpc_command", fake)
    monkeypatch.setattr(rpc_mod, "send_command", fake)
    return state


def _run(argv, capsys):
    rc = demo.main([*argv, "--port", "1"])
    out, err = capsys.readouterr()
    assert "[FATAL]" not in out
    return rc, out, err


ARGV = {
    "update": ["update", "--privkey", PRIVKEY, "--rule", "always o1[t] = 0.", "--activation", "5"],
    "vote": ["vote", "--privkey", PRIVKEY, "--update-id", UPDATE_ID],
    "mine": ["mine"],
    "state": ["state"],
    "e2e": ["e2e", "--privkey", PRIVKEY],
}


@pytest.mark.parametrize(
    "cmd, line",
    [
        ("update", "[FATAL] Submit Consensus Rule Update failed\n"),
        ("vote", "[FATAL] Submit Consensus Rule Vote failed\n"),
    ],
)
def test_an_error_answer_of_sendtx_gives_one_fatal_line(node, capsys, cmd, line):
    node["answers"]["sendtx"] = ERROR_ANSWER
    node["governance"] = [_e2e_states()["before"]]
    rc, out, err = _run(ARGV[cmd], capsys)
    assert rc == 1
    assert err == line
    assert f"[REPLY] {ERROR_ANSWER}" in out


@pytest.mark.parametrize(
    "cmd, line",
    [
        ("mine", "[FATAL] Mine Block failed\n"),
        ("e2e", "[FATAL] Mine Proposal Block failed\n"),
    ],
)
def test_an_error_answer_of_createblock_gives_one_fatal_line(node, capsys, cmd, line):
    node["answers"]["createblock"] = ERROR_ANSWER
    node["governance"] = [_e2e_states()["before"]]
    rc, out, err = _run(ARGV[cmd], capsys)
    assert rc == 1
    assert err == line
    assert f"[BLOCK] {ERROR_ANSWER}" in out


def test_an_answer_that_is_not_json_gives_one_fatal_line(monkeypatch, capsys):
    monkeypatch.setattr(demo, "rpc_command", lambda *_args, **_kwargs: NOT_JSON)
    rc, out, err = _run(ARGV["state"], capsys)
    assert rc == 1
    assert err == "[FATAL] failed to parse JSON response for `getgovernance`\n"
    assert f"Raw response: {NOT_JSON}" in out


@pytest.mark.parametrize(
    "cmd, answer, line",
    [
        ("state", ERROR_ANSWER, "[FATAL] node rejected getgovernance: BAD_TX rejected\n"),
        ("e2e", ERROR_ANSWER, "[FATAL] node rejected getgovernance: BAD_TX rejected\n"),
        (
            "state",
            json.dumps({"status": "error", "error": "disk gone"}),
            "[FATAL] node rejected getgovernance: ERROR\n",
        ),
    ],
    ids=["state", "e2e", "error-not-an-object"],
)
def test_an_error_answer_of_getgovernance_gives_one_fatal_line(monkeypatch, capsys, cmd, answer, line):
    monkeypatch.setattr(demo, "rpc_command", lambda *_args, **_kwargs: answer)
    rc, out, err = _run(ARGV[cmd], capsys)
    assert rc == 1
    assert err == line
    assert f"Raw response: {answer}" in out


def test_an_error_answer_of_gettaustate_gives_one_fatal_line(monkeypatch, capsys):
    answers = {"getgovernance": _ok({"head_number": 7}), "gettaustate": ERROR_ANSWER}
    monkeypatch.setattr(demo, "rpc_command", lambda command, *_args, **_kwargs: answers[command.strip()])
    rc, out, err = _run([*ARGV["state"], "--include-taustate"], capsys)
    assert rc == 1
    assert err == "[FATAL] node rejected gettaustate: BAD_TX rejected\n"
    assert '"head_number": 7' in out
    assert f"Raw response: {ERROR_ANSWER}" in out


def test_a_good_e2e_run_passes(node, capsys):
    states = _e2e_states()
    node["governance"] = [states[k] for k in ("before", "proposal", "vote", "activation")]
    rc, out, err = _run(ARGV["e2e"], capsys)
    assert (rc, err) == (0, "")
    assert "[SUCCESS]" in out


def _set(stage, key, value):
    def change(states):
        states[stage][key] = value

    return change


@pytest.mark.parametrize(
    "change, reason, shows_state",
    [
        (
            _set("proposal", "lifecycle", {}),
            f"After proposal block expected lifecycle `pending` for {E2E_UID}, got `None`",
            True,
        ),
        (
            _set("proposal", "pending_updates", []),
            f"Update {E2E_UID} missing from pending_updates after proposal block",
            False,
        ),
        (
            _set("vote", "pending_updates", [{"update_id": E2E_UID}]),
            f"Update {E2E_UID} still pending after approval",
            False,
        ),
        (
            _set("vote", "scheduled_updates", []),
            f"Update {E2E_UID} missing from scheduled_updates after approval",
            False,
        ),
        (
            _set("vote", "votes", []),
            f"No recorded vote found for approved update {E2E_UID}",
            False,
        ),
        (
            _set("activation", "scheduled_updates", [{"update_id": E2E_UID}]),
            f"Update {E2E_UID} remained scheduled after activation",
            False,
        ),
        (
            _set("activation", "consensus_rules", ""),
            "Activated consensus rules do not contain the expected revision",
            True,
        ),
        (
            _set("activation", "active_consensus_id", "0" * 16),
            f"active_consensus_id did not move to the activated update {E2E_UID[:16]}",
            True,
        ),
    ],
    ids=[
        "lifecycle",
        "not-pending",
        "still-pending",
        "not-scheduled",
        "no-vote",
        "still-scheduled",
        "rule-missing",
        "consensus-id",
    ],
)
def test_a_failed_e2e_check_gives_one_fatal_line(node, capsys, change, reason, shows_state):
    states = _e2e_states()
    change(states)
    node["governance"] = [states[k] for k in ("before", "proposal", "vote", "activation")]
    rc, out, err = _run(ARGV["e2e"], capsys)
    assert rc == 1
    assert err == f"[FATAL] {reason}\n"
    assert ("State: {" in out) == shows_state


def _network(data):
    return json.dumps({"status": "ok", "command": "getnetwork", "data": data})


GOOD_HASH = "ab" * 32


@pytest.mark.parametrize(
    "answer, reason",
    [
        (
            _network({"signature_version": "TAU_TX_V1", "genesis_hash": "zz"}),
            "genesis hash must be 64 lowercase hex characters, got 'zz'",
        ),
        (_network({"signature_version": "TAU_TX_V1"}), "genesis hash must be 64 lowercase hex characters, got None"),
        (
            _network({"signature_version": "TAU_TX_V0", "genesis_hash": GOOD_HASH}),
            "the node signs with version 'TAU_TX_V0', this signer only with 'TAU_TX_V1'",
        ),
        (_network(["not", "an", "object"]), "getnetwork gave no data"),
        (json.dumps({"status": "ok"}), "getnetwork gave no data"),
    ],
    ids=["bad-hash", "no-hash", "other-version", "data-list", "no-data"],
)
@pytest.mark.parametrize("cmd", ["update", "vote"])
def test_a_getnetwork_answer_with_no_valid_genesis_hash_gives_one_fatal_line(node, capsys, cmd, answer, reason):
    node["answers"]["getnetwork"] = answer
    rc, _out, err = _run(ARGV[cmd], capsys)
    assert rc == 1
    assert err == f"[FATAL] Get network failed: {reason}\n"


def test_a_getnetwork_value_with_control_characters_is_escaped_and_cut(node, capsys):
    node["answers"]["getnetwork"] = _network(
        {"signature_version": "TAU_TX_V1", "genesis_hash": "x\n\x1b[31m" + "y" * 10_000}
    )
    rc, _out, err = _run(ARGV["vote"], capsys)
    assert rc == 1
    assert err.count("\n") == 1 and "\x1b" not in err
    assert err.startswith("[FATAL] Get network failed: genesis hash must be 64 lowercase hex characters, got 'x\\n\\x1b[31m")
    assert len(err) < 300


def _e2e_with(change):
    states = _e2e_states()
    change(states)
    return [states[k] for k in ("before", "proposal", "vote", "activation")]


def _drop(stage, key):
    def change(states):
        del states[stage][key]

    return change


@pytest.mark.parametrize(
    "governance, reason",
    [
        (_e2e_with(_drop("before", "next_block_height")), "no `next_block_height`"),
        (_e2e_with(_drop("before", "active_validator_count")), "no `active_validator_count`"),
        (
            _e2e_with(_set("before", "next_block_height", "one\x1b")),
            "`next_block_height` is not an integer: one\\x1b",
        ),
        (_e2e_with(_set("before", "active_validator_count", None)), "`active_validator_count` is not an integer: None"),
        (_e2e_with(_set("before", "next_block_height", float("inf"))), "`next_block_height` is not an integer: inf"),
        (_e2e_with(_drop("vote", "head_number")), "no `head_number`"),
        (_e2e_with(_set("vote", "head_number", [4])), "`head_number` is not an integer: [4]"),
        (_e2e_with(_drop("activation", "head_number")), "no `head_number`"),
        (_e2e_with(_set("proposal", "lifecycle", ["pending"])), "`lifecycle` is not a dict"),
        (_e2e_with(_set("proposal", "pending_updates", {"update_id": E2E_UID})), "`pending_updates` is not a list"),
        (_e2e_with(_set("proposal", "pending_updates", [E2E_UID])), "an entry of `pending_updates` is not an object"),
        (_e2e_with(_set("vote", "votes", [None])), "an entry of `votes` is not an object"),
        (_e2e_with(_set("vote", "scheduled_updates", "x")), "`scheduled_updates` is not a list"),
        (_e2e_with(_set("activation", "consensus_rules", [E2E_RULE])), "`consensus_rules` is not a str"),
        (_e2e_with(_set("activation", "consensus_rules", None)), "`consensus_rules` is not a str"),
        ([["not", "an", "object"]], "`data` is not an object"),
        ([{}], "no `next_block_height`"),
    ],
    ids=[
        "no-next-height",
        "no-validator-count",
        "next-height-text",
        "validator-count-null",
        "next-height-infinity",
        "no-head-after-vote",
        "head-after-vote-list",
        "no-head-after-activation",
        "lifecycle-list",
        "pending-object",
        "pending-entry-text",
        "vote-entry-null",
        "scheduled-text",
        "rules-list",
        "rules-null",
        "data-list",
        "data-empty",
    ],
)
def test_an_ok_getgovernance_answer_with_a_bad_field_gives_one_fatal_line(node, capsys, governance, reason):
    node["governance"] = list(governance)
    rc, _out, err = _run(ARGV["e2e"], capsys)
    assert rc == 1
    assert err == f"[FATAL] unexpected getgovernance response: {reason}\n"


def test_a_delay_block_answer_with_no_head_number_gives_one_fatal_line(node, capsys):
    states = _e2e_states()
    states["vote"]["head_number"] = E2E_ACTIVATION - 1
    node["governance"] = [states["before"], states["proposal"], states["vote"], {}, states["activation"]]
    rc, out, err = _run(ARGV["e2e"], capsys)
    assert rc == 1
    assert err == "[FATAL] unexpected getgovernance response: no `head_number`\n"
    assert f"Mining Block {E2E_ACTIVATION}..." in out


@pytest.mark.parametrize("rules_state", [7, None, ["always o1[t] = 0."]], ids=["number", "null", "list"])
def test_a_gettaustate_answer_whose_rules_state_is_not_text_gives_one_fatal_line(monkeypatch, capsys, rules_state):
    answers = {"getgovernance": _ok({"head_number": 7}), "gettaustate": _ok({"rules_state": rules_state})}
    monkeypatch.setattr(demo, "rpc_command", lambda command, *_args, **_kwargs: answers[command.strip()])
    rc, _out, err = _run([*ARGV["state"], "--include-taustate"], capsys)
    assert rc == 1
    assert err == "[FATAL] unexpected gettaustate response: `rules_state` is not a str\n"


def test_a_state_answer_whose_data_is_not_an_object_gives_one_fatal_line(node, capsys):
    node["governance"] = [[1, 2]]
    rc, out, err = _run(ARGV["state"], capsys)
    assert (rc, out) == (1, "")
    assert err == "[FATAL] unexpected getgovernance response: `data` is not an object\n"


def test_an_error_answer_with_control_characters_and_10_kb_gives_one_short_fatal_line(monkeypatch, capsys):
    message = "line one\nline two \x1b[2J" + "m" * 10_000
    answer = json.dumps({"status": "error", "error": {"code": "BAD\r\x07", "message": message}})
    monkeypatch.setattr(demo, "rpc_command", lambda *_args, **_kwargs: answer)
    rc, out, err = _run(ARGV["state"], capsys)
    assert rc == 1
    assert err.startswith("[FATAL] node rejected getgovernance: BAD\\r\\x07 line one\\nline two \\x1b[2Jmmm")
    assert err.count("\n") == 1 and "\x1b" not in err and "\r" not in err
    assert len(err) < 500
    raw = [line for line in out.splitlines() if line.startswith("Raw response: ")]
    assert len(raw) == 1 and len(raw[0]) <= len("Raw response: ") + 200


def test_a_raw_answer_with_control_characters_is_escaped_and_cut(monkeypatch, capsys):
    answer = "ERROR\n\x1b]0;title\x07" + "z" * 10_000
    monkeypatch.setattr(demo, "rpc_command", lambda *_args, **_kwargs: answer)
    rc, out, err = _run(ARGV["state"], capsys)
    assert rc == 1
    assert err == "[FATAL] failed to parse JSON response for `getgovernance`\n"
    assert out.startswith("Raw response: ERROR\\n\\x1b]0;title\\x07zzz")
    assert out.count("\n") == 1 and "\x1b" not in out
    assert len(out) <= len("Raw response: ") + 200 + 1


LONG_ANSWER = "BAD\n\x1b[2J\r" + "q" * 10_000


def _single_line(out, tag):
    lines = [line for line in out.splitlines() if line.startswith(tag)]
    assert len(lines) == 1
    return lines[0]


@pytest.mark.parametrize(
    "cmd, word, tag, line",
    [
        ("update", "sendtx", "[REPLY] ", "[FATAL] Submit Consensus Rule Update failed\n"),
        ("vote", "sendtx", "[REPLY] ", "[FATAL] Submit Consensus Rule Vote failed\n"),
        ("mine", "createblock", "[BLOCK] ", "[FATAL] Mine Block failed\n"),
        ("e2e", "createblock", "[BLOCK] ", "[FATAL] Mine Proposal Block failed\n"),
    ],
)
def test_a_reply_or_block_answer_with_control_characters_and_10_kb_gives_one_short_line(
    node, capsys, cmd, word, tag, line
):
    node["answers"][word] = LONG_ANSWER
    node["governance"] = [_e2e_states()["before"]]
    rc, out, err = _run(ARGV[cmd], capsys)
    assert (rc, err) == (1, line)
    shown = _single_line(out, tag)
    assert shown.startswith(tag + "BAD\\n\\x1b[2J\\rqqq")
    assert len(shown) == len(tag) + 200
    assert "\x1b" not in out and "\r" not in out


def test_a_delay_block_answer_with_control_characters_and_10_kb_gives_one_short_line(node, monkeypatch, capsys):
    states = _e2e_states()
    states["vote"]["head_number"] = E2E_ACTIVATION - 1
    node["governance"] = [states["before"], states["proposal"], states["vote"]]
    fake = demo.rpc_command

    def delay_block_fails(command, *args, **kwargs):
        if command.startswith("createblock allow-empty"):
            return LONG_ANSWER
        return fake(command, *args, **kwargs)

    monkeypatch.setattr(demo, "rpc_command", delay_block_fails)
    rc, out, err = _run(ARGV["e2e"], capsys)
    assert (rc, err) == (1, f"[FATAL] Mine Delay Block {E2E_ACTIVATION} failed\n")
    blocks = [line for line in out.splitlines() if line.startswith("[BLOCK] ")]
    assert len(blocks) == 3
    assert blocks[-1].startswith("[BLOCK] BAD\\n\\x1b[2J\\rqqq") and len(blocks[-1]) == len("[BLOCK] ") + 200
    assert "\x1b" not in out and "\r" not in out


def test_a_vote_block_answer_with_control_characters_and_10_kb_gives_one_short_line(node, monkeypatch, capsys):
    node["governance"] = [_e2e_states()[k] for k in ("before", "proposal")]
    fake = demo.rpc_command
    blocks_mined = []

    def vote_block_fails(command, *args, **kwargs):
        if command.startswith("createblock"):
            blocks_mined.append(command)
            if len(blocks_mined) == 2:
                return LONG_ANSWER
        return fake(command, *args, **kwargs)

    monkeypatch.setattr(demo, "rpc_command", vote_block_fails)
    rc, out, err = _run(ARGV["e2e"], capsys)
    assert (rc, err) == (1, "[FATAL] Mine Vote Block failed\n")
    blocks = [line for line in out.splitlines() if line.startswith("[BLOCK] ")]
    assert len(blocks) == 2
    assert blocks[-1].startswith("[BLOCK] BAD\\n\\x1b[2J\\rqqq") and len(blocks[-1]) == len("[BLOCK] ") + 200
    assert "\x1b" not in out and "\r" not in out


RULES_STATE = "always o1[t] = 0.\n\talways o2[t] = 1.\x1b[2J\r\x00\x07\x7f\u2028\x85\n" + "r" * 10_000


def _run_state_with_taustate(monkeypatch, capsys, governance, rules_state):
    answers = {"getgovernance": _ok(governance), "gettaustate": _ok({"rules_state": rules_state})}
    monkeypatch.setattr(demo, "rpc_command", lambda command, *_args, **_kwargs: answers[command.strip()])
    return _run([*ARGV["state"], "--include-taustate"], capsys)


def test_a_rules_state_with_control_characters_is_escaped_and_shown_whole(monkeypatch, capsys):
    rc, out, err = _run_state_with_taustate(monkeypatch, capsys, {"head_number": 7}, RULES_STATE)
    assert (rc, err) == (0, "")
    shown = out.partition("\nTAUSTATE:\n")[2]
    assert shown == (
        "always o1[t] = 0.\n\talways o2[t] = 1.\\x1b[2J\\r\\x00\\x07\\x7f\\u2028\\x85\n" + "r" * 10_000 + "\n"
    )


def test_a_governance_state_with_control_characters_is_shown_escaped_by_json(monkeypatch, capsys):
    governance = {"head_number": 7, "consensus_rules": "a\x1b[2J\r\x7f\u2028\nb"}
    rc, out, err = _run_state_with_taustate(monkeypatch, capsys, governance, "")
    assert (rc, err) == (0, "")
    assert '"consensus_rules": "a\\u001b[2J\\r\\u007f\\u2028\\nb"' in out
    assert "\x1b" not in out and "\r" not in out and "\x7f" not in out


def test_a_failed_e2e_check_cuts_a_10_kb_state_with_a_mark(node, capsys):
    states = _e2e_states()
    states["proposal"]["lifecycle"] = {E2E_UID: "late\n\x1b[31m"}
    states["proposal"]["notes"] = "n\x1b\n" * 3_000
    node["governance"] = [states[k] for k in ("before", "proposal")]
    rc, out, err = _run(ARGV["e2e"], capsys)
    assert rc == 1
    assert err == f"[FATAL] After proposal block expected lifecycle `pending` for {E2E_UID}, got `late\\n\\x1b[31m`\n"
    shown = _single_line(out, "State: ")
    full = json.dumps(states["proposal"], sort_keys=True)
    assert shown == f"State: {full[:200]} ... ({len(full)} characters in all)"
    assert "\x1b" not in out


def test_a_short_state_is_shown_whole_with_no_mark(capsys):
    with pytest.raises(RuntimeError, match="^stop$"):
        demo._fail_with_state("stop", {"lifecycle": {"id": "x\x1b"}})
    assert capsys.readouterr().out == 'State: {"lifecycle": {"id": "x\\u001b"}}\n'


def test_a_state_too_deep_for_json_gives_one_line_and_keeps_the_reason(monkeypatch, capsys):
    # json.loads accepts a deeper nesting than json.dumps.
    # Both limits depend on the stack, so the test fakes the failure.
    def too_deep(*_args, **_kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(demo.json, "dumps", too_deep)
    with pytest.raises(RuntimeError, match="^stop$"):
        demo._fail_with_state("stop", {"deep": [[]]})
    assert capsys.readouterr().out == "State: the JSON nesting is too deep\n"


def test_a_first_governance_value_with_control_characters_is_escaped(node, capsys):
    states = _e2e_states()
    states["before"]["next_block_height"] = " 1\n"
    node["answers"]["sendtx"] = ERROR_ANSWER
    node["governance"] = [states["before"]]
    rc, out, _err = _run(ARGV["e2e"], capsys)
    assert rc == 1
    assert "(next_height= 1\\n, validators=1, " in out


@pytest.mark.parametrize("data", [[1, 2], "rules", 7, True], ids=["list", "text", "number", "true"])
def test_a_gettaustate_answer_whose_data_is_not_an_object_gives_one_fatal_line(monkeypatch, capsys, data):
    answers = {"getgovernance": _ok({"head_number": 7}), "gettaustate": _ok(data)}
    monkeypatch.setattr(demo, "rpc_command", lambda command, *_args, **_kwargs: answers[command.strip()])
    rc, _out, err = _run([*ARGV["state"], "--include-taustate"], capsys)
    assert rc == 1
    assert err == "[FATAL] unexpected gettaustate response: `data` is not an object\n"
