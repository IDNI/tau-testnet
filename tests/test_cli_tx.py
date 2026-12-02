"""Tests for tau_testnet_cli.tx and `tau-testnet tx ...` CLI flow."""

from __future__ import annotations

import hashlib
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pytest
from py_ecc.bls import G2Basic

import tau_defs
from commands.sendtx import _get_signing_message_bytes
from consensus.tx_checks import check_transfer
from tau_testnet_cli import cli, keys as keys_mod, tx as tx_mod


# --------------------------------------------------------------------------- #
# Library-level (tx.py)
# --------------------------------------------------------------------------- #


def _make_keypair():
    kp = keys_mod.generate_keypair()
    return kp["private_key_hex"], kp["public_key_hex"]


def test_build_user_tx_includes_required_fields():
    sk_hex, pk = _make_keypair()
    payload = tx_mod.build_user_tx(
        sender_pubkey=pk,
        sequence_number=5,
        expiration_time=1234567890,
        expire_at_height=5000,
        operations={"1": [[pk, "ab" * 48, "10"]]},
    )
    assert payload["tx_type"] == "user_tx"
    assert payload["sender_pubkey"] == pk
    assert payload["sequence_number"] == 5
    assert payload["expiration_time"] == 1234567890
    assert payload["fee_limit"] == "0"
    assert payload["operations"]["1"][0][2] == "10"


def test_build_user_tx_rejects_empty_operations():
    sk_hex, pk = _make_keypair()
    with pytest.raises(ValueError, match="at least one operation"):
        tx_mod.build_user_tx(
            sender_pubkey=pk,
            sequence_number=0,
            expiration_time=0,
            expire_at_height=5000,
            operations={},
        )


@pytest.mark.parametrize("amount", [1, 16777215])
def test_validate_transfer_amount_accepts_the_node_range(amount):
    tx_mod.validate_transfer_amount(amount)


@pytest.mark.parametrize("amount", [-1, 0, 16777216, (1 << 64) - 1, 1 << 64])
def test_validate_transfer_amount_refuses_outside_the_node_range(amount):
    with pytest.raises(ValueError, match=r"must be in \[1, 16777215\]"):
        tx_mod.validate_transfer_amount(amount)


@pytest.mark.parametrize("amount", [-1, 0, 1, 16777215, 16777216])
def test_cli_amount_check_matches_the_node(amount):
    _, pk = _make_keypair()
    _, recipient = _make_keypair()
    node_error = check_transfer([pk, recipient, str(amount)], pk)
    if node_error is not None:
        assert "amount must be positive" in node_error
    try:
        tx_mod.validate_transfer_amount(amount)
        cli_accepts = True
    except ValueError:
        cli_accepts = False
    assert cli_accepts == (node_error is None)


@pytest.mark.parametrize("amount", [0, 16777216])
def test_assemble_operations_refuses_an_amount_out_of_range(amount):
    sk_hex, pk = _make_keypair()
    with pytest.raises(ValueError, match="transfer amount"):
        tx_mod.assemble_operations(sender_pubkey=pk, to="ab" * 48, amount=amount)
    with pytest.raises(ValueError, match="transfer amount"):
        tx_mod.assemble_operations(sender_pubkey=pk, transfers=[f"{'cd' * 48}:{amount}"])


def test_parse_transfer_flag_ok_and_invalid():
    addr, amt = tx_mod.parse_transfer_flag("ab" * 48 + ":42")
    assert addr == "ab" * 48
    assert amt == 42
    with pytest.raises(ValueError):
        tx_mod.parse_transfer_flag("not-a-valid-format")
    with pytest.raises(ValueError):
        tx_mod.parse_transfer_flag(":42")
    with pytest.raises(ValueError):
        tx_mod.parse_transfer_flag("ab" * 48 + ":notanumber")
    with pytest.raises(ValueError):
        tx_mod.parse_transfer_flag("0xabc:42")


def test_sign_tx_matches_canonical_chain():
    """sign_tx must equal _get_signing_message_bytes -> sha256 -> G2Basic.Sign."""
    sk_hex, pk = _make_keypair()
    payload = tx_mod.build_user_tx(
        sender_pubkey=pk,
        sequence_number=0,
        expiration_time=999,
        expire_at_height=5000,
        operations={"1": [[pk, pk, "1"]]},
    )

    expected_msg = _get_signing_message_bytes(payload)
    expected_hash = hashlib.sha256(expected_msg).digest()

    signed = tx_mod.sign_tx(dict(payload), sk_hex)
    sk_int = int.from_bytes(bytes.fromhex(sk_hex), "big")
    expected_sig = G2Basic.Sign(sk_int, expected_hash).hex()

    assert signed["signature"] == expected_sig


def test_assemble_operations_supports_to_amount_and_transfer():
    sk_hex, pk = _make_keypair()
    other = "ab" * 48
    third = "cd" * 48
    ops = tx_mod.assemble_operations(
        sender_pubkey=pk,
        to=other,
        amount=10,
        transfers=[f"{third}:5"],
    )
    assert "1" in ops
    transfers = ops["1"]
    assert len(transfers) == 2
    assert transfers[0] == [pk, other, "10"]
    assert transfers[1] == [pk, third, "5"]


def test_assemble_operations_to_without_amount_raises():
    sk_hex, pk = _make_keypair()
    with pytest.raises(ValueError):
        tx_mod.assemble_operations(sender_pubkey=pk, to="ab" * 48, amount=None)


def test_assemble_operations_rejects_negative_amount():
    sk_hex, pk = _make_keypair()
    with pytest.raises(ValueError):
        tx_mod.assemble_operations(
            sender_pubkey=pk, to="ab" * 48, amount=-1
        )


def test_assemble_operations_rule_file(tmp_path):
    sk_hex, pk = _make_keypair()
    rule_file = tmp_path / "rule.tau"
    rule_file.write_text("always.\n", encoding="utf-8")
    ops = tx_mod.assemble_operations(sender_pubkey=pk, rule_file=rule_file)
    assert ops["0"] == "always."


def test_assemble_operations_json_overrides(tmp_path):
    sk_hex, pk = _make_keypair()
    ops_file = tmp_path / "ops.json"
    ops_file.write_text(json.dumps({"7": "raw"}), encoding="utf-8")
    ops = tx_mod.assemble_operations(
        sender_pubkey=pk, operations_json=ops_file
    )
    assert ops == {"7": "raw"}


# --------------------------------------------------------------------------- #
# CLI-level (`tau-testnet tx ...`)
# --------------------------------------------------------------------------- #


# The node's answer to `checktx estimate`. `tx send` asks for it before the
# final signature when no --fee is given.
ESTIMATE = '{"status":"ok","command":"checktx","data":{"admissible":false,"estimated_fee":"12","fee_limit":"0"}}'
SEQ = '{"status":"ok","command":"getsequence","data":{"address":"x","sequence_number":0,"tip_height":7}}'
QUEUED = '{"status":"ok","command":"sendtx","data":{"message":"Transaction queued.","tx_hash":"abcd"}}'


def _run_cli(argv, *, send_responses=None, recorded=None):
    """Invoke cli.main with rpc.send_command stubbed.

    ``send_responses`` is a list of canned responses (in order); each call to
    ``rpc.send_command`` pops one. ``recorded`` (if given) is a list that will
    receive the ``command`` argument of each call.

    A canned getsequence answer carries ``tip_height``, as a node's does:
    without one the CLI takes the node for one too old to report it, and asks
    getblocks for the tip before it sends.
    """
    responses = list(send_responses or [])

    def fake_send(command, host, port, *, timeout=10.0, max_bytes=None):
        if recorded is not None:
            recorded.append(command)
        if not responses:
            raise AssertionError(f"no canned response for command: {command!r}")
        return responses.pop(0)

    out, err = io.StringIO(), io.StringIO()
    with patch("tau_testnet_cli.rpc.send_command", side_effect=fake_send), \
         redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def test_tx_send_builds_signed_payload(tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    record = json.loads((tmp_path / "alice.json").read_text())
    sk_hex = record["private_key_hex"]
    pk_hex = record["public_key_hex"]
    recipient = "ab" * 48

    recorded = []
    rc, out, err = _run_cli(
        [
            "--json",
            "tx",
            "send",
            "--key",
            "alice",
            "--to",
            recipient,
            "--amount",
            "10",
        ],
        send_responses=['{"status":"ok","command":"getsequence","data":{"address":"x","sequence_number":5,"tip_height":7}}', ESTIMATE, '{"status":"ok","command":"sendtx","data":{"message":"Transaction queued.","tx_hash":"deadbeef"}}'],
        recorded=recorded,
    )
    assert rc == 0, err
    assert recorded[0] == f"getsequence {pk_hex}"
    assert recorded[1].startswith("checktx estimate '")
    assert recorded[2].startswith("sendtx '")

    draft = json.loads(recorded[1][len("checktx estimate '") : -1])
    blob = recorded[2][len("sendtx '") : -1]
    payload = json.loads(blob)
    assert draft["fee_limit"] == "0"
    assert payload["fee_limit"] == "12"
    assert {k: v for k, v in draft.items() if k not in ("fee_limit", "signature")} \
        == {k: v for k, v in payload.items() if k not in ("fee_limit", "signature")}
    assert payload["tx_type"] == "user_tx"
    assert payload["sender_pubkey"] == pk_hex
    assert payload["sequence_number"] == 5
    assert payload["operations"]["1"] == [[pk_hex, recipient, "10"]]
    # Measured from the tip that came back with the sequence, not from 0.
    assert payload["expire_at_height"] == 7 + 1 + tau_defs.DEFAULT_TX_EXPIRY_BLOCKS
    assert len(payload["signature"]) == 192

    parsed = json.loads(out)
    assert parsed["sequence_number"] == 5
    # The submitted echo must include the signature.
    assert "signature" in parsed["submitted"]


def test_tx_send_falls_back_to_getblocks_for_the_tip(tmp_path, monkeypatch):
    """A node too old to report ``tip_height`` answers getsequence without one.
    The deadline must still come from the real tip, which getblocks has: from
    0 it would already be past on a chain at height 5,000."""
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    # The CLI asks for one block; a node this old ignores the limit and sends
    # the whole chain, and the tip must still be found in it.
    chain = json.dumps({
        "status": "ok",
        "command": "getblocks",
        "data": {"blocks": [{"header": {"block_number": n}} for n in range(5_001)]},
    })

    recorded = []
    rc, _, err = _run_cli(
        ["tx", "send", "--key", "alice", "--to", "ab" * 48, "--amount", "1"],
        send_responses=[
            '{"status":"ok","command":"getsequence","data":{"address":"x","sequence_number":0}}',
            chain,
            ESTIMATE,
            QUEUED,
        ],
        recorded=recorded,
    )
    assert rc == 0, err
    assert recorded[1] == "getblocks 1"
    payload = json.loads(recorded[3][len("sendtx '") : -1])
    assert payload["expire_at_height"] == 5_000 + 1 + tau_defs.DEFAULT_TX_EXPIRY_BLOCKS


def test_tx_send_negative_amount_exits_4():
    rc, _, err = _run_cli(
        [
            "tx",
            "send",
            "--privkey",
            "1" * 64,
            "--to",
            "ab" * 48,
            "--amount",
            "-1",
        ],
        send_responses=[],
    )
    assert rc == 4
    assert "transfer amount" in err.lower() or "amount" in err.lower()


def test_tx_send_no_operations_exits_4():
    """No --to/--amount/--transfer/--rule-file/--operations-json → no operations."""
    rc, _, err = _run_cli(
        ["tx", "send", "--privkey", "1" * 64],
        send_responses=['{"status":"ok","command":"getsequence","data":{"address":"x","sequence_number":0,"tip_height":7}}'],
    )
    assert rc == 4
    assert "operation" in err.lower()


def test_tx_send_error_response_exits_1(tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    rc, _, _ = _run_cli(
        [
            "tx",
            "send",
            "--key",
            "alice",
            "--to",
            "ab" * 48,
            "--amount",
            "1",
        ],
        send_responses=[
            SEQ,
            ESTIMATE,
            '{"status":"error","command":"sendtx","error":{"code":"TX_REJECTED","message":"insufficient funds"}}',
        ],
    )
    assert rc == 1


def test_tx_raw_sign_then_raw_submit_round_trip(tmp_path):
    sk_hex, pk = _make_keypair()
    unsigned = {
        "tx_type": "user_tx",
        "sender_pubkey": pk,
        "sequence_number": 0,
        "expiration_time": 1,
        "expire_at_height": 5000,
        "operations": {"1": [[pk, pk, "1"]]},
        "fee_limit": "0",
    }
    payload_path = tmp_path / "unsigned.json"
    payload_path.write_text(json.dumps(unsigned), encoding="utf-8")

    rc, out, _ = _run_cli(
        ["--json", "tx", "raw-sign", "--privkey", sk_hex, "--payload", str(payload_path)],
        send_responses=[],
    )
    assert rc == 0
    signed = json.loads(out)
    assert "signature" in signed

    signed_path = tmp_path / "signed.json"
    signed_path.write_text(json.dumps(signed), encoding="utf-8")

    recorded = []
    rc, _, _ = _run_cli(
        ["tx", "raw-submit", "--file", str(signed_path)],
        send_responses=[
            '{"status":"ok","command":"sendtx","data":{"message":"Transaction queued.","tx_hash":"deadbeef"}}'
        ],
        recorded=recorded,
    )
    assert rc == 0
    assert recorded[0].startswith("sendtx '")


def test_tx_send_multiple_transfers_combine(tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    record = json.loads((tmp_path / "alice.json").read_text())
    pk_hex = record["public_key_hex"]
    a = "ab" * 48
    b = "cd" * 48

    recorded = []
    rc, _, _ = _run_cli(
        [
            "tx",
            "send",
            "--key",
            "alice",
            "--transfer",
            f"{a}:1",
            "--transfer",
            f"{b}:2",
        ],
        send_responses=[SEQ, ESTIMATE, QUEUED],
        recorded=recorded,
    )
    assert rc == 0
    blob = recorded[2][len("sendtx '") : -1]
    payload = json.loads(blob)
    assert payload["operations"]["1"] == [
        [pk_hex, a, "1"],
        [pk_hex, b, "2"],
    ]


def test_tx_send_with_fee_asks_for_no_estimate(tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    recorded = []
    rc, _, err = _run_cli(
        ["tx", "send", "--key", "alice", "--to", "ab" * 48, "--amount", "1",
         "--fee", "30"],
        send_responses=[SEQ, QUEUED],
        recorded=recorded,
    )
    assert rc == 0, err
    assert not any(c.startswith("checktx") for c in recorded)
    assert json.loads(recorded[1][len("sendtx '") : -1])["fee_limit"] == "30"


BUSY = '{"status":"error","command":"checktx","error":{"code":"ESTIMATE_BUSY","message":"Another fee estimate is running on this node; please retry."}}'
RETRIES = len(tx_mod.ESTIMATE_BUSY_BACKOFF)


@pytest.mark.parametrize("answers", [
    [BUSY] * (RETRIES + 1),
    ['{"status":"error","command":"checktx","error":{"code":"ADMISSION_UNAVAILABLE","message":"This node has no isolated admission context, so it cannot estimate a fee."}}'],
    ['{"status":"ok","command":"checktx","data":{"admissible":true,"tau_evaluated":false}}'],
    ['{"status":"error","command":"checktx","error":{"message":"no code at all"}}'],
])
def test_tx_send_stops_before_the_final_signature_without_an_estimate(
        tmp_path, monkeypatch, answers):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    monkeypatch.setattr(tx_mod.time, "sleep", lambda s: None)
    keys_mod.save_key("alice", tmp_path)
    answer = answers[-1]
    recorded = []
    rc, out, err = _run_cli(
        ["tx", "send", "--key", "alice", "--to", "ab" * 48, "--amount", "1"],
        send_responses=[SEQ, *answers],
        recorded=recorded,
    )
    assert sum(c.startswith("checktx estimate") for c in recorded) == len(answers)
    assert rc == 1
    assert not any(c.startswith("sendtx") for c in recorded)
    assert "--fee" in err
    code = json.loads(answer).get("error", {}).get("code")
    if code:
        assert code in err


def test_tx_send_retries_a_busy_estimate_with_a_backoff(tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    waits = []
    monkeypatch.setattr(tx_mod.time, "sleep", waits.append)
    keys_mod.save_key("alice", tmp_path)
    recorded = []
    rc, out, err = _run_cli(
        ["tx", "send", "--key", "alice", "--to", "ab" * 48, "--amount", "1"],
        send_responses=[SEQ, BUSY, BUSY, ESTIMATE, QUEUED],
        recorded=recorded,
    )
    assert rc == 0, err
    assert waits == list(tx_mod.ESTIMATE_BUSY_BACKOFF[:2])
    assert json.loads(recorded[-1][len("sendtx '") : -1])["fee_limit"] == "12"


REFUSED = '{"status":"error","command":"checktx","error":{"code":"RULE_CHANGE_NEEDS_APPROVAL","message":"Your rule-change guard requires approval for this change."}}'


def test_an_admission_refusal_is_not_framed_as_a_fee_problem(tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    recorded = []
    rc, out, err = _run_cli(
        ["tx", "send", "--key", "alice", "--to", "ab" * 48, "--amount", "1"],
        send_responses=[SEQ, REFUSED],
        recorded=recorded,
    )
    assert rc == 1
    assert "the node refused this transaction: RULE_CHANGE_NEEDS_APPROVAL" in err
    assert "--fee" not in err
    assert not any(c.startswith("sendtx") for c in recorded)


# --------------------------------------------------------------------------- #
# The exit code of each CLI command that sends a transaction
# --------------------------------------------------------------------------- #


SENDTX_REFUSED = '{"status":"error","command":"sendtx","error":{"code":"TX_REJECTED","message":"nope"}}'


def _sending_command(kind, tmp_path):
    """The argv of one sending command, and the answers it needs before sendtx."""
    if kind == "tx send":
        return ["tx", "send", "--key", "alice", "--to", "ab" * 48, "--amount", "1"], [SEQ, ESTIMATE]
    if kind == "tx raw-submit":
        signed = tmp_path / "signed.json"
        signed.write_text(json.dumps({"tx_type": "user_tx"}), encoding="utf-8")
        return ["tx", "raw-submit", "--file", str(signed)], []
    if kind == "gov propose":
        update = tmp_path / "update.json"
        update.write_text(
            json.dumps({"rule_revisions": ["always."], "activate_at_height": 100}),
            encoding="utf-8",
        )
        return ["gov", "propose", "--key", "alice", "--file", str(update)], [SEQ]
    if kind == "gov vote":
        return ["gov", "vote", "--key", "alice", "--update-id", "a" * 64], [SEQ]
    assert kind == "rule offer"
    return [
        "rule", "offer", "--key", "alice", "--to", "bb" * 48,
        "--rule", "always ( o5[t]:bv[24] = { #x000000 }:bv[24] ).",
        "--expire-at-height", "500",
    ], [SEQ, ESTIMATE]


SENDING_KINDS = ["tx send", "tx raw-submit", "gov propose", "gov vote", "rule offer"]
KIND_IDS = [kind.replace(" ", "-") for kind in SENDING_KINDS]


@pytest.mark.parametrize("kind", SENDING_KINDS, ids=KIND_IDS)
@pytest.mark.parametrize(
    "answer", ["", "Transaction queued.", '["ok"]', '{"command":"sendtx"}'],
    ids=["empty", "text", "json-array", "no-status"],
)
def test_send_with_an_unreadable_sendtx_answer_exits_1(kind, answer, tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    argv, before = _sending_command(kind, tmp_path)
    recorded = []
    rc, _, err = _run_cli(argv, send_responses=[*before, answer], recorded=recorded)
    assert recorded[-1].startswith("sendtx '")
    assert rc == 1
    assert len(err.splitlines()) == 1
    assert "outcome of the transaction is unknown" in err


def test_json_send_with_an_empty_sendtx_answer_exits_1(tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    argv, before = _sending_command("tx raw-submit", tmp_path)
    recorded = []
    rc, out, err = _run_cli(["--json", *argv], send_responses=[*before, ""], recorded=recorded)
    assert recorded[-1].startswith("sendtx '")
    assert rc == 1
    assert len(err.splitlines()) == 1
    assert "outcome of the transaction is unknown" in err
    assert json.loads(out)["response"] == ""


@pytest.mark.parametrize("kind", SENDING_KINDS, ids=KIND_IDS)
@pytest.mark.parametrize(
    "answer, expected_rc", [(QUEUED, 0), (SENDTX_REFUSED, 1)], ids=["accepted", "refused"],
)
def test_send_exit_code_follows_the_sendtx_envelope(kind, answer, expected_rc, tmp_path, monkeypatch):
    monkeypatch.setattr(keys_mod, "KEY_DIR_DEFAULT", tmp_path)
    keys_mod.save_key("alice", tmp_path)
    argv, before = _sending_command(kind, tmp_path)
    rc, out, err = _run_cli(argv, send_responses=[*before, answer])
    assert rc == expected_rc
    assert err == ""
    assert answer in out
