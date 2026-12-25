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

TO_A = G2Basic.SkToPk(2).hex()
TO_B = G2Basic.SkToPk(3).hex()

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
        operations={"1": [[pk, TO_A, "10"]]},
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
        tx_mod.assemble_operations(sender_pubkey=pk, to=TO_A, amount=amount)
    with pytest.raises(ValueError, match="transfer amount"):
        tx_mod.assemble_operations(sender_pubkey=pk, transfers=[f"{TO_B}:{amount}"])


def test_parse_transfer_flag_ok_and_invalid():
    addr, amt = tx_mod.parse_transfer_flag("0xabc:42")
    assert addr == "0xabc"
    assert amt == 42
    with pytest.raises(ValueError):
        tx_mod.parse_transfer_flag("not-a-valid-format")
    with pytest.raises(ValueError):
        tx_mod.parse_transfer_flag(":42")
    with pytest.raises(ValueError):
        tx_mod.parse_transfer_flag("0xabc:notanumber")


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
    other = TO_A
    third = TO_B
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
        tx_mod.assemble_operations(sender_pubkey=pk, to=TO_A, amount=None)


def test_assemble_operations_rejects_negative_amount():
    sk_hex, pk = _make_keypair()
    with pytest.raises(ValueError):
        tx_mod.assemble_operations(
            sender_pubkey=pk, to=TO_A, amount=-1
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


SENDER_SK = "00" * 31 + "01"
SENDER = G2Basic.SkToPk(1).hex()
NO_BLS_KEY = "b" * 96
ZERO_KEY = "c0" + "00" * 47
BAD_FORM = "must be a 96-character hex BLS12-381 public key."
BAD_KEY = "not a valid BLS12-381 public key."
# Each bad recipient, and the end of the node's text for it.
BAD_RECIPIENTS = [
    pytest.param(TO_A[:40], BAD_FORM, id="short"),
    pytest.param("z" * 96, BAD_FORM, id="not-hex"),
    pytest.param(TO_A + "00", BAD_FORM, id="long"),
    pytest.param(NO_BLS_KEY, BAD_KEY, id="no-bls-key"),
    pytest.param(ZERO_KEY, BAD_KEY, id="zero-point"),
]


def test_the_test_keys_match_the_node_verdict():
    from consensus import bls
    assert bls.pubkey_valid(bytes.fromhex(TO_A))
    assert not bls.pubkey_valid(bytes.fromhex(NO_BLS_KEY))
    assert not bls.pubkey_valid(bytes.fromhex(ZERO_KEY))


def _assemble(form, to, tmp_path):
    if form == "to":
        return tx_mod.assemble_operations(sender_pubkey=SENDER, to=to, amount=5)
    if form == "transfer":
        return tx_mod.assemble_operations(sender_pubkey=SENDER, transfers=[f"{to}:5"])
    ops_file = tmp_path / "ops.json"
    ops_file.write_text(json.dumps({"1": [[SENDER, to, "5"]]}), encoding="utf-8")
    return tx_mod.assemble_operations(sender_pubkey=SENDER, operations_json=ops_file)


@pytest.mark.parametrize("form", ["to", "transfer", "operations_json"])
@pytest.mark.parametrize("to,error", BAD_RECIPIENTS + [
    pytest.param(SENDER, "'to' address is the sender", id="own-key"),
    pytest.param(SENDER.upper(), "'to' address is the sender", id="own-key-upper"),
])
def test_assemble_operations_refuses_a_bad_recipient_with_the_node_text(form, to, error, tmp_path):
    with pytest.raises(ValueError) as exc:
        _assemble(form, to, tmp_path)
    assert str(exc.value) == check_transfer([SENDER, to, "5"], SENDER)
    assert str(exc.value).endswith(error)


@pytest.mark.parametrize("form", ["to", "transfer", "operations_json"])
@pytest.mark.parametrize("to", [TO_A, TO_A.upper()])
def test_assemble_operations_keeps_a_valid_recipient(form, to, tmp_path):
    assert _assemble(form, to, tmp_path)["1"] == [[SENDER, to, "5"]]


def test_assemble_operations_with_no_transfer_list_needs_no_recipient(tmp_path):
    ops_file = tmp_path / "ops.json"
    ops_file.write_text(json.dumps({"13": "x"}), encoding="utf-8")
    assert tx_mod.assemble_operations(sender_pubkey=SENDER, operations_json=ops_file) == {"13": "x"}


@pytest.mark.parametrize("transfers", [{"a": 1}, "x", 0, False])
def test_assemble_operations_refuses_a_transfer_value_that_is_no_list(tmp_path, transfers):
    ops_file = tmp_path / "ops.json"
    ops_file.write_text(json.dumps({"1": transfers}), encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        tx_mod.assemble_operations(sender_pubkey=SENDER, operations_json=ops_file)
    assert str(exc.value) == "transfers (key '1') must be a list"


def _build_with_recipient(builder, recipient):
    common = dict(sender_pubkey=SENDER, sequence_number=0, expiration_time=10**10,
                  expire_at_height=100)
    if builder == "rule_offer":
        return tx_mod.build_rule_offer_tx(recipient_pubkey=recipient,
                                          rule_text="always.", **common)
    if builder == "approval_request":
        return tx_mod.build_approval_request_tx(recipient_pubkey=recipient, amount=1,
                                                approvers={18: TO_B}, **common)
    return tx_mod.build_retractable_transfer_tx(recipient_pubkey=recipient, amount=1,
                                                release_at_height=50, **common)


BUILDERS = ["rule_offer", "approval_request", "retractable_transfer"]


@pytest.mark.parametrize("builder", BUILDERS)
@pytest.mark.parametrize("to,error", BAD_RECIPIENTS + [
    pytest.param(None, BAD_FORM, id="none"),
])
def test_builders_refuse_a_bad_recipient_with_the_node_text(builder, to, error):
    with pytest.raises(ValueError) as exc:
        _build_with_recipient(builder, to)
    assert str(exc.value) == "Invalid recipient_pubkey: " + error


@pytest.mark.parametrize("builder", BUILDERS)
@pytest.mark.parametrize("to", [TO_A, TO_A.upper()])
def test_builders_keep_a_valid_recipient(builder, to):
    assert _build_with_recipient(builder, to)["recipient_pubkey"] == TO_A


def test_rule_offer_builder_refuses_the_own_key():
    with pytest.raises(ValueError) as exc:
        _build_with_recipient("rule_offer", SENDER)
    assert str(exc.value) == "rule_offer recipient must differ from the offerer."


@pytest.mark.parametrize("builder", ["approval_request", "retractable_transfer"])
def test_builders_keep_the_own_key_that_the_node_accepts(builder):
    assert _build_with_recipient(builder, SENDER)["recipient_pubkey"] == SENDER


def _sender_argv(command, to):
    key = ["--privkey", SENDER_SK, "--to", to]
    return {
        "tx-send": ["tx", "send", *key, "--amount", "1"],
        "rule-offer": ["rule", "offer", *key, "--rule", "always.",
                       "--expire-at-height", "500"],
        "approval-request": ["approval", "request", *key, "--amount", "1",
                             "--approver", f"18={TO_B}"],
        "retractable-send": ["retractable", "send", *key, "--amount", "5",
                             "--release-in", "3", "--expire-at-height", "9000"],
    }[command]


@pytest.mark.parametrize("command", ["tx-send", "rule-offer", "approval-request",
                                     "retractable-send"])
@pytest.mark.parametrize("to,error", BAD_RECIPIENTS)
def test_cli_senders_refuse_a_bad_recipient_before_the_sign(command, to, error):
    recorded = []
    with patch.object(tx_mod, "sign_tx", side_effect=AssertionError("signed")):
        rc, _, err = _run_cli(_sender_argv(command, to), send_responses=[SEQ],
                              recorded=recorded)
    assert rc == cli.EXIT_LOCAL
    assert err.strip().endswith(error)
    assert all(c.startswith("getsequence ") for c in recorded)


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
    recipient = TO_A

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
        ["tx", "send", "--key", "alice", "--to", TO_A, "--amount", "1"],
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
            TO_A,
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
            TO_A,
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
    a = TO_A
    b = TO_B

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
        ["tx", "send", "--key", "alice", "--to", TO_A, "--amount", "1",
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
        ["tx", "send", "--key", "alice", "--to", TO_A, "--amount", "1"],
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
        ["tx", "send", "--key", "alice", "--to", TO_A, "--amount", "1"],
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
        ["tx", "send", "--key", "alice", "--to", TO_A, "--amount", "1"],
        send_responses=[SEQ, REFUSED],
        recorded=recorded,
    )
    assert rc == 1
    assert "the node refused this transaction: RULE_CHANGE_NEEDS_APPROVAL" in err
    assert "--fee" not in err
    assert not any(c.startswith("sendtx") for c in recorded)
