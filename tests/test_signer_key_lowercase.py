"""Each signer strips and lowercases a public key that the user types.

Admission accepts a key in upper case or in lower case, and block apply keeps
a balance under the key as sent. So each signer sends one form of a key. A key
that is still wrong after the cleanup fails in the signer, before any node call.
"""
import json
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bls_keys import SK_ALICE, sign_payload
from consensus.admission import TipAdmissionView
from consensus.tx_checks import validate_bls_pubkey
from tau_testnet_cli import tx as tx_mod
from test_cli_tx import QUEUED, SEQ, _run_cli
from test_fee_admission_lifecycle_types import (  # noqa: F401  (node is a fixture)
    APPROVER, FAR, NEXT_HEIGHT, RECIPIENT, SENDER, node,
)
import wallet

PRIVKEY = format(SK_ALICE, "064x")
OTHER = APPROVER


def _mixed(key):
    return "".join(c.upper() if i % 2 else c for i, c in enumerate(key))


TYPED = {
    "upper": str.upper,
    "mixed": _mixed,
    "white-space": lambda key: " \t" + key + " \n",
}
BAD = {
    "short": "ab" * 47,
    "long": "ab" * 49,
    "not-hex": "g" * 96,
    "inner-space": "ab" * 24 + " " + "ab" * 24,
}


@pytest.mark.parametrize("form", list(TYPED))
def test_helper_gives_the_lowercase_form(form):
    from tau_testnet_cli.pubkey import normalize_typed_pubkey

    key = normalize_typed_pubkey(TYPED[form](RECIPIENT), "--to")
    assert key == RECIPIENT
    assert validate_bls_pubkey(key, "to") is None


@pytest.mark.parametrize("bad", list(BAD))
def test_helper_names_the_field_of_a_bad_key(bad):
    from tau_testnet_cli.pubkey import normalize_typed_pubkey

    with pytest.raises(ValueError, match="^--to must be a public key of 96 hex digits"):
        normalize_typed_pubkey(BAD[bad], "--to")


# --- the CLI library builders, and admission of what they build -------------

FIELDS = ["transfer-to", "transfer-flag", "offer-recipient", "request-recipient",
          "request-approver", "park-recipient"]


def _build(field, spell):
    if field in ("transfer-to", "transfer-flag"):
        if field == "transfer-to":
            ops = tx_mod.assemble_operations(sender_pubkey=SENDER, to=spell(RECIPIENT), amount=5)
        else:
            ops = tx_mod.assemble_operations(sender_pubkey=SENDER,
                                             transfers=[f"{spell(RECIPIENT)}:5"])
        return tx_mod.build_user_tx(sender_pubkey=SENDER, sequence_number=1,
                                    expiration_time=FAR, expire_at_height=NEXT_HEIGHT + 100,
                                    operations=ops, fee_limit="100")
    if field == "offer-recipient":
        return tx_mod.build_rule_offer_tx(
            sender_pubkey=SENDER, sequence_number=1, expiration_time=FAR,
            recipient_pubkey=spell(RECIPIENT), expire_at_height=NEXT_HEIGHT + 100,
            rule_text="always ( o5[t]:bv[24] = { #x000000 }:bv[24] ).", fee_limit="1000")
    if field.startswith("request-"):
        recipient = spell(RECIPIENT) if field == "request-recipient" else RECIPIENT
        approver = spell(APPROVER) if field == "request-approver" else APPROVER
        return tx_mod.build_approval_request_tx(
            sender_pubkey=SENDER, sequence_number=1, expiration_time=FAR,
            recipient_pubkey=recipient, amount=500, expire_at_height=NEXT_HEIGHT + 100,
            approvers={18: approver}, fee_limit="1000")
    return tx_mod.build_retractable_transfer_tx(
        sender_pubkey=SENDER, sequence_number=1, expiration_time=FAR,
        expire_at_height=NEXT_HEIGHT + 20, recipient_pubkey=spell(RECIPIENT), amount=100,
        release_at_height=NEXT_HEIGHT + 30, fee_limit="100")


def _keys(payload):
    if payload["tx_type"] == "user_tx":
        return [payload["operations"]["1"][0][1]]
    return [payload["recipient_pubkey"], *payload.get("approvers", {}).values()]


def _tau_passes(**kwargs):
    values = kwargs.get("input_stream_values") or {}
    return {1: str(values.get(1, "0")), 5: "1", 8: "0", 9: "10"}


def _admit(sendtx, payload):
    signed = json.dumps(sign_payload(payload, SK_ALICE))
    if payload["tx_type"] == "approval_request":
        # The fixture policy blocks, so the request is what the sender needs.
        return sendtx.queue_transaction(signed, propagate=False)
    with patch("tau_manager.communicate_with_tau_multi", side_effect=_tau_passes), \
         patch.object(TipAdmissionView, "get_retractable", return_value=None):
        return sendtx.queue_transaction(signed, propagate=False)


@pytest.mark.parametrize("form", list(TYPED))
@pytest.mark.parametrize("field", FIELDS)
def test_builder_lowercases_a_typed_key_and_admission_queues_it(node, field, form):
    sendtx, _ = node
    payload = _build(field, TYPED[form])
    assert set(_keys(payload)) <= {RECIPIENT, APPROVER}
    for key in _keys(payload):
        assert validate_bls_pubkey(key, field) is None
    result = _admit(sendtx, payload)
    assert result["ok"], result


@pytest.mark.parametrize("field", FIELDS)
def test_builder_refuses_a_bad_key(field):
    with pytest.raises(ValueError, match="must be a public key of 96 hex digits"):
        _build(field, lambda key: BAD["not-hex"])


@pytest.mark.parametrize("approvers,expected", [
    ({"x": APPROVER}, "approver slot 'x' is not a stream index"),
    ({18: APPROVER, 19: APPROVER.upper()}, "approvers must be distinct accounts"),
    ({18: " " + SENDER.upper()}, "the sender may not be their own approver"),
])
def test_approver_rules_compare_the_lowercase_keys(approvers, expected):
    with pytest.raises(ValueError, match=expected):
        tx_mod.build_rule_change_request_tx(
            sender_pubkey=SENDER, sequence_number=1, expiration_time=FAR,
            expire_at_height=NEXT_HEIGHT + 100, kind=2, approvers=approvers)


def test_offer_to_the_sender_in_upper_case_is_refused():
    with pytest.raises(ValueError, match="recipient_pubkey must differ from the sender"):
        _build("offer-recipient", lambda key: SENDER.upper())


def test_rule_change_request_builder_lowercases_each_approver():
    payload = tx_mod.build_rule_change_request_tx(
        sender_pubkey=SENDER, sequence_number=1, expiration_time=FAR,
        expire_at_height=NEXT_HEIGHT + 100, kind=2,
        approvers={18: " " + APPROVER.upper(), "19": _mixed(RECIPIENT)})
    assert payload["approvers"] == {"18": APPROVER, "19": RECIPIENT}


# --- the CLI commands --------------------------------------------------------

def test_cli_tx_send_signs_the_lowercase_key():
    recorded = []
    rc, _, err = _run_cli(
        ["tx", "send", "--privkey", PRIVKEY, "--fee", "100",
         "--to", " " + RECIPIENT.upper() + " ", "--amount", "5",
         "--transfer", f"{_mixed(OTHER)} :6"],
        send_responses=[SEQ, QUEUED], recorded=recorded)
    assert rc == 0, err
    payload = json.loads(recorded[1][len("sendtx '"):-1])
    assert payload["operations"]["1"] == [[SENDER, RECIPIENT, "5"], [SENDER, OTHER, "6"]]


def test_cli_rule_offer_signs_the_lowercase_key():
    recorded = []
    rc, _, err = _run_cli(
        ["rule", "offer", "--privkey", PRIVKEY, "--fee", "100",
         "--rule", "always ( o5[t]:bv[24] = { #x000000 }:bv[24] ).",
         "--to", _mixed(RECIPIENT)],
        send_responses=[SEQ, QUEUED], recorded=recorded)
    assert rc == 0, err
    assert json.loads(recorded[1][len("sendtx '"):-1])["recipient_pubkey"] == RECIPIENT


def test_cli_approval_request_signs_the_lowercase_keys():
    recorded = []
    rc, _, err = _run_cli(
        ["approval", "request", "--privkey", PRIVKEY, "--fee", "100",
         "--to", RECIPIENT.upper(), "--amount", "5",
         "--approver", f"18= {APPROVER.upper()} "],
        send_responses=[SEQ, QUEUED], recorded=recorded)
    assert rc == 0, err
    payload = json.loads(recorded[1][len("sendtx '"):-1])
    assert payload["recipient_pubkey"] == RECIPIENT
    assert payload["approvers"] == {"18": APPROVER}


@pytest.mark.parametrize("argv", [
    pytest.param(["tx", "send", "--privkey", PRIVKEY, "--to", BAD["short"], "--amount", "1"],
                 id="tx-send-to"),
    pytest.param(["rule", "offer", "--privkey", PRIVKEY, "--rule", "x",
                  "--to", BAD["not-hex"]], id="rule-offer-to"),
    pytest.param(["approval", "request", "--privkey", PRIVKEY, "--amount", "1",
                  "--to", BAD["long"], "--approver", f"18={APPROVER}"],
                 id="approval-request-to"),
    pytest.param(["retractable", "send", "--privkey", PRIVKEY, "--amount", "1",
                  "--to", BAD["inner-space"], "--release-at-height", "90"],
                 id="retractable-send-to"),
])
def test_cli_refuses_a_bad_key_before_any_node_call(argv):
    recorded = []
    rc, _, err = _run_cli(argv, send_responses=[], recorded=recorded)
    assert rc == 4
    assert "--to must be a public key of 96 hex digits" in err
    assert recorded == []


def test_cli_from_pubkey_is_lowercased_and_checked():
    recorded = []
    rc, _, err = _run_cli(
        ["approval", "request-id", "--from-pubkey", SENDER.upper(), "--to", RECIPIENT,
         "--amount", "1", "--sequence", "0", "--expire-at-height", "9"],
        send_responses=[QUEUED], recorded=recorded)
    assert rc == 0, err
    assert json.loads(recorded[0][len("getrequestid "):])["sender_pubkey"] == SENDER
    rc, _, err = _run_cli(
        ["approval", "request-id", "--from-pubkey", BAD["short"], "--to", RECIPIENT,
         "--amount", "1", "--sequence", "0", "--expire-at-height", "9"],
        send_responses=[], recorded=recorded)
    assert rc == 4
    assert "--from-pubkey must be a public key of 96 hex digits" in err


def test_cli_request_id_refuses_a_bad_approver_before_any_node_call():
    recorded = []
    rc, _, err = _run_cli(
        ["approval", "request-id", "--from-pubkey", SENDER, "--to", RECIPIENT,
         "--amount", "1", "--sequence", "0", "--expire-at-height", "9",
         "--approver", f"18={BAD['long']}"],
        send_responses=[], recorded=recorded)
    assert rc == 4
    assert "--approver 18 must be a public key of 96 hex digits" in err
    assert recorded == []


def test_cli_transfer_flag_refuses_a_bad_key_before_any_node_call():
    recorded = []
    rc, _, err = _run_cli(
        ["tx", "send", "--privkey", PRIVKEY, "--transfer", f"{BAD['short']}:1"],
        send_responses=[], recorded=recorded)
    assert rc == 4
    assert "--transfer pubkey must be a public key of 96 hex digits" in err
    assert recorded == []


def test_cli_approver_refuses_a_bad_key_before_any_node_call():
    recorded = []
    rc, _, err = _run_cli(
        ["approval", "request", "--privkey", PRIVKEY, "--to", RECIPIENT, "--amount", "1",
         "--approver", f"18={BAD['not-hex']}"],
        send_responses=[], recorded=recorded)
    assert rc == 4
    assert "--approver 18 must be a public key of 96 hex digits" in err
    assert recorded == []


# --- wallet.py ---------------------------------------------------------------

class _Args:
    host = "localhost"
    port = 65432
    fee = 100
    expiry = 10
    expire_in_blocks = 5
    privkey = PRIVKEY
    amount = 5
    rule = None
    operation = None
    operations_json = None

    def __init__(self, to=None, transfer=None):
        self.to = to
        self.transfer = transfer


def _wallet_send(args):
    calls = []

    def rpc(cmd, host, port):
        calls.append(cmd)
        return SEQ if cmd.startswith("getsequence") else QUEUED

    with patch("wallet.rpc_command", side_effect=rpc), patch("builtins.print"):
        wallet.cmd_send(args)
    return calls


def test_wallet_signs_the_lowercase_key():
    calls = _wallet_send(_Args(to=RECIPIENT.upper(), transfer=[f" {_mixed(OTHER)} :6"]))
    payload = json.loads(calls[1][len("sendtx '"):-len("'\r\n")])
    assert payload["operations"]["1"] == [[SENDER, RECIPIENT, "5"], [SENDER, OTHER, "6"]]


@pytest.mark.parametrize("args,expected", [
    pytest.param(_Args(to=BAD["short"]), "--to must be a public key of 96 hex digits",
                 id="to"),
    pytest.param(_Args(transfer=[f"{BAD['not-hex']}:1"]),
                 "--transfer to_address must be a public key of 96 hex digits", id="transfer"),
    pytest.param(_Args(transfer=[RECIPIENT]), "Invalid transfer format", id="no-amount"),
])
def test_wallet_refuses_a_bad_transfer_before_any_node_call(args, expected):
    calls = []
    with patch("wallet.rpc_command", side_effect=lambda *a: calls.append(a)), \
         pytest.raises(ValueError, match=expected):
        wallet.cmd_send(args)
    assert calls == []


def test_wallet_command_prints_one_error_line_for_a_bad_key():
    repo = Path(__file__).resolve().parent.parent
    with socket.socket() as fake_node:
        fake_node.bind(("127.0.0.1", 0))
        fake_node.listen()
        fake_node.settimeout(0)
        port = fake_node.getsockname()[1]
        res = subprocess.run(
            [sys.executable, str(repo / "wallet.py"), "send", "--privkey", PRIVKEY,
             "--to", "nope", "--amount", "1", "--host", "127.0.0.1", "--port", str(port)],
            cwd=repo, capture_output=True, text=True, timeout=120)
        with pytest.raises(BlockingIOError):
            fake_node.accept()
    assert res.returncode == 1
    # config can log its own startup line before the command runs.
    assert "Traceback" not in res.stderr
    assert res.stderr.splitlines()[-1] == \
        "Error: --to must be a public key of 96 hex digits, got 'nope'"


# --- web-wallet/app.js -------------------------------------------------------

APP_JS = Path(__file__).resolve().parent.parent / "web-wallet/app.js"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _js(call: str, arg):
    src = APP_JS.read_text(encoding="utf-8")
    names = ["normalizeTypedPubkey", "parseApproverLines"]
    functions = "".join(
        re.search(rf"^function {name}\(.*?^\}}\n", src, re.S | re.M).group(0) for name in names
    )
    script = (
        "const APPROVAL_SLOTS = [18, 19, 20, 21, 22, 23, 24, 25];\n" + functions
        + "const arg = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
        + "try { process.stdout.write(JSON.stringify({ok: " + call + "})); }\n"
        + "catch (e) { process.stdout.write(JSON.stringify({error: e.message})); }\n"
    )
    res = subprocess.run(["node", "-e", script], input=json.dumps(arg).encode(),
                         capture_output=True, check=True, timeout=60)
    return json.loads(res.stdout)


@needs_node
@pytest.mark.parametrize("form", list(TYPED))
def test_web_wallet_lowercases_a_typed_key(form):
    assert _js("normalizeTypedPubkey(arg, 'Recipient')", TYPED[form](RECIPIENT)) \
        == {"ok": RECIPIENT}


@needs_node
@pytest.mark.parametrize("bad", list(BAD))
def test_web_wallet_refuses_a_bad_key(bad):
    assert _js("normalizeTypedPubkey(arg, 'Recipient')", BAD[bad]) \
        == {"error": "Recipient must be a public key of 96 hex digits."}


@needs_node
def test_web_wallet_lowercases_each_approver():
    text = f"18 = {APPROVER.upper()} \n19={_mixed(RECIPIENT)}"
    assert _js("parseApproverLines(arg)", text) == {"ok": {"18": APPROVER, "19": RECIPIENT}}


@needs_node
def test_web_wallet_refuses_a_bad_approver():
    assert _js("parseApproverLines(arg)", f"18={BAD['short']}") \
        == {"error": "Approver for slot 18 must be a public key of 96 hex digits."}
