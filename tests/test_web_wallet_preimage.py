"""The web wallet must sign the same preimage that the node verifies.

The test runs the canonicalize and txSigningPreimage functions of web-wallet/app.js in node.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from py_ecc.bls import G2Basic

from consensus.tx_checks import check_transfer
from consensus.tx_signing import signed_fields_json, signing_message_bytes

APP_JS = Path(__file__).resolve().parent.parent / "web-wallet/app.js"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _function_source(src: str, name: str) -> str:
    m = re.search(rf"^function {name}\(.*?^\}}\n", src, re.S | re.M)
    assert m, f"function {name} not found in app.js"
    return m.group(0)


def _js_canonicalize(value) -> bytes:
    src = APP_JS.read_text(encoding="utf-8")
    script = (
        _function_source(src, "asciiJson")
        + _function_source(src, "canonicalize")
        + "const fs = require('fs');\n"
        + "const v = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        + "const s = canonicalize(v);\n"
        + "process.stdout.write(Buffer.from(new TextEncoder().encode(s)));\n"
    )
    res = subprocess.run(
        ["node", "-e", script],
        input=json.dumps(value).encode(),
        capture_output=True,
        check=True,
        timeout=60,
    )
    return res.stdout


def _const_source(src: str, name: str) -> str:
    m = re.search(rf"^const {name} = [^\n]*;\n", src, re.M)
    assert m, f"const {name} not found in app.js"
    return m.group(0)


def _js_preimage(value, genesis_hash: bytes) -> bytes:
    src = APP_JS.read_text(encoding="utf-8")
    script = (
        _const_source(src, "TX_SIGNATURE_VERSION")
        + _function_source(src, "txSigningPreimage")
        + _function_source(src, "asciiJson")
        + _function_source(src, "canonicalize")
        + "const fs = require('fs');\n"
        + "const v = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        + "const g = Uint8Array.from(Buffer.from(v.genesis, 'hex'));\n"
        + "process.stdout.write(Buffer.from(txSigningPreimage(v.payload, g)));\n"
    )
    res = subprocess.run(
        ["node", "-e", script],
        input=json.dumps({"payload": value, "genesis": genesis_hash.hex()}).encode(),
        capture_output=True,
        check=True,
        timeout=60,
    )
    return res.stdout


GENESIS = bytes(range(32))

ENVELOPE = {
    "sender_pubkey": "a" * 96,
    "sequence_number": 4,
    "expiration_time": 1_900_000_000,
    "expire_at_height": 77,
    "fee_limit": "0",
}

PAYLOADS = [
    pytest.param(
        {"tx_type": "user_tx", "operations": {"1": [["a" * 96, "b" * 96, "5"]], "13": "7"}},
        id="transfer",
    ),
    pytest.param(
        {"tx_type": "user_tx", "operations": {"0": "always (o13[t] = i13[t]). # café \U0001F600 \x7f \x01"}},
        id="non-ascii",
    ),
    pytest.param(
        {
            "tx_type": "consensus_rule_update",
            "rule_revisions": ["always (o9[t] = { #x01 }:bv[24])."],
            "activate_at_height": 10,
            "host_contract_patch": {"z": [{"b": 1, "a": "é"}], "a": None},
        },
        id="rule-update-nested",
    ),
    pytest.param(
        {"tx_type": "consensus_rule_vote", "update_id": "f" * 64, "approve": True},
        id="rule-vote",
    ),
    pytest.param(
        {
            "tx_type": "rule_change_request",
            "kind": 4,
            "rule_text": "always ( o5[t]:bv[24] = { #x000001 }:bv[24] ). # caf\u00e9",
            "offer_id": "",
            "approvers": {"18": "b" * 96, "19": "c" * 96},
        },
        id="rule-change-request",
    ),
    pytest.param(
        {
            "tx_type": "rule_change_request",
            "kind": 2,
            "rule_text": "",
            "offer_id": "",
            "approvers": {},
        },
        id="rule-change-request-revoke",
    ),
    pytest.param(
        {"tx_type": "rule_change_cancel", "request_id": "e" * 64},
        id="rule-change-cancel",
    ),
]


@pytest.mark.parametrize("body", PAYLOADS)
def test_web_wallet_preimage_is_the_node_preimage(body):
    # The wallet signs exactly the envelope plus the body, so its keys are the node allowlist.
    payload = {**ENVELOPE, **body}
    assert _js_canonicalize(payload) == signed_fields_json(payload)


def _js_policy_preimage(builder: str, arg) -> bytes:
    src = APP_JS.read_text(encoding="utf-8")
    kinds = re.search(r"^const RULE_CHANGE_KINDS = \{.*?^\};\n", src, re.S | re.M).group(0)
    script = (
        _function_source(src, "asciiJson")
        + _function_source(src, "canonicalize")
        + kinds
        + re.search(r"^const MAX_POLICY_PARTS = \d+;\n", src, re.M).group(0)
        + _function_source(src, "buildRuleChangeRequestBody")
        + _function_source(src, "buildRuleChangeCancelBody")
        + "const fs = require('fs');\n"
        + "const input = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        + f"const body = {builder}(input.arg);\n"
        + "const s = canonicalize({...input.envelope, ...body});\n"
        + "process.stdout.write(Buffer.from(new TextEncoder().encode(s)));\n"
    )
    res = subprocess.run(
        ["node", "-e", script],
        input=json.dumps({"arg": arg, "envelope": ENVELOPE}).encode(),
        capture_output=True,
        check=True,
        timeout=60,
    )
    return res.stdout


@pytest.mark.parametrize("draft", [
    pytest.param({"kind": 4, "rule_text": "always ( o5[t] = 1 ).", "approvers": {"18": "b" * 96}},
                 id="set-guard"),
    pytest.param({"kind": 2, "approvers": {}}, id="revoke-policy"),
    pytest.param({"kind": 3, "rule_text": "always ( o5[t] = 1 ).", "offer_id": "A" * 64,
                  "approvers": {"19": "c" * 96}}, id="accept-offer"),
    pytest.param({"kind": 1, "part": 2, "rule_text": "always ( o5[t] = 1 ).",
                  "approvers": {"18": "b" * 96}}, id="set-policy-part-two"),
    pytest.param({"kind": 2, "part": 3, "approvers": {}}, id="revoke-policy-part-three"),
    pytest.param({"kind": 1, "rule_text": "always ( o5[t] = 1 ).", "approvers": {}},
                 id="set-policy-default-part"),
])
def test_wallet_rule_change_request_builder_matches_the_node_preimage(draft):
    wire = _js_policy_preimage("buildRuleChangeRequestBody", draft)
    body = json.loads(wire)
    payload = {**ENVELOPE, **{k: v for k, v in body.items() if k not in ENVELOPE}}
    assert wire == signed_fields_json(payload)
    assert body["tx_type"] == "rule_change_request"
    if body["kind"] <= 3:
        assert body["part"] == draft.get("part", 1) and "chain" not in body
    else:
        assert body["chain"] == draft.get("chain", 0) and "part" not in body


@pytest.mark.parametrize("draft,message", [
    ({"kind": 1, "part": 9, "rule_text": "x"}, "part must be 1 to 8."),
    ({"kind": 1, "part": 0, "rule_text": "x"}, "part must be 1 to 8."),
    ({"kind": 4, "part": 2, "rule_text": "x"}, "This kind carries no part."),
])
def test_wallet_rule_change_request_builder_refuses_a_bad_part(draft, message):
    with pytest.raises(subprocess.CalledProcessError) as caught:
        _js_policy_preimage("buildRuleChangeRequestBody", draft)
    assert message in caught.value.stderr.decode()


def _js_transfer_amount(recipient: str, amount_val: str, has_rule: bool) -> dict:
    src = APP_JS.read_text(encoding="utf-8")
    script = (
        re.search(r"^const TAU_BV_WIDTH = \d+;\n", src, re.M).group(0)
        + re.search(r"^const MAX_TAU_TRANSFER_AMOUNT = .*;\n", src, re.M).group(0)
        + _function_source(src, "transferAmountToSend")
        + "const fs = require('fs');\n"
        + "const a = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        + "let out;\n"
        + "try { out = {amount: transferAmountToSend(a.recipient, a.amount, a.rule)}; }\n"
        + "catch (e) { out = {error: e.message}; }\n"
        + "process.stdout.write(JSON.stringify(out));\n"
    )
    res = subprocess.run(
        ["node", "-e", script],
        input=json.dumps({"recipient": recipient, "amount": amount_val, "rule": has_rule}).encode(),
        capture_output=True,
        check=True,
        timeout=60,
    )
    return json.loads(res.stdout)


SENDER = G2Basic.SkToPk(1).hex()
RECIPIENT = G2Basic.SkToPk(2).hex()


@pytest.mark.parametrize("amount_val", ["0", "-0", "-1", "16777216"])
@pytest.mark.parametrize("has_rule", [False, True])
def test_wallet_refuses_a_transfer_amount_the_node_refuses(amount_val, has_rule):
    out = _js_transfer_amount(RECIPIENT, amount_val, has_rule)
    if int(amount_val) == 0 and has_rule:
        # Amount 0 with a rule input sends the rule and no transfer.
        assert out == {"amount": None}
    else:
        assert "amount must be positive" in check_transfer(
            [SENDER, RECIPIENT, int(amount_val)], SENDER)
        assert out == {"error": "Amount must be between 1 and 16777215."}


@pytest.mark.parametrize("amount_val", ["1", "16777215"])
@pytest.mark.parametrize("has_rule", [False, True])
def test_wallet_sends_a_transfer_amount_the_node_accepts(amount_val, has_rule):
    assert check_transfer([SENDER, RECIPIENT, int(amount_val)], SENDER) is None
    assert _js_transfer_amount(RECIPIENT, amount_val, has_rule) == {"amount": amount_val}


@pytest.mark.parametrize("recipient,amount_val,has_rule,expected", [
    ("", "5", True, {"amount": None}),
    (RECIPIENT, "", True, {"amount": None}),
    (RECIPIENT, "", False, {"amount": None}),
    (RECIPIENT, "1.5", False, {"error": "Amount must be a whole number in decimal digits."}),
])
def test_wallet_transfer_amount_of_other_inputs(recipient, amount_val, has_rule, expected):
    assert _js_transfer_amount(recipient, amount_val, has_rule) == expected


@pytest.mark.parametrize("amount_val", ["1e3", "1E3", "1.0", "10e-1", "0x10"])
@pytest.mark.parametrize("has_rule", [False, True])
def test_wallet_refuses_an_amount_text_the_node_cannot_parse(amount_val, has_rule):
    assert "invalid amount" in check_transfer([SENDER, RECIPIENT, amount_val], SENDER)
    assert _js_transfer_amount(RECIPIENT, amount_val, has_rule) == {
        "error": "Amount must be a whole number in decimal digits."}


def test_wallet_rule_change_cancel_builder_matches_the_node_preimage():
    wire = _js_policy_preimage("buildRuleChangeCancelBody", "E" * 64)
    payload = {**ENVELOPE, **{k: v for k, v in json.loads(wire).items() if k not in ENVELOPE}}
    assert wire == signed_fields_json(payload)
    assert payload["request_id"] == "e" * 64


@pytest.mark.parametrize("body", PAYLOADS)
def test_web_wallet_signs_the_full_node_preimage(body):
    payload = {**ENVELOPE, **body}
    assert _js_preimage(payload, GENESIS) == signing_message_bytes(payload, GENESIS)


def test_web_wallet_refuses_a_genesis_hash_that_is_not_32_bytes():
    with pytest.raises(subprocess.CalledProcessError) as exc:
        _js_preimage({**ENVELOPE, "tx_type": "user_tx", "operations": {}}, GENESIS[:31])
    assert b"genesis hash must be 32 bytes" in exc.value.stderr


def _js_network_check(ok, data, err_msg="Request failed.") -> dict:
    src = APP_JS.read_text(encoding="utf-8")
    script = (
        _const_source(src, "TX_SIGNATURE_VERSION")
        + _function_source(src, "genesisHashFromNetwork")
        + "const fs = require('fs');\n"
        + "const v = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        + "process.stdout.write(JSON.stringify(genesisHashFromNetwork(v.ok, v.data, v.err)));\n"
    )
    res = subprocess.run(
        ["node", "-e", script],
        input=json.dumps({"ok": ok, "data": data, "err": err_msg}).encode(),
        capture_output=True, check=True, timeout=60,
    )
    return json.loads(res.stdout)


def _network_data(**over):
    return {"network_id": "n", "genesis_hash": GENESIS.hex(), "signature_version": "TAU_TX_V1", **over}


def test_web_wallet_takes_the_genesis_hash_of_a_good_getnetwork_answer():
    assert _js_network_check(True, _network_data()) == {"genesisHashHex": GENESIS.hex()}


def test_web_wallet_names_another_signature_version():
    error = _js_network_check(True, _network_data(signature_version="TAU_TX_V2"))["error"]
    assert "unsupported signature version" in error and "TAU_TX_V2" in error


@pytest.mark.parametrize("bad", [GENESIS.hex().upper(), GENESIS.hex()[:63], None])
def test_web_wallet_names_a_bad_genesis_hash(bad):
    error = _js_network_check(True, _network_data(genesis_hash=bad))["error"]
    assert error.startswith("bad genesis hash") and json.dumps(bad) in error
    assert "signature version" not in error


def test_web_wallet_gives_the_node_error_of_a_failed_getnetwork():
    assert _js_network_check(False, {}, "The node has no valid genesis block.") == {
        "error": "The node has no valid genesis block."}


def _js_policy_full_preimage(builder: str, arg, genesis_hash: bytes) -> bytes:
    src = APP_JS.read_text(encoding="utf-8")
    kinds = re.search(r"^const RULE_CHANGE_KINDS = \{.*?^\};\n", src, re.S | re.M).group(0)
    script = (
        _const_source(src, "TX_SIGNATURE_VERSION")
        + _function_source(src, "txSigningPreimage")
        + _function_source(src, "asciiJson")
        + _function_source(src, "canonicalize")
        + kinds
        + _const_source(src, "MAX_POLICY_PARTS")
        + _function_source(src, "buildRuleChangeRequestBody")
        + _function_source(src, "buildRuleChangeCancelBody")
        + "const fs = require('fs');\n"
        + "const input = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        + "const g = Uint8Array.from(Buffer.from(input.genesis, 'hex'));\n"
        + f"const body = {builder}(input.arg);\n"
        + "const dict = {...input.envelope, ...body};\n"
        + "process.stdout.write(JSON.stringify({dict, preimage: Buffer.from(txSigningPreimage(dict, g)).toString('hex')}));\n"
    )
    res = subprocess.run(
        ["node", "-e", script],
        input=json.dumps({"arg": arg, "envelope": ENVELOPE, "genesis": genesis_hash.hex()}).encode(),
        capture_output=True, check=True, timeout=60,
    )
    out = json.loads(res.stdout)
    return out["dict"], bytes.fromhex(out["preimage"])


@pytest.mark.parametrize("builder,arg", [
    pytest.param("buildRuleChangeRequestBody",
                 {"kind": 4, "rule_text": "always ( o5[t] = 1 ).", "approvers": {"18": "b" * 96}},
                 id="request"),
    pytest.param("buildRuleChangeCancelBody", "E" * 64, id="cancel"),
])
def test_wallet_rule_change_tx_signs_the_full_node_preimage(builder, arg):
    payload, preimage = _js_policy_full_preimage(builder, arg, GENESIS)
    assert preimage == signing_message_bytes(payload, GENESIS)


def test_wallet_policy_signer_signs_the_full_preimage():
    body = _function_source(APP_JS.read_text(encoding="utf-8"), "signPolicyTx")
    assert "sha256(txSigningPreimage(signingDict, networkGenesisHash))" in body
    assert "if (!networkGenesisHash) throw" in body


# The page state of onSendTransaction. The user accepts each dialog.
_SEND_STUBS = """
const calls = { confirm: 0, sign: 0, rpc: [], logs: [] };
const field = (v) => ({ value: v, textContent: v });
let currentKeyPair = { priv: new Uint8Array(32), pub: new Uint8Array(48).fill(0xaa) };
let isConnected = true;
let pendingSequence = 0;
let tipHeight = 5;
const DEFAULT_EXPIRY_BLOCKS = 1000;
let networkGenesisHash = null;
const txRecipient = field('b'.repeat(96)), txAmount = field('5'), txRule = field(''), txCustom = field('');
const txFeeLimit = field('10'), statSequence = field('0');
const ruleEditor = null, customEditor = null, addressBook = {};
function log(msg) { calls.logs.push(msg); }
async function customConfirm() { calls.confirm++; return true; }
function sendRpc(cmd) { calls.rpc.push(cmd); }
function validateRuleSyntax() { return true; }
function onDraftFieldEdited() {}
const bls = { sign: () => { calls.sign++; return new Uint8Array(96); } };
const sha256 = (bytes) => bytes;
const bytesToHex = (bytes) => Buffer.from(bytes).toString('hex');
"""


def _js_send_transfer(genesis_hash: bytes | None) -> dict:
    src = APP_JS.read_text(encoding="utf-8")
    send = re.search(r"^async function onSendTransaction\(.*?^\}\n", src, re.S | re.M)
    assert send, "function onSendTransaction not found in app.js"
    script = (
        _const_source(src, "TAU_BV_WIDTH")
        + _const_source(src, "MAX_TAU_TRANSFER_AMOUNT")
        + _const_source(src, "TX_SIGNATURE_VERSION")
        + _function_source(src, "txSigningPreimage")
        + _function_source(src, "asciiJson")
        + _function_source(src, "canonicalize")
        + _function_source(src, "transferAmountToSend")
        + _function_source(src, "buildUserTxDraft")
        + _function_source(src, "signUserTx")
        + _SEND_STUBS
        + send.group(0)
        + "const g = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
        + "if (g) networkGenesisHash = Uint8Array.from(Buffer.from(g, 'hex'));\n"
        + "onSendTransaction().then(() => process.stdout.write(JSON.stringify(calls)));\n"
    )
    res = subprocess.run(
        ["node", "-e", script],
        input=json.dumps(genesis_hash.hex() if genesis_hash else None).encode(),
        capture_output=True, check=True, timeout=60,
    )
    return json.loads(res.stdout)


def test_web_wallet_signs_a_transfer_after_the_confirm_dialog():
    calls = _js_send_transfer(GENESIS)
    assert calls["confirm"] == 1 and calls["sign"] == 1
    assert [c.split(" ", 1)[0] for c in calls["rpc"]] == ["sendtx"]
    assert calls["logs"] == ["Transaction sent."]


def test_web_wallet_without_a_genesis_hash_refuses_before_the_confirm_dialog():
    calls = _js_send_transfer(None)
    assert calls["confirm"] == 0
    assert calls["sign"] == 0 and calls["rpc"] == []
    assert calls["logs"] == ["Cannot send: the node gave no genesis hash (getnetwork). Reconnect to the node."]
