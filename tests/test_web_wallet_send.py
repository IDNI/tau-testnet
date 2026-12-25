"""A send of the web wallet reaches the confirm dialog.

The test loads all of web-wallet/app.js in node with a fake page and a fake
node (tests/web_wallet_page.mjs). It uses only the form, the confirm dialog
and the RPC messages, and the user cancels in the dialog.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from py_ecc.bls import G2Basic

from consensus import bls

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "web-wallet/app.js"
PAGE = Path(__file__).resolve().parent / "web_wallet_page.mjs"
RECIPIENT = G2Basic.SkToPk(2).hex()
# The fake page derives the public key by repeating the private key bytes.
OWN_KEY = "81" + "01" * 47
NO_BLS_KEY = "b" * 96
ZERO_KEY = "c0" + "00" * 47
_KEY_INT = int(RECIPIENT, 16)
_BODY_MASK = (1 << 381) - 1
# The fake decoder of the page accepts these, as a lenient decoder may.
BODY_PLUS_P = format(_KEY_INT + bls._FIELD_MODULUS, "096x")
FLAG_CLEAR = format(_KEY_INT & ~(1 << 383), "096x")
INFINITY_ON_X = format(_KEY_INT | (1 << 382), "096x")
ZERO_SORTED = "e0" + "00" * 47
BAD_FORM = "Invalid 'to' address: must be a 96-character hex BLS12-381 public key."
BAD_KEY = "Invalid 'to' address: not a valid BLS12-381 public key."

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _send(recipient: str, amount: str, rule: str) -> dict:
    res = subprocess.run(
        ["node", str(PAGE)],
        input=json.dumps({"app": str(APP_JS), "privkey": "01" * 32, "recipient": recipient,
                          "amount": amount, "rule": rule,
                          "validKeys": [RECIPIENT, OWN_KEY]}).encode(),
        capture_output=True,
        timeout=60,
    )
    assert res.returncode == 0, res.stderr.decode()
    return json.loads(res.stdout)


@pytest.mark.parametrize("recipient,amount,rule", [
    pytest.param(RECIPIENT, "5", "", id="transfer"),
    pytest.param("", "", "always (o13[t] = i13[t]).", id="rule-only"),
])
def test_send_shows_the_confirm_text_and_cancel_sends_nothing(recipient, amount, rule):
    out = _send(recipient, amount, rule)
    assert out["errors"] == []
    assert len(out["confirmTexts"]) == 1, out["logs"]
    text = out["confirmTexts"][0]
    transfer_part = "Transfer:\n  Amount: 5\n  To: " + RECIPIENT[:24]
    assert (transfer_part in text) == bool(amount)
    assert ("Transfer" in text) == bool(amount)
    assert ("Rule attached:\n  " + rule in text) == bool(rule)
    assert ("Rule attached" in text) == bool(rule)
    assert out["logs"][-1] == ["warn", "Transaction cancelled by user."]
    assert not any(command.startswith("sendtx ") for command in out["sent"])


def test_the_fake_keys_match_the_node_verdict():
    assert bls.pubkey_valid(bytes.fromhex(RECIPIENT))
    assert not bls.pubkey_valid(bytes.fromhex(NO_BLS_KEY))
    assert not bls.pubkey_valid(bytes.fromhex(ZERO_KEY))
    assert (_KEY_INT & _BODY_MASK) + bls._FIELD_MODULUS <= _BODY_MASK
    for key in (BODY_PLUS_P, FLAG_CLEAR, INFINITY_ON_X, ZERO_SORTED):
        assert not bls.pubkey_valid(bytes.fromhex(key))


@pytest.mark.parametrize("recipient,error", [
    pytest.param(RECIPIENT[:40], BAD_FORM, id="short"),
    pytest.param("z" * 96, BAD_FORM, id="not-hex"),
    pytest.param(RECIPIENT + "00", BAD_FORM, id="long"),
    pytest.param(NO_BLS_KEY, BAD_KEY, id="no-bls-key"),
    pytest.param(ZERO_KEY, BAD_KEY, id="zero-point"),
    pytest.param(BODY_PLUS_P, BAD_KEY, id="body-at-or-over-p"),
    pytest.param(FLAG_CLEAR, BAD_KEY, id="compression-flag-clear"),
    pytest.param(INFINITY_ON_X, BAD_KEY, id="infinity-flag-on-real-x"),
    pytest.param(ZERO_SORTED, BAD_KEY, id="zero-point-with-sort-flag"),
    pytest.param(OWN_KEY, "'to' address is the sender", id="own-key"),
])
def test_bad_recipient_is_refused_with_the_node_text(recipient, error):
    out = _send(recipient, "5", "")
    assert out["errors"] == []
    assert out["confirmTexts"] == []
    assert out["logs"][-1] == ["error", error]
    assert not any(command.startswith(("sendtx ", "checktx ")) for command in out["sent"])


def test_upper_case_recipient_reaches_the_confirm_text():
    out = _send(RECIPIENT.upper(), "5", "")
    assert out["errors"] == []
    assert len(out["confirmTexts"]) == 1, out["logs"]
