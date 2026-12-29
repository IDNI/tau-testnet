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

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "web-wallet/app.js"
PAGE = Path(__file__).resolve().parent / "web_wallet_page.mjs"
RECIPIENT = "b" * 96

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _send(recipient: str, amount: str, rule: str) -> dict:
    res = subprocess.run(
        ["node", str(PAGE)],
        input=json.dumps({"app": str(APP_JS), "privkey": "01" * 32, "recipient": recipient,
                          "amount": amount, "rule": rule}).encode(),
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
