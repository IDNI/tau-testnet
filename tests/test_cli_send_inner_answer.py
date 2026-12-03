"""A failed inner read must stop the final signature and submission."""

import io
import json
from contextlib import redirect_stderr, redirect_stdout

import pytest

from tau_testnet_cli import cli, tx


ADDRESS = "ab" * 48
OTHER = "bb" * 48
KEY = ["--privkey", "01" * 32]
TRANSFER = ["--to", OTHER, "--amount", "1"]
AUTO = ["approval", "request", *KEY, *TRANSFER, "--auto", "--fee", "1"]
ANSWERS = {
    "empty": "",
    "text": "not JSON",
    "array": '["ok"]',
    "string": '"ok"',
    "data-list": '{"status":"ok","data":[1]}',
    "data-text": '{"status":"ok","data":"text"}',
    "error": '{"status":"error","error":{"code":"BUSY","message":"no"}}',
}
DATA = {
    "getsequence": {"sequence_number": 1, "tip_height": 5},
    "getblocks": {"blocks": [{"header": {"block_number": 5}}]},
    "getapprovalslots": {"slots": {"18": OTHER}},
    "getapprovalpreview": {"available": True, "satisfiable": True,
                           "required_approvers": {"18": OTHER}},
    "getruleoffer": {"rule_text": "always."},
    "getruleconflict": {"verdict": "clean", "layers": []},
    "checktx": {"estimated_fee": "1"},
    "sendtx": {},
}
READS = {
    "sequence": (["tx", "send", *KEY, *TRANSFER, "--fee", "1"], "getsequence"),
    "fee": (["tx", "send", *KEY, *TRANSFER], "checktx"),
    "slots": (AUTO, "getapprovalslots"),
    "approvers": (AUTO, "getapprovalpreview"),
    "policy-preview": (["policy", "guard", "revoke", *KEY, "--preview"],
                       "getapprovalpreview"),
}
AUTO_REFUSED = {
    "slots": "error: Could not read your policy clause, so --auto has nothing to work "
             "from. Declare approvers explicitly with --approver <slot>=<pubkey>.\n",
    "approvers": "error: Node could not determine the required approvers "
                 "(unavailable). Declare them explicitly.\n",
}


def ok_answer(command):
    return json.dumps({"status": "ok", "data": DATA[command]})


def run_send(argv, command, answer, monkeypatch):
    sent, signed = [], []

    def fake_send(request, *args, **kwargs):
        name = request.split()[0]
        sent.append(name)
        return answer if name == command else ok_answer(name)

    def fake_sign(payload, key):
        signed.append(dict(payload))
        payload["signature"] = "signed"
        return payload

    monkeypatch.setattr(cli, "_resolve_signing_key", lambda args: (1, ADDRESS))
    monkeypatch.setattr(cli.rpc_mod, "send_command", fake_send)
    monkeypatch.setattr(tx, "sign_tx", fake_sign)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue(), sent, signed


@pytest.mark.parametrize("read", READS)
@pytest.mark.parametrize("kind", [*ANSWERS, "ok"])
@pytest.mark.parametrize("json_mode", [False, True], ids=["plain", "json"])
def test_inner_answer_stops_submission(read, kind, json_mode, monkeypatch):
    argv, command = READS[read]
    answer = ok_answer(command) if kind == "ok" else ANSWERS[kind]
    argv = ["--json", *argv] if json_mode else argv
    rc, out, err, sent, signed = run_send(argv, command, answer, monkeypatch)
    if kind == "ok":
        assert rc == 0
        assert err == ""
        assert ("sendtx" in sent) == (read != "policy-preview")
        assert len(signed) == (0 if read == "policy-preview" else 2 if read == "fee" else 1)
        return

    assert "sendtx" not in sent
    assert len(signed) == (1 if read == "fee" else 0)
    if read == "policy-preview" and json_mode and kind.startswith("data-"):
        assert rc == 0
        assert err == ""
        assert json.loads(out) == json.loads(answer)
        return
    if kind == "error" and read in ("slots", "approvers"):
        assert rc == 4
        assert err == AUTO_REFUSED[read]
        return
    assert rc == 1
    if kind == "error" and read == "policy-preview":
        assert err == ""
        return
    if read == "sequence":
        detail = "node rejected getsequence: BUSY no" if kind == "error" else (
            f"unexpected getsequence response: {answer!r}"
        )
        assert err == f"error: {detail}\n"
    elif read == "fee" and kind == "error":
        assert err == "error: the node refused this transaction: BUSY no\n"
    elif read == "fee":
        detail = (
            f"no estimated_fee in the checktx response: {answer!r}"
            if kind.startswith("data-") else f"unexpected checktx response: {answer!r}"
        )
        assert err == f"error: the node gave no fee estimate ({detail}); give the fee limit with --fee\n"
    else:
        assert err == f"error: the node gave no readable answer to {command}\n"
    assert len(err.splitlines()) == 1


@pytest.mark.parametrize("data", [[1], "text"], ids=["list", "text"])
def test_fee_error_envelope_keeps_its_line_with_other_data(data, monkeypatch):
    argv, command = READS["fee"]
    answer = json.dumps({"status": "error", "data": data,
                         "error": {"code": "BUSY", "message": "no"}})
    rc, _out, err, sent, _signed = run_send(argv, command, answer, monkeypatch)
    assert rc == 1
    assert err == "error: the node refused this transaction: BUSY no\n"
    assert "sendtx" not in sent


@pytest.mark.parametrize("read", AUTO_REFUSED)
@pytest.mark.parametrize("status", [{}, {"status": "maybe"}],
                         ids=["no-status", "other-status"])
def test_auto_answer_needs_a_known_status(read, status, monkeypatch):
    argv, command = READS[read]
    answer = json.dumps({**status, "data": DATA[command]})
    rc, _out, err, sent, signed = run_send(argv, command, answer, monkeypatch)
    assert rc == 1
    assert err == f"error: the node gave no readable answer to {command}\n"
    assert "sendtx" not in sent
    assert signed == []


@pytest.mark.parametrize("read", AUTO_REFUSED)
@pytest.mark.parametrize("data", [[1], "text"], ids=["list", "text"])
def test_auto_error_envelope_keeps_its_line_with_other_data(read, data, monkeypatch):
    argv, command = READS[read]
    answer = json.dumps({"status": "error", "data": data,
                         "error": {"code": "BUSY", "message": "no"}})
    rc, _out, err, sent, signed = run_send(argv, command, answer, monkeypatch)
    assert rc == 4
    assert err == AUTO_REFUSED[read]
    assert "sendtx" not in sent
    assert signed == []


def test_verbose_raises_the_unreadable_answer(monkeypatch):
    argv, command = READS["slots"]
    lines = []
    monkeypatch.setattr(cli, "print_error", lines.append)
    with pytest.raises(cli._InnerAnswerError):
        run_send(["--verbose", *argv], command, "", monkeypatch)
    assert lines == [f"the node gave no readable answer to {command}"]
