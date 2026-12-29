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
        assert len(sent) <= 20, "the command does not stop"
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


ACCEPT = ["rule", "accept", *KEY, "cd" * 32, "--fee", "1"]
PARKS = {"available": True, "satisfiable": True}
RULE_CHANGE = {"request_type": "rule_change"}
TOO_DEEP = "[" * 200_000
UNREADABLE = "error: the node gave no readable answer to {command}\n"
NO_VERDICT = ("error: conflict check gave no verdict ({reason}); "
              "re-run with --yes to accept anyway\n")
NO_SEQUENCE = "error: unexpected getsequence response: {answer!r}\n"
NO_FEE = ("error: the node gave no fee estimate ({detail}: {{answer!r}}); "
          "give the fee limit with --fee\n")
BAD_FEE = NO_FEE.format(detail="no estimated_fee in the checktx response")
BAD_FEE_ANSWER = NO_FEE.format(detail="unexpected checktx response")
DEEP_FEE = ("error: the node gave no fee estimate (no readable checktx response); "
            "give the fee limit with --fee\n")
OFFER_ID = "cd" * 32
POLICY_ACCEPT = ["policy", "change", "request", *KEY, "--kind", "accept",
                 "--offer-id", OFFER_ID, "--preview"]


def ok_data(**fields):
    return json.dumps({"status": "ok", "data": fields})


def error_answer(error):
    return json.dumps({"status": "error", "error": error})


DEEP_SHAPES = [
    *(pytest.param(*READS["sequence"], answer, line, 0, id=f"sequence-{name}")
      for name, answer, line in [
          ("true", ok_data(sequence_number=True, tip_height=5), NO_SEQUENCE),
          ("false", ok_data(sequence_number=False, tip_height=5), NO_SEQUENCE),
          ("error-text", error_answer("BUSY"),
           "error: node rejected getsequence with an unreadable error: 'BUSY'\n"),
          ("error-list", error_answer([1]),
           "error: node rejected getsequence with an unreadable error: [1]\n"),
      ]),
    *(pytest.param(*READS["fee"], answer, line, 1, id=f"fee-{name}")
      for name, answer, line in [
          ("superscript", ok_data(estimated_fee="²"), BAD_FEE),
          ("arabic", ok_data(estimated_fee="١"), BAD_FEE),
          ("error-text", error_answer("BUSY"), BAD_FEE_ANSWER),
          ("error-list", error_answer([1]), BAD_FEE_ANSWER),
      ]),
    *(pytest.param(*READS[read], ok_data(**PARKS, required_approvers=value),
                   UNREADABLE, 0, id=f"{read}-required-{name}")
      for read in ("approvers", "policy-preview")
      for name, value in {"list": [OTHER], "text": "x", "number": 5}.items()),
    *(pytest.param(*READS["policy-preview"], ok_data(**fields), UNREADABLE, 0,
                   id=f"policy-preview-{name}")
      for name, fields in {
          "screen-list": {"screen": [1], "available": False},
          "screen-text": {"screen": "x", "available": False},
          "subsets-number": {**PARKS, "allowing_subsets": 5},
          "subsets-float": {**PARKS, "allowing_subsets": 1.5},
          "subsets-true": {**PARKS, "allowing_subsets": True},
      }.items()),
    pytest.param(*READS["policy-preview"], TOO_DEEP, UNREADABLE, 0,
                 id="policy-preview-too-deep"),
    *(pytest.param(*READS[read], TOO_DEEP, UNREADABLE, 0, id=f"{read}-too-deep")
      for read in AUTO_REFUSED),
    *(pytest.param([*mode, "balance", ADDRESS], "getbalance", TOO_DEEP, UNREADABLE, 0,
                   id=f"balance-too-deep-{name}")
      for name, mode in {"plain": [], "json": ["--json"]}.items()),
    *(pytest.param(["blocks"], "getblocks", answer, UNREADABLE, 0, id=f"blocks-{name}")
      for name, answer in {
          "error-text": error_answer("BUSY"),
          "error-list": error_answer([1]),
          "rows-number": ok_data(blocks=5, total=1, next_start=None),
          "total-list": ok_data(blocks=[], total=[1], next_start=None),
          "total-infinity": ok_data(blocks=[], total=float("inf"), next_start=None),
          "next-list": ok_data(blocks=[], total=1, next_start=[1]),
          "next-text-again": ok_data(blocks=[], total=1, next_start="5"),
      }.items()),
    *(pytest.param(["blocks", "--limit", "200"], "getblocks", answer, UNREADABLE, 0,
                   id=f"blocks-limit-{name}")
      for name, answer in {
          "data-list": '{"status":"ok","data":[1]}',
          "rows-number": ok_data(blocks=5),
      }.items()),
    *(pytest.param([*argv, ADDRESS], command, ok_data(**fields), UNREADABLE, 0,
                   id=f"{argv[1]}-{name}")
      for name, bad in {"approvers-list": {"approvers": [1]}, "body-number": {"body": 5},
                        "body-true": {"body": True}}.items()
      for argv, command, fields in [
          (["approval", "show"], "getapprovalrequest", {**RULE_CHANGE, **bad}),
          (["approval", "list"], "getapprovalrequests",
           {"incoming": [RULE_CHANGE], "outgoing": [{**RULE_CHANGE, **bad}]}),
      ]),
    *(pytest.param([*mode, *argv], command, '{"status":"ok","data":[1]}', UNREADABLE, 0,
                   id=f"{argv[0]}-{argv[1]}-data-list-{name}")
      for name, mode in {"plain": [], "json": ["--json"]}.items()
      for argv, command in [
          (["policy", "guard", "show", ADDRESS], "getruleoffers"),
          (["approval", "preview", ADDRESS, *TRANSFER], "getapprovalslots"),
      ]),
    pytest.param(*READS["sequence"], TOO_DEEP,
                 "error: unexpected getsequence response: the JSON nesting is too deep\n", 0,
                 id="sequence-too-deep"),
    pytest.param(*READS["fee"], TOO_DEEP, DEEP_FEE, 1, id="fee-too-deep"),
    *(pytest.param(argv, "getapprovalslots", ok_data(slots=value), UNREADABLE, 0,
                   id=f"{name}-slots-{kind}")
      for kind, value in {"list": [OTHER], "text": "x", "number": 5}.items()
      for name, argv in {
          "auto": AUTO,
          "preview-plain": ["approval", "preview", ADDRESS, *TRANSFER],
          "preview-json": ["--json", "approval", "preview", ADDRESS, *TRANSFER],
      }.items()),
    *(pytest.param([*mode, *argv], command, TOO_DEEP, UNREADABLE, 0,
                   id=f"{name}-too-deep-{mode_name}")
      for mode_name, mode in {"plain": [], "json": ["--json"]}.items()
      for name, argv, command in [
          ("rule-accept-offer", ACCEPT, "getruleoffer"),
          ("policy-offer", POLICY_ACCEPT, "getruleoffer"),
          ("blocks", ["blocks"], "getblocks"),
          ("rpc", ["rpc", "getmempool"], "getmempool"),
      ]),
]


@pytest.mark.parametrize("body", [False, 0], ids=["false", "zero"])
def test_empty_body_of_a_rule_change_is_not_printed(body, monkeypatch):
    answer = ok_data(**RULE_CHANGE, body=body)
    rc, out, err, _sent, _signed = run_send(
        ["approval", "show", ADDRESS], "getapprovalrequest", answer, monkeypatch)
    assert (rc, err) == (0, "")
    assert out == ("rule change ?\n  kind: ? (?)\n  requester: ?\n  status: ?\n"
                   "  requested delay: keeps the present delay\n"
                   "  created at height ?, no time escape, expires at height ?\n"
                   "  approvers: none (only the judge's approvals can release it)\n")


def test_blocks_false_is_an_empty_page(monkeypatch):
    answer = ok_data(blocks=False, total=0, next_start=None)
    rc, out, err, _sent, _signed = run_send(["blocks"], "getblocks", answer, monkeypatch)
    assert (rc, err) == (0, "")
    assert json.loads(out)["data"] == {"blocks": [], "total": 0, "truncated": False}


def test_approval_list_with_no_rule_change_prints_the_answer(monkeypatch):
    answer = ok_data(incoming=[{"approvers": [1], "body": 5}], outgoing=[])
    rc, out, err, _sent, _signed = run_send(
        ["approval", "list", ADDRESS], "getapprovalrequests", answer, monkeypatch)
    assert (rc, out, err) == (0, answer + "\n", "")


def test_lower_block_page_needs_a_list(monkeypatch):
    def answer(request, *args, **kwargs):
        rows = [{"header": {"block_number": 400}}]
        if request == "getblocks 1":
            return ok_data(blocks=rows)
        start = int(request.split()[2])
        return ok_data(blocks=rows if start >= 201 else "x", total=1, next_start=None)

    monkeypatch.setattr(cli.rpc_mod, "send_command", answer)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["blocks", "--limit", "200"])
    assert rc == 1
    assert err.getvalue() == UNREADABLE.format(command="getblocks")
    assert out.getvalue() == ""


@pytest.mark.parametrize("argv, command, answer, line, signatures", DEEP_SHAPES)
def test_bad_inner_field_gives_one_line(
        argv, command, answer, line, signatures, monkeypatch):
    rc, out, err, sent, signed = run_send(argv, command, answer, monkeypatch)
    assert rc == 1
    assert err == line.format(command=command, answer=answer)
    if answer != TOO_DEEP:
        assert out == ""
    assert "sendtx" not in sent
    assert len(signed) == signatures


@pytest.mark.parametrize("json_mode", [False, True], ids=["plain", "json"])
def test_sendtx_answer_nested_too_deep_is_unknown(json_mode, monkeypatch):
    argv = [*(["--json"] if json_mode else []), *READS["sequence"][0]]
    rc, _out, err, sent, _signed = run_send(argv, "sendtx", TOO_DEEP, monkeypatch)
    assert rc == 1
    assert err == ("error: the node gave no readable answer to sendtx, "
                   "so the outcome of the transaction is unknown\n")
    assert sent[-1] == "sendtx"


@pytest.mark.parametrize("answer", ["", "not JSON", '{"status":"ok","data":[1]}', TOO_DEEP],
                         ids=["empty", "text", "data-list", "too-deep"])
def test_unreadable_conflict_report_is_named_and_needs_yes(answer, monkeypatch):
    rc, _out, err, sent, signed = run_send(ACCEPT, "getruleconflict", answer, monkeypatch)
    shown = "the JSON nesting is too deep" if answer == TOO_DEEP else repr(answer)
    assert rc == 1
    assert err == NO_VERDICT.format(reason=f"unexpected getruleconflict response: {shown}")
    assert "sendtx" not in sent
    assert signed == []


@pytest.mark.parametrize("json_mode", [False, True], ids=["plain", "json"])
@pytest.mark.parametrize("verdict", ["warn", "conflict"])
@pytest.mark.parametrize("layers", [5, [{"layer": "shape"}]], ids=["number", "no-status"])
def test_verdict_before_unreadable_layers_needs_yes(layers, verdict, json_mode, monkeypatch):
    argv = [*(["--json"] if json_mode else []), *ACCEPT]
    answer = ok_data(verdict=verdict, layers=layers)
    rc, _out, err, sent, signed = run_send(argv, "getruleconflict", answer, monkeypatch)
    assert rc == 1
    assert err == NO_VERDICT.format(reason="unreadable layers")
    assert "sendtx" not in sent
    assert signed == []


@pytest.mark.parametrize("fields, tail", [
    ({"available": False, "satisfiable": True}, "preview unavailable: unknown reason\n"),
    ({**PARKS, "executes_immediately": True},
     "result: executes in the block that carries the request\n"
     "requested delay: keeps the present delay\n"),
    ({"available": True},
     "result: no declared approvers would let the judging rules allow this\n"
     "requested delay: keeps the present delay\n"),
], ids=["unavailable", "immediate", "unsatisfiable"])
def test_policy_preview_ignores_fields_that_it_does_not_print(fields, tail, monkeypatch):
    argv, command = READS["policy-preview"]
    answer = ok_data(**fields, required_approvers=[OTHER], allowing_subsets=5)
    rc, out, err, _sent, _signed = run_send(argv, command, answer, monkeypatch)
    assert rc == 0
    assert err == ""
    assert out.endswith(tail)


def test_policy_preview_counts_other_combinations(monkeypatch):
    argv, command = READS["policy-preview"]
    answer = ok_data(**PARKS, required_approvers={"18": OTHER}, allowing_subsets=[1, 2, 3])
    rc, out, _err, _sent, _signed = run_send(argv, command, answer, monkeypatch)
    assert rc == 0
    assert out.endswith(f"  i18: {OTHER}\n  (2 other approving combination(s) also work)\n"
                        "requested delay: keeps the present delay\n")


def test_verbose_raises_the_unreadable_answer(monkeypatch):
    argv, command = READS["slots"]
    lines = []
    monkeypatch.setattr(cli, "print_error", lines.append)
    with pytest.raises(cli._InnerAnswerError):
        run_send(["--verbose", *argv], command, "", monkeypatch)
    assert lines == [f"the node gave no readable answer to {command}"]


PARTS = ["policy", "parts", ADDRESS]
ONE_PART = ok_data(policy_parts=[{"part": 1, "body": "x"}])
NO_SLOTS = f"part 1 for {ADDRESS}:\n  body: x\n  slots: none readable\n"
NO_CONFLICTS = ("Policy parts give different approvers to the same slot, "
                "but the node report of them is not readable.")


def run_policy_parts(argv, offers, slots, monkeypatch):
    def fake_send(request, *args, **kwargs):
        return offers if request.startswith("getruleoffers ") else slots

    monkeypatch.setattr(cli.rpc_mod, "send_command", fake_send)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


@pytest.mark.parametrize("json_mode", [False, True], ids=["plain", "json"])
@pytest.mark.parametrize("answer", [
    '{"status":"ok","data":[1]}',
    ok_data(policy_parts="x"),
    ok_data(policy_parts=5),
    ok_data(policy_parts={"part": 1, "body": "x"}),
    ok_data(policy_parts=[1]),
    ok_data(policy_parts=[{"body": "x"}]),
    ok_data(policy_parts=[{"part": "1", "body": "x"}]),
    ok_data(policy_parts=[{"part": True, "body": "x"}]),
    ok_data(policy_parts=[{"part": [1], "body": "x"}]),
    ok_data(policy_parts=[{"part": 1, "body": 5}]),
], ids=["data-list", "parts-text", "parts-number", "parts-object", "entry-number",
        "no-part", "part-text", "part-true", "part-list", "body-number"])
def test_policy_parts_bad_offers_data_gives_one_line(answer, json_mode, monkeypatch):
    argv = ["--json", *PARTS] if json_mode else PARTS
    rc, out, err = run_policy_parts(argv, answer, ok_data(parts=[]), monkeypatch)
    assert (rc, out) == (1, "")
    assert err == UNREADABLE.format(command="getruleoffers")


@pytest.mark.parametrize("slots", [
    '{"status":"ok","data":[1]}',
    ok_data(parts=5),
    ok_data(parts=[{"part": 1, "slots": [OTHER]}]),
    ok_data(parts=[{"part": 1, "slots": "x"}]),
    ok_data(parts=[{"part": [1], "slots": {"18": OTHER}}]),
], ids=["data-list", "parts-number", "slots-list", "slots-text", "part-list"])
def test_policy_parts_bad_slots_data_stays_advisory(slots, monkeypatch):
    rc, out, err = run_policy_parts(PARTS, ONE_PART, slots, monkeypatch)
    assert (rc, out, err) == (0, NO_SLOTS, "")


BAD_CONFLICTS = {
    "text": "x",
    "number": 5,
    "object": {"slot": 19, "approvers": {"1": OTHER}},
    "entry-number": [1],
    "no-slot": [{"approvers": {"1": OTHER}}],
    "approvers-list": [{"slot": 19, "approvers": [OTHER]}],
    "part-text": [{"slot": 19, "approvers": {"x": OTHER}}],
}


@pytest.mark.parametrize("json_mode", [False, True], ids=["plain", "json"])
@pytest.mark.parametrize("conflicts", BAD_CONFLICTS.values(), ids=BAD_CONFLICTS)
def test_policy_parts_unreadable_conflicts_stay_advisory(conflicts, json_mode, monkeypatch):
    argv = ["--json", *PARTS] if json_mode else PARTS
    slots = ok_data(parts=[], slot_conflicts=conflicts)
    rc, out, err = run_policy_parts(argv, ONE_PART, slots, monkeypatch)
    assert (rc, err) == (0, "")
    if json_mode:
        assert json.loads(out)["slot_conflicts"] is None
    else:
        assert out == NO_SLOTS + "slot conflicts: none readable\n"


@pytest.mark.parametrize("conflicts", BAD_CONFLICTS.values(), ids=BAD_CONFLICTS)
def test_approval_preview_unreadable_conflicts_stay_advisory(conflicts, monkeypatch):
    argv = ["approval", "preview", ADDRESS, *TRANSFER]
    slots = ok_data(slots={"18": OTHER}, slot_conflicts=conflicts)
    rc, _out, err, sent, _signed = run_send(argv, "getapprovalslots", slots, monkeypatch)
    assert rc == 0
    assert err == NO_CONFLICTS + " The preview leaves them out.\n"
    assert sent == ["getapprovalslots", "getapprovalpreview"]


@pytest.mark.parametrize("conflicts", BAD_CONFLICTS.values(), ids=BAD_CONFLICTS)
def test_auto_refuses_on_an_unreadable_conflict_report(conflicts, monkeypatch):
    slots = ok_data(slots={"18": OTHER}, slot_conflicts=conflicts)
    rc, _out, err, sent, signed = run_send(AUTO, "getapprovalslots", slots, monkeypatch)
    assert rc == 4
    assert err == ("error: " + NO_CONFLICTS
                   + " Declare approvers explicitly with --approver <slot>=<pubkey>.\n")
    assert "getapprovalpreview" not in sent and "sendtx" not in sent
    assert signed == []
