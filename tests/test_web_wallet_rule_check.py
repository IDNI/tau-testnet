"""The rule label of the web wallet comes only from the `checktx` answer of the node.

The wallet asks with a draft that has no signature. It signs one time, after
the user confirms the send.

The tests run parts of web-wallet/app.js in node, with a fake clock and stubs
for the page. `_run` has the rule check, `_send` has the send, and `_wallet`
has both with the real form code.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

APP_JS = Path(__file__).resolve().parent.parent / "web-wallet/app.js"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")

INCOMPLETE = "o5[t] = ."
COMPLETE = "always (o5[t]:bv[24] = { #x000001 }:bv[24])."
# The wallet signs a typed recipient only as 96 lowercase hex digits.
RECIPIENT = "ab" * 48
BAD_RECIPIENT = "Recipient must be a public key of 96 hex digits."

PAGE_STUBS = r"""
let clock = 1000000;
let timers = [];
const Date = { now: () => clock };
function setTimeout(fn, ms) { const t = { at: clock + ms, fn }; timers.push(t); return t; }
function clearTimeout(t) { timers = timers.filter((x) => x !== t); }
const flush = () => new Promise((r) => setImmediate(r));
async function tick(ms) {
    const end = clock + ms;
    for (;;) {
        timers.sort((a, b) => a.at - b.at);
        const next = timers[0];
        if (!next || next.at > end) break;
        timers.shift();
        clock = next.at;
        next.fn();
        await flush();
    }
    clock = end;
    await flush();
}
const ruleValidationStatus = { textContent: "", title: "", style: { color: "" } };
let socket = {};
function label() {
    return { text: ruleValidationStatus.textContent, title: ruleValidationStatus.title,
             color: ruleValidationStatus.style.color };
}
async function edit(text) { rule = text; onRuleEdited(); await flush(); }
async function reply(index, env) { onRuleCheckReply(index, env); await flush(); }
const ok = { status: "ok", command: "checktx", data: { admissible: null } };
const err = (code, message, command = "checktx") => ({ status: "error", command, error: { code, message } });
"""

STUBS = PAGE_STUBS + r"""
let rule = "";
const ruleEditor = { getValue: () => rule };
const txRule = { value: "" };
let isConnected = true;
let currentKeyPair = { priv: "k", pub: "p" };
let draftError = null;
function buildUserTxDraft() {
    if (draftError) throw new Error(draftError);
    return { payload: { tx_type: "user_tx", sender_pubkey: currentKeyPair.pub, operations: { "0": rule } } };
}
let signCalls = 0;
function signUserTx(payload, priv) { signCalls++; return { ...payload, signature: "sig-" + priv }; }
"""

FAKE_TRANSPORT = r"""
const sent = [];
async function sendRpc(command) {
    if (!socket || !isConnected) return null;
    sent.push(command);
    return sent.length - 1;
}
"""

# The real request and reply counters of app.js, with a fake socket.
REAL_TRANSPORT_STUBS = r"""
let rpcRequestsSent = 0;
let rpcRepliesSeen = 0;
const sent = [];
socket = { send: (command) => sent.push(command) };
function log() {}
async function nodeSays(env) { onRpcReply(JSON.stringify(env)); await flush(); }
"""


def _function_source(src: str, name: str, prefix: str = "") -> str:
    m = re.search(rf"^{prefix}function {name}\(.*?^\}}\n", src, re.S | re.M)
    assert m, f"function {name} not found in app.js"
    return m.group(0)


def _real_transport(src: str) -> str:
    return (
        REAL_TRANSPORT_STUBS
        + _function_source(src, "onRpcConnectionOpened")
        + _function_source(src, "onRpcReply")
        + _function_source(src, "sendRpc", prefix="async ")
        + _function_source(src, "handleServerResponse")
    )


def _rule_check_source(src: str) -> str:
    m = re.search(r"^const RULE_CHECK_DELAY_MS.*?^// --- End of the rule check ---\n", src, re.S | re.M)
    assert m, "rule check part not found in app.js"
    return m.group(0)


def _node_json(script: str):
    res = subprocess.run(["node", "-e", script], capture_output=True, timeout=60)
    assert res.returncode == 0, res.stderr.decode()
    return json.loads(res.stdout)


def _assert_nothing_signed(messages, sign_calls):
    """No message of the wallet has a signature, and the wallet made none."""
    for message in messages:
        body = message.partition(" ")[2]
        if body.startswith("{"):
            assert "signature" not in json.loads(body), message
    assert sign_calls == 0


def _run(scenario: str, real_transport: bool = False):
    """The result of a scenario of the rule check. The check never signs."""
    src = APP_JS.read_text(encoding="utf-8")
    script = (
        STUBS
        + (_real_transport(src) if real_transport else FAKE_TRANSPORT)
        + _function_source(src, "stripTauComments")
        + _function_source(src, "ruleSyntaxHints")
        + _rule_check_source(src)
        + "(async () => {\n" + scenario + "\n})().then((out) => {\n"
        + "process.stdout.write(JSON.stringify({ out, sent, signCalls }));\n"
        + "}, (e) => { console.error(e); process.exit(1); });\n"
    )
    res = _node_json(script)
    _assert_nothing_signed(res["sent"], res["signCalls"])
    return res["out"]


def test_no_valid_syntax_label_is_left():
    assert "Valid syntax" not in APP_JS.read_text(encoding="utf-8")


def test_accepted_answer_gives_the_only_positive_label():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        const before = label();
        await tick(799);
        const early = sent.length;
        await tick(1);
        const checking = label();
        await reply(0, ok);
        return {{ before, early, sent, checking, after: label() }};
    """)
    assert out["early"] == 0
    assert out["before"]["text"] == "Waiting to check the rule with the node."
    assert out["checking"]["text"] == "Checking the rule with the node."
    assert len(out["sent"]) == 1 and out["sent"][0].startswith("checktx ")
    tx = json.loads(out["sent"][0][len("checktx "):])
    assert tx == {"tx_type": "user_tx", "sender_pubkey": "p", "operations": {"0": COMPLETE}}
    assert out["after"]["text"] == "Checked by the node"
    assert out["after"]["color"] == "green"
    assert "checks the rule again when you send it" in out["after"]["title"]
    for state in ("before", "checking"):
        assert out[state]["color"] != "green"


@pytest.mark.parametrize("code, message", [
    ("CLAUSE_SHAPE", "o5 policy rule cannot be registered as a clause: <b>x</b> & y"),
    ("RULE_FRAGMENT", "rule is outside the admitted syntax: incomplete"),
    ("TX_REJECTED", "Transaction rejected by Tau (rule validation). Syntax error"),
    ("TX_INVALID", "Invalid operation '0' (rule). Must be a string, got int."),
])
def test_refused_answer_shows_the_node_text_as_plain_text(code, message):
    out = _run(f"""
        await edit({json.dumps(INCOMPLETE)});
        await tick(800);
        await reply(0, err({json.dumps(code)}, {json.dumps(message)}));
        return label();
    """)
    assert out == {"text": message, "title": code, "color": "red"}


@pytest.mark.parametrize("code, message, command", [
    ("RATE_LIMITED", "Rate limit exceeded", "rate_limit"),
    ("BUSY", "Too many heavy RPC calls in flight; retry shortly.", "checktx"),
    ("TAU_UNAVAILABLE", "Tau engine is not ready.", "checktx"),
    ("ADMISSION_UNAVAILABLE", "Rule validation is temporarily unavailable; please resubmit.", "checktx"),
    ("ADMISSION_TIMEOUT", "Rule validation timed out after 30s and was rejected.", "checktx"),
    ("INVALID_SEQUENCE", "Invalid sequence number: expected 3, got 2.", "checktx"),
    ("TX_REJECTED", "Transaction rejected by Tau. o1 refused", "checktx"),
    ("", "", "checktx"),
])
def test_answer_that_is_not_about_the_rule_gives_not_checked(code, message, command):
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await reply(0, err({json.dumps(code)}, {json.dumps(message)}, {json.dumps(command)}));
        return label();
    """)
    reason = (message or "The node gave no reason.") + (f" ({code})" if code else "")
    if code in ("RATE_LIMITED", "BUSY"):
        reason += ". Asking again in 4 s."
    assert out["text"] == f"Not checked: {reason}"
    assert out["color"] not in ("green", "red")


def test_unreadable_or_foreign_reply_gives_not_checked():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await reply(0, null);
        const unreadable = label().text;
        await edit({json.dumps(COMPLETE + " ")});
        await tick(2000);
        await reply(1, {{ status: "ok", command: "getbalance", data: {{}} }});
        return {{ unreadable, foreign: label().text }};
    """)
    assert out["unreadable"] == "Not checked: the node gave no answer that the wallet can read."
    assert out["foreign"] == "Not checked: the node answered 'getbalance'."


def test_offline_gives_not_checked_and_sends_nothing():
    out = _run(f"""
        isConnected = false;
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        return {{ label: label(), sent }};
    """)
    assert out["sent"] == []
    assert out["label"]["text"] == "Not checked: no connection to a node."
    assert out["label"]["color"] != "green"


def test_missing_key_gives_not_checked_and_a_new_key_checks_again():
    out = _run(f"""
        currentKeyPair = null;
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        const missing = label().text;
        const before = sent.length;
        currentKeyPair = {{ priv: "k2", pub: "p2" }};
        recheckRuleIfNotChecked();
        await tick(800);
        await reply(0, ok);
        return {{ missing, before, sent, after: label().text }};
    """)
    assert out["missing"] == "Not checked: no wallet key."
    assert out["before"] == 0
    assert len(out["sent"]) == 1 and '"sender_pubkey":"p2"' in out["sent"][0]
    assert out["after"] == "Checked by the node"


def test_draft_error_gives_not_checked_with_the_reason():
    out = _run(f"""
        draftError = "Chain height unknown -- refresh the account before sending.";
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        return {{ label: label().text, sent }};
    """)
    assert out["sent"] == []
    assert out["label"] == "Not checked: Chain height unknown -- refresh the account before sending."


def test_recheck_leaves_an_answer_of_the_node():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await reply(0, ok);
        recheckRuleIfNotChecked();
        await tick(5000);
        return {{ label: label().text, sent: sent.length }};
    """)
    assert out == {"label": "Checked by the node", "sent": 1}


def test_stale_answer_is_dropped():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await edit({json.dumps(INCOMPLETE)});
        await tick(800);
        const gapped = sent.length;
        await tick(1200);
        await reply(0, ok);
        const afterOld = label();
        await reply(1, err("CLAUSE_SHAPE", "bad clause"));
        const afterNew = label();
        return {{ gapped, sent: sent.length, afterOld, afterNew }};
    """)
    assert out["gapped"] == 1, "the second check waits for the gap of the rate limit"
    assert out["sent"] == 2
    assert out["afterOld"]["text"] == "Checking the rule with the node."
    assert out["afterOld"]["color"] != "green"
    assert out["afterNew"]["text"] == "bad clause"


def test_reply_of_another_request_changes_nothing():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await reply(7, ok);
        const other = label().text;
        await reply(0, ok);
        return {{ other, own: label().text }};
    """)
    assert out == {"other": "Checking the rule with the node.", "own": "Checked by the node"}


def test_incomplete_rule_gets_no_positive_label_from_the_hints():
    out = _run(f"""
        const hints = ruleSyntaxHints({json.dumps(INCOMPLETE)});
        isConnected = false;
        await edit({json.dumps(INCOMPLETE)});
        const typing = label();
        await tick(800);
        return {{ hints, typing, offline: label() }};
    """)
    assert out["hints"]["blocking"] == []
    for state in ("typing", "offline"):
        assert out[state]["color"] != "green"
        assert "Checked by the node" not in out[state]["text"]
    assert out["offline"]["text"] == "Not checked: no connection to a node."


def test_definite_syntax_error_blocks_and_sends_no_check():
    out = _run("""
        await edit("always (o5[t] = 1");
        await tick(5000);
        return { label: label(), sent, hints: ruleSyntaxHints("always (o5[t] = 1") };
    """)
    assert out["sent"] == []
    assert out["label"]["color"] == "red"
    assert out["label"]["text"].startswith("Syntax error: Rule must end with a period")
    assert out["label"]["text"].endswith("Not checked by the node.")
    assert out["hints"]["blocking"] == [
        "Rule must end with a period '.'.", "Unclosed brackets: (.",
    ]


def test_soft_hint_is_shown_but_does_not_block():
    out = _run("""
        await edit("always foo bar.");
        await tick(800);
        await reply(0, ok);
        return { label: label(), hints: ruleSyntaxHints("always foo bar.") };
    """)
    assert out["hints"]["blocking"] == []
    assert out["hints"]["hints"] == ["Unexpected sequence: 'foo bar'. Missing operator?"]
    assert out["label"]["text"] == (
        "Checked by the node. Hint: Unexpected sequence: 'foo bar'. Missing operator?")


def test_empty_rule_clears_the_label():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await edit("   ");
        await tick(5000);
        return {{ label: label(), sent }};
    """)
    assert out == {"label": {"text": "", "title": "", "color": ""}, "sent": []}


def test_connection_close_ends_a_running_check():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        isConnected = false;
        onRuleCheckConnectionClosed();
        await flush();
        const closed = label().text;
        await reply(0, ok);
        return {{ closed, later: label().text }};
    """)
    assert out["closed"] == "Not checked: no connection to a node."
    assert out["later"] == out["closed"], "a reply after the close belongs to no check"


def test_reconnect_resets_the_reply_counter_and_ends_the_open_check():
    out = _run(f"""
        onRpcConnectionOpened();
        await sendRpc("getblocks 1");
        await nodeSays({{ status: "ok", command: "getblocks", data: {{}} }});
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        const before = {{ requests: rpcRequestsSent, replies: rpcRepliesSeen }};
        isConnected = false;
        onRuleCheckConnectionClosed();
        await flush();
        const closed = label().text;
        isConnected = true;
        onRpcConnectionOpened();
        recheckRuleIfNotChecked();
        await tick(2000);
        const checks = sent.filter((c) => c.startsWith("checktx ")).length;
        await nodeSays(ok);
        return {{ before, closed, checks, after: label().text,
                 counters: [rpcRequestsSent, rpcRepliesSeen] }};
    """, real_transport=True)
    assert out["before"] == {"requests": 2, "replies": 1}
    assert out["closed"] == "Not checked: no connection to a node."
    assert out["checks"] == 2
    assert out["after"] == "Checked by the node"
    assert out["counters"] == [1, 1]


def test_rate_limited_check_is_asked_again_with_no_edit():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await reply(0, err("RATE_LIMITED", "Rate limit exceeded", "rate_limit"));
        const limited = label().text;
        await tick(3999);
        const early = sent.length;
        await tick(1);
        await reply(1, ok);
        return {{ limited, early, sent: sent.length, after: label().text }};
    """)
    assert out["limited"] == "Not checked: Rate limit exceeded (RATE_LIMITED). Asking again in 4 s."
    assert out["early"] == 1, "the retry waits for a full burst of the expensive bucket"
    assert out["sent"] == 2
    assert out["after"] == "Checked by the node"


def test_busy_check_is_asked_again_a_few_times_then_stays_not_checked():
    out = _run(f"""
        const busy = err("BUSY", "Too many heavy RPC calls in flight; retry shortly.");
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        const times = [];
        for (let i = 0; i < 4; i++) {{
            await reply(i, busy);
            await tick(60000);
            times.push(sent.length);
        }}
        return {{ times, label: label().text }};
    """)
    assert out["times"] == [2, 3, 4, 4]
    assert out["label"] == "Not checked: Too many heavy RPC calls in flight; retry shortly. (BUSY)"


def test_edit_drops_the_retry_of_an_older_rule():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await reply(0, err("RATE_LIMITED", "Rate limit exceeded", "rate_limit"));
        await edit({json.dumps(INCOMPLETE)});
        await tick(800);
        await tick(1200);
        await reply(1, err("CLAUSE_SHAPE", "bad clause"));
        await tick(60000);
        return {{ sent, label: label().text }};
    """)
    assert len(out["sent"]) == 2
    assert json.loads(out["sent"][1][len("checktx "):])["operations"]["0"] == INCOMPLETE
    assert out["label"] == "bad clause"


def test_late_rate_limit_of_an_older_rule_is_not_asked_again():
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await edit({json.dumps(INCOMPLETE)});
        await reply(0, err("RATE_LIMITED", "Rate limit exceeded", "rate_limit"));
        const waiting = label().text;
        await tick(2000);
        return {{ waiting, sent, label: label().text }};
    """)
    assert out["waiting"] == "Waiting to check the rule with the node."
    assert len(out["sent"]) == 2
    assert json.loads(out["sent"][1][len("checktx "):])["operations"]["0"] == INCOMPLETE
    assert out["label"] == "Checking the rule with the node."


def test_send_check_is_not_asked_again():
    out = _run(f"""
        rule = {json.dumps(COMPLETE)};
        onRuleEdited();
        const pending = checkRuleBeforeSend({{ tx_type: "user_tx" }});
        await flush();
        await reply(0, err("RATE_LIMITED", "Rate limit exceeded", "rate_limit"));
        const verdict = await pending;
        await tick(60000);
        return {{ verdict, sent: sent.length }};
    """)
    assert out["verdict"]["text"] == "Not checked: Rate limit exceeded (RATE_LIMITED)"
    assert out["sent"] == 1


def test_form_edit_after_a_draft_error_checks_again_after_the_pause():
    out = _run(f"""
        draftError = "Amount must be an integer.";
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        const error = label().text;
        draftError = null;
        onDraftFieldEdited();
        await tick(500);
        onDraftFieldEdited();
        await tick(799);
        const early = sent.length;
        await tick(1);
        await reply(0, ok);
        return {{ error, early, sent: sent.length, after: label().text }};
    """)
    assert out["error"] == "Not checked: Amount must be an integer."
    assert out["early"] == 0, "each form edit restarts the pause"
    assert out["sent"] == 1
    assert out["after"] == "Checked by the node"


def test_form_edit_after_another_verdict_runs_no_check():
    out = _run(f"""
        isConnected = false;
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        isConnected = true;
        onDraftFieldEdited();
        await tick(5000);
        const offline = {{ sent: sent.length, label: label().text }};
        await edit({json.dumps(COMPLETE + " ")});
        await tick(800);
        await reply(0, ok);
        onDraftFieldEdited();
        await tick(5000);
        return {{ offline, sent: sent.length, label: label().text }};
    """)
    assert out["offline"] == {"sent": 0, "label": "Not checked: no connection to a node."}
    assert out["sent"] == 1
    assert out["label"] == "Checked by the node"


@pytest.mark.parametrize("code, message, again", [
    ("INSUFFICIENT_FUNDS", "Sender balance 0 cannot cover transfers 5 plus estimated fee 1.", True),
    ("INVALID_SEQUENCE", "Invalid sequence number: expected 3, got 2.", True),
    ("FEE_LIMIT_TOO_LOW", "required estimated fee 12, fee_limit 0", True),
    ("TX_EXPIRED", "Transaction expired at 1. Current time is 2.", True),
    ("INVALID_PARAMS", "Invalid 'fee_limit': must be a non-negative integer.", True),
    ("TX_TOO_LARGE", "Transaction is 9 bytes; peers drop a user_tx over 8 bytes.", True),
    ("TX_REJECTED", "Transaction rejected by user policy (o5) for transfer #1 (x). Policy output: 0", True),
    ("TX_INVALID", "Transaction invalid. Invalid recipient.", True),
    ("TAU_UNAVAILABLE", "Tau engine is not ready.", False),
    ("ADMISSION_UNAVAILABLE", "Rule validation is temporarily unavailable; please resubmit.", False),
    ("ADMISSION_TIMEOUT", "Rule validation timed out after 30s and was rejected.", False),
    ("MEMPOOL_FULL", "Mempool is full.", False),
    ("INTERNAL_ERROR", "boom", False),
    ("CLAUSE_SHAPE", "o5 policy rule cannot be registered as a clause", False),
    ("TX_REJECTED", "Transaction rejected by Tau (rule validation). Syntax error", False),
])
def test_form_edit_after_a_refusal_about_the_form_checks_again(code, message, again):
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await reply(0, err({json.dumps(code)}, {json.dumps(message)}));
        onDraftFieldEdited();
        await tick(5000);
        const checks = sent.length;
        if (checks === 2) await reply(1, ok);
        return {{ checks, after: label().text }};
    """)
    if again:
        assert out == {"checks": 2, "after": "Checked by the node"}
    else:
        assert out["checks"] == 1


@pytest.mark.parametrize("code, message, again", [
    ("RULE_WITH_TRANSFERS", "A policy rule (o5) and transfers cannot share one transaction.", True),
    ("UNSCOPED_USER_RULE", "its i12 guard names a different account than the sender", True),
    ("RULE_CHANGE_NEEDS_APPROVAL", "Your rule-change guard requires approval for this change.", True),
    ("CLAUSE_SHAPE", "o5 policy rule cannot be registered as a clause", False),
    ("RULE_FRAGMENT", "rule reads a previous step", False),
    ("TEMPORAL_REFERENCE", "rule reads o5[t-1]", False),
    ("TEMPORAL_CONSENSUS_RULE", "consensus rule revision: reads a previous step", False),
    ("WIDTH_MISMATCH", "o5 must be bv[24]", False),
    ("RULE_BUDGET", "user_tx rule exceeds the shared rule budget", False),
    ("MIXED_OUTPUT_RULE", "this one also writes o12", False),
])
def test_amount_edit_after_a_rule_refusal_checks_again_only_for_a_draft_cause(code, message, again):
    out = _run(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await reply(0, err({json.dumps(code)}, {json.dumps(message)}));
        const refused = label();
        const draft = ruleCheck.result.draft === true;
        onDraftFieldEdited();
        await tick(5000);
        const checks = sent.length;
        if (checks === 2) await reply(1, ok);
        return {{ refused, draft, checks, after: label().text }};
    """)
    assert out["refused"] == {"text": message, "title": code, "color": "red"}
    assert out["draft"] is again
    if again:
        assert out["checks"] == 2
        assert out["after"] == "Checked by the node"
    else:
        assert out["checks"] == 1
        assert out["after"] == message


def test_send_check_refusal_about_the_transfers_stays_refused():
    out = _run(f"""
        rule = {json.dumps(COMPLETE)};
        onRuleEdited();
        await tick(800);
        await reply(0, err("RULE_WITH_TRANSFERS", "transfers"));
        const pending = checkRuleBeforeSend({{ operations: {{ "0": rule, "1": [["a", "b", "5"]] }} }});
        await flush();
        await reply(1, err("RULE_WITH_TRANSFERS", "transfers"));
        const verdict = await pending;
        return {{ verdict, label: label().text }};
    """)
    assert out["verdict"] == {"state": "refused", "text": "transfers", "title": "RULE_WITH_TRANSFERS",
                              "draft": True}
    assert out["label"] == "transfers"


def test_fee_limit_set_by_the_node_reply_checks_again_after_a_draft_error():
    out = _run(f"""
        Object.assign(globalThis, {{ txFeeLimit: {{ value: "x" }}, policyFee: null,
                                     _pendingPolicyTx: null, _pendingGovTx: null, pendingSequence: 4 }});
        onRpcConnectionOpened();
        await sendRpc("sendtx {{}}");
        draftError = "Fee limit must be a non-negative integer.";
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        const error = label().text;
        draftError = null;
        await nodeSays({{ status: "error", command: "sendtx", error: {{ code: "FEE_LIMIT_TOO_LOW",
                          message: "required estimated fee 12, fee_limit 0", details: {{ required_fee: 12 }} }} }});
        await tick(800);
        const checks = sent.filter((c) => c.startsWith("checktx ")).length;
        await nodeSays(ok);
        return {{ error, fee: txFeeLimit.value, checks, after: label().text }};
    """, real_transport=True)
    assert out["error"] == "Not checked: Fee limit must be a non-negative integer."
    assert out["fee"] == "12"
    assert out["checks"] == 1
    assert out["after"] == "Checked by the node"


def test_new_sequence_from_the_node_checks_again_after_a_sequence_refusal():
    out = _run(f"""
        Object.assign(globalThis, {{ statSequence: {{ textContent: "" }}, tipHeight: null,
                                     pendingSequence: null, checkGovPanelState() {{}} }});
        onRpcConnectionOpened();
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await nodeSays(err("INVALID_SEQUENCE", "Invalid sequence number: expected 3, got 2."));
        const refused = label().text;
        await sendRpc("getsequence p");
        await nodeSays({{ status: "ok", command: "getsequence", data: {{ sequence_number: 3, tip_height: 9 }} }});
        await tick(2000);
        const checks = sent.filter((c) => c.startsWith("checktx ")).length;
        await nodeSays(ok);
        return {{ refused, checks, sequence: pendingSequence, after: label().text }};
    """, real_transport=True)
    assert out["refused"] == "Not checked: Invalid sequence number: expected 3, got 2. (INVALID_SEQUENCE)"
    assert out["checks"] == 2
    assert out["sequence"] == 3
    assert out["after"] == "Checked by the node"


def test_send_check_waits_for_the_answer_of_its_own_draft():
    out = _run(f"""
        rule = {json.dumps(COMPLETE)};
        onRuleEdited();
        await tick(800);
        const pending = checkRuleBeforeSend({{ operations: {{ "0": rule }} }});
        await flush();
        await reply(0, ok);
        await reply(1, err("CLAUSE_SHAPE", "bad clause"));
        const verdict = await pending;
        return {{ verdict, sent, label: label().text }};
    """)
    assert out["sent"][1] == 'checktx {"operations":{"0":"' + COMPLETE + '"}}'
    assert out["verdict"]["text"] == "bad clause"
    assert out["label"] == "bad clause"


def test_send_check_without_an_answer_gives_not_checked_and_a_late_answer_counts():
    out = _run(f"""
        rule = {json.dumps(COMPLETE)};
        onRuleEdited();
        const pending = checkRuleBeforeSend({{ tx_type: "user_tx" }});
        await flush();
        await tick(30000);
        const verdict = await pending;
        const waited = label().text;
        await reply(0, ok);
        return {{ verdict, waited, late: label().text, sent: sent.length }};
    """)
    assert out["sent"] == 1, "the send check stops the edit check"
    assert out["verdict"]["text"] == "Not checked: the node gave no answer in 30 s."
    assert out["waited"] == out["verdict"]["text"]
    assert out["late"] == "Checked by the node"


def test_send_check_offline_resolves_at_once():
    out = _run("""
        isConnected = false;
        rule = "always (o5[t] = 1).";
        const verdict = await checkRuleBeforeSend({ tx_type: "user_tx" });
        return { verdict, sent };
    """)
    assert out["sent"] == []
    assert out["verdict"]["text"] == "Not checked: no connection to a node."


FORM_STUBS = r"""
const txRecipient = { value: "" };
const txAmount = { value: "" };
const txFeeLimit = { value: "" };
const statSequence = { textContent: "" };
const txCustom = { value: "" };
const txRule = { value: "" };
let rule = "";
let custom = "";
const ruleEditor = { getValue: () => rule, setValue: (v) => { rule = v; } };
const customEditor = { getValue: () => custom, setValue: (v) => { custom = v; } };
let pendingSequence = 4;
let tipHeight = 70;
let currentKeyPair = { priv: "k", pub: "p" };
let isConnected = true;
const DEFAULT_EXPIRY_BLOCKS = 1000;
const MAX_TAU_TRANSFER_AMOUNT = 2 ** 24 - 1;
const addressBook = {};
const bytesToHex = (b) => String(b);
const sha256 = (bytes) => "h(" + new TextDecoder().decode(bytes) + ")";
let signCalls = 0;
const bls = { sign: (hash, key) => { signCalls++; return "sig[" + key + "]" + hash; } };
const logs = [];
function log(msg, type = "info") { logs.push([type, msg]); }
"""


def _form_script(src: str, body: str) -> str:
    return (
        FORM_STUBS
        + _function_source(src, "asciiJson")
        + _function_source(src, "canonicalize")
        + _function_source(src, "stripTauComments")
        + _function_source(src, "ruleSyntaxHints")
        + _function_source(src, "transferAmountToSend")
        + _function_source(src, "normalizeTypedPubkey")
        + _function_source(src, "buildUserTxDraft")
        + _function_source(src, "signUserTx")
        + body
    )


def _draft(setup: str):
    src = APP_JS.read_text(encoding="utf-8")
    return _node_json(_form_script(src, setup + """
        let out;
        try { out = buildUserTxDraft(); } catch (e) { out = { error: e.message }; }
        process.stdout.write(JSON.stringify(out));
    """))


def test_draft_strips_comments_and_joins_the_lines_of_the_rule():
    out = _draft('rule = "always (o5[t] = 1). # a note\\n  # more\\n";')
    payload = out["payload"]
    assert payload["operations"] == {"0": "always (o5[t] = 1)."}
    assert (payload["sequence_number"], payload["expire_at_height"], payload["fee_limit"]) == (4, 1070, "10")
    assert out["sequenceUnknown"] is False


@pytest.mark.parametrize("setup, error", [
    ('rule = "always (o5[t] = 1";', "Invalid Rule Syntax: Rule must end with a period '.'. "
                                    "Unclosed brackets: (. Correct it before sending."),
    ('', "Recipient required for transfer."),
    (f'txRecipient.value = "{RECIPIENT}";', "Amount required for transfer."),
    (f'txRecipient.value = "{RECIPIENT}"; txAmount.value = "1.5";', "Amount must be a whole number in decimal digits."),
    (f'txRecipient.value = "{RECIPIENT}"; txAmount.value = "16777216";', "Amount must be between 1 and 16777215."),
    ('txRecipient.value = "r"; txAmount.value = "3";', BAD_RECIPIENT),
    (f'txRecipient.value = "{RECIPIENT}0"; rule = "always (o5[t] = 1).";', BAD_RECIPIENT),
    ('rule = "always (o5[t] = 1)."; custom = "13";', 'Invalid custom op format: "13". Use Key:Value'),
    ('rule = "always (o5[t] = 1)."; custom = "x:1";', 'Custom key must be an integer: "x"'),
    ('rule = "always (o5[t] = 1)."; custom = "12:1";', "Custom key must be >= 13"),
    ('rule = "always (o5[t] = 1)."; txFeeLimit.value = "-1";', "Fee limit must be a non-negative integer."),
    ('rule = "always (o5[t] = 1)."; tipHeight = null;', "Chain height unknown -- refresh the account before sending."),
])
def test_draft_names_the_first_problem(setup, error):
    out = _draft(setup)
    assert out["error"].startswith(error), out


def test_draft_holds_the_lowercase_form_of_a_typed_recipient():
    out = _draft(f'txRecipient.value = " {RECIPIENT.upper()}\\t"; txAmount.value = "3";')
    assert out["payload"]["operations"] == {"1": [["p", RECIPIENT, "3"]]}
    assert out["recipient"] == RECIPIENT


def test_draft_with_an_unknown_sequence_uses_zero_and_says_so():
    out = _draft('rule = "always (o5[t] = 1)."; pendingSequence = null; statSequence.textContent = "?";')
    assert out["payload"]["sequence_number"] == 0
    assert out["sequenceUnknown"] is True


def test_draft_keeps_a_soft_hint_out_of_the_send():
    out = _draft('rule = "always foo bar.";')
    assert out["payload"]["operations"] == {"0": "always foo bar."}


def test_signed_draft_covers_the_signing_fields():
    src = APP_JS.read_text(encoding="utf-8")
    out = _node_json(_form_script(src, """
        rule = "always (o5[t] = 1).";
        const tx = signUserTx(buildUserTxDraft().payload, "k");
        process.stdout.write(JSON.stringify(tx));
    """))
    assert out["signature"].startswith("sig[k]h(")
    signed = json.loads(out["signature"][len("sig[k]h("):-1])
    assert set(signed) == {"sender_pubkey", "sequence_number", "expiration_time",
                           "expire_at_height", "fee_limit", "tx_type", "operations"}
    assert signed["operations"] == {"0": "always (o5[t] = 1)."}


SEND_STUBS = r"""
const sent = [];
async function sendRpc(command) { sent.push(command); return sent.length - 1; }
let confirmText = null;
let confirmAnswer = true;
async function customConfirm(text) { confirmText = text; return confirmAnswer; }
let verdict = { state: "not-checked", text: "Not checked: no connection to a node." };
const checked = [];
async function checkRuleBeforeSend(draft) { checked.push({ ...draft }); return verdict; }
let draftEdits = 0;
function onDraftFieldEdited() { draftEdits++; }
let clock = 1000;
const realDate = Date;
Date.now = () => clock * 1000;
"""


def _send(setup: str):
    src = APP_JS.read_text(encoding="utf-8")
    send = _function_source(src, "onSendTransaction", prefix="async ")
    out = _node_json(_form_script(src, SEND_STUBS + send + "(async () => {\n" + setup + """
        await onSendTransaction();
        process.stdout.write(JSON.stringify({ sent, confirmText, checked, logs, rule, pendingSequence,
                                              draftEdits, signCalls, confirmAnswer }));
    })();
    """))
    assert all("signature" not in draft for draft in out["checked"])
    if out["confirmText"] is None or not out["confirmAnswer"]:
        _assert_nothing_signed(out["sent"], out["signCalls"])
    return out


def test_send_shows_the_node_check_and_does_not_block_on_not_checked():
    out = _send('rule = "always (o5[t] = 1). # note"; clock = 1000;'
                ' customConfirm = async (t) => { confirmText = t; clock = 5000; return true; };')
    assert "🔎 Node check of the rule: Not checked: no connection to a node." in out["confirmText"]
    assert "📜 Rule attached:\n  always (o5[t] = 1)." in out["confirmText"]
    assert len(out["checked"]) == 1 and out["checked"][0]["expiration_time"] == 1300
    assert len(out["sent"]) == 1 and out["sent"][0].startswith("sendtx ")
    tx = json.loads(out["sent"][0][len("sendtx "):])
    assert tx["expiration_time"] == 5300, "the send signs after the confirm"
    assert out["signCalls"] == 1
    assert tx["operations"] == out["checked"][0]["operations"]
    assert out["rule"] == "" and out["pendingSequence"] == 5
    assert out["draftEdits"] == 1, "the cleared form takes the path of a user edit"


def test_send_stops_on_a_refusal_of_the_node():
    out = _send('rule = "always (o5[t] = 1)."; verdict = { state: "refused", text: "bad <b>clause</b>" };')
    assert len(out["checked"]) == 1
    assert out["sent"] == [] and out["confirmText"] is None
    assert out["logs"][-1] == ["error", "The node refused the rule: bad <b>clause</b>"]


def test_send_stops_on_a_refusal_about_the_transfers():
    out = _send('rule = "always (o5[t] = 1)."; verdict = { state: "refused", text: "transfers",'
                ' title: "RULE_WITH_TRANSFERS", draft: true };')
    assert len(out["checked"]) == 1
    assert out["sent"] == [] and out["confirmText"] is None
    assert out["logs"][-1] == ["error", "The node refused the rule: transfers"]


def test_send_shows_a_not_checked_answer_and_sends():
    out = _send('rule = "always (o5[t] = 1)."; verdict = { state: "not-checked", text: "Not checked: x (BUSY)" };')
    assert "🔎 Node check of the rule: Not checked: x (BUSY)" in out["confirmText"]
    assert len(out["sent"]) == 1 and out["sent"][0].startswith("sendtx ")


def test_send_blocks_on_a_definite_syntax_error():
    out = _send('rule = "always (o5[t] = 1";')
    assert out["sent"] == [] and out["checked"] == [] and out["confirmText"] is None
    assert out["logs"][-1][0] == "error"
    assert out["logs"][-1][1].startswith("Invalid Rule Syntax: Rule must end with a period")


def test_send_of_a_transfer_runs_no_rule_check():
    out = _send(f'txRecipient.value = "{RECIPIENT}"; txAmount.value = "3"; custom = "13: 7";')
    assert out["checked"] == []
    assert "Node check" not in out["confirmText"]
    assert "🔹 Transfer:\n  Amount: 3" in out["confirmText"]
    assert "⚙️ Custom Operations: 1 defined.\n  13: 7" in out["confirmText"]
    assert len(out["sent"]) == 1


def test_send_with_an_unknown_sequence_warns():
    out = _send('rule = "always (o5[t] = 1)."; pendingSequence = null; statSequence.textContent = "x";')
    assert ["warn", "Warning: Using sequence 0 (balance info might be stale)"] in out["logs"]


@pytest.mark.parametrize("setup, message", [
    ("currentKeyPair = null;", "No wallet loaded."),
    ("isConnected = false;", "Not connected to node."),
    ('txRecipient.value = "r"; txAmount.value = "3";', BAD_RECIPIENT),
    ('rule = "always (o5[t] = 1)."; confirmAnswer = false;', "Transaction cancelled by user."),
    ('rule = "always (o5[t] = 1)."; checkRuleBeforeSend = async () => { throw new Error("x"); };',
     "Error checking the draft with the node: x"),
    ('rule = "always (o5[t] = 1)."; sendRpc = () => { throw new Error("y"); };',
     "Error signing/sending tx: y"),
])
def test_send_stops_with_a_log_line(setup, message):
    out = _send(setup)
    assert out["logs"][-1][1] == message
    assert not [c for c in out["sent"] if c.startswith("sendtx")]


WALLET_STUBS = r"""
const dialogs = [];
let answerDialog = async () => true;
async function customConfirm(text) {
    dialogs.push({ text, messages: sent.length, signCalls });
    return answerDialog();
}
const messages = (command) => sent.filter((m) => m.startsWith(command + " "));
"""
OLDER_NODE = 'err("INVALID_PARAMS", "Missing \'signature\' in transaction.")'
OLDER_NODE_LABEL = "Not checked: this node is too old to check a rule before you sign the transaction."


def _wallet(scenario: str):
    """The real form, rule check, send and message counters of app.js."""
    src = APP_JS.read_text(encoding="utf-8")
    body = (
        WALLET_STUBS
        + _rule_check_source(src)
        + _function_source(src, "onSendTransaction", prefix="async ")
        + "(async () => {\n" + scenario + "\n})().then((out) => {\n"
        + "process.stdout.write(JSON.stringify({ sent, signCalls, dialogs, logs, label: label(), ...out }));\n"
        + "}, (e) => { console.error(e); process.exit(1); });\n"
    )
    return _node_json(PAGE_STUBS + _real_transport(src) + _form_script(src, body))


def test_an_edit_of_the_rule_sends_no_signature():
    out = _wallet(f"""
        await edit({json.dumps(INCOMPLETE)});
        await tick(800);
        await edit({json.dumps(COMPLETE)});
        await nodeSays(err("CLAUSE_SHAPE", "bad clause"));
        await tick(2000);
        await nodeSays(ok);
    """)
    assert len(out["sent"]) == 2 and all(m.startswith("checktx ") for m in out["sent"])
    assert out["label"]["text"] == "Checked by the node"
    _assert_nothing_signed(out["sent"], out["signCalls"])


def test_cancel_in_the_dialog_leaves_no_signed_transaction():
    out = _wallet(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await nodeSays(ok);
        answerDialog = async () => false;
        const send = onSendTransaction();
        await flush();
        await nodeSays(ok);
        await send;
        await tick(60000);
    """)
    assert len(out["dialogs"]) == 1
    assert out["logs"][-1] == ["warn", "Transaction cancelled by user."]
    assert [m.split(" ")[0] for m in out["sent"]] == ["checktx", "checktx"]
    _assert_nothing_signed(out["sent"], out["signCalls"])


def test_yes_in_the_dialog_signs_the_shown_draft_one_time():
    """An edit during the check or a long dialog changes only the expiry time."""
    out = _wallet(f"""
        rule = {json.dumps(COMPLETE + " # note")};
        custom = "13: 7";
        txRecipient.value = "{RECIPIENT}";
        txAmount.value = "3";
        answerDialog = async () => {{ rule = "later."; txAmount.value = "9"; clock += 4000000; return true; }};
        const send = onSendTransaction();
        await flush();
        txAmount.value = "8";
        await nodeSays(ok);
        await send;
    """)
    assert [m.split(" ")[0] for m in out["sent"]] == ["checktx", "sendtx"]
    draft, tx = (json.loads(m.partition(" ")[2]) for m in out["sent"])
    signature = tx.pop("signature")
    assert "signature" not in draft
    assert (draft.pop("expiration_time"), tx["expiration_time"]) == (1300, 5300)
    assert json.loads(signature[len("sig[k]h("):-1]) == tx
    del tx["expiration_time"]
    assert tx == draft
    assert tx["operations"] == {"0": COMPLETE, "1": [["p", RECIPIENT, "3"]], "13": "7"}

    [dialog] = out["dialogs"]
    assert (dialog["messages"], dialog["signCalls"], out["signCalls"]) == (1, 0, 1)
    for shown in ("Amount: 3\n", f"To: {RECIPIENT[:24]}...", f"Rule attached:\n  {COMPLETE}\n", "  13: 7\n",
                  "Node check of the rule: Checked by the node\n"):
        assert shown in dialog["text"]


@pytest.mark.parametrize("change", [
    # setWallet makes a new key pair and resets the sequence number.
    'setKey("k2", "p2");',
    'setKey("k2", "p2"); setKey("k", "p");',
    "currentKeyPair = null;",
])
@pytest.mark.parametrize("moment, dialogs", [("check", 0), ("dialog", 1)])
def test_another_wallet_key_ends_the_send(moment, dialogs, change):
    out = _wallet(f"""
        const setKey = (priv, pub) => {{ currentKeyPair = {{ priv, pub }}; pendingSequence = null; }};
        const change = () => {{ {change} }};
        rule = {json.dumps(COMPLETE)};
        txRecipient.value = "{RECIPIENT}";
        txAmount.value = "3";
        pendingSequence = null;
        statSequence.textContent = "4";
        if ({json.dumps(moment)} === "dialog") answerDialog = async () => {{ change(); return true; }};
        const send = onSendTransaction();
        await flush();
        if ({json.dumps(moment)} === "check") change();
        await nodeSays(ok);
        await send;
        return {{ pendingSequence, rule, recipient: txRecipient.value, amount: txAmount.value }};
    """)
    assert out["logs"][-1] == [
        "error", "The wallet key changed during the send. Nothing was signed. Send again."]
    assert len(out["dialogs"]) == dialogs
    assert [m.split(" ")[0] for m in out["sent"]] == ["checktx"]
    _assert_nothing_signed(out["sent"], out["signCalls"])
    assert out["pendingSequence"] is None
    assert (out["rule"], out["recipient"], out["amount"]) == (COMPLETE, RECIPIENT, "3")


def test_a_refused_rule_gets_no_dialog_and_no_signature():
    out = _wallet(f"""
        rule = {json.dumps(INCOMPLETE)};
        const send = onSendTransaction();
        await flush();
        await nodeSays(err("CLAUSE_SHAPE", "bad clause"));
        await send;
    """)
    assert out["dialogs"] == []
    assert out["logs"][-1] == ["error", "The node refused the rule: bad clause"]
    assert len(out["sent"]) == 1
    _assert_nothing_signed(out["sent"], out["signCalls"])


def test_an_older_node_gives_not_checked_and_an_edit_of_the_form_asks_nothing():
    out = _wallet(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await nodeSays({OLDER_NODE});
        onDraftFieldEdited();
        recheckRuleIfNotChecked();
        await tick(60000);
    """)
    assert out["label"]["text"] == OLDER_NODE_LABEL
    assert out["label"]["color"] not in ("green", "red")
    assert len(out["sent"]) == 1
    _assert_nothing_signed(out["sent"], out["signCalls"])


def test_another_missing_field_is_not_the_answer_of_an_older_node():
    out = _wallet(f"""
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await nodeSays(err("INVALID_PARAMS", "Missing 'fee_limit' in transaction."));
    """)
    assert out["label"]["text"] == "Not checked: Missing 'fee_limit' in transaction. (INVALID_PARAMS)"


def test_a_send_through_an_older_node_signs_after_the_dialog():
    out = _wallet(f"""
        rule = {json.dumps(COMPLETE)};
        const send = onSendTransaction();
        await flush();
        await nodeSays({OLDER_NODE});
        await send;
    """)
    [dialog] = out["dialogs"]
    assert f"Node check of the rule: {OLDER_NODE_LABEL}\n" in dialog["text"]
    assert (dialog["signCalls"], out["signCalls"]) == (0, 1)
    assert [m.split(" ")[0] for m in out["sent"]] == ["checktx", "sendtx"]


def test_another_node_checks_the_rule_after_an_older_node():
    out = _wallet(f"""
        onRpcConnectionOpened();
        await edit({json.dumps(COMPLETE)});
        await tick(800);
        await nodeSays({OLDER_NODE});
        isConnected = false;
        onRuleCheckConnectionClosed();
        const closed = label().text;
        isConnected = true;
        onRpcConnectionOpened();
        recheckRuleIfNotChecked();
        await tick(2000);
        await nodeSays(ok);
        return {{ closed }};
    """)
    assert out["closed"] == "Not checked: no connection to a node."
    assert out["label"]["text"] == "Checked by the node"
    _assert_nothing_signed(out["sent"], out["signCalls"])


def test_server_response_gives_each_reply_index_to_the_rule_check():
    src = APP_JS.read_text(encoding="utf-8")
    script = (
        "const seen = []; const logs = [];\n"
        "function onRuleCheckReply(index, env) { seen.push([index, env && env.command]); }\n"
        "function log(msg, type) { logs.push([type, msg]); }\n"
        + _function_source(src, "handleServerResponse")
        + "handleServerResponse('not json', 0);\n"
        "handleServerResponse(JSON.stringify({status: 'error', command: 'checktx',"
        " error: {code: 'BUSY', message: 'busy'}}), 1);\n"
        "handleServerResponse(JSON.stringify({status: 'ok', command: 'checktx', data: {}}), 2);\n"
        "handleServerResponse(JSON.stringify({status: 'ok', command: 'checktx', data: {}}));\n"
        "process.stdout.write(JSON.stringify({ seen, logs }));\n"
    )
    out = _node_json(script)
    assert out["seen"] == [[0, None], [1, "checktx"], [2, "checktx"]]
    assert out["logs"] == [["warn", "checktx: busy"]]


def test_send_rpc_returns_the_index_of_each_request():
    src = APP_JS.read_text(encoding="utf-8")
    m = re.search(r"^async function sendRpc\(.*?^\}\n", src, re.S | re.M)
    assert m, "sendRpc not found in app.js"
    script = (
        "let rpcRequestsSent = 0; let isConnected = true; const out = [];\n"
        "let socket = { send: (c) => out.push(c) };\n"
        "function log() {}\n"
        + m.group(0)
        + "(async () => {\n"
        "  const a = await sendRpc('getbalance x'); const b = await sendRpc('checktx {}');\n"
        "  isConnected = false; const c = await sendRpc('checktx {}');\n"
        "  process.stdout.write(JSON.stringify([a, b, c, out]));\n"
        "})();\n"
    )
    res = subprocess.run(["node", "-e", script], capture_output=True, timeout=60)
    assert res.returncode == 0, res.stderr.decode()
    assert json.loads(res.stdout) == [0, 1, None, ["getbalance x", "checktx {}"]]
