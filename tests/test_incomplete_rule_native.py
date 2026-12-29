"""`sendtx` and `checktx` judge a rule with the real Tau compile.

Under worker-backed authority `sendtx` revises an admission context and plain
`checktx` runs the isolated compile. Both refuse an incomplete rule with the
same code and accept a complete one.
"""
import hashlib
import json
import os
import shutil
import threading
import time
from types import SimpleNamespace

import pytest
from py_ecc.bls import G2Basic as bls

import chain_state
import db
import tau_authority as auth
import tau_commit as tc
from commands import checktx, sendtx
from commands.sendtx import _get_signing_message_bytes
from test_replay_state_isolation import _build, _failing_replay
from test_web_wallet_rule_check import _wallet

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INCOMPLETE = "o5[t] = ."
COMPLETE = "always (o5[t]:bv[24] = { #x000001 }:bv[24])."


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


@pytest.fixture
def authority(node_state, monkeypatch):
    monkeypatch.setattr(chain_state, "_genesis_accounts_state",
                        dict(chain_state._genesis_accounts_state))
    with open(os.path.join(REPO, "genesis.tau")) as fh:
        baseline = "always ( " + fh.read().strip() + " )."
    owner = auth.AuthoritativeTauOwner(ready=threading.Event(), program_baseline=baseline)
    auth.reset(owner)
    tc.registry().discard()
    owner.initialize(cwd=REPO, env=_env())
    yield owner
    tc.registry().discard()
    auth.reset(None)


def _sender(tag):
    sk = bls.KeyGen(tag.encode().ljust(32, b"_"))
    pk = bls.SkToPk(sk).hex()
    chain_state._balances[pk] = 1_000_000
    chain_state._genesis_accounts_state[pk] = 1_000_000
    chain_state._sequence_numbers.setdefault(pk, 0)
    return sk, pk


def _tx(sk, pk, rule):
    tx = {"tx_type": "user_tx", "sender_pubkey": pk, "sequence_number": 0,
          "expiration_time": int(time.time()) + 3600, "expire_at_height": 5000,
          "fee_limit": "100000", "operations": {"0": rule}}
    tx["signature"] = bls.Sign(sk, hashlib.sha256(
        _get_signing_message_bytes(tx)).digest()).hex()
    return tx


def _check(tx):
    return json.loads(checktx.execute(f"checktx {json.dumps(tx)}", None))


@pytest.mark.parametrize("rule, code", [
    # An o5 rule registers a clause: the clause shape check refuses it first.
    (INCOMPLETE, "CLAUSE_SHAPE"),
    ("o30[t] = .", "RULE_FRAGMENT"),
    # Passes the Python screen, so only the Tau compile refuses it.
    ("always (o30[t]:bv[24] = i31[t]:bv[16]).", "TX_REJECTED"),
])
def test_incomplete_rule_is_refused_by_sendtx_and_checktx(authority, rule, code):
    sk, pk = _sender("incomplete_rule")
    tx = _tx(sk, pk, rule)
    checked = _check(tx)
    sent = sendtx.queue_transaction(json.dumps(tx), propagate=False)
    assert checked["status"] == "error", checked
    assert checked["error"]["code"] == sent["code"] == code, (checked, sent)
    assert db.count_mempool_txs() == 0


@pytest.fixture
def mining(monkeypatch):
    from consensus.engine import TauConsensusEngine
    monkeypatch.setattr(TauConsensusEngine, "query_eligibility", lambda *a, **k: True)
    monkeypatch.setattr(TauConsensusEngine, "verify_block_header", lambda *a, **k: True)


NARROW = "always (o30[t]:bv[16] = i31[t]:bv[16])."
WIDE = "always (o30[t]:bv[24] = i32[t]:bv[24])."


def test_restore_drops_a_rule_that_fails_on_the_new_tip(authority, mining):
    from block import compute_tx_hash
    from commands import createblock
    orphan_sk, orphan_pk = _sender("restore_orphan")
    orphan = _tx(orphan_sk, orphan_pk, WIDE)
    assert _check(orphan)["status"] == "ok", "the rule is valid on the old tip"

    tip_sk, tip_pk = _sender("restore_tip")
    sent = sendtx.queue_transaction(json.dumps(_tx(tip_sk, tip_pk, NARROW)), propagate=False)
    assert sent["ok"], sent
    assert "error" not in createblock.create_block_from_mempool()
    assert db.count_mempool_txs() == 0

    result = sendtx.readmit_orphaned_transactions([orphan])
    assert result == {"restored": [], "dropped": {compute_tx_hash(orphan): "TX_REJECTED"}}
    assert db.count_mempool_txs() == 0


def test_restore_keeps_a_rule_that_is_valid_on_the_new_tip(authority):
    from block import compute_tx_hash
    sk, pk = _sender("restore_valid")
    tx = _tx(sk, pk, WIDE)
    result = sendtx.readmit_orphaned_transactions([tx])
    assert result == {"restored": [compute_tx_hash(tx)], "dropped": {}}
    assert db.count_mempool_txs() == 1


@pytest.mark.parametrize("rule, code", [
    ("o30[t] = .", "RULE_FRAGMENT"),
    ("always (o30[t]:bv[24] = i31[t]:bv[16]).", "TX_REJECTED"),
    (COMPLETE, None),
    (WIDE, None),
])
def test_a_draft_gets_the_verdict_of_the_signed_rule(authority, rule, code):
    sk, pk = _sender("draft_rule")
    signed = _tx(sk, pk, rule)
    draft = {k: v for k, v in signed.items() if k != "signature"}
    answers = [_check(draft), _check(signed)]
    assert [(a.get("error") or {}).get("code") for a in answers] == [code, code], answers
    assert db.count_mempool_txs() == 0


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize("rule, label", [
    (COMPLETE, "Checked by the node"),
    ("always (o30[t]:bv[24] = i31[t]:bv[16]).", "Transaction rejected by Tau"),
])
def test_the_node_checks_the_draft_that_the_web_wallet_sends(authority, rule, label):
    _sk, pk = _sender("wallet_draft")
    ask = f"""
        clock = {int(time.time() * 1000)};
        currentKeyPair = {{ priv: "k", pub: {json.dumps(pk)} }};
        pendingSequence = 0;
        tipHeight = 0;
        await edit({json.dumps(rule)});
        await tick(800);
    """
    [message] = _wallet(ask)["sent"]
    assert "signature" not in json.loads(message.partition(" ")[2])
    answer = checktx.execute(message, None)
    shown = _wallet(ask + f"await nodeSays({answer});")["label"]["text"]
    assert shown.startswith(label), (shown, answer)
    assert db.count_mempool_txs() == 0


@pytest.mark.parametrize("block_rule, checks, code", [
    (None, 1, None),
    ("always (o50[t]:bv[24] = i51[t]:bv[24]).", 2, None),
    (NARROW, 2, "TX_REJECTED"),
])
def test_a_block_during_the_rule_check(authority, mining, monkeypatch, block_rule, checks, code):
    """A real block commits after the first check and before the admission window."""
    from commands import createblock
    block_sk, block_pk = _sender("block_sender")
    in_block = _tx(block_sk, block_pk, block_rule)
    if block_rule is None:
        in_block["operations"] = {"1": [[block_pk, _sender("receiver")[1], "5"]]}
        in_block["signature"] = bls.Sign(block_sk, hashlib.sha256(
            _get_signing_message_bytes(in_block)).digest()).hex()
    sent = sendtx.queue_transaction(json.dumps(in_block), propagate=False)
    assert sent["ok"], sent

    revised, mined = [], []
    real = sendtx._AdmissionTau.revise

    def revise(self, rule_text):
        receipt = real(self, rule_text)
        revised.append(rule_text)
        if len(revised) == 1:
            mined.append(createblock.create_block_from_mempool())
        return receipt

    monkeypatch.setattr(sendtx._AdmissionTau, "revise", revise)
    head = chain_state.get_committed_head_hash()
    sk, pk = _sender("rule_sender")
    result = sendtx.queue_transaction(json.dumps(_tx(sk, pk, WIDE)), propagate=False)
    assert "error" not in mined[0], mined
    assert chain_state.get_committed_head_hash() != head
    assert (result["ok"], result.get("code")) == (code is None, code), result
    assert len(revised) == checks
    assert db.count_mempool_txs() == (1 if code is None else 0)


@pytest.fixture
def replayable(authority, mining, monkeypatch):
    """A replay starts at the lifecycle that `node_state` gives the live node."""
    live = chain_state._lifecycle_manager
    for name, value in (("active_validators", list(live.active_validators)),
                        ("vote_quorum", live.quorum_policy),
                        ("eligibility_mode", live.eligibility_mode),
                        ("fee_beneficiary", live.fee_beneficiary),
                        ("faucet_amount", live.faucet_amount)):
        monkeypatch.setattr(chain_state, f"_genesis_{name}", value)


def _commit_narrow():
    """Create each other sender first: a replay starts at the genesis accounts."""
    from commands import createblock
    sk, pk = _sender("narrow_sender")
    sent = sendtx.queue_transaction(json.dumps(_tx(sk, pk, NARROW)), propagate=False)
    assert sent["ok"], sent
    assert "error" not in createblock.create_block_from_mempool()


OTHER_RULE = "always (o50[t]:bv[24] = i51[t]:bv[24])."


def _fork_without_narrow():
    """The head holds NARROW, so it refuses WIDE. A longer branch lacks NARROW,
    so WIDE is valid there. Returns the tip of that branch."""
    _sender("narrow_sender")
    ts = int(time.time()) - 1000
    n1 = _build([], db.get_genesis_hash(), 1, ts)
    n2 = _build([], n1.block_hash, 2, ts + 1)
    _commit_narrow()
    for blk in (n1, n2):
        assert chain_state.ingest_block(blk).status == "added"
    return n2


class _Call:
    """`call` on its own thread, as a client or the restore runs it."""

    def __init__(self, call):
        self.results = []
        self.thread = threading.Thread(daemon=True, target=lambda: self.results.append(call()))
        self.thread.start()

    def result(self):
        self.thread.join(60)
        assert self.results, "the call did not end"
        return self.results[0]


def _send(tx):
    return sendtx.queue_transaction(json.dumps(tx), propagate=False)


def _estimate(tx):
    return json.loads(checktx.execute(f"checktx estimate {json.dumps(tx)}", None))


@pytest.fixture
def slow_first_check(monkeypatch):
    """The first check of WIDE has its answer, and gives it only after `go`."""
    state = SimpleNamespace(count=0, started=threading.Event(), go=threading.Event())
    real = sendtx._AdmissionTau.revise

    def revise(self, rule_text):
        receipt = real(self, rule_text)
        if rule_text != WIDE:
            return receipt
        state.count += 1
        if state.count == 1:
            state.started.set()
            assert state.go.wait(60)
        return receipt

    monkeypatch.setattr(sendtx._AdmissionTau, "revise", revise)
    yield state
    state.go.set()


def test_a_replay_before_its_swap_keeps_each_verdict_of_the_head(replayable, monkeypatch):
    from block import compute_tx_hash
    monkeypatch.setattr(sendtx, "_REBUILD_WAIT_SECONDS", 0.05)
    wide = _tx(*_sender("wide_sender"), WIDE)
    other = _tx(*_sender("other_sender"), OTHER_RULE)
    orphan = _tx(*_sender("other_orphan"), OTHER_RULE)
    tip, answers = _fork_without_narrow(), []

    def probe(blk):
        if blk.block_hash == tip.block_hash:
            answers.extend(_Call(call).result() for call in (
                lambda: _send(wide), lambda: _check(other), lambda: _estimate(other),
                lambda: _send(other),
                lambda: sendtx.readmit_orphaned_transactions([wide, orphan])))

    with _failing_replay([], on_replay=probe):
        assert chain_state.maybe_update_canonical_head() is True
    refused, checked, estimated, sent, restored = answers
    assert (refused["ok"], refused.get("code")) == (False, "TX_REJECTED"), refused
    assert checked["status"] == estimated["status"] == "ok", (checked, estimated)
    assert sent["ok"], sent
    assert restored == {"restored": [compute_tx_hash(orphan)],
                        "dropped": {compute_tx_hash(wide): "TX_REJECTED"}}


def test_a_check_across_the_swap_runs_again(replayable, slow_first_check):
    wide = _tx(*_sender("wide_sender"), WIDE)
    tip, calls = _fork_without_narrow(), []

    def probe(blk):
        if blk.block_hash == tip.block_hash:
            calls.append(_Call(lambda: _send(wide)))
            assert slow_first_check.started.wait(60)

    with _failing_replay([], on_replay=probe):
        assert chain_state.maybe_update_canonical_head() is True
    slow_first_check.go.set()
    sent = calls[0].result()
    assert sent["ok"], sent
    assert slow_first_check.count == 2


def test_a_check_across_an_aborted_replay_keeps_its_verdict(replayable, slow_first_check):
    wide = _tx(*_sender("wide_sender"), WIDE)
    tip, calls = _fork_without_narrow(), []
    head = chain_state.get_committed_head_hash()

    def probe(blk):
        if blk.block_hash == tip.block_hash:
            calls.append(_Call(lambda: _send(wide)))
            assert slow_first_check.started.wait(60)

    with _failing_replay([tip], on_replay=probe):
        assert chain_state.maybe_update_canonical_head() is False
    assert chain_state.get_committed_head_hash() == head
    slow_first_check.go.set()
    sent = calls[0].result()
    assert (sent["ok"], sent.get("code")) == (False, "TX_REJECTED"), sent
    assert slow_first_check.count == 1


def _reorg_with(probe, monkeypatch):
    """Reorg the node. `probe` runs right after the swap and at the end of the switch."""
    real = chain_state._switch_after_swap

    def switch(*args):
        probe()
        real(*args)
        probe()

    with monkeypatch.context() as patched:
        patched.setattr(chain_state, "_switch_after_swap", switch)
        assert chain_state.maybe_update_canonical_head() is True


def test_a_rebuild_gives_no_verdict_from_its_journal(replayable, monkeypatch):
    """The stored journal lacks NARROW, but the held state is of the old head."""
    from block import compute_tx_hash
    wide = _tx(*_sender("wide_sender"), WIDE)
    _fork_without_narrow()
    head, answers = chain_state.get_committed_head_hash(), []

    def probe():
        assert chain_state.get_committed_head_hash() == head
        answers.append((_Call(lambda: _send(wide)).result(),
                        _Call(lambda: _estimate(wide)).result()))

    _reorg_with(probe, monkeypatch)
    assert len(answers) == 2
    for sent, estimated in answers:
        assert (sent["ok"], sent.get("code")) == (False, "ADMISSION_UNAVAILABLE"), sent
        assert estimated["error"]["code"] == "ADMISSION_UNAVAILABLE", estimated
    assert db.get_mempool_entry(compute_tx_hash(wide)) is None
    after = _send(wide)
    assert after["ok"], after


def test_the_restore_waits_for_the_journal_of_a_rebuild(replayable, monkeypatch):
    from block import compute_tx_hash
    txs = [_tx(*_sender("wide_orphan"), WIDE), _tx(*_sender("other_orphan"), OTHER_RULE)]
    _fork_without_narrow()
    calls = []

    def probe():
        if not calls:
            calls.append(_Call(lambda: sendtx.readmit_orphaned_transactions(txs)))
            calls[0].thread.join(3)
        assert calls[0].results == [], "the restore waits"

    try:
        _reorg_with(probe, monkeypatch)
    finally:
        # The teardown closes the database that the thread reads.
        for call in calls:
            call.thread.join(60)
    assert calls[0].result() == {"restored": [compute_tx_hash(tx) for tx in txs], "dropped": {}}


class RestoreKeptARefusedTransfer(AssertionError):
    """The restore put back a transfer that sendtx refuses on the same tip."""


def _signed(sk, pk, ops, seq):
    tx = {"tx_type": "user_tx", "sender_pubkey": pk, "sequence_number": seq,
          "expiration_time": int(time.time()) + 3600, "expire_at_height": 5000,
          "fee_limit": "100000", "operations": ops}
    tx["signature"] = bls.Sign(sk, hashlib.sha256(
        _get_signing_message_bytes(tx)).digest()).hex()
    return tx


def _recipient(tag):
    return bls.SkToPk(bls.KeyGen(tag.encode().ljust(32, b"_"))).hex()


def _restore_judges_like_sendtx(orphan, code):
    from block import compute_tx_hash
    judged = sendtx.queue_transaction(json.dumps(orphan), propagate=False, dry_run=True)
    assert not judged["ok"] and judged["code"] == code, judged
    result = sendtx.readmit_orphaned_transactions([orphan])
    if compute_tx_hash(orphan) in result["restored"]:
        raise RestoreKeptARefusedTransfer(result)
    assert result == {"restored": [], "dropped": {compute_tx_hash(orphan): code}}
    assert db.count_mempool_txs() == 0


# The sender is blocked when its own custom input i17 is 7.
OWN_CLAUSE = ("always ( (i17[t]:bv[24] = { #x000007 }:bv[24]) "
              "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
              ": (o5[t]:bv[24] = { #x000001 }:bv[24]) ).")


def test_restore_drops_a_transfer_that_the_tip_policy_blocks(authority, mining):
    from commands import createblock
    sk, pk = _sender("restore_own_clause")
    sent = sendtx.queue_transaction(json.dumps(_signed(sk, pk, {"0": OWN_CLAUSE}, 0)),
                                    propagate=False)
    assert sent["ok"], sent
    assert "error" not in createblock.create_block_from_mempool()
    assert db.count_mempool_txs() == 0

    orphan = _signed(sk, pk, {"1": [[pk, _recipient("own_clause_to"), "2"]], "17": "7"}, 1)
    _restore_judges_like_sendtx(orphan, "TX_REJECTED")


def test_restore_drops_a_transfer_that_the_tip_balance_cannot_cover(authority, mining):
    from commands import createblock
    sk, pk = _sender("restore_funds")
    spend = _signed(sk, pk, {"1": [[pk, _recipient("funds_sink"), "900000"]]}, 0)
    sent = sendtx.queue_transaction(json.dumps(spend), propagate=False)
    assert sent["ok"], sent
    assert "error" not in createblock.create_block_from_mempool()
    assert db.count_mempool_txs() == 0

    orphan = _signed(sk, pk, {"1": [[pk, _recipient("funds_to"), "500000"]]}, 1)
    _restore_judges_like_sendtx(orphan, "INSUFFICIENT_FUNDS")


def test_complete_rule_passes_checktx_and_sendtx(authority):
    sk, pk = _sender("complete_rule")
    tx = _tx(sk, pk, COMPLETE)
    checked = _check(tx)
    assert checked["status"] == "ok", checked
    sent = sendtx.queue_transaction(json.dumps(tx), propagate=False)
    assert sent["ok"], sent
    assert db.count_mempool_txs() == 1


def _mine_rule(tag, rule):
    from commands import createblock
    sk, pk = _sender(tag)
    sent = sendtx.queue_transaction(json.dumps(_tx(sk, pk, rule)), propagate=False)
    assert sent["ok"], sent
    assert "error" not in createblock.create_block_from_mempool()
    assert db.count_mempool_txs() == 0


def test_restore_drops_a_custom_input_that_the_tip_rule_refuses(authority, mining):
    sk, pk = _sender("restore_custom_input")
    orphan = _signed(sk, pk, {"31": "70000"}, 0)
    judged = sendtx.queue_transaction(json.dumps(orphan), propagate=False, dry_run=True)
    assert judged["ok"], "the custom input is valid on the old tip"

    # The tip declares i31 as bv[16], so 70000 does not fit.
    _mine_rule("restore_custom_tip", NARROW)
    _restore_judges_like_sendtx(orphan, "TX_REJECTED")


def test_restore_drops_a_transfer_that_the_tip_o5_clause_blocks(authority, mining):
    from block import compute_tx_hash
    from commands import createblock
    sk, pk = _sender("restore_o5_clause")
    blocked_to = _recipient("o5_blocked_to")
    clause = ("always ( (i4[t]:bv[384] = { #x%s }:bv[384]) "
              "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
              ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )." % blocked_to)
    sent = sendtx.queue_transaction(json.dumps(_signed(sk, pk, {"0": clause}, 0)),
                                    propagate=False)
    assert sent["ok"], sent
    assert "error" not in createblock.create_block_from_mempool()

    blocked = _signed(sk, pk, {"1": [[pk, blocked_to, "2"]]}, 1)
    _restore_judges_like_sendtx(blocked, "TX_REJECTED")

    allowed = _signed(sk, pk, {"1": [[pk, _recipient("o5_allowed_to"), "2"]]}, 1)
    judged = sendtx.queue_transaction(json.dumps(allowed), propagate=False, dry_run=True)
    assert judged["ok"] and int(judged["estimated_fee"]) > 0, judged
    result = sendtx.readmit_orphaned_transactions([allowed])
    assert result == {"restored": [compute_tx_hash(allowed)], "dropped": {}}
    assert db.get_mempool_entry(compute_tx_hash(allowed))["estimated_fee"] == \
        int(judged["estimated_fee"])


def test_no_tau_step_reads_the_journal_of_a_rebuild(replayable, monkeypatch):
    """sendtx refuses each kind during the switch, and the restore waits for its end."""
    from block import compute_tx_hash
    kinds = {
        "transfer": lambda pk: {"1": [[pk, _recipient("switch_to"), "2"]]},
        "custom": lambda _pk: {"17": "7"},
        "fee_only": lambda _pk: {},
    }

    def txs(tag):
        senders = [(ops, *_sender(f"switch_{tag}_{name}")) for name, ops in kinds.items()]
        return [_signed(sk, pk, ops(pk), 0) for ops, sk, pk in senders]

    sent, orphans = txs("sent"), txs("orphan")
    _fork_without_narrow()
    answers, restores = [], []

    def probe():
        answers.extend(_Call(lambda tx=tx: _send(tx)).result() for tx in sent)
        if not restores:
            restores.append(_Call(lambda: sendtx.readmit_orphaned_transactions(orphans)))
            restores[0].thread.join(3)
        assert restores[0].results == [], "the restore waits"

    try:
        _reorg_with(probe, monkeypatch)
    finally:
        for call in restores:
            call.thread.join(60)
    assert [a.get("code") for a in answers] == ["ADMISSION_UNAVAILABLE"] * 6, answers
    assert restores[0].result() == {"restored": [compute_tx_hash(tx) for tx in orphans],
                                    "dropped": {}}
    for tx in orphans:
        assert db.get_mempool_entry(compute_tx_hash(tx))["estimated_fee"] > 0
    assert all(_send(tx)["ok"] for tx in sent)


def test_restore_leaves_the_standby_to_sendtx(authority, monkeypatch):
    import tau_admission
    from block import compute_tx_hash
    calls = []
    monkeypatch.setattr(tau_admission._standby, "take",
                        lambda **kw: calls.append("take"))
    monkeypatch.setattr(tau_admission._standby, "refill",
                        lambda **kw: calls.append("refill"))
    sk, pk = _sender("restore_standby")
    orphan = _tx(sk, pk, WIDE)
    result = sendtx.readmit_orphaned_transactions([orphan])
    assert result == {"restored": [compute_tx_hash(orphan)], "dropped": {}}
    assert calls == []

    other_sk, other_pk = _sender("send_standby")
    judged = sendtx.queue_transaction(json.dumps(_tx(other_sk, other_pk, WIDE)),
                                      propagate=False, dry_run=True)
    assert judged["ok"], judged
    assert calls == ["take", "refill"]
