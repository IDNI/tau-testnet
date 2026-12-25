"""`sendtx` and `checktx` judge a rule with the real Tau compile.

Under worker-backed authority `sendtx` revises an admission context and plain
`checktx` runs the isolated compile. Both refuse an incomplete rule with the
same code and accept a complete one.
"""
import contextlib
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
    assert result == {"restored": [], "dropped": {compute_tx_hash(orphan): "TX_REJECTED"},
                      "deferred": []}
    assert db.count_mempool_txs() == 0


def test_restore_keeps_a_rule_that_is_valid_on_the_new_tip(authority):
    from block import compute_tx_hash
    sk, pk = _sender("restore_valid")
    tx = _tx(sk, pk, WIDE)
    result = sendtx.readmit_orphaned_transactions([tx])
    assert result == {"restored": [compute_tx_hash(tx)], "dropped": {}, "deferred": []}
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
                        "dropped": {compute_tx_hash(wide): "TX_REJECTED"}, "deferred": []}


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


def _restore_waits(txs):
    """The restore of `txs` runs on its thread, and each one waits for the rebuild."""
    from block import compute_tx_hash
    worker, hashes = chain_state._restore_worker, [compute_tx_hash(tx) for tx in txs]
    if worker._thread is None:
        worker.submit(worker.hold(txs, hashes))
    deadline = time.monotonic() + 60
    while len(worker._deferred) < len(txs) or worker._busy:
        assert time.monotonic() < deadline, "the restore did not defer the transactions"
        time.sleep(0.01)
    assert [(e.tx_hash, e.waits_for, e.tries) for e in worker._deferred] == \
        [(tx_hash, "rebuild", 0) for tx_hash in hashes]
    assert all(worker.holds(tx_hash) for tx_hash in hashes)


@pytest.mark.restore_thread
def test_the_restore_waits_for_the_journal_of_a_rebuild(replayable, monkeypatch):
    from block import compute_tx_hash
    txs = [_tx(*_sender("wide_orphan"), WIDE), _tx(*_sender("other_orphan"), OTHER_RULE)]
    _fork_without_narrow()
    _reorg_with(lambda: _restore_waits(txs), monkeypatch)
    assert chain_state.wait_for_mempool_restore(timeout=60)
    for tx in txs:
        assert db.get_mempool_entry(compute_tx_hash(tx)) is not None
        assert db.get_dropped_tx(compute_tx_hash(tx)) is None


class RestoreKeptARefusedTransfer(AssertionError):
    """The restore put back a transfer that sendtx refuses on the same tip."""


def _signed(sk, pk, ops, seq, fee_limit="100000"):
    tx = {"tx_type": "user_tx", "sender_pubkey": pk, "sequence_number": seq,
          "expiration_time": int(time.time()) + 3600, "expire_at_height": 5000,
          "fee_limit": fee_limit, "operations": ops}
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
    assert result == {"restored": [], "dropped": {compute_tx_hash(orphan): code}, "deferred": []}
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
    assert result == {"restored": [compute_tx_hash(allowed)], "dropped": {}, "deferred": []}
    assert db.get_mempool_entry(compute_tx_hash(allowed))["estimated_fee"] == \
        int(judged["estimated_fee"])


@pytest.mark.restore_thread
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
    answers = []

    def probe():
        answers.extend(_Call(lambda tx=tx: _send(tx)).result() for tx in sent)
        _restore_waits(orphans)

    _reorg_with(probe, monkeypatch)
    assert [a.get("code") for a in answers] == ["ADMISSION_UNAVAILABLE"] * 6, answers
    assert chain_state.wait_for_mempool_restore(timeout=60)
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
    assert result == {"restored": [compute_tx_hash(orphan)], "dropped": {}, "deferred": []}
    assert calls == []

    other_sk, other_pk = _sender("send_standby")
    judged = sendtx.queue_transaction(json.dumps(_tx(other_sk, other_pk, WIDE)),
                                      propagate=False, dry_run=True)
    assert judged["ok"], judged
    assert calls == ["take", "refill"]


# --- the base of a restore pass, and its forks --------------------------------

# The fee of a step is the amount of the step before, so a step that one check
# leaves behind changes the fee of the next check.
HISTORY_FEE = "always ( o8[t]:bv[24] = i1[t-1]:bv[24] )."
GOOD_RULE = "always (o33[t]:bv[24] = i34[t]:bv[24])."
I12_KEY = "a1" * 48
# The history compares i12 only for equality, so the plan interns it. The
# candidate orders i12, so it needs i12 plain.
I12_EQUAL = ("always ( i12[t]:bv[384] = { #x" + I12_KEY + " }:bv[384]"
             " -> o30[t]:bv[24] = { #x000001 }:bv[24] ).")
I12_ORDER = ("always ( i12[t]:bv[384] > { #x" + "cd" * 48 + " }:bv[384]"
             " -> o31[t]:bv[24] = { #x000001 }:bv[24] ).")


def _stat(name):
    import tau_admission
    return tau_admission.stats.get(name, 0)


def _commit_block(owner, *, rules=(), amounts=(7,), reset=None):
    """One block through the commit path: the `reset` units, `rules`, then one
    transfer step for each amount."""
    import tau_commit

    proposal = owner.build_proposal(candidate_rules=list(rules), cwd=REPO, env=_env(),
                                    lend=False)
    if reset is not None:
        proposal.reset(reset)
    branch = proposal.transaction("block")
    for rule in rules:
        proposal.session.apply_rule(rule)
        assert proposal.session.last_receipt()["accepted"], rule
    a, b = _recipient("block_from"), _recipient("block_to")
    for i, amount in enumerate(amounts):
        proposal.session.evaluate({
            1: str(amount), 2: "1000000", 3: "{ #x" + a + " }:bv[384]",
            4: "{ #x" + b + " }:bv[384]", 12: "{ #x" + a + " }:bv[384]",
            5: str(1_790_000_000 + i)}, multi=True)
    branch.accept()
    tag = time.monotonic_ns()
    prepared = tau_commit.PreparedBlockCommit.freeze(
        proposal, execution_id=f"base-{tag}", next_snapshot=object(), parent_tip_id=None)
    evaluator = tau_commit.EvaluatorOwner(None)
    tau_commit.PreparedCommitCoordinator(evaluator).commit(prepared, proposal=proposal,
                                                           tip=f"base-{tag}")
    if evaluator.session is not None:
        evaluator.session.dispose()


def _transfers(tag, n):
    out = []
    for i in range(n):
        sk, pk = _sender(f"{tag}{i}")
        out.append(_signed(sk, pk, {"1": [[pk, _recipient(f"{tag}_to{i}"), str(2 + i)]]}, 0))
    return out


def _raw_verdict(tx, base):
    from block import compute_tx_hash
    from consensus.facade import TipAdmissionView
    return sendtx._restore_verdict(compute_tx_hash(tx), tx, TipAdmissionView(), base)


def _verdict(tx, base):
    """The verdict of the restore: the code and the message, or the fee and the funds."""
    verdict = _raw_verdict(tx, base)
    if isinstance(verdict, dict):
        return verdict["code"], verdict["message"]
    return "ok", verdict.estimated_fee_total, verdict.required_funds


def _ended(session):
    return session._spec._proc.poll() is not None


def test_a_fork_of_the_base_judges_as_a_new_context(authority):
    import tau_admission
    _commit_block(authority, rules=[HISTORY_FEE, NARROW])
    sk, pk = _sender("fork_alike")
    to = _recipient("fork_alike_to")
    cases = [
        ("ok", _signed(sk, pk, {"1": [[pk, to, "2"]]}, 0)),
        ("ok", _signed(sk, pk, {"0": GOOD_RULE}, 0)),
        # The tip declares i31 as bv[16], so the step refuses 70000.
        ("TX_REJECTED", _signed(sk, pk, {"31": "70000"}, 0)),
        # The tip declares o30 as bv[16], so the revision is refused.
        ("TX_REJECTED", _signed(sk, pk, {"0": WIDE}, 0)),
        ("FEE_LIMIT_TOO_LOW", _signed(sk, pk, {"1": [[pk, to, "2"]]}, 0, fee_limit="1")),
        ("INSUFFICIENT_FUNDS", _signed(sk, pk, {"1": [[pk, to, "1000000"]]}, 0)),
    ]
    builds, hits = _stat("base_builds"), _stat("standby_hits")
    with tau_admission.ForkBase() as base:
        for code, tx in cases:
            new = _verdict(tx, None)
            forks = _stat("base_forks")
            assert _verdict(tx, base) == new
            assert new[0] == code, new
            assert _stat("base_forks") == forks + 1, code
    assert _stat("base_builds") == builds + 1
    assert _stat("standby_hits") == hits


def test_no_step_of_one_restored_transfer_reaches_the_next(authority):
    from block import compute_tx_hash
    _commit_block(authority, rules=[HISTORY_FEE])
    txs = _transfers("history", 3)
    alone = [_verdict(tx, None) for tx in txs]
    assert len({v[1] for v in alone}) == 1, alone
    builds, forks = _stat("base_builds"), _stat("base_forks")
    result = sendtx.readmit_orphaned_transactions(txs)
    assert result == {"restored": [compute_tx_hash(tx) for tx in txs], "dropped": {}, "deferred": []}
    assert (_stat("base_builds") - builds, _stat("base_forks") - forks) == (1, 3)
    for tx, verdict in zip(txs, alone):
        assert db.get_mempool_entry(compute_tx_hash(tx))["estimated_fee"] == verdict[1]


def test_a_lost_base_gives_a_context_of_its_own_and_then_a_new_base(authority):
    import tau_admission
    txs = _transfers("lost_base", 3)
    with tau_admission.ForkBase() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        lost = base._held[1]
        lost.dispose()
        builds, forks, opened = _stat("base_builds"), _stat("base_forks"), _stat("opened")
        got = _verdict(txs[1], base)
        assert (_stat("base_builds"), _stat("base_forks")) == (builds, forks)
        assert _stat("opened") == opened + 1
        assert got == _verdict(txs[1], None)
        assert _verdict(txs[2], base)[0] == "ok"
        assert (_stat("base_builds"), _stat("base_forks")) == (builds + 1, forks + 1)
        assert base._held[1] is not lost


def test_a_fork_refusal_or_a_lost_fork_child_leaves_the_base(authority):
    from unittest.mock import patch
    import tau_admission
    import tau_session
    import tau_speculation
    txs = _transfers("kept_base", 3)
    with tau_admission.ForkBase() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        held = base._held[1]
        forks, opened = _stat("base_forks"), _stat("opened")
        refusal = tau_speculation.SpeculationError("the worker did not fork: 4 children")
        with patch.object(tau_session.WorkerSession, "fork", side_effect=refusal):
            assert _verdict(txs[1], base)[0] == "ok"
        assert (_stat("base_forks"), _stat("opened")) == (forks, opened + 1)

        real = tau_session.WorkerSession.evaluate

        def lost_in_step(session, *args, **kwargs):
            session.dispose()
            return real(session, *args, **kwargs)

        with patch.object(tau_session.WorkerSession, "evaluate", lost_in_step):
            assert _verdict(txs[1], base)[0] == "ADMISSION_UNAVAILABLE"
        assert base._held[1] is held and not _ended(held)
        assert _verdict(txs[2], base)[0] == "ok"
        assert _stat("base_forks") == forks + 2

        # The platform cannot fork: no fork request reaches the base.
        with patch.object(tau_speculation, "fork_unavailable", return_value="os.pidfd_open"), \
                patch.object(tau_session.WorkerSession, "fork") as fork:
            assert _verdict(txs[1], base)[0] == "ok"
        fork.assert_not_called()
        assert base._held[1] is held and _stat("base_forks") == forks + 2


def test_an_unexpected_fork_error_ends_the_base(authority):
    from unittest.mock import patch
    import tau_admission
    import tau_session
    txs = _transfers("odd_fork", 2)
    with tau_admission.ForkBase() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        held = base._held[1]
        builds, opened = _stat("base_builds"), _stat("opened")
        with patch.object(tau_session.WorkerSession, "fork",
                          side_effect=RuntimeError("no fork")):
            assert _verdict(txs[1], base)[0] == "ok"
        assert base._held is None and _ended(held)
        assert _stat("opened") == opened + 1
        assert _verdict(txs[1], base)[0] == "ok"
        assert _stat("base_builds") == builds + 1


def test_a_base_that_fails_to_build_leaves_each_check_its_own_context(authority,
                                                                      monkeypatch):
    import tau_admission
    from block import compute_tx_hash
    tries = []

    def fail(seconds, *, label, **kwargs):
        tries.append(label)
        raise tau_admission.AdmissionTimeout(f"{label}: the build ran out of time")

    monkeypatch.setattr(tau_admission, "_build_kept", fail)
    txs = _transfers("failed_base", 3)
    opened, forks = _stat("opened"), _stat("base_forks")
    result = sendtx.readmit_orphaned_transactions(txs)
    assert result == {"restored": [compute_tx_hash(tx) for tx in txs], "dropped": {}, "deferred": []}
    assert tries == ["admission-base"]
    assert (_stat("opened") - opened, _stat("base_forks") - forks) == (3, 0)


def test_a_block_between_two_checks_ends_the_base(authority, monkeypatch):
    import tau_admission
    txs = _transfers("moved_head", 3)
    with tau_admission.ForkBase() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        old = base._held[1]
        _commit_block(authority, amounts=(9,))
        builds, forks = _stat("base_builds"), _stat("base_forks")
        got = _verdict(txs[1], base)
        assert _ended(old)
        assert (_stat("base_builds") - builds, _stat("base_forks") - forks) == (1, 1)
        assert got == _verdict(txs[1], None)

        # A block between the build of the base and its fork.
        before = base._held[1]
        real = tau_admission.ForkBase.prepare
        blocks = []

        def block_after(self):
            real(self)
            if not blocks:
                blocks.append(_commit_block(authority, amounts=(11,)))

        monkeypatch.setattr(tau_admission.ForkBase, "prepare", block_after)
        forks, opened = _stat("base_forks"), _stat("opened")
        got = _verdict(txs[2], base)
        monkeypatch.setattr(tau_admission.ForkBase, "prepare", real)
        assert blocks and _ended(before) and base._held is None
        assert (_stat("base_forks"), _stat("opened")) == (forks, opened + 1)
        assert got == _verdict(txs[2], None)


def test_the_genesis_chain_and_a_platform_with_no_fork(authority, monkeypatch):
    from block import compute_tx_hash
    txs = _transfers("genesis", 2)
    builds, forks, opened = _stat("base_builds"), _stat("base_forks"), _stat("opened")
    result = sendtx.readmit_orphaned_transactions(txs[:1])
    assert result == {"restored": [compute_tx_hash(txs[0])], "dropped": {}, "deferred": []}
    assert (_stat("base_builds") - builds, _stat("base_forks") - forks) == (1, 1)

    # Only for the fork code: subprocess needs os.pidfd_open to reap a worker.
    import types
    import tau_speculation
    monkeypatch.setattr(tau_speculation, "os", types.SimpleNamespace(
        **{n: getattr(os, n) for n in dir(os) if n != "pidfd_open" and not n.startswith("__")}))
    builds, forks, opened = _stat("base_builds"), _stat("base_forks"), _stat("opened")
    result = sendtx.readmit_orphaned_transactions(txs[1:])
    assert result == {"restored": [compute_tx_hash(txs[1])], "dropped": {}, "deferred": []}
    assert (_stat("base_builds"), _stat("base_forks")) == (builds, forks)
    assert _stat("opened") == opened + 1


def test_a_rule_that_conflicts_with_the_plan_gets_a_context_of_its_own(authority):
    import tau_admission
    _commit_block(authority, rules=[I12_EQUAL])
    sk, pk = _sender("conflict")
    transfer = _signed(sk, pk, {"1": [[pk, _recipient("conflict_to"), "2"]]}, 0)
    rule = _signed(sk, pk, {"0": I12_ORDER}, 0)
    with tau_admission.ForkBase() as base:
        forks = _stat("base_forks")
        assert _verdict(transfer, base)[0] == "ok"
        assert _stat("base_forks") == forks + 1
        assert tau_admission._conflicts(base._held[3], [I12_ORDER])
        forks, opened = _stat("base_forks"), _stat("opened")
        got = _verdict(rule, base)
        assert (_stat("base_forks"), _stat("opened")) == (forks, opened + 1)
        assert got == _verdict(rule, None)


# The history orders i3 and compares i12 only for equality. The candidate makes
# i12 equal to i3, so only a plan over both rules feeds i12 at full width.
I3_ORDER = ("always ( i3[t]:bv[384] > { #x" + "cd" * 48 + " }:bv[384]"
            " -> o31[t]:bv[24] = { #x000001 }:bv[24] ).")
I12_IS_I3 = ("always ( i12[t]:bv[384] = i3[t]:bv[384]"
             " -> o33[t]:bv[24] = { #x000001 }:bv[24] ).")


# Under the plan of the history alone, a worker that types i12 refuses the
# revision. After a reset it takes the rule, but it feeds i12 as a short id.
@pytest.mark.parametrize("reset", [False, True])
def test_a_rule_with_no_stored_plan_gets_the_verdict_of_a_new_context(authority, reset):
    import tau_admission
    import tau_journal
    genesis = [(e.rule_text, True) for e in tau_journal.journal_from_rows(
        db.committed_journal_entries()).entries() if e.rule_text]
    _commit_block(authority, rules=[I12_EQUAL, I3_ORDER])
    if reset:
        _commit_block(authority, reset=[*genesis, (I3_ORDER, True)])
    with db._db_lock, db._db_conn:
        # No commit path writes a record with no plan, so the test clears
        # the columns.
        db._db_conn.execute("UPDATE block_commits_v1 SET plan_id = NULL, plan_json = NULL")
    sk, pk = _sender("unstored_plan")
    tx = _signed(sk, pk, {"0": I12_IS_I3, "1": [[pk, _recipient("unstored_to"), "2"]]}, 0)

    def judge():
        out = sendtx.queue_transaction(json.dumps(tx), propagate=False, dry_run=True)
        return out["ok"], out.get("code"), out.get("message")

    tau_admission.reset()
    new = judge()
    assert new[0], new
    try:
        tau_admission.enable_standby(True, cwd=REPO, env=_env())
        deadline = time.time() + 60
        while tau_admission._standby._ready is None and time.time() < deadline:
            time.sleep(0.1)
        ready = tau_admission._standby._ready[1]
        hits = _stat("standby_hits")
        assert judge() == new
        assert _stat("standby_hits") == hits and _ended(ready)
    finally:
        tau_admission.reset()


def test_the_base_ends_after_each_pass(authority, monkeypatch):
    from unittest.mock import patch
    import tau_admission
    built = []
    real = tau_admission._build_kept

    def build(seconds, *, label, **kwargs):
        out = real(seconds, label=label, **kwargs)
        if label == "admission-base":
            built.append(out[0])
        return out

    monkeypatch.setattr(tau_admission, "_build_kept", build)
    txs = _transfers("pass_end", 3)
    assert sendtx.readmit_orphaned_transactions(txs[:1])["dropped"] == {}
    assert len(built) == 1 and all(_ended(s) for s in built)

    with patch.object(sendtx, "_insert_restored", side_effect=RuntimeError("insert")), \
            patch.object(sendtx, "_drop_unless_queued", side_effect=RuntimeError("close")):
        result = sendtx.readmit_orphaned_transactions(txs[1:2])
    assert result == {"restored": [], "dropped": {}, "deferred": []}
    assert len(built) == 2 and all(_ended(s) for s in built)

    with patch.object(sendtx, "_insert_restored", side_effect=KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            sendtx.readmit_orphaned_transactions(txs[2:])
    assert len(built) == 3 and all(_ended(s) for s in built)


@contextlib.contextmanager
def _rebuild():
    """A rebuild that blocks the journal and then keeps the same head."""
    with chain_state._committed_state_held():
        chain_state._block_rule_checks()
        yield


def _recorded_base_builds(monkeypatch, before=lambda: None):
    """The sessions of the base builds. `before` runs at the start of the first one."""
    import tau_admission
    built, started, real = [], [], tau_admission._build_kept

    def build(seconds, *, label, **kwargs):
        if label != "admission-base":
            return real(seconds, label=label, **kwargs)
        started.append(label)
        if len(started) == 1:
            before()
        out = real(seconds, label=label, **kwargs)
        built.append(out[0])
        return out

    monkeypatch.setattr(tau_admission, "_build_kept", build)
    return built


def test_a_reorg_in_the_build_of_the_base_gives_the_next_check_a_new_base(replayable,
                                                                          monkeypatch):
    from block import compute_tx_hash
    txs = _transfers("switch_base", 2)
    tip = _fork_without_narrow()
    # Only the restore of `txs` forks a base here.
    monkeypatch.setattr(chain_state._restore_worker, "submit",
                        chain_state._restore_worker.release)
    built = _recorded_base_builds(
        monkeypatch, lambda: switched.append(chain_state.maybe_update_canonical_head()))
    switched, forks = [], _stat("base_forks")
    result = sendtx.readmit_orphaned_transactions(txs)
    assert switched == [True] and chain_state.get_committed_head_hash() == tip.block_hash
    assert (result["restored"], result["dropped"]) == ([compute_tx_hash(tx) for tx in txs], {})
    assert len(built) == 2 and _ended(built[0])
    assert _stat("base_forks") == forks + 2


def test_a_rebuild_that_keeps_the_head_ends_the_base(authority):
    import tau_admission
    txs = _transfers("same_head", 2)
    with sendtx._restore_base() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        old, builds, forks = base._held[1], _stat("base_builds"), _stat("base_forks")
        with _rebuild():
            pass
        with pytest.raises(tau_admission.JournalReplaced):
            base.fork()
        assert base._held is None and _ended(old)
        assert _verdict(txs[1], base) == _verdict(txs[1], None)
        assert (_stat("base_builds"), _stat("base_forks")) == (builds + 1, forks + 1)


def test_a_rebuild_before_the_next_check_gives_a_new_base(authority):
    txs = _transfers("next_check", 2)
    with sendtx._restore_base() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        old, builds, forks = base._held[1], _stat("base_builds"), _stat("base_forks")
        with _rebuild():
            pass
        assert _verdict(txs[1], base)[0] == "ok"
        assert _ended(old)
        assert (_stat("base_builds"), _stat("base_forks")) == (builds + 1, forks + 1)


@pytest.mark.parametrize("fault", ["build", "head"])
def test_a_fault_in_a_rebuild_does_not_end_the_base_for_the_pass(authority, monkeypatch, fault):
    import tau_admission
    tx, = _transfers(f"fault_{fault}", 1)

    def fail(*_a, **_kw):
        with _rebuild():
            raise tau_admission.AdmissionUnavailable("the journal moved in the build")

    with sendtx._restore_base() as base:
        with monkeypatch.context() as patched, \
                (_rebuild() if fault == "head" else contextlib.nullcontext()):
            if fault == "head":
                patched.setattr(tau_admission, "_committed_key", lambda store=None: None)
            else:
                patched.setattr(tau_admission, "_build_kept", fail)
            with pytest.raises(tau_admission.JournalReplaced):
                base.prepare()
        forks = _stat("base_forks")
        assert _verdict(tx, base)[0] == "ok"
        assert _stat("base_forks") == forks + 1


def test_the_wait_for_a_rebuild_keeps_no_base_worker(authority, monkeypatch):
    from block import compute_tx_hash
    txs = _transfers("wait_base", 2)
    built, holds = _recorded_base_builds(monkeypatch), []
    real = sendtx._AdmissionTau.step_multi

    def step(self, inputs, *, source):
        out = real(self, inputs, source=source)
        if not holds:
            holds.append(_rebuild())
            holds[0].__enter__()
        return out

    seen, judge = [], sendtx._restore_verdict

    def verdict(tx_hash, *args):
        seen.append((tx_hash, [_ended(s) for s in built]))
        return judge(tx_hash, *args)

    monkeypatch.setattr(sendtx._AdmissionTau, "step_multi", step)
    monkeypatch.setattr(sendtx, "_restore_verdict", verdict)
    first, second = hashes = [compute_tx_hash(tx) for tx in txs]
    try:
        waiting = sendtx.readmit_orphaned_transactions(txs)["deferred"]
        # The second check of the first transaction stops at the rebuild. The
        # pass goes on with no base worker.
        assert seen == [(first, []), (first, [False]), (second, [True])]
    finally:
        holds[0].__exit__(None, None, None)
    assert [(e.waits_for, e.tries) for e in waiting] == [("rebuild", 0)] * 2
    result = sendtx.readmit_orphaned_transactions(waiting)
    assert result == {"restored": hashes, "dropped": {}, "deferred": []}
    assert len(built) == 2 and _ended(built[1])


def test_a_base_lost_twice_ends_for_the_batch(authority):
    import tau_admission
    txs = _transfers("lost_twice", 5)
    with tau_admission.ForkBase() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        base._held[1].dispose()
        assert _verdict(txs[1], base)[0] == "ok"
        builds = _stat("base_builds")
        assert _verdict(txs[2], base)[0] == "ok"
        assert _stat("base_builds") == builds + 1, "one loss builds a new base"
        base._held[1].dispose()
        builds, opened = _stat("base_builds"), _stat("opened")
        assert _verdict(txs[3], base)[0] == "ok"
        assert _verdict(txs[4], base)[0] == "ok"
        assert base._held is None
        assert (_stat("base_builds"), _stat("opened")) == (builds, opened + 2)


def test_a_head_that_cannot_be_read_ends_the_base(authority, monkeypatch):
    import tau_admission
    txs = _transfers("no_head_key", 3)

    def unreadable(store=None):
        return None

    with tau_admission.ForkBase() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        held = base._held[1]
        builds, opened = _stat("base_builds"), _stat("opened")
        with monkeypatch.context() as m:
            m.setattr(tau_admission, "_committed_key", unreadable)
            assert _verdict(txs[1], base)[0] == "ok"
        assert base._held is None and _ended(held)
        assert _verdict(txs[2], base)[0] == "ok"
        assert (_stat("base_builds"), _stat("opened")) == (builds, opened + 2)

    builds = _stat("base_builds")
    with monkeypatch.context() as m, tau_admission.ForkBase() as base:
        m.setattr(tau_admission, "_committed_key", unreadable)
        assert _verdict(txs[0], base)[0] == "ok"
    assert _stat("base_builds") == builds


def test_the_budget_of_a_request_kills_its_fork(authority, monkeypatch):
    import tau_admission
    import tau_session
    txs = _transfers("fork_timeout", 2)
    with tau_admission.ForkBase() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        held = base._held[1]
        real = tau_session.WorkerSession.evaluate

        def slow(session, *args, **kwargs):
            time.sleep(1.0)
            return real(session, *args, **kwargs)

        monkeypatch.setattr(tau_admission, "default_budget", lambda: 0.3)
        monkeypatch.setattr(tau_session.WorkerSession, "evaluate", slow)
        forks = _stat("base_forks")
        verdict = _raw_verdict(txs[1], base)
        assert (verdict["code"], verdict["retry"]) == ("ADMISSION_TIMEOUT", "again")
        assert _stat("base_forks") == forks + 1
        assert base._held[1] is held and not _ended(held)


def test_a_refusal_of_only_the_shrunk_evaluator_in_a_fork(authority, monkeypatch, caplog):
    import logging
    import tau_admission
    import tau_session
    txs = _transfers("fork_shrunk", 2)
    with tau_admission.ForkBase() as base:
        assert _verdict(txs[0], base)[0] == "ok"
        real = tau_session.WorkerSession.evaluate
        refused = []

        def refuse_once(session, *args, **kwargs):
            if not refused:
                refused.append(session)
                raise tau_admission.StepRefused("only the shrunk form refuses")
            return real(session, *args, **kwargs)

        monkeypatch.setattr(tau_session.WorkerSession, "evaluate", refuse_once)
        forks = _stat("base_forks")
        with caplog.at_level(logging.WARNING, logger="commands.sendtx"):
            verdict = _raw_verdict(txs[1], base)
        # The same head gives the same answer: the restore drops it at once.
        assert verdict["code"] == "ADMISSION_UNAVAILABLE" and "retry" not in verdict
        assert _stat("base_forks") == forks + 1
        assert refused and refused[0] is not base._held[1]
        assert "only the shrunk evaluator refuses the step" in caplog.text
