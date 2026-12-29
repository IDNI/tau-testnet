"""Block apply runs the transfer and recipient key checks of admission.

A proposer can put any transaction into a block. These tests build such
blocks with real keys and real signatures and apply them, live and on replay.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

import db
import tau_allocator as alloc
import tau_defs
import tau_journal as tj
import tau_proposal as tp
import tau_reconstruction as tr
from block import Block
from tx_labels import by_label
from bls_keys import (
    INVALID_PUBKEYS,
    SK_ALICE,
    SK_CAROL,
    SK_MALLORY,
    pubkey_hex,
    sign_tx,
)
from chain_state import compute_accounts_hash
from consensus.admission import (
    MAX_TRANSFERS_PER_TX,
    TipAdmissionView,
    validate_user_tx_reserved_domains,
)
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager
from consensus.state import TauStateSnapshot
from consensus.tx_checks import (
    APPLY_REASON_RECIPIENT_KEY,
    APPLY_REASON_TRANSFER,
    apply_tx_error,
    check_transfer,
)

SK_PROPOSER = 0x9909
ALICE = pubkey_hex(SK_ALICE)
CAROL = pubkey_hex(SK_CAROL)
MALLORY = pubkey_hex(SK_MALLORY)
PROPOSER = pubkey_hex(SK_PROPOSER)
INT_ADDRESS = 12345
HEIGHT = 10
FEE = 5
OFFER_RULE = "always ( o5[t]:bv[24] = { #x000001 }:bv[24] )."


def _transfer(sender, sk, transfers, *, seq=0, tx_id="tx", fee_limit="0"):
    return sign_tx({
        "tx_id": tx_id,
        "tx_type": "user_tx",
        "sender_pubkey": sender,
        "sequence_number": seq,
        "expire_at_height": 1000,
        "fee_limit": fee_limit,
        "operations": {"1": transfers},
    }, sk)


def _offer(recipient, *, tx_id="offer", seq=0):
    return sign_tx({
        "tx_id": tx_id,
        "tx_type": "rule_offer",
        "sender_pubkey": ALICE,
        "sequence_number": seq,
        "expire_at_height": 500,
        "recipient_pubkey": recipient,
        "rule_text": OFFER_RULE,
    }, SK_ALICE)


def _tau_multi(fee):
    def _multi(**kw):
        values = kw.get("input_stream_values") or {}
        return {1: str(values.get(1, "0")), 5: "1", 8: "0", 9: str(fee)}
    return _multi


@pytest.fixture
def engine():
    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi", side_effect=_tau_multi(0)), \
         patch("tau_manager.communicate_with_tau", return_value="ok"):
        ready.is_set.return_value = True
        store = MagicMock()
        store.commit.side_effect = lambda snap: snap
        yield TauConsensusEngine(state_store=store)


def _apply(engine, txs, balances, *, sequences=None, replay_mode=False):
    return by_label(engine.apply(
        TauStateSnapshot(b"hash", b"rules", {}), txs, 1_700_000_000,
        target_balances=balances,
        target_sequences=sequences if sequences is not None else {},
        target_lifecycle=ConsensusLifecycleManager(active_validators=[PROPOSER]),
        proposer_pubkey=PROPOSER,
        block_height=HEIGHT,
        replay_mode=replay_mode,
    ), txs)


def _reason(result, tx_id):
    return result.receipts[tx_id].get("reason")


# --- transfers at apply ----------------------------------------------------------

def test_a_genuine_transfer_is_applied(engine):
    balances = {ALICE: 1000}
    result = _apply(engine, [_transfer(ALICE, SK_ALICE, [[ALICE, CAROL, "100"]])], balances)
    assert [t["tx_id"] for t in result.accepted_transactions] == ["tx"]
    assert balances == {ALICE: 900, CAROL: 100}


@pytest.mark.parametrize("replay_mode", [False, True])
def test_a_transfer_from_a_foreign_account_is_refused(engine, replay_mode):
    """Mallory signs her own transaction, but the transfer moves Alice's coins."""
    balances = {ALICE: 1000, MALLORY: 0}
    steal = _transfer(MALLORY, SK_MALLORY, [[ALICE, MALLORY, "500"]])
    result = _apply(engine, [steal], balances, replay_mode=replay_mode)
    assert result.accepted_transactions == []
    assert _reason(result, "tx") == APPLY_REASON_TRANSFER
    assert balances == {ALICE: 1000, MALLORY: 0}


@pytest.mark.parametrize("replay_mode", [False, True])
def test_a_transfer_at_max_transfer_value_is_applied(engine, replay_mode):
    ceiling = tau_defs.MAX_TRANSFER_VALUE
    balances = {ALICE: ceiling + 100}
    result = _apply(
        engine,
        [_transfer(ALICE, SK_ALICE, [[ALICE, CAROL, str(ceiling)]])],
        balances,
        replay_mode=replay_mode,
    )
    assert [t["tx_id"] for t in result.accepted_transactions] == ["tx"]
    assert balances == {ALICE: 100, CAROL: ceiling}


@pytest.mark.parametrize("replay_mode", [False, True])
@pytest.mark.parametrize("transfer", [
    [ALICE, ALICE, "1"],
    [ALICE, CAROL, "0"],
    [ALICE, CAROL, str(tau_defs.MAX_TRANSFER_VALUE + 1)],
    [ALICE, CAROL, "16777221"],
    [ALICE, CAROL, str(2 ** 256)],
    [ALICE, INVALID_PUBKEYS[1][1], "1"],
], ids=[
    "to-sender",
    "zero-amount",
    "amount-above-max",
    "amount-16777221",
    "amount-too-large",
    "to-not-in-subgroup",
])
def test_an_invalid_transfer_is_refused(engine, replay_mode, transfer):
    initial_balance = tau_defs.MAX_TRANSFER_VALUE + 1000
    balances = {ALICE: initial_balance}
    result = _apply(engine, [_transfer(ALICE, SK_ALICE, [transfer])], balances,
                    replay_mode=replay_mode)
    assert result.accepted_transactions == []
    assert _reason(result, "tx") == APPLY_REASON_TRANSFER
    assert balances == {ALICE: initial_balance}


@pytest.mark.parametrize("amount", [str(tau_defs.MAX_TRANSFER_VALUE + 1), "16777221"])
def test_an_oversized_transfer_is_refused_before_tau_and_pays_no_fee(amount):
    initial_balance = tau_defs.MAX_TRANSFER_VALUE + 1000
    balances, sequences = {ALICE: initial_balance}, {}
    tx = _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, amount]], fee_limit="100")
    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi", side_effect=_tau_multi(FEE)) as tau_multi, \
         patch("tau_manager.communicate_with_tau", return_value="ok"):
        ready.is_set.return_value = True
        store = MagicMock()
        store.commit.side_effect = lambda snap: snap
        result = _apply(TauConsensusEngine(state_store=store), [tx], balances,
                        sequences=sequences)
    assert result.accepted_transactions == []
    assert _reason(result, "tx") == APPLY_REASON_TRANSFER
    assert result.receipts["tx"]["fee_charged"] == 0
    assert balances == {ALICE: initial_balance}
    assert sequences.get(ALICE, 0) == 0
    assert tau_multi.call_count == 0


def test_a_multi_transfer_tx_with_one_oversized_leg_is_refused(engine):
    initial_balance = tau_defs.MAX_TRANSFER_VALUE + 1000
    balances = {ALICE: initial_balance}
    tx = _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, "10"], [ALICE, CAROL, "16777221"]])
    reason, detail = apply_tx_error(tx)
    assert reason == APPLY_REASON_TRANSFER
    assert "Transfer #2" in detail
    result = _apply(engine, [tx], balances)
    assert result.accepted_transactions == []
    assert _reason(result, "tx") == APPLY_REASON_TRANSFER
    assert balances == {ALICE: initial_balance}


def test_an_int_address_is_refused_and_a_restart_keeps_the_state_hash(engine, temp_database):
    balances, sequences = {ALICE: 1000}, {}
    to_int = _transfer(ALICE, SK_ALICE, [[ALICE, INT_ADDRESS, "10"]], tx_id="int-addr")
    genuine = _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, "7"]], tx_id="genuine")
    result = _apply(engine, [to_int, genuine], balances, sequences=sequences)
    assert _reason(result, "int-addr") == APPLY_REASON_TRANSFER
    assert [t["tx_id"] for t in result.accepted_transactions] == ["genuine"]
    assert balances == {ALICE: 993, CAROL: 7}

    db.save_canonical_state_atomically("head", 1, balances, sequences, "", "", "", [], [], [], [])
    loaded_balances, loaded_sequences = db.load_chain_state()[:2]
    assert compute_accounts_hash(loaded_balances, loaded_sequences) == \
        compute_accounts_hash(balances, sequences)


def test_a_refused_transfer_pays_no_fee_and_keeps_the_sequence():
    balances, sequences = {ALICE: 1000, MALLORY: 50}, {}
    steal = _transfer(MALLORY, SK_MALLORY, [[ALICE, MALLORY, "500"]], fee_limit="100")
    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi", side_effect=_tau_multi(FEE)), \
         patch("tau_manager.communicate_with_tau", return_value="ok"):
        ready.is_set.return_value = True
        store = MagicMock()
        store.commit.side_effect = lambda snap: snap
        result = _apply(TauConsensusEngine(state_store=store), [steal], balances,
                        sequences=sequences)
    assert _reason(result, "tx") == APPLY_REASON_TRANSFER
    assert result.receipts["tx"]["fee_charged"] == 0
    assert balances == {ALICE: 1000, MALLORY: 50}
    assert sequences.get(MALLORY, 0) == 0


# --- recipient keys at apply -----------------------------------------------------

def _signed(tx_type, **fields):
    return sign_tx({"tx_id": tx_type, "tx_type": tx_type, "sender_pubkey": ALICE,
                    "sequence_number": 0, "expire_at_height": 500, **fields}, SK_ALICE)


@pytest.mark.parametrize("label,bad_key", INVALID_PUBKEYS)
@pytest.mark.parametrize("make", [
    lambda key: _signed("rule_offer", recipient_pubkey=key, rule_text=OFFER_RULE),
    lambda key: _signed("approval_request", recipient_pubkey=key, amount=10,
                        approvers={"18": CAROL}, custom_inputs={}),
    lambda key: _signed("approval_request", recipient_pubkey=CAROL, amount=10,
                        approvers={"18": key}, custom_inputs={}),
    lambda key: _signed("retractable_transfer", recipient_pubkey=key, amount=10,
                        release_at_height=20),
], ids=["offer-recipient", "request-recipient", "request-approver", "park-recipient"])
def test_an_invalid_recipient_key_is_refused(make, label, bad_key):
    reason, detail = apply_tx_error(make(bad_key))
    assert reason == APPLY_REASON_RECIPIENT_KEY
    assert detail


def test_valid_recipient_keys_pass():
    assert apply_tx_error(_signed("retractable_transfer", recipient_pubkey=CAROL,
                                  amount=10, release_at_height=20)) is None
    assert apply_tx_error(_offer(CAROL)) is None


@pytest.mark.parametrize("replay_mode", [False, True])
def test_a_rule_offer_to_an_invalid_key_is_refused_at_apply(engine, replay_mode):
    result = _apply(engine, [_offer(INVALID_PUBKEYS[0][1])], {ALICE: 1000},
                    replay_mode=replay_mode)
    assert result.accepted_transactions == []
    assert _reason(result, "offer") == APPLY_REASON_RECIPIENT_KEY


# --- check_transfer, shared by sendtx, admission and apply -----------------------

@pytest.mark.parametrize("transfer,error", [
    ([ALICE, CAROL], "invalid transfer format"),
    ("not-a-transfer", "invalid transfer format"),
    ([CAROL, ALICE, "1"], "does not match sender_pubkey"),
    ([ALICE, INT_ADDRESS, "1"], "'to' address"),
    ([ALICE, ALICE, "1"], "'to' address is the sender"),
    ([ALICE, ALICE.upper(), "1"], "'to' address is the sender"),
    ([ALICE, CAROL, "0"], "amount must be positive"),
    ([ALICE, CAROL, -1], "amount must be positive"),
    ([ALICE, CAROL, tau_defs.MAX_TRANSFER_VALUE + 1], f"at most {tau_defs.MAX_TRANSFER_VALUE}"),
    ([ALICE, CAROL, str(tau_defs.MAX_TRANSFER_VALUE + 1)], f"at most {tau_defs.MAX_TRANSFER_VALUE}"),
    ([ALICE, CAROL, 16777221], f"at most {tau_defs.MAX_TRANSFER_VALUE}"),
    ([ALICE, CAROL, "16777221"], f"at most {tau_defs.MAX_TRANSFER_VALUE}"),
    ([ALICE, CAROL, 2 ** 256], "amount must be positive"),
    ([ALICE, CAROL, True], "invalid amount"),
    ([ALICE, CAROL, 1.5], "invalid amount"),
    ([ALICE, CAROL, "ten"], "invalid amount"),
])
def test_check_transfer_refuses(transfer, error):
    assert error in check_transfer(transfer, ALICE)


@pytest.mark.parametrize("label,bad_key", INVALID_PUBKEYS)
def test_check_transfer_refuses_an_invalid_key(label, bad_key):
    assert "'to' address" in check_transfer([ALICE, bad_key, "1"], ALICE)
    assert "'from' address" in check_transfer([bad_key, CAROL, "1"], bad_key)


def test_check_transfer_accepts_a_valid_transfer():
    assert check_transfer([ALICE, CAROL, "1"], ALICE) is None
    assert check_transfer((ALICE, CAROL, tau_defs.MAX_TRANSFER_VALUE), ALICE) is None
    assert check_transfer([ALICE, CAROL, str(tau_defs.MAX_TRANSFER_VALUE)], ALICE) is None


def test_apply_tx_error_enforces_max_transfer_value():
    at_limit = _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, str(tau_defs.MAX_TRANSFER_VALUE)]])
    assert apply_tx_error(at_limit) is None
    for amount in (str(tau_defs.MAX_TRANSFER_VALUE + 1), "16777221"):
        over_limit = _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, amount]])
        reason, detail = apply_tx_error(over_limit)
        assert reason == APPLY_REASON_TRANSFER
        assert str(tau_defs.MAX_TRANSFER_VALUE) in detail


_NO_KEY = object()


@pytest.mark.parametrize("value, refused", [
    (_NO_KEY, False), (None, False), ([], False),
    ([[ALICE, CAROL, "10"]], False),
    (0, True), (False, True), ("", True), ({}, True),
    ("x", True), (1, True), ({"a": 1}, True),
    (True, True), (0.0, True), (1.5, True),
])
def test_apply_tx_error_refuses_transfers_that_are_no_list(value, refused):
    tx = _transfer(ALICE, SK_ALICE, [])
    tx["operations"] = {} if value is _NO_KEY else {"1": value}
    expected = (
        (APPLY_REASON_TRANSFER, "transfers (key '1') must be a list")
        if refused else None
    )
    assert apply_tx_error(tx) == expected


def _tip_view():
    view = MagicMock(spec=TipAdmissionView)
    view.eligibility_mode = ""
    view.approval_slots_active = False
    return view


@pytest.mark.parametrize("transfer", [
    [CAROL, ALICE, "1"],
    [ALICE, ALICE, "1"],
    [ALICE, CAROL, "0"],
    [ALICE, CAROL, str(tau_defs.MAX_TRANSFER_VALUE + 1)],
    [ALICE, CAROL, "16777221"],
])
def test_admission_refuses_what_apply_refuses(transfer):
    tx = {"sender_pubkey": ALICE, "operations": {"1": [transfer]}}
    result = validate_user_tx_reserved_domains(tx, _tip_view())
    assert result.is_valid is False
    assert result.code == "TX_INVALID"
    assert check_transfer(transfer, ALICE) in result.error


# --- proposal mode and direct apply agree ----------------------------------------

class _Session:
    """A scripted evaluator for proposal mode, with the outputs of `_tau_multi`."""

    is_speculative = True

    def ready(self, timeout=5.0):
        return True

    def apply_rule(self, rule_text, *, target=0, record=True, accumulate=True):
        return "ok"

    def evaluate(self, inputs, *, target=None, source="unknown", multi=False,
                 apply_rules_update=False, record=True):
        outputs = {
            tau_defs.USER_POLICY_STREAM_INDEX: "1",
            tau_defs.CONSENSUS_FEE_STREAM_INDEX: "0",
        }
        return outputs if multi else ""

    def last_receipt(self):
        return {"accepted": True, "outcome": "ACCEPTED_CHANGED"}

    def dispose(self):
        pass


def _block_txs():
    return [
        _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, "100"]], tx_id="genuine"),
        _transfer(MALLORY, SK_MALLORY, [[ALICE, MALLORY, "500"]], tx_id="steal"),
        _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, "16777221"]], tx_id="oversized", seq=1),
        _offer(INVALID_PUBKEYS[1][1], tx_id="bad-offer", seq=1),
    ]


def _apply_block(*, proposal_mode, txs=None, replay_mode=False):
    txs = _block_txs() if txs is None else txs
    lm = ConsensusLifecycleManager(active_validators=[PROPOSER])
    alice_start = tau_defs.MAX_TRANSFER_VALUE + 1000
    parent = TauStateSnapshot(
        state_hash="0" * 64,
        tau_bytes=b"always ( o0[t]=1 ).",
        metadata={
            "balances": {ALICE: alice_start, CAROL: 0, MALLORY: 0},
            "sequence_numbers": {},
            "last_transfer_ts": {},
            "lifecycle_manager": lm,
            "consensus_rules_state": "",
            "active_consensus_id": "",
        },
    )
    view = ActiveConsensusView(target_height=HEIGHT, consensus_rules="",
                               active_validators=[bytes.fromhex(PROPOSER)])
    block = Block.create(block_number=HEIGHT, previous_hash="0" * 64,
                         transactions=txs, proposer_pubkey=PROPOSER,
                         timestamp=1_700_000_000)
    engine = TauConsensusEngine(state_store=MagicMock())
    engine._state_store.commit.side_effect = lambda snap: snap
    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi", side_effect=_tau_multi(0)), \
         patch("tau_manager.communicate_with_tau", return_value="ok"):
        ready.is_set.return_value = True
        if proposal_mode:
            session = _Session()
            plan = tr.plan_representation(candidate_rules=[])
            proposal = tp.ProposalContext(
                session=session,
                journal=tj.Journal(authoritative=False),
                allocator=alloc.Allocator(alloc.DbMappingSnapshot(), width=plan.width,
                                          label="proposal"),
                plan=plan, lifecycle=lm,
            )
            result = engine.apply_block(view, block, parent, session=session,
                                        proposal=proposal)
        else:
            result = engine.apply_block(view, block, parent, replay_mode=replay_mode)
    sealed = Block.create(block_number=HEIGHT, previous_hash="0" * 64,
                          transactions=txs, proposer_pubkey=PROPOSER,
                          timestamp=1_700_000_000,
                          state_hash=result.next_snapshot.state_hash)
    return by_label(result, block.transactions), sealed


def test_proposal_and_direct_apply_give_the_same_block_hash(temp_database):
    proposed, proposed_block = _apply_block(proposal_mode=True)
    direct, direct_block = _apply_block(proposal_mode=False)
    alice_start = tau_defs.MAX_TRANSFER_VALUE + 1000

    for result in (proposed, direct):
        assert result.accepted_tx_ids == ["genuine"]
        assert sorted(result.invalid_tx_ids) == ["bad-offer", "oversized", "steal"]
        assert sorted(o.reason for o in result.outcomes if o.reason) == [
            APPLY_REASON_RECIPIENT_KEY, APPLY_REASON_TRANSFER, APPLY_REASON_TRANSFER]
        assert result.next_snapshot.metadata["balances"] == {
            ALICE: alice_start - 100, CAROL: 100, MALLORY: 0}
    assert proposed.next_snapshot.state_hash == direct.next_snapshot.state_hash
    assert proposed_block.block_hash == direct_block.block_hash


# --- the transfer count, at admission and at apply ----------------------------

def _many(count, *, tx_id="many", seq=0, fee_limit="0"):
    return _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, "1"]] * count,
                     tx_id=tx_id, seq=seq, fee_limit=fee_limit)


def _count_text(count):
    return f"user_tx exceeds MAX_TRANSFERS_PER_TX ({count} > {MAX_TRANSFERS_PER_TX})."


def test_the_transfer_limit_has_one_definition():
    from consensus import admission, tx_checks
    assert admission.MAX_TRANSFERS_PER_TX is tx_checks.MAX_TRANSFERS_PER_TX
    assert MAX_TRANSFERS_PER_TX == 64


@pytest.mark.parametrize("count", [MAX_TRANSFERS_PER_TX + 1, 5000])
def test_admission_and_apply_refuse_too_many_transfers_with_one_text(count):
    tx = _many(count)
    admission = validate_user_tx_reserved_domains(tx, _tip_view())
    assert admission.is_valid is False
    assert admission.error == _count_text(count)
    assert apply_tx_error(tx) == (APPLY_REASON_TRANSFER, _count_text(count))


def test_the_count_comes_before_the_items_at_admission_and_at_apply():
    transfers = [[ALICE, ALICE, "1"]] + [[ALICE, CAROL, "1"]] * MAX_TRANSFERS_PER_TX
    tx = _transfer(ALICE, SK_ALICE, transfers)
    count = MAX_TRANSFERS_PER_TX + 1
    assert validate_user_tx_reserved_domains(tx, _tip_view()).error == _count_text(count)
    assert apply_tx_error(tx) == (APPLY_REASON_TRANSFER, _count_text(count))


def test_a_transfer_value_that_is_no_list_keeps_its_text_at_apply():
    tx = _transfer(ALICE, SK_ALICE, "x" * 5000)
    assert apply_tx_error(tx) == (APPLY_REASON_TRANSFER, "transfers (key '1') must be a list")


def test_admission_and_apply_take_transfers_at_the_limit():
    tx = _many(MAX_TRANSFERS_PER_TX)
    assert validate_user_tx_reserved_domains(tx, _tip_view()).is_valid
    assert apply_tx_error(tx) is None


def test_admission_and_apply_give_one_text_for_a_bad_transfer():
    tx = _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, "10"], [ALICE, ALICE, "1"]])
    reason, detail = apply_tx_error(tx)
    assert reason == APPLY_REASON_TRANSFER
    assert detail == "Transfer #2: 'to' address is the sender"
    admission = validate_user_tx_reserved_domains(tx, _tip_view())
    assert admission.code == "TX_INVALID"
    assert admission.error == f"Transaction invalid. {detail}"


@pytest.mark.parametrize("count", [MAX_TRANSFERS_PER_TX + 1, 5000])
def test_too_many_transfers_are_refused_before_tau_and_pay_no_fee(count):
    balances, sequences = {ALICE: 100_000}, {}
    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi", side_effect=_tau_multi(FEE)) as tau_multi, \
         patch("tau_manager.communicate_with_tau", return_value="ok"):
        ready.is_set.return_value = True
        store = MagicMock()
        store.commit.side_effect = lambda snap: snap
        result = _apply(TauConsensusEngine(state_store=store),
                        [_many(count, fee_limit="100")], balances, sequences=sequences)
    assert result.accepted_transactions == []
    assert _reason(result, "many") == APPLY_REASON_TRANSFER
    assert result.receipts["many"]["fee_charged"] == 0
    assert balances == {ALICE: 100_000}
    assert sequences.get(ALICE, 0) == 0
    assert tau_multi.call_count == 0


def _count_block_txs(count):
    return [
        _transfer(ALICE, SK_ALICE, [[ALICE, CAROL, "100"]], tx_id="genuine"),
        _many(count, seq=1),
    ]


@pytest.mark.parametrize("count", [MAX_TRANSFERS_PER_TX + 1, 5000])
def test_a_block_with_too_many_transfers_applies_the_same_live_and_on_replay(
        temp_database, count):
    alice_start = tau_defs.MAX_TRANSFER_VALUE + 1000
    runs = [
        _apply_block(proposal_mode=True, txs=_count_block_txs(count)),
        _apply_block(proposal_mode=False, txs=_count_block_txs(count)),
        _apply_block(proposal_mode=False, txs=_count_block_txs(count), replay_mode=True),
    ]
    for result, _ in runs:
        assert result.accepted_tx_ids == ["genuine"]
        assert result.invalid_tx_ids == ["many"]
        many = next(o for o in result.outcomes if o.tx_id == "many")
        assert (many.status, many.reason, many.receipt_logs) == (
            "invalid", APPLY_REASON_TRANSFER, [f"Error: {_count_text(count)}"])
        assert result.next_snapshot.metadata["balances"] == {
            ALICE: alice_start - 100, CAROL: 100, MALLORY: 0}
    assert len({r.next_snapshot.state_hash for r, _ in runs}) == 1
    assert len({b.block_hash for _, b in runs}) == 1


@pytest.mark.parametrize("replay_mode", [False, True])
def test_a_block_with_transfers_at_the_limit_keeps_its_state(temp_database, replay_mode):
    alice_start = tau_defs.MAX_TRANSFER_VALUE + 1000
    result, _ = _apply_block(proposal_mode=False, replay_mode=replay_mode,
                             txs=_count_block_txs(MAX_TRANSFERS_PER_TX))
    assert result.accepted_tx_ids == ["genuine", "many"]
    assert result.invalid_tx_ids == []
    assert result.next_snapshot.metadata["balances"] == {
        ALICE: alice_start - 100 - MAX_TRANSFERS_PER_TX,
        CAROL: 100 + MAX_TRANSFERS_PER_TX, MALLORY: 0}
