"""One catch for each transaction of block apply.

An error that no step of the apply loop handles rejects only its transaction,
with the reason tx_apply_error, also in replay. A node-local error, a
FeeRuleError and a refused evaluation step still stop the apply of the block.
"""
import builtins
from unittest.mock import patch

import pytest

import consensus.engine as engine
import tau_session
import test_approval_apply as ap
import test_retractable_apply_proposal as prop
from block import tx_keys
from consensus.fees import FeeRuleError
from consensus.local_errors import local_apply_errors
from test_retractable_apply import ALICE, SK_ALICE, park_tx
from test_retractable_apply import _sign as sign_retractable

BOOM = RuntimeError("a parser bug")


def _raise_at_settlement(txs, tx_id):
    """Raise in the fee settlement of `tx_id`: after each step that stages."""
    key = tx_keys(list(txs))[[tx["tx_id"] for tx in txs].index(tx_id)]

    def fake_sum(values, *rest):
        if engine._OPEN_TX.get() == key:
            raise BOOM
        return builtins.sum(values, *rest)
    return patch.object(engine, "sum", fake_sum, create=True)


def _raise_for(tx_id, real, exc=BOOM):
    def parse(tx):
        if tx.get("tx_id") == tx_id:
            raise exc
        return real(tx)
    return parse


def _outcome(result, tx_id):
    return next(o for o in result.outcomes if o.tx_id == tx_id)


# --- native path ------------------------------------------------------------

def _native_block():
    req = ap._request(seq=0)
    request = ap.request_tx(req)
    vote = ap.vote_tx(req)
    vote["tx_id"] = "boom"
    ap._sign(vote, ap.SK_AUTH)
    control = {
        "tx_id": "control", "tx_type": "user_tx", "sender_pubkey": ap.AUTH,
        "sequence_number": 0, "expiration_time": 9999999999,
        "expire_at_height": ap.HEIGHT + 100, "fee_limit": "0",
        "operations": {"1": [[ap.AUTH, ap.BOB, "1"]]},
    }
    ap._sign(control, ap.SK_AUTH)
    return req, [request, vote, control]


def test_native_apply_rejects_only_the_raising_tx():
    req, txs = _native_block()
    with patch.object(engine, "parse_transfer_vote",
                      _raise_for("boom", engine.parse_transfer_vote)):
        result, lm, _ = ap._apply(txs)
    assert result.next_snapshot is not None
    outcome = _outcome(result, "boom")
    assert outcome.reason == engine.TX_APPLY_ERROR_REASON
    assert "Error: tx_apply_error (RuntimeError)" in outcome.receipt_logs
    assert "boom" not in result.accepted_tx_ids
    assert "control" in result.accepted_tx_ids
    assert ap._balances(result)[ap.BOB] == 1
    # The request of the transaction before stays parked: the tail of the
    # raising tx must not read the parked id of the previous tx.
    assert lm.approval_requests.get_request(req.request_id) is not None


@pytest.mark.parametrize("exc", [OSError("disk"), FeeRuleError("bad o9")],
                         ids=["node-local", "fee-rule"])
def test_native_apply_still_stops_on_a_block_level_error(exc):
    _, txs = _native_block()
    with patch.object(engine, "parse_transfer_vote",
                      _raise_for("boom", engine.parse_transfer_vote, exc)):
        with pytest.raises(type(exc)):
            ap._apply(txs)


# --- proposal path ----------------------------------------------------------

def test_proposal_apply_rejects_only_the_raising_tx(temp_database):
    lm = prop._parent_lifecycle()
    boom = park_tx(amount=100, seq=2, at_height=prop.HEIGHT + 5)
    control = park_tx(amount=50, seq=2, at_height=prop.HEIGHT + 5)
    with patch.object(engine, "parse_retractable_transfer",
                      _raise_for(boom["tx_id"], engine.parse_retractable_transfer)):
        proposal, result = prop._run_proposal([boom, control], lm)
    assert result.next_snapshot is not None
    assert result.invalid_tx_ids == [boom["tx_id"]]
    assert result.accepted_tx_ids == [control["tx_id"]]
    assert _outcome(result, boom["tx_id"]).reason == engine.TX_APPLY_ERROR_REASON
    meta = result.next_snapshot.metadata
    assert meta["balances"][ALICE] == 10_000 - 500 - 50
    assert meta["sequence_numbers"][ALICE] == 3
    book = proposal.lifecycle.retractable_transfers
    assert {k.hex() for k in book.open} >= {prop.rid_of(control)}
    assert prop.rid_of(boom) not in {k.hex() for k in book.open}


# --- block-level errors -----------------------------------------------------

def test_replay_gives_a_raising_tx_the_live_verdict(monkeypatch):
    real = ap.TauConsensusEngine.apply_block

    def replay(self, *args, **kwargs):
        return real(self, *args, **dict(kwargs, replay_mode=True))

    with patch.object(engine, "parse_transfer_vote",
                      _raise_for("boom", engine.parse_transfer_vote)):
        live, _, _ = ap._apply(_native_block()[1])
        monkeypatch.setattr(ap.TauConsensusEngine, "apply_block", replay)
        replayed, _, _ = ap._apply(_native_block()[1])
    assert _outcome(replayed, "boom").reason == engine.TX_APPLY_ERROR_REASON
    assert "boom" not in replayed.accepted_tx_ids
    assert "control" in replayed.accepted_tx_ids
    assert ap._balances(replayed) == ap._balances(live)


def test_a_refused_step_measuring_a_parked_transfer_rejects_only_the_request():
    real = tau_session.InProcessSession.evaluate

    def evaluate(self, inputs, *args, **kwargs):
        # Only the parked-transfer measurement feeds the approval slots.
        if 18 in (inputs or {}):
            raise tau_session.StepRefused("the engine refused the step's inputs")
        return real(self, inputs, *args, **kwargs)

    req = ap._request(seq=0)
    with patch.object(tau_session.InProcessSession, "evaluate", evaluate):
        result, lm, _ = ap._apply([ap.request_tx(req)])
    assert result.next_snapshot is not None
    (outcome,) = result.outcomes
    assert outcome.status == "invalid"
    assert outcome.reason != engine.TX_APPLY_ERROR_REASON
    assert "Approval request rejected: the engine refused its transfer" in ap._logs(result)
    assert lm.approval_requests.get_request(req.request_id) is None


@pytest.mark.parametrize("name", [
    "tau_allocator.AllocationUnavailable", "tau_allocator.AllocatorConflict",
    "tau_proposal.ProposalPoisoned", "tau_journal.DivergenceError",
    "tau_authority.AuthorityUnavailable", "tau_authority.AuthorityMismatch",
    "tau_commit.WorkerUnavailable", "tau_commit.CommitStateError",
    "tau_commit.StaleProposal",
])
def test_an_operational_class_is_node_local(name):
    import importlib
    module, cls = name.split(".")
    assert issubclass(getattr(importlib.import_module(module), cls), local_apply_errors())


def test_a_refused_step_is_not_node_local():
    assert not issubclass(tau_session.StepRefused, local_apply_errors())


# --- a late raise leaves no trace -------------------------------------------

def _control():
    tx = {
        "tx_id": "control", "tx_type": "user_tx", "sender_pubkey": ap.AUTH,
        "sequence_number": 0, "expiration_time": 9999999999,
        "expire_at_height": ap.HEIGHT + 100, "fee_limit": "0",
        "operations": {"1": [[ap.AUTH, ap.BOB, "1"]]},
    }
    return ap._sign(tx, ap.SK_AUTH)


def test_a_late_raise_drops_the_staged_balance_writes():
    transfer = ap._sign({
        "tx_id": "boom", "tx_type": "user_tx", "sender_pubkey": ap.ALICE,
        "sequence_number": 0, "expiration_time": 9999999999,
        "expire_at_height": ap.HEIGHT + 100, "fee_limit": "100",
        "operations": {"1": [[ap.ALICE, ap.BOB, "100"]]},
    }, ap.SK_ALICE)
    txs = [transfer, _control()]
    with _raise_at_settlement(txs, "boom"):
        result, _, _ = ap._apply(txs)
    assert _outcome(result, "boom").reason == engine.TX_APPLY_ERROR_REASON
    assert any(log.startswith("Tau(transfer) o1") for log in _outcome(result, "boom").receipt_logs)
    assert result.accepted_tx_ids == ["control"]
    balances = ap._balances(result)
    assert balances[ap.ALICE] == 100000
    assert balances[ap.BOB] == 1
    assert ap.ALICE not in result.next_snapshot.metadata["sequence_numbers"]


def test_a_late_raise_withdraws_the_parked_request():
    req = ap._request(seq=0)
    request = ap.request_tx(req)
    request["tx_id"] = "boom"
    ap._sign(request, ap.SK_ALICE)
    txs = [request, _control()]
    with _raise_at_settlement(txs, "boom"):
        result, lm, _ = ap._apply(txs)
    assert _outcome(result, "boom").reason == engine.TX_APPLY_ERROR_REASON
    assert any(log.startswith("Approval request parked")
               for log in _outcome(result, "boom").receipt_logs)
    assert result.accepted_tx_ids == ["control"]
    assert lm.approval_requests.get_request(req.request_id) is None
    assert not lm.approval_requests.open_requests


def test_a_late_raise_drops_the_retractable_park(temp_database):
    lm = prop._parent_lifecycle()
    boom = park_tx(amount=100, seq=2, at_height=prop.HEIGHT + 5)
    control = park_tx(amount=50, seq=2, at_height=prop.HEIGHT + 5)
    with _raise_at_settlement([boom, control], boom["tx_id"]):
        proposal, result = prop._run_proposal([boom, control], lm, fee="3")
    assert _outcome(result, boom["tx_id"]).reason == engine.TX_APPLY_ERROR_REASON
    assert any(log.startswith("Retractable transfer parked")
               for log in _outcome(result, boom["tx_id"]).receipt_logs)
    assert result.accepted_tx_ids == [control["tx_id"]]
    meta = result.next_snapshot.metadata
    assert meta["balances"][ALICE] == 10_000 - 500 - 50 - 3
    assert meta["sequence_numbers"][ALICE] == 3
    open_ids = {k.hex() for k in proposal.lifecycle.retractable_transfers.open}
    assert prop.rid_of(boom) not in open_ids
    assert prop.rid_of(control) in open_ids


FEE_RULE = ("always ((i12[t]:bv[384] = { #x" + ALICE + " }:bv[384]) "
            "-> o8[t]:bv[24] = { #x000000 }:bv[24]).")


def _rule_tx(tx_id, seq):
    return sign_retractable({
        "tx_id": tx_id, "tx_type": "user_tx", "sender_pubkey": ALICE,
        "sequence_number": seq, "expiration_time": 9_999_999_999,
        "expire_at_height": 1000, "fee_limit": "10",
        "operations": {"0": FEE_RULE},
    }, SK_ALICE)


def test_a_late_raise_rolls_back_the_staged_rule(temp_database):
    lm = prop._parent_lifecycle()
    boom = _rule_tx("boom-rule", 2)
    control = park_tx(amount=50, seq=2, at_height=prop.HEIGHT + 5)
    with _raise_at_settlement([boom, control], "boom-rule"):
        proposal, result = prop._run_proposal([boom, control], lm)
    assert _outcome(result, "boom-rule").reason == engine.TX_APPLY_ERROR_REASON
    assert "Rule applied (staged)" in _outcome(result, "boom-rule").receipt_logs
    assert result.accepted_tx_ids == [control["tx_id"]]
    assert "o8[t]" not in proposal.state.get("application_rules", "")
    assert b"o8[t]" not in result.next_snapshot.tau_bytes


def test_a_raising_tx_keeps_the_rule_of_the_tx_before(temp_database):
    lm = prop._parent_lifecycle()
    rule = _rule_tx("rule", 2)
    boom = park_tx(amount=100, seq=3, at_height=prop.HEIGHT + 5)
    with patch.object(engine, "parse_retractable_transfer",
                      _raise_for(boom["tx_id"], engine.parse_retractable_transfer)):
        proposal, result = prop._run_proposal([rule, boom], lm)
    assert result.accepted_tx_ids == ["rule"]
    assert _outcome(result, boom["tx_id"]).reason == engine.TX_APPLY_ERROR_REASON
    assert "o8[t]" in proposal.state.get("application_rules", "")
