"""Block receive and chain replay read `operations` for a user_tx only.

Runs the two chain_state call sites of `rule_candidates` under worker-backed
authority; the wrapped name is asserted, so a skipped line cannot pass.
"""
import hashlib
import json
import os
import threading
import time
from unittest.mock import patch

import pytest
from py_ecc.bls import G2Basic as bls

import chain_state
import db
import tau_authority as auth
import tau_commit as tc
from commands import createblock, sendtx
from commands.sendtx import _get_signing_message_bytes
from consensus.engine import TauConsensusEngine
from consensus.lanes import classify_lane
from stream_text import ref
from tests.test_journal_migration_native import _forget_journal

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HISTORY_RULE = f"always ( o12[t]:bv[24] = {ref('transfer.amount', at='t-1')} )."


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


pytestmark = [
    pytest.mark.skipif(not _native_available(), reason="native tau module not built"),
    pytest.mark.usefixtures("allow_history_rules"),
]


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _baseline():
    return "always ( " + open(os.path.join(REPO, "genesis.tau")).read().strip() + " )."


def _fresh_owner():
    return auth.AuthoritativeTauOwner(ready=threading.Event(), program_baseline=_baseline())


@pytest.fixture(autouse=True)
def _mining_allowed():
    with patch.object(TauConsensusEngine, "query_eligibility", lambda *a, **k: True), \
         patch.object(TauConsensusEngine, "verify_block_header", lambda *a, **k: True):
        yield


@pytest.fixture
def authority(node_state, monkeypatch):
    # A rebuild reseeds from the genesis globals, which must match the empty
    # lifecycle the test node mines under.
    monkeypatch.setattr(chain_state, "_genesis_accounts_state",
                        dict(chain_state._genesis_accounts_state))
    empty = chain_state._lifecycle_manager
    monkeypatch.setattr(chain_state, "_genesis_active_validators",
                        list(empty.active_validators))
    monkeypatch.setattr(chain_state, "_genesis_vote_quorum", empty.quorum_policy)
    monkeypatch.setattr(chain_state, "_genesis_eligibility_mode", empty.eligibility_mode)
    monkeypatch.setattr(chain_state, "_genesis_fee_beneficiary", empty.fee_beneficiary)
    monkeypatch.setattr(chain_state, "_genesis_approval_slots_active", False)
    monkeypatch.setattr(chain_state, "_genesis_faucet_amount", empty.faucet_amount)
    owner = _fresh_owner()
    auth.reset(owner)
    tc.registry().discard()
    owner.initialize(cwd=REPO, env=_env())
    yield owner
    tc.registry().discard()
    auth.reset(None)


def _genesis_sender(tag, balance=1_000_000):
    sk = bls.KeyGen(tag.encode().ljust(32, b"_"))
    pk = bls.SkToPk(sk).hex()
    chain_state._balances[pk] = balance
    chain_state._genesis_accounts_state[pk] = balance
    chain_state._sequence_numbers.setdefault(pk, 0)
    return sk, pk


def _sign(tx, sk):
    tx["signature"] = bls.Sign(sk, hashlib.sha256(
        _get_signing_message_bytes(tx)).digest()).hex()
    return tx


def _send(tx):
    return sendtx.queue_transaction(json.dumps(tx), propagate=False)


def _store(tx):
    tx_hash, blob = sendtx._compute_transaction_message_id(tx)
    db.add_mempool_tx(
        blob, tx_hash, int(time.time() * 1000),
        fee_limit=int(tx["fee_limit"]),
        estimated_fee=0,
        lane=classify_lane(tx),
    )
    return {"ok": True, "tx_hash": tx_hash}


def _envelope(tx_type, pk, **fields):
    tx = {"tx_type": tx_type, "sender_pubkey": pk, "sequence_number": 0,
          "expiration_time": int(time.time()) + 3600, "expire_at_height": 5000,
          "fee_limit": "100000"}
    tx.update(fields)
    return tx


def _submit_block_contents(extra):
    """A retractable_transfer (with `operations` if given) and a rule-carrying user_tx."""
    sk_a, pk_a = _genesis_sender("extra_a")
    sk_b, pk_b = _genesis_sender("extra_b")
    _, pk_c = _genesis_sender("extra_c")
    park = _envelope("retractable_transfer", pk_a, recipient_pubkey=pk_c,
                     amount=100, release_at_height=6000)
    if extra is not None:
        park["operations"] = extra
    answer_a = (_store if extra is not None else _send)(_sign(park, sk_a))
    answer_b = _send(_sign(_envelope("user_tx", pk_b, operations={"0": HISTORY_RULE}), sk_b))
    assert answer_a.get("ok"), answer_a
    assert answer_b.get("ok"), answer_b


def _snapshot():
    return {"balances": dict(chain_state._balances),
            "head": db.get_canonical_head()["block_hash"],
            "tip": db.latest_block_commit()["tip"]}


class _Spy:
    def __init__(self):
        self.calls = []

    def __enter__(self):
        real = chain_state.rule_candidates

        def wrapped(transactions):
            result = real(transactions)
            self.calls.append((list(transactions or []), result))
            return result

        self._patch = patch.object(chain_state, "rule_candidates", wraps=wrapped)
        self._patch.start()
        return self

    def __exit__(self, *exc):
        self._patch.stop()

    def non_empty(self):
        return [c for c in self.calls if c[0]]


EXTRAS = [None, "x"]


@pytest.mark.parametrize("extra", EXTRAS)
def test_received_block_without_an_artifact(authority, extra):
    _submit_block_contents(extra)
    with _Spy() as spy, \
            patch.object(tc.ProposalRegistry, "offer",
                         lambda self, key, prepared, proposal: proposal.dispose()):
        out = createblock.create_block_from_mempool()
    assert "error" not in out, out

    head = db.get_canonical_head()
    assert head["header"]["block_number"] == 1
    assert db.latest_block_commit()["tip"] == head["block_hash"]
    calls = spy.non_empty()
    assert len(calls) == 1
    txs, result = calls[0]
    assert txs == head["transactions"]
    assert [t.get("operations") for t in txs if t["tx_type"] == "retractable_transfer"] \
        == ([extra] if extra is not None else [None])
    assert result == [HISTORY_RULE]


@pytest.mark.parametrize("extra", EXTRAS)
def test_rebuild_replays_the_block(authority, extra):
    _submit_block_contents(extra)
    out = createblock.create_block_from_mempool()
    assert "error" not in out, out
    before = _snapshot()

    _forget_journal()
    rebuilt = _fresh_owner()
    auth.reset(rebuilt)
    with _Spy() as spy:
        rebuilt.initialize(cwd=REPO, env=_env(), rebuild=auth.REBUILD_MISSING)
    try:
        after = _snapshot()
        calls = spy.non_empty()
        assert len(calls) == 1
        txs, result = calls[0]
        assert txs == db.get_canonical_head()["transactions"]
        assert [t.get("operations") for t in txs if t["tx_type"] == "retractable_transfer"] \
            == ([extra] if extra is not None else [None])
        assert result == [HISTORY_RULE]
        assert after == before
    finally:
        rebuilt.dispose()
