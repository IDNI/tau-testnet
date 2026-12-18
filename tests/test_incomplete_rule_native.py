"""`sendtx` and `checktx` judge a rule with the real Tau compile.

Under worker-backed authority `sendtx` revises an admission context and plain
`checktx` runs the isolated compile. Both refuse an incomplete rule with the
same code and accept a complete one.
"""
import hashlib
import json
import os
import threading
import time

import pytest
from py_ecc.bls import G2Basic as bls

import chain_state
import db
import tau_authority as auth
import tau_commit as tc
from commands import checktx, sendtx
from commands.sendtx import _get_signing_message_bytes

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


def test_complete_rule_passes_checktx_and_sendtx(authority):
    sk, pk = _sender("complete_rule")
    tx = _tx(sk, pk, COMPLETE)
    checked = _check(tx)
    assert checked["status"] == "ok", checked
    sent = sendtx.queue_transaction(json.dumps(tx), propagate=False)
    assert sent["ok"], sent
    assert db.count_mempool_txs() == 1
