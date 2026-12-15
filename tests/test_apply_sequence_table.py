"""An apply counts sequences only in its own table, never in the live one."""
from unittest.mock import MagicMock, patch

import pytest

import chain_state
from bls_keys import SK_ALICE, SK_BOB, pubkey_hex, sign_tx
from consensus.engine import TauConsensusEngine
from consensus.state import TauStateSnapshot

SENDER = pubkey_hex(SK_ALICE)
RECIPIENT = pubkey_hex(SK_BOB)


def _transfer_tx():
    return sign_tx({"tx_id": "t1", "tx_type": "user_tx", "sender_pubkey": SENDER,
                    "sequence_number": 0,
                    "operations": {"1": [[SENDER, RECIPIENT, "1"]]}}, SK_ALICE)


@pytest.mark.parametrize("with_proposal", [False, True])
def test_apply_without_a_sequence_table_is_refused(monkeypatch, with_proposal):
    monkeypatch.setattr(chain_state, "_sequence_numbers", {SENDER: 0})
    monkeypatch.setattr(chain_state, "_balances", {SENDER: 1000})
    balances = {SENDER: 1000}
    engine = TauConsensusEngine(state_store=MagicMock())
    engine._state_store.commit.side_effect = lambda snap: snap
    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau", return_value="ok"), \
         patch("tau_manager.communicate_with_tau_multi", return_value={}), \
         patch("tau_manager.get_last_revision_receipt", return_value=None):
        ready.is_set.return_value = True
        with pytest.raises(ValueError, match="own target_sequences table"):
            engine.apply(
                TauStateSnapshot(b"hash", b"rules", {}),
                [_transfer_tx()], 1700000000,
                target_balances=balances,
                target_lifecycle=MagicMock(faucet_amount=0),
                proposal=MagicMock() if with_proposal else None,
            )
    assert chain_state._sequence_numbers == {SENDER: 0}
    assert chain_state._balances == {SENDER: 1000}
    assert balances == {SENDER: 1000}
