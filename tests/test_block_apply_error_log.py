"""A ValueError at block apply logs a text that names its real cause."""
import logging
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import block as block_mod
import chain_state
import tau_authority
from consensus import TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager, ConsensusRuleUpdate, ConsensusRuleVote

PROPOSER = "ab" * 48
PREVIOUS = "aa" * 32
NO_VALIDATORS = "validator delta would leave no active validators"
UINT32 = "Value must be an unsigned 32-bit integer, got 4294967296"


class _Proposal:
    dirty = False
    session = None
    budget = None
    disposed = False

    def dispose(self):
        self.disposed = True


def _governance_error():
    from consensus.governance import GovernanceActivationError

    return GovernanceActivationError(NO_VALIDATORS)


def _plain_error():
    return ValueError(UINT32)


def _refuse(native, error, monkeypatch, caplog):
    proposal = _Proposal()
    owner = (SimpleNamespace(enabled=True, build_proposal=lambda **_kw: proposal)
             if native else SimpleNamespace(enabled=False))
    monkeypatch.setattr(tau_authority, "owner", lambda: owner)
    blk = block_mod.Block.create(
        block_number=1, previous_hash=PREVIOUS, transactions=[],
        proposer_pubkey=PROPOSER, timestamp=1700000000,
    )
    with patch("db.get_canonical_head", return_value={"block_hash": PREVIOUS}), \
         patch("db.get_block_by_hash", return_value=None), \
         patch.object(TauConsensusEngine, "derive_active_consensus",
                      return_value=SimpleNamespace(consensus_rules="")), \
         patch.object(TauConsensusEngine, "verify_block_header", return_value=True), \
         patch.object(block_mod.Block, "verify_consensus_proof", return_value=True, create=True), \
         patch.object(TauConsensusEngine, "apply_block", side_effect=error), \
         caplog.at_level(logging.ERROR):
        assert chain_state.process_new_block(blk) is False
    assert proposal.disposed is native
    return caplog.text


@pytest.mark.parametrize("native", [False, True], ids=["mock", "native"])
def test_governance_activation_keeps_its_text(native, monkeypatch, caplog):
    text = _refuse(native, _governance_error(), monkeypatch, caplog)
    assert f"Governance activation failed for block #1: {NO_VALIDATORS}" in text
    assert "refused:" not in text


@pytest.mark.parametrize("native", [False, True], ids=["mock", "native"])
def test_other_value_error_names_its_type(native, monkeypatch, caplog):
    text = _refuse(native, _plain_error(), monkeypatch, caplog)
    assert f"Block #1 refused: ValueError: {UINT32}" in text
    assert "Governance activation failed" not in text


def test_activation_that_empties_the_set_is_skipped_and_logs_its_cause(caplog):
    only_validator = PROPOSER
    manager = ConsensusLifecycleManager(active_validators=[only_validator])
    update = ConsensusRuleUpdate(["test"], 10, {"validator_removals": [only_validator]})
    manager.submit_update(update)
    manager.submit_vote(ConsensusRuleVote(update.update_id, True), only_validator)
    with caplog.at_level(logging.WARNING, logger="consensus.governance"):
        assert manager.process_height_transitions(10) == []
    assert manager.active_validators == {only_validator}
    assert manager.scheduled_updates == []
    assert update.update_id in manager.archival_updates
    assert NO_VALIDATORS in caplog.text
