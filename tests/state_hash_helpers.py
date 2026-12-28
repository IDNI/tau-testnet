"""The state hash that a block gives, for tests that store a block for the rebuild.

The rebuild compares the stored state hash of each block after block 0, so a
stored test block must carry the hash that its replay computes.
"""
import chain_state
import tau_authority
from block import count_valid_block, sha256_hex
from chain_state import compute_accounts_hash
from consensus import TauConsensusEngine, TauStateSnapshot
from consensus.state import compute_consensus_state_hash

_SEEDED_GLOBALS = (
    "_application_rules_state", "_consensus_rules_state", "_active_consensus_id",
    "_lifecycle_manager", "_tau_engine_state_hash", "_canonical_head_hash",
)
_SEEDED_MAPS = ("_balances", "_sequence_numbers", "_last_transfer_ts")


def head_snapshot() -> TauStateSnapshot:
    """The in-memory state, in the form that the rebuild gives to the engine."""
    app_rules = (chain_state._application_rules_state or "").encode("utf-8")
    cons_rules = (chain_state._consensus_rules_state or "").encode("utf-8")
    acc_hash = compute_accounts_hash(chain_state._balances, chain_state._sequence_numbers)
    meta_hash = chain_state._lifecycle_manager.consensus_meta_hash()
    return TauStateSnapshot(
        state_hash=compute_consensus_state_hash(cons_rules, app_rules, acc_hash, meta_hash),
        tau_bytes=app_rules,
        metadata={
            "source": "chain_state",
            "balances": dict(chain_state._balances),
            "sequence_numbers": dict(chain_state._sequence_numbers),
            "last_transfer_ts": dict(chain_state._last_transfer_ts),
            "lifecycle_manager": chain_state._lifecycle_manager,
            "active_consensus_id": chain_state._active_consensus_id,
            "consensus_rules_state": chain_state._consensus_rules_state,
        },
    )


def genesis_snapshot() -> TauStateSnapshot:
    """The state that the rebuild seeds before block 1. The in-memory state stays."""
    assert not tau_authority.owner().enabled, "the rebuild would reset the committed journal"
    saved = {name: getattr(chain_state, name) for name in _SEEDED_GLOBALS}
    saved_maps = {name: dict(getattr(chain_state, name)) for name in _SEEDED_MAPS}
    try:
        result = chain_state._rebuild_state_from_blockchain_internal(0, path_hashes=[])
        assert result.ok, result.reason
        return head_snapshot()
    finally:
        for name, value in saved.items():
            setattr(chain_state, name, value)
        for name, value in saved_maps.items():
            target = getattr(chain_state, name)
            target.clear()
            target.update(value)


def next_snapshot(block, parent: TauStateSnapshot, proposal=None) -> TauStateSnapshot:
    """The state after `block` on `parent`. With the authority on, the apply needs a `proposal`."""
    engine = TauConsensusEngine()
    view = engine.derive_active_consensus(parent, block.header.block_number)
    block_bytes, _reason = count_valid_block(block)
    saved = (chain_state._application_rules_state, chain_state._consensus_rules_state)
    # A landed rule writes the live rules state: start from the parent's.
    chain_state._application_rules_state = (parent.tau_bytes or b"").decode("utf-8")
    chain_state._consensus_rules_state = parent.metadata.get("consensus_rules_state", "")
    try:
        result = engine.apply_block(
            view, block, parent, replay_mode=True, block_bytes=block_bytes,
            session=proposal.session if proposal else None, proposal=proposal)
    finally:
        chain_state._application_rules_state, chain_state._consensus_rules_state = saved
    return result.next_snapshot


def seal(block, parent: TauStateSnapshot, proposal=None) -> TauStateSnapshot:
    """Give `block` the state hash of its replay on `parent`. Sign the block after this call."""
    snapshot = next_snapshot(block, parent, proposal)
    block.header.state_hash = snapshot.state_hash
    block.block_hash = sha256_hex(block.header.canonical_bytes())
    return snapshot


class ChainStates:
    """The replay state after each block that a test builds, by block hash.

    The first seal on genesis reads the genesis seed, so a setUp can change the genesis settings first.
    """

    def __init__(self, genesis_hash: str):
        self._genesis_hash = genesis_hash
        self._states = {}

    def seal(self, block, *, allow_unknown_parent=False):
        """Seal `block` on the state of its parent.

        With `allow_unknown_parent`, a block with an unknown parent stays as it is.
        """
        previous = block.header.previous_hash
        if previous == self._genesis_hash and previous not in self._states:
            self._states[previous] = genesis_snapshot()
        parent = self._states.get(previous)
        if parent is not None:
            snapshot = seal(block, parent)
            self._states[block.block_hash] = snapshot
        elif not allow_unknown_parent:
            raise ValueError(f"no state for the parent {previous!r}: the block would keep its state hash")
        return block
