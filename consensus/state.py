from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from blake3 import blake3

# The active consensus id before any activation. No state hash uses it.
GENESIS_CONSENSUS_ID = ""


def compute_state_hash(payload: bytes) -> str:
    """Return the canonical BLAKE3 hex digest for a Tau state payload."""
    return blake3(payload).hexdigest()


def restoreable_spec(application_rules: str, consensus_rules: str) -> str:
    """
    Returns a Tau-native restoreable spec. The application rules natively encode the
    entire spec (due to u state retention). No concatenation needed.
    """
    app = (application_rules or "").strip()
    return app if app else (consensus_rules or "").strip()


def compute_consensus_meta_hash(
    host_contract: Dict[str, Any],
    active_validators: List[bytes],
    pending_updates: List[bytes],
    vote_records: List[tuple[bytes, bytes]],
    activation_schedule: List[tuple[int, bytes]],
    checkpoint_references: List[tuple[int, bytes]],
    mechanism_specific_metadata: Optional[Dict[str, Any]] = None,
) -> bytes:
    # `mechanism_specific_metadata` carries consensus-critical policy that is NOT
    # otherwise bound (notably the governance `vote_quorum`). gen_genesis already
    # folds it into the block-0 state hash; every runtime recomputation MUST pass
    # it too, or two nodes with divergent quorum policy compute identical state
    # hashes while reaching different governance outcomes (silent fork).
    from consensus.serialization import encode_consensus_meta
    canon = encode_consensus_meta(
        host_contract=host_contract,
        active_validators=active_validators,
        pending_updates=pending_updates,
        vote_records=vote_records,
        activation_schedule=activation_schedule,
        checkpoint_references=checkpoint_references,
        mechanism_specific_metadata=mechanism_specific_metadata,
    )
    return blake3(canon).digest()

def compute_consensus_state_hash(consensus_rules_bytes: bytes, application_rules_bytes: bytes, accounts_hash: bytes, consensus_meta_hash: bytes) -> str:
    """
    Computes the final consensus state hash committing to Rules, Accounts, and Governance Metadata.
    state_hash = BLAKE3(consensus_rules || application_rules || accounts_hash || consensus_meta_hash).hexdigest()
    """
    hasher = blake3()
    hasher.update(consensus_rules_bytes)
    hasher.update(application_rules_bytes)
    hasher.update(accounts_hash)
    hasher.update(consensus_meta_hash)
    return hasher.hexdigest()



@dataclass
class TauStateSnapshot:
    state_hash: str
    tau_bytes: bytes
    metadata: Dict[str, Any] = field(default_factory=dict)

    def clone(self) -> "TauStateSnapshot":
        return TauStateSnapshot(
            state_hash=self.state_hash,
            tau_bytes=self.tau_bytes,
            metadata=dict(self.metadata),
        )


class StateStore:
    """Thread-safe in-memory cache for Tau state snapshots."""

    def __init__(self, initial_snapshot: Optional[TauStateSnapshot] = None) -> None:
        self._lock = threading.Lock()
        self._snapshot = initial_snapshot or TauStateSnapshot(
            state_hash="0" * 64,
            tau_bytes=b"",
            metadata={"source": "uninitialized"},
        )

    def current_snapshot(self) -> TauStateSnapshot:
        with self._lock:
            return self._snapshot.clone()

    def commit(self, snapshot: TauStateSnapshot) -> TauStateSnapshot:
        with self._lock:
            self._snapshot = snapshot.clone()
            return self._snapshot.clone()

    def snapshot_from_bytes(self, tau_bytes: bytes, metadata: Optional[Dict[str, Any]] = None) -> TauStateSnapshot:
        return TauStateSnapshot(
            state_hash=compute_state_hash(tau_bytes),
            tau_bytes=tau_bytes,
            metadata=metadata or {},
        )

    def bootstrap_from_chain_state(self) -> TauStateSnapshot:
        """
        Seed the store using the serialized rules currently cached in chain_state.
        """
        # Local import to avoid circular dependency at module import time.
        import chain_state  # pylint: disable=import-outside-toplevel

        rules_text = chain_state.get_rules_state() or ""
        snapshot = self.snapshot_from_bytes(
            rules_text.encode("utf-8"),
            metadata={"source": "chain_state"},
        )
        return self.commit(snapshot)

