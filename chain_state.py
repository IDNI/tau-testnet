import copy
import threading
import json
import logging
import os
from contextlib import contextmanager, ExitStack
from typing import Dict, List, Optional
import db
import tau_manager
import tau_admission
import tau_authority
import tau_commit
import tau_proposal
import config
import tau_native
from consensus import TauConsensusEngine, TauStateSnapshot, compute_state_hash
from consensus.lanes import TAU_EVALUATING_TX_TYPES
from consensus.clause_registry import ClauseRegistry
from consensus import faucet
from consensus.fees import FeeRuleError
from consensus.local_errors import is_local_apply_error
from errors import DatabaseError
from block import Block, compute_tx_hash
import hashlib
from consensus.state import compute_state_hash as compute_rules_hash, compute_consensus_state_hash

def compute_accounts_hash(balances: Dict[str, int], sequences: Dict[str, int]) -> bytes:
    """
    Computes a canonical hash of the accounts state (balances + sequences).
    Normalizes keys so missing sequence/balance entries default to 0.
    """
    keys = set(balances.keys()) | set(sequences.keys())
    normalized_balances: Dict[str, int] = {}
    normalized_sequences: Dict[str, int] = {}
    for addr in keys:
        if not isinstance(addr, str):
            continue
        normalized_balances[addr] = int(balances.get(addr, 0))
        normalized_sequences[addr] = int(sequences.get(addr, 0))
    snapshot = {
        "balances": normalized_balances,
        "sequences": normalized_sequences,
    }
    canonical_json = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
    json_bytes = canonical_json.encode("utf-8")
    digest = hashlib.sha256(json_bytes).digest()

    # Debug log to trace determinism issues
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug(
            "compute_accounts_hash: %s len=%s content=%s...",
            digest.hex(),
            len(json_bytes),
            canonical_json[:100],
        )

    return digest



logger = logging.getLogger(__name__)

# Serializes every writer that can advance or rewrite the canonical chain:
# local block production (commands/createblock.py), `process_new_block`, network
# sync ingest (network/service.py) and reorg/fork choice. Without it two
# producers read the same head and build competing blocks at one height; the
# loser then fails to persist and (pre-fix) destroyed its own transactions.
#
# MUST STAY AN RLock: one producer nests it three deep on a single thread --
# create_block_from_mempool -> process_new_block -> maybe_update_canonical_head
# -> reorg_to.
#
# This is the OUTERMOST application lock. Order is
#   _chain_lock -> tau_comm_lock -> _stdout_capture_lock
#   _chain_lock -> _balance_lock -> _sequence_lock -> _rules_lock -> _db_lock
# Never acquire it below tau_comm_lock, and never add it to the Tau
# restore/replay path: a producer holding it can block on `tau_ready`, so a
# restart thread that needed the lock would close a real cycle.
_chain_lock = threading.RLock()

# Order: _chain_lock -> _admission_lock -> _balance_lock -> _sequence_lock.
# A holder never takes _chain_lock, calls Tau or waits for the network, so
# admission never waits for a block round or a sync batch.
_admission_lock = threading.Lock()


@contextmanager
def admission_window():
    """Guard committed publication and mempool insertion."""
    with _admission_lock:
        yield


def chain_write_lock(timeout: float = -1):
    """Context manager over `_chain_lock` for callers outside this module.

    ``timeout`` is passed straight to ``acquire`` (-1 blocks). Yields True when
    the lock was taken and False when it timed out, so a caller that has nothing
    useful to do while another writer holds the chain can bail out instead of
    parking a thread:

        with chain_write_lock(timeout=0) as acquired:
            if not acquired:
                return "busy"
    """
    return _ChainWriteLock(timeout)


class _ChainWriteLock:
    __slots__ = ("_timeout", "_acquired")

    def __init__(self, timeout: float) -> None:
        self._timeout = timeout
        self._acquired = False

    def __enter__(self) -> bool:
        self._acquired = _chain_lock.acquire(timeout=self._timeout)
        return self._acquired

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self._acquired:
            _chain_lock.release()
        return False

# Lock for thread-safe access to balances
_balance_lock = threading.Lock()

# In-memory balance table
# Maps full BLS public key hex strings to integer amounts
_balances = {}

from dataclasses import dataclass

@dataclass
class IngestResult:
    status: str
    message: str

@dataclass
class RebuildResult:
    """Outcome of a state-rebuild replay.

    `ok=False` means the replay aborted before reaching the requested head
    (state-hash invariant mismatch, header-verification failure, fee-rule
    failure, or an unexpected error). Callers MUST NOT advance the canonical
    head on a failed rebuild — the in-memory state is frozen at the last block
    replayed successfully, so advertising a further head would violate the
    "advertised head == applied-state head" invariant (Bug B / Phase 9A).
    """
    ok: bool
    stopped_at_block: Optional[int] = None
    computed_hash: str = ""
    stored_hash: str = ""
    reason: str = ""

# Lock for thread-safe access to sequence numbers
_sequence_lock = threading.Lock()

# In-memory sequence numbers table: maps address to sequence number
_sequence_numbers = {}

# The state of the last committed head while a rebuild replays the chain.
# The replay starts the accounts, the lifecycle and the rules again at genesis.
# Guarded by _sequence_lock.
_committed_state: Optional["_CommittedState"] = None
_rebuild_depth = 0

# Block timestamp of each account's previous transfer, 0/absent = never sent
# (issue #21). Guarded by _sequence_lock rather than a fourth lock: it is written
# in the same commit paths, and adding another lock to the
# _balance_lock/_sequence_lock/_rules_lock ordering at 7 sites is a deadlock
# surface for no concurrency gain.
_last_transfer_ts: dict = {}

# Lock for thread-safe access to rules state
_rules_lock = threading.Lock()

# Shadow replay state (issue #42, step 2): an isolated TauInterface advanced
# at commit with exactly the units that entered _application_rules_state,
# whose normalized spec backs the getaccountrules view. Guarded by its own
# lock -- it is touched only from the commit-path recorder and the view's
# accessors, never inside the balance/sequence/rules lock ordering.
_shadow_lock = threading.Lock()
_shadow_spec = None
_shadow_driver_factory = None  # None -> the production TauInterface driver
_shadow_unavailable = False  # construction failed once; do not retry per block

# In-memory rules state storage
# In-memory rules state storage
_application_rules_state = ""
_consensus_rules_state = ""
_active_consensus_id = "tau_poa_v1"
from consensus.governance import (
    ConsensusLifecycleManager,
    ConsensusRuleUpdate,
    GovernanceActivationError,
    SharedRuleLimits,
    normalize_validator_set,
    validate_shared_rule_limits,
)
from dataclasses import asdict
_lifecycle_manager = ConsensusLifecycleManager()

_canonical_head_hash = ""
# The mempool can hold settled rows: a sweep failed, or the node just started.
# Guarded by _admission_lock.
_sweep_owed = False
_tau_engine_state_hash = ""  # last known Tau engine snapshot hash (best-effort)

# DHT Client for storing formulas
_dht_client = None

def set_dht_client(client):
    """Sets the DHT client for storing formulas."""
    global _dht_client
    _dht_client = client
    # Hydrate DHT with currently loaded items so we can advertise them
    try:
        if _dht_client:
             _republish_state_to_dht()
        else:
             logger.warning("set_dht_client called with None client; skipping hydration")
    except Exception as e:
        logger.error("Failed to hydrate DHT with persisted state: %s", e)


def rehydrate_dht_state() -> bool:
    """
    Republish the currently loaded chain/tau snapshot into DHT.
    Returns True when the republish attempt completed without exceptions.
    """
    if not _dht_client:
        return False
    try:
        _republish_state_to_dht()
        return True
    except Exception as e:
        logger.error("rehydrate_dht_state failed: %s", e)
        return False


def _republish_state_to_dht():
    """
    Publishes the currently loaded state (rules and accounts) to the local DHT value store.
    """
    global _canonical_head_hash, _application_rules_state, _consensus_rules_state, _tau_engine_state_hash
    global _active_consensus_id
    
    if not _canonical_head_hash:
        return

    logger.info("Hydrating DHT with persisted state for block %s...", _canonical_head_hash)
    
    # 1. Publish Accounts
    publish_accounts_snapshot(_canonical_head_hash)
    
    # 2. Publish Tau State / Rules
    with _balance_lock, _sequence_lock, _rules_lock:
         acc_hash = compute_accounts_hash(_balances, _sequence_numbers)
         app_rules_bytes = (_application_rules_state or "").encode("utf-8")
         cons_rules_bytes = (_consensus_rules_state or "").encode("utf-8")
         meta_hash = _lifecycle_manager.consensus_meta_hash()
    
    state_hash = compute_consensus_state_hash(cons_rules_bytes, app_rules_bytes, acc_hash, meta_hash)
    
    if state_hash != _tau_engine_state_hash:
        logger.info("Updating stale _tau_engine_state_hash during hydration: %s -> %s", _tau_engine_state_hash, state_hash)
        _tau_engine_state_hash = state_hash

    if state_hash:
        publish_tau_state_snapshot(state_hash, cons_rules_bytes, app_rules_bytes, meta_hash, acc_hash)



def publish_tau_state_snapshot(state_hash: str, consensus_rules: bytes, application_rules: bytes, meta_hash: bytes, accounts_hash: bytes) -> bool:
    """
    Publish the serialized Tau/rules snapshot into the DHT under `tau_state:<hash>`.
    Payload is JSON: `{"consensus_rules": <str>, "application_rules": <str>, "meta_hash": <hex>, "accounts_hash": <hex>}`.
    """
    if not state_hash or not isinstance(state_hash, str):
        return False
    if consensus_rules is None or application_rules is None:
        return False
    if not _dht_client or not getattr(_dht_client, "dht", None):
        return False
        
    try:
        # Construct JSON payload
        payload = json.dumps({
            "consensus_rules": consensus_rules.decode("utf-8"),
            "application_rules": application_rules.decode("utf-8"),
            "meta_hash": meta_hash.hex(),
            "accounts_hash": accounts_hash.hex()
        }).encode("utf-8")
        
        key = f"tau_state:{state_hash}".encode("ascii")
    except Exception:
        return False

    try:
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                "Publishing Tau state snapshot to DHT key=%s len=%s state_hash=%s",
                key,
                len(payload),
                state_hash,
            )

        # Prefer network replication if supported by the DHT manager wrapper.
        if hasattr(_dht_client, "put_record_sync"):
            return bool(_dht_client.put_record_sync(key, payload))

        # Fallback: local store only
        _dht_client.dht.value_store.put(key, payload)
        return True
    except Exception as exc:
        print(f"[WARN][chain_state] Failed to publish tau state snapshot to DHT: {exc}")
        return False


def fetch_tau_state_snapshot(state_hash: str) -> Optional[tuple[str, str, str, str]]:
    """
    Fetch a serialized Tau rules snapshot from the DHT `tau_state:<hash>`.
    Returns (consensus_rules, application_rules, meta_hash_hex, accounts_hash_hex).
    """
    if not state_hash or not isinstance(state_hash, str):
        return None
    if not _dht_client or not getattr(_dht_client, "dht", None):
        return None
    try:
        key = f"tau_state:{state_hash}".encode("ascii")
    except Exception:
        return None

    try:
        source = "unknown"
        if hasattr(_dht_client, "get_record_sync"):
            val_bytes = _dht_client.get_record_sync(key, timeout=2.0)
            source = "get_record_sync"
        else:
            val = _dht_client.dht.value_store.get(key)
            val_bytes = getattr(val, "value", val) if val else None
            source = "local_value_store"
            
        if val_bytes is None:
            return None
            
        # Parse JSON payload
        decoded = val_bytes.decode("utf-8")
        data = json.loads(decoded)
        if isinstance(data, dict):
            # Old un-split format cannot be revalidated against the consensus hash
            # (the producer no longer writes it), so reject rather than trust it.
            if "rules" in data:
                return None

            consensus_rules = data.get("consensus_rules")
            application_rules = data.get("application_rules")
            meta_hash = data.get("meta_hash")
            accounts_hash = data.get("accounts_hash")

            # Revalidate the fetched payload against the requested consensus hash.
            # Mirror the producer-side / DHT-admission recompute so a consumer never
            # trusts a tampered or mismatched snapshot retrieved from the network.
            if not isinstance(consensus_rules, str) or not isinstance(application_rules, str) \
               or not isinstance(meta_hash, str) or not isinstance(accounts_hash, str):
                return None
            try:
                accounts_hash_bytes = bytes.fromhex(accounts_hash)
                meta_hash_bytes = bytes.fromhex(meta_hash)
            except ValueError:
                return None
            if len(accounts_hash_bytes) != 32:
                return None
            computed_state_hash = compute_consensus_state_hash(
                consensus_rules.encode("utf-8"),
                application_rules.encode("utf-8"),
                accounts_hash_bytes,
                meta_hash_bytes,
            )
            if computed_state_hash != state_hash:
                logger.warning(
                    "Rejecting fetched tau_state snapshot: recomputed hash %s != requested %s",
                    computed_state_hash,
                    state_hash,
                )
                return None

            if logger.isEnabledFor(logging.DEBUG) and isinstance(consensus_rules, str):
                try:
                    logger.debug(
                        "Fetched Tau state snapshot source=%s len=%s has_newline=%s preview=%r",
                        source,
                        len(application_rules or ""),
                        "\n" in (application_rules or ""),
                        (application_rules or "")[:200],
                    )
                except Exception:
                    logger.debug("Fetched Tau state snapshot (debug logging failed)")
            return consensus_rules, application_rules, meta_hash, accounts_hash
        return None
    except Exception as exc:
        print(f"[WARN][chain_state] Failed to fetch tau state snapshot from DHT: {exc}")
        return None


def publish_accounts_snapshot(block_hash: str) -> bool:
    """
    Publish the resulting account table (balances + sequence numbers) for a block
    into the DHT.

    Key:   state:<block_hash>
    Value: JSON bytes: {"block_hash": "<block_hash>", "accounts": {addr: {"balance": int, "sequence": int}}}
    """
    if not block_hash or not isinstance(block_hash, str):
        return False
    if not _dht_client or not getattr(_dht_client, "dht", None):
        return False

    with _balance_lock, _sequence_lock:
        keys = set(_balances.keys()) | set(_sequence_numbers.keys())
        accounts = {
            addr: {
                "balance": int(_balances.get(addr, 0)),
                "sequence": int(_sequence_numbers.get(addr, 0)),
            }
            for addr in keys
            if isinstance(addr, str)
        }
    payload = json.dumps(
        {"block_hash": block_hash, "accounts": accounts},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    try:
        key = f"{config.STATE_LOCATOR_NAMESPACE}:{block_hash}".encode("ascii")
    except Exception:
        return False

    try:
        if logger.isEnabledFor(logging.DEBUG):
             try:
                 # Avoid logging full payload for large state
                 data_obj = json.loads(payload.decode("utf-8"))
                 accs = data_obj.get("accounts", {})
                 acc_count = len(accs)
                 # Sample first 10
                 sample = dict(list(accs.items())[:10])
                 logger.debug(
                     "Publishing accounts snapshot key=%s block=%s count=%d sample=%s...",
                     key, block_hash, acc_count, sample
                 )
             except Exception:
                 logger.debug(
                     "Publishing accounts snapshot key=%s block=%s len=%d",
                     key, block_hash, len(payload)
                 )

        if hasattr(_dht_client, "put_record_sync"):
            return bool(_dht_client.put_record_sync(key, payload))
        _dht_client.dht.value_store.put(key, payload)
        return True
    except Exception as exc:
        print(f"[WARN][chain_state] Failed to publish accounts snapshot to DHT: {exc}")
        return False


def fetch_accounts_snapshot(block_hash: str) -> Optional[tuple[Dict[str, int], Dict[str, int]]]:
    """
    Fetch the account table snapshot (balances + sequences) for a block from DHT.
    """
    if not block_hash or not isinstance(block_hash, str):
        return None
    if not _dht_client or not getattr(_dht_client, "dht", None):
        return None

    try:
        key = f"{config.STATE_LOCATOR_NAMESPACE}:{block_hash}".encode("ascii")
    except Exception:
        return None

    try:
        if hasattr(_dht_client, "get_record_sync"):
            val_bytes = _dht_client.get_record_sync(key, timeout=2.0)
        else:
            val = _dht_client.dht.value_store.get(key)
            val_bytes = getattr(val, "value", val) if val else None
        if not val_bytes:
            return None
        if not isinstance(val_bytes, (bytes, bytearray)):
            val_bytes = bytes(val_bytes)
        data = json.loads(val_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            return None
        accounts = data.get("accounts")
        if not isinstance(accounts, dict):
            return None
        balances: Dict[str, int] = {}
        sequences: Dict[str, int] = {}
        for addr, row in accounts.items():
            if not isinstance(addr, str):
                continue
            if isinstance(row, dict):
                try:
                    balances[addr] = int(row.get("balance", 0))
                except Exception:
                    balances[addr] = 0
                try:
                    sequences[addr] = int(row.get("sequence", 0))
                except Exception:
                    sequences[addr] = 0
            else:
                # Back-compat: allow {addr: balance} only
                try:
                    balances[addr] = int(row)
                except Exception:
                    balances[addr] = 0
                sequences[addr] = 0
        return balances, sequences
    except Exception as exc:
        print(f"[WARN][chain_state] Failed to fetch accounts snapshot from DHT: {exc}")
        return None

# Genesis address and balance used across tests and reconstruction
GENESIS_ADDRESS = "a1fe40d5e4f155a1af7cb5804ec1ecba9ee3fb1f594e8a7b398b7ed69a6b0ccfd5bb6fd6d8ff965f8e1eb98d5abe7d2b"
GENESIS_BALANCE = 10000

# Pre-funded accounts from the loaded genesis artifact; used to seed rebuilds
# so a full replay reproduces exactly the load_genesis starting state.
_genesis_accounts_state: dict = {}
# Genesis consensus baseline (validator set + quorum policy), captured at
# load_genesis and re-seeded on every full rebuild so a synced/reorged node
# does not end up with an empty validator set.
_genesis_active_validators: list = []
_genesis_vote_quorum: str = ""
_genesis_eligibility_mode: str = ""
_genesis_fee_beneficiary: str = ""
_genesis_faucet_amount: int = 0
_genesis_approval_slots_active: bool = False
# Genesis rule text, re-seeded on full rebuild so the replayed state hash
# matches the mined chain (the reorg path replays only the new suffix, not
# the genesis block, so its rules would otherwise be lost).
_genesis_application_rules: str = ""
_genesis_consensus_rules: str = ""


def _validate_block_timestamp(block: Block, parent_block_data: Optional[Dict]) -> tuple[bool, str]:
    import time
    import config
    
    current_time = int(time.time())
    max_allowed_timestamp = current_time + config.MAX_BLOCK_FUTURE_DRIFT_SECONDS
    
    if block.header.timestamp > max_allowed_timestamp:
        return False, f"Block timestamp {block.header.timestamp} is too far in the future (max allowed {max_allowed_timestamp})"
        
    if block.header.block_number > 0:
        parent_timestamp = int(parent_block_data['header']['timestamp']) if parent_block_data else 0
        if block.header.timestamp < parent_timestamp:
            return False, f"Block timestamp {block.header.timestamp} is less than parent block timestamp {parent_timestamp}"
            
    return True, ""


def _dispose_quietly(proposal) -> None:
    if proposal is None:
        return
    try:
        proposal.dispose()
    except Exception:
        logger.warning("could not dispose a block proposal", exc_info=True)


def _overrun_tx(block, opened_as) -> str:
    """A block body carries no `tx_id`, so the engine names its transactions by
    position; this maps that name back to the hash the block lists."""
    for index, tx in enumerate(block.transactions or []):
        if isinstance(tx, dict) and tau_proposal.branch_id(tx, index) == opened_as:
            ids = getattr(block, "tx_ids", None) or []
            return ids[index] if index < len(ids) else opened_as
    return opened_as or "?"


def _retractable_state(lm) -> dict:
    book = lm.retractable_transfers
    count, acc = book.resolved_state()
    return {
        "rows": book.snapshot_rows(),
        "resolved_count": count,
        "resolved_acc": acc.hex(),
    }


def _record_retractable_events(block, next_snapshot) -> None:
    """Best-effort history write; the apply verdict is already final.

    Read from the snapshot, not the apply result: a block that reuses its own
    evaluation has no apply result.
    """
    try:
        events = (getattr(next_snapshot, "metadata", None) or {}).get("retractable_events")
        if events:
            db.record_retractable_events(
                block.block_hash, block.header.block_number, list(events)
            )
    except Exception:
        logger.exception("could not record retractable events")


def _record_rule_outcomes(block, next_snapshot) -> None:
    """Best-effort history write, mirroring _record_retractable_events.

    The confirmed rule-tx outcomes _apply_block collected into the snapshot,
    persisted per block so gettxstatus can answer what a confirmed rule
    transaction actually did (issue #42). Read from the snapshot, not the
    apply result, for the same reason as retractable events.
    """
    try:
        outcomes = (getattr(next_snapshot, "metadata", None) or {}).get("rule_outcomes")
        if outcomes:
            db.record_rule_outcomes(
                block.block_hash, block.header.block_number, list(outcomes)
            )
    except Exception:
        logger.exception("could not record rule outcomes")


def _default_shadow_driver():
    """The production shadow driver, or None when the native bindings are
    unavailable -- the shadow is a view accelerator, never a commit
    dependency, so a node without a working engine binding simply serves
    `not_recorded` for the shared-spec half of the view."""
    try:
        from consensus.shadow_spec import TauInterfaceShadowDriver

        return TauInterfaceShadowDriver()
    except Exception:
        logger.exception("shadow replay unavailable; spec snapshots disabled")
        return None


def set_shadow_driver_factory(factory) -> None:
    """Install the factory get_shadow_spec() builds drivers from, and drop
    any shadow already built. Test hook, mirroring
    consensus.sender_policy.set_evaluator: pass a factory returning a
    scripted driver to exercise the snapshot machinery without the native
    engine, or None to restore the production default."""
    global _shadow_driver_factory, _shadow_spec, _shadow_unavailable
    with _shadow_lock:
        _shadow_driver_factory = factory
        _shadow_spec = None
        _shadow_unavailable = False


def get_shadow_spec():
    """The node's shadow, built lazily on first use; None when no driver
    can be constructed (native bindings unavailable)."""
    global _shadow_spec, _shadow_unavailable
    with _shadow_lock:
        if _shadow_spec is None:
            if _shadow_unavailable:
                return None
            factory = _shadow_driver_factory or _default_shadow_driver
            driver = factory()
            if driver is None:
                _shadow_unavailable = True
                return None
            from consensus.shadow_spec import ShadowSpec

            _shadow_spec = ShadowSpec(driver, driver_factory=_shadow_driver_factory or _default_shadow_driver)
        return _shadow_spec


def _shared_rule_submissions(block, next_snapshot):
    """(tx_hash, account, canonical unit) per accepted shared-spec rule
    transaction in this block, in block order -- the attribution source
    for the shadow's feed steps.

    The unit is staged exactly as the engine stages it in _apply
    (`_preprocess_tau_spec_text(rule_text)`, raw text as fallback), so it
    compares equal to the accumulation line the shadow feeds. Transactions
    whose rule text cannot be recovered from the block are skipped: their
    units are still fed and recorded, just unattributed.
    """
    outcomes = (getattr(next_snapshot, "metadata", None) or {}).get(
        "rule_outcomes") or []
    by_hash = {}
    txs = getattr(block, "transactions", None) or []
    tx_ids = getattr(block, "tx_ids", None) or []
    for i, tx in enumerate(txs):
        if i < len(tx_ids):
            tx_hash = tx_ids[i]
        else:
            try:
                from block import compute_tx_hash

                tx_hash = compute_tx_hash(tx)
            except Exception:
                continue
        by_hash[tx_hash] = tx
    submissions = []
    for tx_hash, record in outcomes:
        if not isinstance(record, dict) or record.get("path") != "shared_spec":
            continue
        # Rejected-at-apply outcomes are recorded for gettxstatus too
        # (review point 4), but a rejected unit was never fed to the
        # engine's spec, so it must never be attributed a shadow step.
        if not str(record.get("outcome") or "").startswith("ACCEPTED"):
            continue
        tx = by_hash.get(tx_hash)
        rule_text = None
        if isinstance(tx, dict):
            operations = tx.get("operations")
            if isinstance(operations, str):
                try:
                    operations = json.loads(operations)
                except Exception:
                    operations = None
            if isinstance(operations, dict):
                rule_text = operations.get("0")
        if not isinstance(rule_text, str) or not rule_text.strip():
            continue
        try:
            unit = (_preprocess_tau_spec_text(rule_text)
                    or rule_text).strip()
        except Exception:
            unit = rule_text.strip()
        submissions.append((tx_hash, record.get("account"), unit))
    return submissions


def _record_survival_feeds(block, next_snapshot, shadow, first_advance,
                           before_text) -> None:
    """Persist the block's shadow-feed steps for the survival ledger
    (issue #42, step 3), and enrich the block's shared-spec receipts.

    Attribution is by journal position, never by unit text: the
    block's steps are in journal order and its shared-spec submissions
    are in apply order, so when the two counts agree the i-th step is
    the i-th submission's step -- a resent unit's step is attributed to
    the resend transaction because it is the later journal entry, even
    though its text equals an earlier submission's. Only when the
    counts disagree (the block's journal group and its rule outcomes
    disagreeing) does attribution fall back to matching unit text, and
    a step no transaction in this block submitted is recorded
    unattributed. On the shadow's first advance a baseline row carries
    the spec it started from, so the ledger's replay
    (db.get_survival_ledger) can diff from the true initial text.

    The same attribution carries the design's `shadow_revision` receipt
    field: the revision the shadow took when it fed this transaction's
    unit exists only here, at commit, so the persisted rule_outcome
    record is re-recorded with it alongside the live spec-revision pair
    captured at apply.
    """
    steps = shadow.last_steps
    if not steps:
        # The block was snapshotted (an empty reset, or a reset whose
        # units were all consensus units) but fed no persist step.
        # Record a marker row anyway: db.ledger_feed_gaps treats a
        # canonical snapshot block with zero feed rows as a failed
        # or never-recorded feed write and labels the ledger
        # incomplete, so a legitimately step-less snapshot must be
        # distinguishable from that fault. The marker is a baseline
        # row (unit_text NULL); the ledger replay ignores baselines
        # after its first row.
        if not db.record_spec_unit_feeds(
                block.block_hash, block.header.block_number, [{
                    "unit_text": None, "tx_hash": None, "account": None,
                    "spec_text_after": shadow.normalized_text,
                }]):
            raise RuntimeError("could not persist spec unit feeds")
        return
    submissions = _shared_rule_submissions(block, next_snapshot)
    used = [False] * len(submissions)
    outcomes = (getattr(next_snapshot, "metadata", None) or {}).get(
        "rule_outcomes") or []
    outcome_by_hash = {h: r for h, r in outcomes if isinstance(r, dict)}
    rows = []
    if first_advance:
        rows.append({
            "unit_text": None, "tx_hash": None, "account": None,
            "spec_text_after": before_text,
        })
    enriched = []
    positional = len(steps) == len(submissions)
    for index, step in enumerate(steps):
        tx_hash = account = None
        if positional:
            tx_hash, account = submissions[index][0], submissions[index][1]
            used[index] = True
        else:
            for i, (sub_hash, sub_account, sub_unit) in enumerate(submissions):
                if not used[i] and sub_unit == step["unit"]:
                    used[i] = True
                    tx_hash, account = sub_hash, sub_account
                    break
        rows.append({
            "unit_text": step["unit"], "tx_hash": tx_hash,
            "account": account, "spec_text_after": step["text_after"],
        })
        if tx_hash is not None and step.get("revision_after") is not None:
            record = outcome_by_hash.get(tx_hash)
            if record is not None:
                enriched.append((tx_hash, {
                    **record,
                    "evidence": {
                        **(record.get("evidence") or {}),
                        "shadow_revision": step["revision_after"],
                    },
                }))
    if not db.record_spec_unit_feeds(
            block.block_hash, block.header.block_number, rows):
        raise RuntimeError("could not persist spec unit feeds")
    if enriched:
        db.record_rule_outcomes(
            block.block_hash, block.header.block_number, enriched)


def _stage_rule_unit(rule_text):
    """A rule text staged exactly as the engine stages it into the
    application-rules accumulation (`_preprocess_tau_spec_text`, raw text
    as fallback) -- so a journal-fed unit compares equal to the
    accumulation line and to a block submission's unit (see
    _shared_rule_submissions)."""
    try:
        return (_preprocess_tau_spec_text(rule_text) or rule_text).strip()
    except Exception:
        return (rule_text or "").strip()


def _journal_groups_after(cursor):
    """The durable committed journal's rule revisions after `cursor`,
    grouped per block: [{tip, height, units, last_seq}] in journal order.

    Accumulated REVISION entries carry shared-spec rule units; STEP
    entries do not change the spec. A RESET is its own group: main
    re-initializes the evaluator from the stored units at a governance
    activation, so replaying pre-reset revisions does NOT reproduce
    the post-reset spec (A,B,A collapses to A,B). The journal only ever
    holds the canonical chain (a reorg rebuilds it from genesis), so
    journal order is canonical order and no block-hash resolution is
    needed to replay it; the height is read from the blocks table for
    snapshot bookkeeping only.
    """
    import tau_journal as _tau_journal

    groups = []
    for row in db.committed_journal_entries_after(cursor):
        tip = row.get("tip")
        if row.get("kind") == _tau_journal.RESET:
            groups.append({
                "tip": tip,
                "height": db.get_block_number(tip) if tip else None,
                "units": [],
                "reset": True,
                "reset_units": [(_stage_rule_unit(text), bool(persist))
                                for text, persist in (row.get("units") or ())
                                if _stage_rule_unit(text)],
                "expected_outcomes": [],
                "last_seq": int(row["seq"]),
            })
            continue
        if row.get("kind") != _tau_journal.REVISION:
            continue
        if not row.get("accumulate") or not row.get("rule_text"):
            continue
        unit = _stage_rule_unit(row["rule_text"])
        if not unit:
            continue
        if groups and groups[-1]["tip"] == tip and not groups[-1].get("reset"):
            groups[-1]["units"].append(unit)
            groups[-1]["expected_outcomes"].append(row.get("outcome"))
            groups[-1]["last_seq"] = int(row["seq"])
        else:
            groups.append({
                "tip": tip,
                "height": db.get_block_number(tip) if tip else None,
                "units": [unit],
                "reset_units": [],
                "expected_outcomes": [row.get("outcome")],
                "last_seq": int(row["seq"]),
            })
    # Catch-up bound (review point 1): groups before the last RESET
    # cannot affect the post-reset spec -- the reset re-initializes
    # the shadow from the stored units -- so a restarted shadow does
    # not replay them. Its first commit therefore costs the journal
    # since the last reset, not the whole journal. Snapshots for
    # pre-reset heights are the ones persisted when those blocks
    # originally committed; a node that never recorded them answers
    # not_recorded there instead of reconstructing them.
    for index in range(len(groups) - 1, -1, -1):
        if groups[index].get("reset"):
            return groups[index:]
    return groups


def _memory_journal_units_for_block(block, next_snapshot, shadow):
    """This block's rule revisions from the in-process committed journal,
    or [] when they cannot be identified there.

    The journal is one record with two embodiments: durable
    (tau_journal_v1, written by the commit protocol under worker-backed
    authority) and in-process (tau_journal.committed(), written live by
    the in-process evaluator session). Where the durable table holds no
    revisions for this block, the block's execution lives only in the
    in-process journal, whose entries carry no block attribution -- so
    the block's share is identified positionally: this block's
    shared-spec submissions (from the snapshot's rule outcomes) must
    appear in the journal's accumulated REVISION entries as a contiguous
    run, in order, at or after the shadow's consumption cursor
    (`shadow.memory_cursor`). Consumption is monotonic and single-use:
    the cursor advances past the matched run, so each journal entry is
    attributed to exactly one block's step, in journal order. A resent
    unit is therefore a later entry -- its step is attributed to the
    resend's own block and transaction, never re-read as its first
    occurrence. Entries before the matched run (a discarded candidate's
    revisions, an apply whose recorder never ran) are skipped over and
    never fed. On no match nothing is fed and the cursor does not move:
    a shadow that cannot identify its block's revisions in the journal
    must record nothing rather than guess.
    """
    import tau_journal as _tau_journal

    submissions = _shared_rule_submissions(block, next_snapshot)
    if not submissions:
        return []
    wanted = [unit for _hash, _account, unit in submissions]
    # Cost bound (review point 1): entries before the consumption
    # cursor are counted, not re-staged, so a block's identification
    # work is O(unconsumed journal entries), not O(whole journal)
    # staged afresh per block.
    revisions = []
    seen = 0
    for entry in _tau_journal.committed().entries():
        if entry.kind != _tau_journal.REVISION or not entry.accumulate \
                or not entry.rule_text:
            continue
        if seen < shadow.memory_cursor:
            revisions.append(None)
        else:
            revisions.append(_stage_rule_unit(entry.rule_text))
        seen += 1
    if not revisions:
        # The in-process journal is not the embodiment in use here (the
        # durable journal is); nothing to identify.
        return []
    span = len(wanted)
    for start in range(shadow.memory_cursor, len(revisions) - span + 1):
        if revisions[start:start + span] == wanted:
            shadow.memory_cursor = start + span
            return wanted
    logger.warning(
        "shadow: in-process journal holds no run matching block #%s "
        "rule submissions; recording no snapshot for it",
        block.header.block_number,
    )
    return []


def _drop_shadow_after_failure() -> None:
    """Fail closed after a shadow recording failure (review point 1).

    Feeding is not idempotent and a driver that raised mid-group may
    already have consumed some of the group's units, so the shadow's
    state no longer provably matches its journal cursor. Retrying the
    group on the next block would re-feed those units -- a resend the
    chain never made -- and corrupt every later snapshot. The shadow
    is therefore dropped and marked unavailable: the view serves the
    last persisted snapshot (labelled with its height) or
    not_recorded, never a divergent text, until an explicit
    rebuild_shadow_from_journal() (the restart path) replays the
    journal into a fresh driver.
    """
    global _shadow_spec, _shadow_unavailable
    with _shadow_lock:
        _shadow_spec = None
        _shadow_unavailable = True


def _record_registry_snapshot(block, next_snapshot) -> None:
    """Best-effort registry-state snapshot for this block (review
    point 2), mirroring _record_rule_outcomes.

    The state is read from the block's own snapshot lifecycle manager
    -- the registry as this block's apply left it -- never from the
    tip tables, so the row describes this block even when recorded
    during a rebuild. Cost per block is O(registry size) to serialize
    and hash; storage is one hash row when the state is unchanged
    (db.record_registry_snapshot). A failure is logged and never
    reaches block commit: the registry half then answers
    not_recorded at that height (a newest snapshot older than the
    asked height is a recording gap, never served relabelled as
    that height's state); a stale tip snapshot falls back to the
    tip tables, labelled with the tip height.
    """
    try:
        lm = (getattr(next_snapshot, "metadata", None) or {}).get(
            "lifecycle_manager")
        if lm is None:
            return
        clauses = [
            {"acceptor_pubkey": acceptor, "target_stream": int(stream),
             "clause_body": body}
            for (acceptor, stream), body in sorted(
                lm.rule_offers.accepted_clauses.items())
        ]
        try:
            root = lm.rule_offers.clauses_root().hex()
        except Exception:
            root = None
        state = {
            "clauses": clauses,
            "rule_change_requests":
                lm.approval_requests.snapshot_rule_change_requests(),
            "rule_clauses_root": root,
        }
        db.record_registry_snapshot(
            block.block_hash, block.header.block_number, state)
    except Exception:
        logger.exception("could not record registry snapshot")


def _record_shadow_snapshot(block, next_snapshot) -> None:
    """Best-effort shadow advance + snapshot write, mirroring
    _record_rule_outcomes.

    Commit order and blocking (review point 1), stated plainly: this
    runs AFTER the block's durable commit and in-memory publish
    (_process_new_block_locked / _replay_chain record rule outcomes,
    then call this), synchronously, still under _chain_lock. Block
    apply therefore never waits on the shadow to decide or persist
    the block, and a slow or failed shadow cannot uncommit or corrupt
    it; what a slow shadow delays is the return of process_new_block
    and hence the NEXT block, by the cost of feeding this block's
    journal revisions (one driver feed + one get_current_spec per
    revision; a restarted shadow's first call additionally replays
    the journal groups since its cursor, bounded at the last RESET
    -- see _journal_groups_after). A failure withholds this block's
    snapshot and drops the shadow (see _drop_shadow_after_failure):
    fail-closed for the view, never for the chain.

    The feed source is the committed journal, never the accumulation:
    the accumulation dedups exact units, so a unit that was displaced
    and then submitted again (a resend) would never be re-fed, while the
    engine applied it again and runs it. The journal records every
    application in order, resends included, so the shadow fed from it
    tracks what the engine last applied.

    Durable embodiment first: every journal group after the shadow's
    cursor is fed in journal order. The current block's group is
    snapshotted and its steps persisted for the survival ledger (see
    _record_survival_feeds); an earlier group -- a restarted shadow
    catching up, or a state rebuild whose journal commit lands after
    the recorder runs -- is fed and snapshotted under its own block,
    without survival feeds: its steps belong to that block's recording,
    not this one's. Where the durable journal holds no group for this
    block, the block's revisions are identified in the in-process
    journal instead (see _memory_journal_units_for_block).
    """
    try:
        shadow = get_shadow_spec()
        if shadow is None:
            return
        if block.block_hash in shadow.journal_fed_blocks:
            # Already fed: journal feeding is not idempotent (a re-fed
            # unit is a resend), so a duplicate recording of the same
            # block must not feed its revisions a second time.
            return
        first_advance = not shadow.fed_units
        before_text = shadow.normalized_text
        fed_current = False
        for group in _journal_groups_after(shadow.journal_cursor):
            if group.get("reset"):
                snap = shadow.reset(
                    group["reset_units"],
                    height=group["height"]
                    if group["height"] is not None
                    else block.header.block_number,
                    block_hash=group["tip"] or block.block_hash,
                )
            else:
                snap = shadow.advance_journal(
                    group["units"],
                    height=group["height"]
                    if group["height"] is not None
                    else block.header.block_number,
                    block_hash=group["tip"] or block.block_hash,
                    expected_outcomes=group.get("expected_outcomes"),
                )
            if snap is not None and not db.record_spec_snapshot(
                    snap["block_hash"], snap["height"],
                    snap["shadow_revision"], snap["normalized_text"],
                    snap["sha256"]):
                raise RuntimeError("could not persist spec snapshot")
            shadow.journal_cursor = group["last_seq"]
            if group["tip"] == block.block_hash:
                fed_current = True
                shadow.journal_fed_blocks.add(block.block_hash)
                if snap is not None:
                    _record_survival_feeds(
                        block, next_snapshot, shadow, first_advance,
                        before_text)
        if fed_current:
            return
        units = _memory_journal_units_for_block(block, next_snapshot, shadow)
        if not units:
            return
        snap = shadow.advance_journal(
            units,
            height=block.header.block_number,
            block_hash=block.block_hash,
        )
        shadow.journal_fed_blocks.add(block.block_hash)
        if snap is not None:
            if not db.record_spec_snapshot(
                    snap["block_hash"], snap["height"],
                    snap["shadow_revision"], snap["normalized_text"],
                    snap["sha256"]):
                raise RuntimeError("could not persist spec snapshot")
            _record_survival_feeds(
                block, next_snapshot, shadow, first_advance, before_text)
    except Exception:
        logger.exception("could not record spec snapshot")
        _drop_shadow_after_failure()


def rebuild_shadow_from_journal():
    """Rebuild the shadow from sequence 0 over the committed journal and
    make it the node's shadow. Returns the rebuilt shadow (or None when
    no driver is available). The snapshots this produces are the same
    ones the incremental advance recorded -- that equality is the
    cross-node comparability claim of the design, and it is what a
    restart relies on instead of trusting process-local interpreter
    text.

    The durable journal is the source. Where it holds nothing (the
    in-process embodiment keeps the journal only in memory), the
    in-process journal's accumulated revisions are replayed as one
    group instead -- within one process that is the same record. Across
    a restart of such a node the journal is gone by its own design, and
    the rebuilt shadow tracks from the next recorded block.

    While the rebuild runs, the view answers from the persisted
    snapshots exactly as before it started: the rebuilt shadow is
    built locally and installed only after the replay completes, it
    writes no snapshot/feed rows itself, and getaccountrules never
    reads the in-memory shadow. A concurrent commit therefore still
    feeds the previously installed shadow (or records no snapshot
    when that shadow is unavailable); the installed rebuild's journal
    cursor then catches up over any group committed meanwhile at the
    next block. On divergence the shadow is dropped (fail closed)
    rather than leaving either the half-replayed or the previous
    shadow installed.
    """
    global _shadow_spec, _shadow_unavailable
    from consensus.shadow_spec import ShadowSpec

    factory = _shadow_driver_factory or _default_shadow_driver
    driver = factory()
    if driver is None:
        return None
    shadow = ShadowSpec(driver, driver_factory=factory)
    groups = _journal_groups_after(0)
    try:
        if groups:
            for group in groups:
                if group.get("reset"):
                    shadow.reset(
                        group["reset_units"],
                        height=group["height"] if group["height"] is not None else 0,
                        block_hash=group["tip"] or "",
                    )
                else:
                    shadow.advance_journal(
                        group["units"],
                        height=group["height"] if group["height"] is not None else 0,
                        block_hash=group["tip"] or "",
                        expected_outcomes=group.get("expected_outcomes"),
                    )
                shadow.journal_cursor = group["last_seq"]
        else:
            import tau_journal as _tau_journal

            units = [
                unit for unit in (
                    _stage_rule_unit(entry.rule_text)
                    for entry in _tau_journal.committed().entries()
                    if entry.kind == _tau_journal.REVISION and entry.accumulate
                    and entry.rule_text
                ) if unit
            ]
            if units:
                shadow.advance_journal(
                    units,
                    height=int(db.get_chain_state_value(
                        "canonical_head_number", "0") or 0),
                    block_hash=db.get_chain_state_value(
                        "canonical_head_hash", ""),
                )
                shadow.memory_cursor = len(units)
    except Exception:
        # A rebuild that diverges must not leave a half-replayed
        # shadow installed as the node's: drop it (fail closed) and
        # let the caller see the divergence.
        _drop_shadow_after_failure()
        raise
    with _shadow_lock:
        _shadow_spec = shadow
        _shadow_unavailable = False
    return shadow


def get_clauses_root() -> str | None:
    """The clause-registry root at the current tip, hex -- the registry
    half of the state hash, served beside the registry clauses in the
    getaccountrules view. Read from the COMMITTED lifecycle manager:
    while a state rebuild replays, that is the last committed head's
    manager, so the root describes the same head as the persisted
    tip tables the view's fallback serves -- never the half-replayed
    live manager."""
    try:
        return get_committed_lifecycle_manager(
        ).rule_offers.clauses_root().hex()
    except Exception:
        return None


def _shared_rule_budget_state(lm) -> dict:
    return {
        "limits": asdict(lm.shared_rule_limits),
        "count": lm.shared_rule_count,
        "nodes": lm.shared_rule_nodes,
    }


def _restore_shared_rule_budget(lm, missing) -> None:
    """Reload the shared-rule limits and counters, ignoring malformed rows."""
    raw = db.get_chain_state_value("shared_rule_limits", missing)
    if raw != missing:
        try:
            limits = json.loads(raw)
            err = validate_shared_rule_limits(limits)
            if err:
                raise ValueError(err)
            lm.shared_rule_limits = SharedRuleLimits(**limits)
        except (TypeError, ValueError):
            logger.warning("Ignoring malformed shared_rule_limits chain_state entry %r", raw)
    for key, attr in (
        ("shared_rule_count", "shared_rule_count"),
        ("shared_rule_nodes", "shared_rule_nodes"),
    ):
        raw = db.get_chain_state_value(key, missing)
        if raw == missing:
            continue
        try:
            value = int(raw)
            if value < 0:
                raise ValueError(raw)
            setattr(lm, attr, value)
        except (TypeError, ValueError):
            logger.warning("Ignoring malformed %s chain_state entry %r", key, raw)


def _canonical_state_kwargs(next_snapshot, *, head_hash, head_num) -> dict:
    """The canonical rows for a block, computed from its SNAPSHOT.

    From the snapshot rather than from the module globals, so the durable write
    can happen BEFORE memory is swapped: publishing memory first is how a node
    ends up serving a state its own disk does not have. Produces exactly what the
    old write-after-swap computed -- the swap merges transfer times and keeps the
    active consensus id unless the snapshot names one, and so does this.
    """
    meta = next_snapshot.metadata
    lm = meta["lifecycle_manager"]
    merged_ts = dict(_last_transfer_ts)
    merged_ts.update(meta.get("last_transfer_ts", {}) or {})
    app_rules = next_snapshot.tau_bytes.decode("utf-8", errors="ignore")
    return dict(
        head_hash=head_hash,
        head_num=head_num,
        balances=dict(meta["balances"]),
        sequences=dict(meta["sequence_numbers"]),
        application_rules=app_rules,
        consensus_rules=meta["consensus_rules_state"],
        active_consensus_id=meta.get("active_consensus_id", _active_consensus_id),
        pending_updates=_persistable_update_payloads(lm),
        votes=[{"update_id": uid.hex() if isinstance(uid, bytes) else uid,
                "voter_pubkey": p.hex() if isinstance(p, bytes) else p}
               for uid, ps in lm.votes.items() for p in ps],
        scheduled=[(h, uid.hex() if isinstance(uid, bytes) else uid)
                   for h, uid in lm.scheduled_updates],
        archival=[uid.hex() if isinstance(uid, bytes) else uid
                  for uid in lm.archival_updates],
        active_validators=sorted(normalize_validator_set(lm.active_validators)),
        # Governance-mutable consensus params and the rule-sharing / approval
        # books, on the block-apply path too -- omitting any of them leaves the
        # tables holding the previous block's rows while memory moved on.
        quorum_policy=lm.quorum_policy,
        rule_offers=lm.rule_offers.snapshot_offers(),
        rule_clauses=lm.rule_offers.clause_plan(),
        max_rule_txs_per_block=lm.max_rule_txs_per_block,
        shared_rule_budget=_shared_rule_budget_state(lm),
        approval_requests=lm.approval_requests.snapshot_requests(),
        rule_change_requests=lm.approval_requests.snapshot_rule_change_requests(),
        approval_slots_active=lm.approval_slots_active,
        retractable_transfers=_retractable_state(lm),
        eligibility_mode=lm.eligibility_mode,
        fee_beneficiary=lm.fee_beneficiary,
        last_transfer_ts=merged_ts,
    )


def _swap_in_memory_state(next_snapshot, block) -> None:
    """Publish a committed block's state to the module globals."""
    global _lifecycle_manager, _application_rules_state, _consensus_rules_state
    global _tau_engine_state_hash, _canonical_head_hash, _active_consensus_id
    with _balance_lock, _sequence_lock, _rules_lock:
        _balances.clear()
        _balances.update(next_snapshot.metadata["balances"])
        _sequence_numbers.clear()
        _sequence_numbers.update(next_snapshot.metadata["sequence_numbers"])
        _last_transfer_ts.update(next_snapshot.metadata.get("last_transfer_ts", {}) or {})

        _lifecycle_manager = next_snapshot.metadata["lifecycle_manager"]

        new_app_rules = next_snapshot.tau_bytes.decode('utf-8', errors='ignore')
        if new_app_rules != _application_rules_state:
            _application_rules_state = new_app_rules

        _consensus_rules_state = next_snapshot.metadata["consensus_rules_state"]
        if "active_consensus_id" in next_snapshot.metadata:
            _active_consensus_id = next_snapshot.metadata["active_consensus_id"]

        _tau_engine_state_hash = next_snapshot.state_hash
        _canonical_head_hash = block.block_hash


def _sweep_settled_block(block) -> Optional[Exception]:
    """Evict the rows that `block` settles. Returns the error: the caller
    raises it after the evaluator change. Call inside `admission_window`."""
    try:
        _evict_settled_from_mempool(
            compute_tx_hash(tx) for tx in (block.transactions or []) if isinstance(tx, dict))
    except Exception as exc:
        return exc
    return None


def _publish_block_state(next_snapshot, block) -> Optional[Exception]:
    """Publish accounts and remove settled rows before admission can insert."""
    with admission_window():
        _swap_in_memory_state(next_snapshot, block)
        return _sweep_settled_block(block)


def _sync_inprocess_consensus(prepared) -> None:
    """Keep the in-process interpreter's consensus unit current.

    With worker-backed authority the in-process interpreter only answers the
    header and eligibility fallbacks, which need the consensus rules and nothing
    else, so no revision is fed to it; it is reloaded when the active consensus
    text changed. Without authority the block's revisions are fed in order, and
    a RESET in the delta re-initializes it first.
    """
    import tau_journal as _tau_journal

    if getattr(tau_manager, "tau_test_mode", False):
        return
    if getattr(tau_manager, "tau_direct_interface", None) is None:
        return
    if tau_authority.owner().enabled:
        if _inprocess_consensus_stale():
            reload_consensus_interpreter_from_state(source_prefix="advisory_sync")
        return
    entries = list(prepared.journal_delta)
    reset_at = _tau_journal.last_reset_index(entries)
    texts = []
    if reset_at is not None:
        texts = [text for text, _persist in entries[reset_at].units]
        entries = entries[reset_at + 1:]
    texts.extend(
        entry.rule_text for entry in entries
        if entry.kind == _tau_journal.REVISION and entry.rule_text
    )
    try:
        if reset_at is not None:
            with open(config.TAU_PROGRAM_FILE, "r", encoding="utf-8", errors="replace") as f:
                tau_manager.restore_full_tau_spec(f.read())
        for text in texts:
            tau_manager.communicate_with_tau(
                rule_text=text, target_output_stream_index=0,
                source="advisory_mirror", apply_rules_update=False,
                wait_for_ready=False,
            )
    except Exception as exc:
        logger.warning(
            "[BLOCKCHAIN] advisory mirror could not take a committed revision "
            "(%s); admission estimates may be stale until it is rebuilt", exc,
        )


def process_new_block(block: Block) -> bool:
    """
    Standard network/import block ingestion path.
    Enforces strict derivation, verification, and pure simulation before persistence.

    Holds `_chain_lock` for the whole attempt: the head read, the durable commit
    and the in-memory state swap must be one critical section, or a second
    writer slips in between them and both blocks claim the same height.
    Reentrant, so the local producer (which already holds it for the whole
    round) passes straight through.
    """
    with _chain_lock:
        return _process_new_block_locked(block)


def _process_new_block_locked(block: Block) -> bool:
    """`process_new_block` body. Callers must hold `_chain_lock`."""
    global _lifecycle_manager, _application_rules_state, _consensus_rules_state, _tau_engine_state_hash, _canonical_head_hash, _active_consensus_id
    from errors import TauTestnetError, BlockchainBug, EvaluatorLost
    import db
    
    try:
        body_ok, body_reason = block.verify_body()
        if not body_ok:
            logger.error(
                "[BLOCKCHAIN] Block #%s rejected: its body does not match its header (%s).",
                block.header.block_number, body_reason,
            )
            return False

        current_head = db.get_canonical_head()
        current_head_hash = current_head.get('block_hash') if current_head else ''
        
        # Fast path: cleanly extends the canonical chain
        if block.header.previous_hash == current_head_hash or current_head_hash == '':
            parent_block_data = db.get_block_by_hash(current_head_hash) if current_head_hash else None
            from consensus.state import TauStateSnapshot, compute_consensus_state_hash
            engine = TauConsensusEngine()
            
            # 1. Load Canonical Parent Snapshot natively
            app_rules = (_application_rules_state or "").encode('utf-8')
            cons_rules = (_consensus_rules_state or "").encode('utf-8')
            acc_hash = compute_accounts_hash(_balances, _sequence_numbers)
            meta_hash = _lifecycle_manager.consensus_meta_hash()
            state_hash = compute_consensus_state_hash(cons_rules, app_rules, acc_hash, meta_hash)
            
            parent_snapshot = TauStateSnapshot(
                state_hash=state_hash,
                tau_bytes=app_rules,
                metadata={
                    "source": "chain_state",
                    "balances": _balances,
                    "sequence_numbers": _sequence_numbers,
                    "last_transfer_ts": _last_transfer_ts,
                    "lifecycle_manager": _lifecycle_manager,
                    "active_consensus_id": _active_consensus_id,
                    "consensus_rules_state": _consensus_rules_state,
                }
            )

            # 2. Derive Active consensus / execute with compatibility for tests that
            # still monkeypatch the legacy engine surface.
            active_view = None
            if hasattr(engine, "derive_active_consensus"):
                active_view = engine.derive_active_consensus(parent_snapshot, block.header.block_number)

            proof_ok = getattr(block, "verify_consensus_proof", lambda: True)()
            try:
                try:
                    if active_view is not None:
                        verify_ok = engine.verify_block_header(active_view, block, {"proof_ok": proof_ok})
                    else:
                        verify_ok = engine.verify_block_header(block)
                except TypeError:
                    verify_ok = engine.verify_block_header(block)
            except Exception as exc:
                if not is_local_apply_error(exc):
                    raise
                logger.error(
                    "[BLOCKCHAIN] Block #%s: the header check stopped on a node-local "
                    "error (%s: %s); not accepted now",
                    block.header.block_number, type(exc).__name__, exc,
                )
                return False

            if not verify_ok:
                logger.error(f"[BLOCKCHAIN] Block #{block.header.block_number} failed network verification.")
                return False

            valid_ts, ts_reason = _validate_block_timestamp(block, parent_block_data)
            if not valid_ts:
                logger.error(f"[BLOCKCHAIN] Block #{block.header.block_number} timestamp invalid: {ts_reason}")
                return False

            # Fee model: fees are emitted by the consensus rules on Tau
            # stream o9 — unknowable without Tau. Defer (retry/resync
            # later) rather than validate user_tx blocks on guessed fees.
            has_user_tx = any(
                isinstance(tx, dict)
            and tx.get("tx_type", "user_tx") in TAU_EVALUATING_TX_TYPES
                for tx in (block.transactions or [])
            )
            # With worker-backed authority this gate does not apply: a locally
            # mined block arrives while the authority is LENT to its own
            # proposal, and a received block gets a proposal built from the
            # committed journal, which reports unavailability itself.
            if (has_user_tx and not tau_authority.owner().enabled
                    and not tau_manager.tau_ready.wait(timeout=5)):
                logger.error(
                    "[BLOCKCHAIN] Tau unavailable; deferring block #%s (cannot evaluate fees for user transactions).",
                    block.header.block_number,
                )
                return False

            # Snapshot the consensus rule BEFORE apply so we can detect a
            # governance activation and reload the live interpreter to the single
            # new revision afterwards (see reload_consensus_interpreter_from_state).
            _cons_rules_before = _consensus_rules_state

            # 4. Obtain the block's evaluation.
            #
            # With worker-backed authority there is ONE protocol for every block,
            # mined here or received: a proposal evaluates it, the result is
            # frozen into a PreparedBlockCommit, and that exact artifact is
            # committed and its worker promoted. A locally mined block arrives
            # with its proposal already built; a received one gets a proposal
            # built from the committed anchor. Past that point the two are
            # indistinguishable -- there is no "mined block commit path" and
            # "imported block commit path" with different Tau semantics.
            _owner = tau_authority.owner()
            _enabled = _owner.enabled
            _prepared = None
            _proposal = None
            _execution_id = None
            apply_result = None
            try:
                _execution_id = tau_commit.block_execution_id(
                    parent=block.header.previous_hash,
                    height=block.header.block_number,
                    timestamp=block.header.timestamp,
                    proposer=block.header.proposer_pubkey,
                    transactions=block.transactions,
                    consensus_context=(active_view.consensus_rules or ""
                                       if active_view is not None else ""),
                )
            except Exception:
                logger.debug("[BLOCKCHAIN] could not compute the execution id",
                             exc_info=True)

            # 4a. A locally built block: claim the artifact its miner left, once.
            # Claiming is destructive, so no second attempt and no later block can
            # see it. A mismatch disposes it whole -- a mismatched artifact's worker
            # is never partially reused.
            _artifact = (tau_commit.registry().claim(_execution_id)
                         if _execution_id is not None else None)
            if _artifact is not None:
                _prepared, _proposal = _artifact
                try:
                    _prepared.verify(proposal=_proposal, execution_id=_execution_id)
                    if (getattr(block.header, "state_hash", "")
                            and _prepared.next_snapshot.state_hash
                            != block.header.state_hash):
                        raise tau_commit.PreparedCommitMismatch(
                            "the artifact's resulting state is not the one the "
                            "block commits to"
                        )
                    next_snapshot = _prepared.next_snapshot
                    logger.info(
                        "[BLOCKCHAIN] block #%s reuses its own evaluation "
                        "(execution %s)", block.header.block_number,
                        _execution_id[:12],
                    )
                except Exception as exc:
                    logger.warning(
                        "[BLOCKCHAIN] commit artifact for block #%s rejected "
                        "(%s); evaluating the block instead",
                        block.header.block_number, exc,
                    )
                    _dispose_quietly(_proposal)
                    _prepared = _proposal = None

            if _prepared is None and _enabled:
                # 4b. No usable artifact: evaluate the block in a proposal built
                # from the committed anchor. For a received block this is THE
                # verification -- the state hash check below compares the
                # proposal's result against the block's claim.
                _candidates = [
                    (tx.get("operations") or {}).get("0")
                    for tx in (block.transactions or [])
                    if isinstance(tx, dict)
                    and isinstance((tx.get("operations") or {}).get("0"), str)
                ]
                _label = f"block-{block.header.block_number}"
                try:
                    with tau_proposal.boundary(label=_label):
                        _proposal = _owner.build_proposal(
                            candidate_rules=_candidates, label=_label,
                        )
                        _proposal.budget = config.VALIDATION_CEILING
                except Exception as exc:
                    logger.error(
                        "[BLOCKCHAIN] cannot evaluate block #%s: the authoritative "
                        "evaluator is unavailable (%s)",
                        block.header.block_number, exc,
                    )
                    return False
                try:
                    with tau_proposal.boundary(_proposal, label="process_new_block"), \
                            tau_manager.reexec_on_width_overflow():
                        apply_result = engine.apply_block(
                            active_view, block, parent_snapshot,
                            session=_proposal.session, proposal=_proposal,
                        )
                        if _proposal.dirty:
                            # A rejection in the last transaction; nothing followed
                            # it to trigger the rebuild, and the artifact must name
                            # a worker that corresponds to the accepted journal.
                            _proposal.reconstruct()
                        next_snapshot = apply_result.next_snapshot
                        _prepared = tau_commit.PreparedBlockCommit.freeze(
                            _proposal, execution_id=_execution_id,
                            next_snapshot=next_snapshot,
                            parent_tip_id=block.header.previous_hash,
                        )
                except FeeRuleError as exc:
                    logger.error(
                        "[BLOCKCHAIN] Fee rule failure applying block #%s: %s",
                        block.header.block_number, exc,
                    )
                    _dispose_quietly(_proposal)
                    return False
                except GovernanceActivationError as exc:
                    logger.error(
                        "[BLOCKCHAIN] Governance activation failed for block #%s: %s",
                        block.header.block_number, exc,
                    )
                    _dispose_quietly(_proposal)
                    return False
                except ValueError as exc:
                    logger.error(
                        "[BLOCKCHAIN] Block #%s refused: %s: %s",
                        block.header.block_number, type(exc).__name__, exc,
                    )
                    _dispose_quietly(_proposal)
                    return False
                except Exception as exc:
                    # Operational: the proposal could not be evaluated or frozen.
                    # Nothing is durable yet, so the block is simply not accepted
                    # now; it is not judged invalid.
                    if isinstance(exc, EvaluatorLost) and exc.timed_out:
                        logger.error(
                            "[BLOCKCHAIN] block #%s: transaction %s exceeded the %ss "
                            "validation ceiling; not accepted now",
                            block.header.block_number, _overrun_tx(block, exc.tx_id),
                            config.VALIDATION_CEILING,
                        )
                    else:
                        logger.error(
                            "[BLOCKCHAIN] could not evaluate block #%s: %s",
                            block.header.block_number, exc,
                        )
                    _dispose_quietly(_proposal)
                    return False
            elif _prepared is None:
                # NOT enabled -- the explicitly requested mock/test configuration,
                # where there is no native engine to be authoritative about. The
                # path that shipped, unchanged.
                if active_view is not None and hasattr(engine, "apply_block"):
                    try:
                        apply_result = engine.apply_block(active_view, block, parent_snapshot)
                    except FeeRuleError as exc:
                        # Voted consensus rules emitted an invalid fee (o9).
                        # Strict: reject/defer rather than guess.
                        logger.error(
                            "[BLOCKCHAIN] Fee rule failure applying block #%s: %s",
                            block.header.block_number, exc,
                        )
                        return False
                    except GovernanceActivationError as exc:
                        # e.g. a delta that would empty the validator set:
                        # reject the block instead of crashing ingestion.
                        logger.error(
                            "[BLOCKCHAIN] Governance activation failed for block #%s: %s",
                            block.header.block_number, exc,
                        )
                        return False
                    except ValueError as exc:
                        logger.error(
                            "[BLOCKCHAIN] Block #%s refused: %s: %s",
                            block.header.block_number, type(exc).__name__, exc,
                        )
                        return False
                    except Exception as exc:
                        if not is_local_apply_error(exc):
                            raise
                        logger.error(
                            "[BLOCKCHAIN] could not evaluate block #%s: node-local "
                            "error (%s: %s); not accepted now",
                            block.header.block_number, type(exc).__name__, exc,
                        )
                        return False
                    next_snapshot = apply_result.next_snapshot
                else:
                    temp_balances = dict(_balances)
                    temp_sequences = dict(_sequence_numbers)
                    exec_result = engine.apply(
                        parent_snapshot,
                        block.transactions,
                        block.header.timestamp,
                        target_balances=temp_balances,
                        target_sequences=temp_sequences,
                    )
                    next_app_rules = exec_result.snapshot.tau_bytes.decode('utf-8', errors='ignore')
                    next_cons_rules = _consensus_rules_state
                    next_acc_hash = compute_accounts_hash(temp_balances, temp_sequences)
                    next_meta_hash = _lifecycle_manager.consensus_meta_hash()
                    next_state_hash = block.header.state_hash or compute_consensus_state_hash(
                        next_cons_rules.encode('utf-8'),
                        next_app_rules.encode('utf-8'),
                        next_acc_hash,
                        next_meta_hash,
                    )
                    next_snapshot = TauStateSnapshot(
                        state_hash=next_state_hash,
                        tau_bytes=exec_result.snapshot.tau_bytes,
                        metadata={
                            "balances": temp_balances,
                            "sequence_numbers": temp_sequences,
                            "last_transfer_ts": dict(_last_transfer_ts),
                            "lifecycle_manager": _lifecycle_manager,
                            "consensus_rules_state": next_cons_rules,
                        },
                    )
            

            # 5. Invariant Checks
            # The generated state hash MUST match the block's claim exactly. For a
            # received block evaluated in a proposal, this is the verification.
            if getattr(block.header, 'state_hash', "") and next_snapshot.state_hash != block.header.state_hash:
                 logger.error(f"[BLOCKCHAIN] State hash mismatch for extending block #{block.header.block_number}")
                 _dispose_quietly(_proposal)
                 return False

            # 6. Persist.
            _canonical_rows = _canonical_state_kwargs(
                next_snapshot, head_hash=block.block_hash,
                head_num=block.header.block_number,
            )
            if _enabled and _prepared is not None:
                # Durable FIRST, as ONE transaction: the block row, the journal
                # delta, the exact-id allocator delta, the canonical snapshot and
                # the commit record. Memory second. Publishing memory before the
                # durable write succeeds is how a node ends up serving a state its
                # own disk does not have.
                try:
                    _commit_outcome = db.commit_prepared_block(
                        execution_id=_prepared.execution_id,
                        tip=block.block_hash,
                        parent=block.header.previous_hash,
                        journal_entries=[tau_commit._entry_row(e)
                                         for e in _prepared.journal_delta],
                        # the base the artifact was recorded on, so a journal
                        # that moved since is refused rather than appended to
                        expected_journal_seq=_prepared.journal_base_seq,
                        allocation_delta=_prepared.allocation,
                        expected_epoch=_prepared.allocator_base_digest,
                        journal_head=_prepared.journal_final_head,
                        allocator_digest=_prepared.allocator_final_digest,
                        plan_id=_prepared.representation_plan_id,
                        plan_json=_prepared.representation_plan_json,
                        spec_revision=_prepared.proposal_spec_revision,
                        time_point=_prepared.proposal_time_point,
                        canonical=_canonical_rows,
                        block=block,
                    )
                except Exception as exc:
                    # One transaction: nothing durable happened. Discard.
                    logger.error(
                        "[BLOCKCHAIN] commit of block #%s failed; nothing was "
                        "persisted: %s", block.header.block_number, exc,
                    )
                    _dispose_quietly(_proposal)
                    return False

                if _commit_outcome.get("committed"):
                    _sweep_error = _publish_block_state(next_snapshot, block)
                    # The previous evaluator is obsolete the instant persistence
                    # succeeds, so it goes out of service BEFORE promotion can
                    # fail. Otherwise a failed promotion leaves the node serving a
                    # worker that describes the state before this block.
                    _owner.mark_unavailable(
                        f"superseded by committed block {block.block_hash[:12]}"
                    )
                    try:
                        _owner.promote(_proposal, _prepared)
                    except Exception as exc:
                        # COMMITTED_BUT_UNAVAILABLE. The block stays committed; the
                        # node cannot serve it until it is reconstructed, and must
                        # never answer from the superseded evaluator.
                        logger.error(
                            "[BLOCKCHAIN] block #%s is committed but its evaluator "
                            "could not be promoted: %s",
                            block.header.block_number, exc,
                        )
                        _owner.mark_unavailable(f"promotion failed: {exc}")
                        _dispose_quietly(_proposal)
                    _sync_inprocess_consensus(_prepared)
                    # A context pre-built for admission describes the state
                    # before this block. Best effort; never raises.
                    tau_admission.committed()
                else:
                    with admission_window():
                        _sweep_error = _sweep_settled_block(block)
                    logger.info(
                        "[BLOCKCHAIN] block #%s was already committed (%s)",
                        block.header.block_number, _prepared.execution_id[:12],
                    )
                    _dispose_quietly(_proposal)
            else:
                # Not enabled. An artifact reused here has no promotion to go to --
                # the authority is the in-process interpreter -- so its worker is
                # disposed rather than leaked. Durable FIRST, as one transaction:
                # the block row and the canonical snapshot. Memory second.
                # Publishing memory before the durable write succeeds is how a
                # node ends up serving a state its own disk does not have.
                _dispose_quietly(_proposal)
                try:
                    db.commit_block_and_canonical_state(block, canonical=_canonical_rows)
                except Exception as exc:
                    # One transaction: nothing durable happened. Discard.
                    logger.error(
                        "[BLOCKCHAIN] commit of block #%s failed; nothing was "
                        "persisted: %s", block.header.block_number, exc,
                    )
                    return False
                _sweep_error = _publish_block_state(next_snapshot, block)

            _record_retractable_events(block, next_snapshot)
            _record_rule_outcomes(block, next_snapshot)
            _record_registry_snapshot(block, next_snapshot)
            _record_shadow_snapshot(block, next_snapshot)

            # Governance activation just changed the active consensus rule: rebuild
            # the live interpreter to that single revision (matching a restart)
            # instead of leaving the i0-accumulated conjunction in place. Done
            # outside the rule/balance locks; a no-op when the rule is unchanged.
            if _consensus_rules_state != _cons_rules_before:
                reload_consensus_interpreter_from_state(source_prefix="activation")

            if _sweep_error is not None:
                raise _sweep_error
            return True
        else:
            # Reorg or Orphan Path (delegates to legacy ingest and rebuild)
            res = ingest_block(block)
            if res.status == "added":
                maybe_update_canonical_head()
                return True
            return False

    except Exception as e:
        if isinstance(e, TauTestnetError):
            raise
        logger.error(f"[BLOCKCHAIN_BUG] Unhandled exception in process_new_block: {e}", exc_info=True)
        raise BlockchainBug(f"Unhandled exception in process_new_block: {e}") from e

def _rebuild_state_from_blockchain_internal(start_block=0, path_hashes=None):
    """
    Rebuilds or updates the chain state by replaying transactions from the database.
    If start_block is 0, it clears existing state.
    """
    with ExitStack() as publication:
        with _committed_state_held():
            try:
                return _replay_chain(start_block, path_hashes)
            finally:
                publication.enter_context(admission_window())


def _replay_chain(start_block, path_hashes):
    print(f"[INFO][chain_state] Starting blockchain state reconstruction from block {start_block}...")
    global _canonical_head_hash, _tau_engine_state_hash, _application_rules_state, _consensus_rules_state
    global _active_consensus_id, _lifecycle_manager

    # With worker-backed authority a rebuild goes through the SAME commit
    # protocol as live blocks: every replayed block is evaluated in a proposal,
    # its journal delta and commit record made durable, and its worker promoted.
    # Replaying on the in-process interpreter instead would quietly make that
    # interpreter the authority again -- the second source of truth.
    _owner = tau_authority.owner()
    _enabled = _owner.enabled
    if _enabled and start_block != 0:
        return RebuildResult(
            ok=False, stopped_at_block=start_block,
            reason="an incremental rebuild cannot be expressed on the committed "
                   "journal; rebuild from genesis",
        )
    
    if start_block == 0:
        # Clear current state for a full rebuild
        with _balance_lock, _sequence_lock, _rules_lock:
            _balances.clear()
            _sequence_numbers.clear()
            _last_transfer_ts.clear()
            # Re-seed genesis rule text (the reorg path replays only the new
            # suffix, not the genesis block, so these would otherwise be lost
            # and the replayed state hash would diverge from the mined chain).
            _application_rules_state = _genesis_application_rules
            _consensus_rules_state = _genesis_consensus_rules
            _active_consensus_id = "tau_poa_v1"
            # Re-seed the genesis validator set + quorum policy so a rebuilt
            # node verifies blocks against the correct PoA set (governance
            # updates in replayed blocks mutate from this baseline).
            _lifecycle_manager = ConsensusLifecycleManager(
                active_validators=list(_genesis_active_validators)
            )
            _lifecycle_manager.quorum_policy = _genesis_vote_quorum
            _lifecycle_manager.eligibility_mode = _genesis_eligibility_mode
            _lifecycle_manager.fee_beneficiary = _genesis_fee_beneficiary
            _lifecycle_manager.faucet_amount = _genesis_faucet_amount
            if _genesis_approval_slots_active:
                _lifecycle_manager.activate_approval_slots()
            _lifecycle_manager.recompute_approval_threshold()
            _tau_engine_state_hash = ""
            _canonical_head_hash = ''
        print("[INFO][chain_state] Cleared existing in-memory state for full rebuild.")

        if _enabled:
            import db as _db
            try:
                _db.reset_committed_journal()
                _owner.rebuild_genesis(_db.get_genesis_hash() or None)
            except Exception as exc:
                logger.error("[chain_state] rebuild could not re-commit genesis: %s", exc)
                return RebuildResult(ok=False, stopped_at_block=0,
                                     reason=f"genesis re-commit failed: {exc}")

        # Reset the live Tau interpreter to the genesis consensus spec before
        # replay. `engine.apply_block` routes activation revisions through `i0`
        # against the live interpreter, so replaying activated blocks against
        # an arbitrary current spec would stack revisions and produce a
        # divergent post-state. Reorgs always reach this branch via
        # `reorg_to -> _rebuild_state_from_blockchain_internal(0, ...)`.
        if tau_manager.tau_ready.is_set():
            try:
                with open(config.TAU_PROGRAM_FILE, "r", encoding="utf-8", errors="replace") as f:
                    genesis_spec_text = f.read()
                tau_manager.restore_full_tau_spec(genesis_spec_text)
                # `genesis.tau` is the application program only (o0..); it does
                # NOT define the consensus streams o6/o7. Replay the genesis-
                # derived restore plan (consensus rules first, then application
                # units + builtin rules) so the replay interpreter matches a
                # freshly-started node. Without this, `verify_block_header`'s
                # `o6 = i10` query hits an undefined o6 -> 0 and every synced
                # block is rejected ("Block #N rejected by Tau rules (o6: 0)").
                # `_consensus_rules_state` / `_application_rules_state` were just
                # re-seeded to their genesis values above, so use_persisted_state
                # here yields exactly the genesis baseline (block-derived rule
                # updates are re-applied by the per-block replay that follows).
                if tau_authority.owner().enabled:
                    replay_advisory_restore_plan(source_prefix="rebuild")
                else:
                    replay_tau_restore_plan(
                        get_tau_restore_plan(use_persisted_state=True),
                        source_prefix="rebuild",
                    )
                print(f"[INFO][chain_state] Reset live Tau interpreter to {config.TAU_PROGRAM_FILE} + genesis consensus/builtin rules for replay.")
            except Exception:
                logger.exception("Failed to reset Tau interpreter before rebuild; replay activation determinism is not guaranteed.")

        # Initialize genesis state from the loaded genesis artifact so rebuild
        # matches load_genesis exactly (multi-account aware). Fallbacks: read
        # data/genesis.json directly, else the legacy hardcoded seed (tests).
        seed_accounts = dict(_genesis_accounts_state)
        if not seed_accounts:
            genesis_path = os.path.join(os.path.dirname(__file__), "data", "genesis.json")
            try:
                with open(genesis_path, "r", encoding="utf-8") as f:
                    seed_accounts = {
                        k: int(v) for k, v in json.load(f).get("accounts_state", {}).items()
                    }
            except Exception:
                seed_accounts = {}
        with _balance_lock, _sequence_lock:
            if seed_accounts:
                _balances.update(seed_accounts)
                for addr in seed_accounts:
                    _sequence_numbers.setdefault(addr, 0)
                print(f"[INFO][chain_state] Initialized {len(seed_accounts)} genesis account(s) from artifact.")
            else:
                _balances[GENESIS_ADDRESS] = GENESIS_BALANCE
                print(f"[INFO][chain_state] Initialized genesis balance: {GENESIS_ADDRESS[:10]}... = {GENESIS_BALANCE}")

    import db
    if path_hashes is not None:
        block_rows = [db.get_block_by_hash(h) for h in path_hashes]
        block_rows = [b for b in block_rows if b is not None]
    else:
        # Get all blocks from database, ordered by block number
        block_rows = db.get_canonical_blocks_at_or_after_height(start_block)
    
    if not block_rows:
        print(f"[INFO][chain_state] No new blocks found since block {start_block -1}. State is up to date.")
        return RebuildResult(ok=True)

    print(f"[INFO][chain_state] Found {len(block_rows)} blocks to replay.")

    total_transactions_processed = 0
    last_block_number = start_block - 1
    
    # Process each block in chronological order
    # Process each block in chronological order
    for block_idx, block_data in enumerate(block_rows):
        try:
            # block_data is already a dict from db.get_canonical_blocks_at_or_after_height
            block_number = block_data['header']['block_number']
            block_hash = block_data['block_hash'][:16] + "..."
            transactions = block_data.get('transactions', [])
            
            print(f"[INFO][chain_state] Processing block #{block_number} ({block_hash}) with {len(block_data.get('transactions', []))} transactions")
            
            block = Block.from_dict(block_data)
            engine = TauConsensusEngine()
            
            # 1. Load Parent Snapshot
            app_rules = (_application_rules_state or "").encode('utf-8')
            cons_rules = (_consensus_rules_state or "").encode('utf-8')
            acc_hash = compute_accounts_hash(_balances, _sequence_numbers)
            meta_hash = _lifecycle_manager.consensus_meta_hash()
            state_hash = compute_consensus_state_hash(cons_rules, app_rules, acc_hash, meta_hash)
            
            # Build input parent_snapshot natively utilizing runtime state
            parent_snapshot = TauStateSnapshot(
                state_hash=state_hash,
                tau_bytes=app_rules,
                metadata={
                    "source": "chain_state",
                    "balances": _balances,
                    "sequence_numbers": _sequence_numbers,
                    "last_transfer_ts": _last_transfer_ts,
                    "lifecycle_manager": _lifecycle_manager,
                    "active_consensus_id": _active_consensus_id,
                    "consensus_rules_state": _consensus_rules_state,
                }
            )

            # 2. Derive Active Consensus
            active_view = engine.derive_active_consensus(parent_snapshot, block_number)
            
            # 3. Verify Block Header
            # proof_ok skips the signature re-check: ingest and process_new_block verified it before the row was stored.
            # o6/o7 still run.
            # Under worker-backed authority they run on the advisory evaluator, so a down interpreter is no reason to skip.
            try:
                if _enabled:
                    if block_number == 0:
                        # Genesis has no proof. Its identity anchors it.
                        if block.block_hash != db.get_genesis_hash():
                            print("[ERROR][chain_state] Block #0 is not the genesis block. Aborting rebuild!")
                            return RebuildResult(ok=False, stopped_at_block=0,
                                                 reason="block 0 does not match the genesis hash")
                    elif not engine.verify_block_header(active_view, block, {"proof_ok": True}):
                        print(f"[ERROR][chain_state] Block #{block_number} verification failed. Aborting rebuild!")
                        return RebuildResult(ok=False, stopped_at_block=block_number,
                                             reason="header verification failed")
                elif tau_manager.tau_ready.is_set():
                    if not engine.verify_block_header(active_view, block, {"proof_ok": True}):
                        print(f"[ERROR][chain_state] Block #{block_number} verification failed. Aborting rebuild!")
                        return RebuildResult(ok=False, stopped_at_block=block_number,
                                             reason="header verification failed")
                else:
                    print(f"[WARN][chain_state] Tau unavailable during rebuild; skipping header verification for block #{block_number}.")
            except Exception as exc:
                if not is_local_apply_error(exc):
                    raise
                reason = (f"header check stopped by a node-local error: "
                          f"{type(exc).__name__}: {exc}")
                print(f"[ERROR][chain_state] Block #{block_number}: {reason}. Aborting rebuild!")
                return RebuildResult(ok=False, stopped_at_block=block_number, reason=reason)
            
            # 4. Execute Core Block Application Natively
            _proposal = None
            try:
                if _enabled:
                    _candidates = [
                        (tx.get("operations") or {}).get("0")
                        for tx in (block.transactions or [])
                        if isinstance(tx, dict)
                        and isinstance((tx.get("operations") or {}).get("0"), str)
                    ]
                    _label = f"rebuild-{block_number}"
                    with tau_proposal.boundary(label=_label):
                        _proposal = _owner.build_proposal(
                            candidate_rules=_candidates, label=_label)
                    with tau_proposal.boundary(_proposal, label="rebuild"), \
                            tau_manager.reexec_on_width_overflow():
                        apply_result = engine.apply_block(
                            active_view, block, parent_snapshot, replay_mode=True,
                            session=_proposal.session, proposal=_proposal,
                        )
                        if _proposal.dirty:
                            _proposal.reconstruct()
                else:
                    apply_result = engine.apply_block(active_view, block, parent_snapshot, replay_mode=True)
            except FeeRuleError as e:
                _dispose_quietly(_proposal)
                print(f"[ERROR][chain_state] Fee rule failure replaying block #{block_number}: {e}")
                return RebuildResult(ok=False, stopped_at_block=block_number,
                                     reason=f"fee rule failure: {e}")
            except Exception as e:
                if not _enabled:
                    raise
                _dispose_quietly(_proposal)
                print(f"[ERROR][chain_state] Could not evaluate block #{block_number} during rebuild: {e}")
                return RebuildResult(ok=False, stopped_at_block=block_number,
                                     reason=f"evaluation failed: {e}")
            next_snapshot = apply_result.next_snapshot
            
            # 5. Execute Required Invariant Replay Checks (comparing state hashes)
            # Block 0 is exempt by design, not to paper over a hash mismatch:
            # genesis accounts/rules are seeded axiomatically above (and in
            # load_genesis), but block 0 carries an empty tx list, so its state
            # is not reconstructible by replaying its own contents. The genesis
            # meta-hash recipe is unified with the runtime (gen_genesis.py and
            # ConsensusLifecycleManager.consensus_meta_hash both use
            # host_contract={} + the pinned vote_quorum), so the parent snapshot
            # built at line ~761 already matches block 0's embedded state_hash;
            # this guard simply skips re-deriving it from the empty block body.
            if block_number != 0 and getattr(block.header, 'state_hash', "") not in ("", "0"*64) and next_snapshot.state_hash != block.header.state_hash:
                 # Legacy blocks generated prior to Phase 2 might lack this.
                 print(f"[ERROR][chain_state] Block #{block_number} state_hash invariant mismatch!")
                 print(f"  Computed: {next_snapshot.state_hash}\n  Block: {block.header.state_hash}")
                 _dispose_quietly(_proposal)
                 return RebuildResult(ok=False, stopped_at_block=block_number,
                                      computed_hash=next_snapshot.state_hash,
                                      stored_hash=block.header.state_hash,
                                      reason="state_hash invariant mismatch")

            _record_retractable_events(block, next_snapshot)
            _record_rule_outcomes(block, next_snapshot)
            _record_registry_snapshot(block, next_snapshot)
            _record_shadow_snapshot(block, next_snapshot)

            if _enabled:
                # The block's evaluator history becomes durable exactly as a live
                # block's does. Canonical rows are written once, by the caller, for
                # the head the rebuild actually reached.
                try:
                    _execution_id = tau_commit.block_execution_id(
                        parent=block.header.previous_hash,
                        height=block.header.block_number,
                        timestamp=block.header.timestamp,
                        proposer=block.header.proposer_pubkey,
                        transactions=block.transactions,
                        consensus_context=active_view.consensus_rules or "",
                    )
                    with tau_proposal.boundary(_proposal, label="rebuild"):
                        _prepared = tau_commit.PreparedBlockCommit.freeze(
                            _proposal, execution_id=_execution_id,
                            next_snapshot=next_snapshot,
                            parent_tip_id=block.header.previous_hash,
                        )
                    db.commit_prepared_block(
                        execution_id=_prepared.execution_id,
                        tip=block.block_hash,
                        parent=block.header.previous_hash,
                        journal_entries=[tau_commit._entry_row(e)
                                         for e in _prepared.journal_delta],
                        expected_journal_seq=_prepared.journal_base_seq,
                        allocation_delta=_prepared.allocation,
                        expected_epoch=_prepared.allocator_base_digest,
                        journal_head=_prepared.journal_final_head,
                        allocator_digest=_prepared.allocator_final_digest,
                        plan_id=_prepared.representation_plan_id,
                        plan_json=_prepared.representation_plan_json,
                        spec_revision=_prepared.proposal_spec_revision,
                        time_point=_prepared.proposal_time_point,
                        # Journal-only, deliberately: the rebuild commits canonical
                        # rows once, for the head it actually reached. Spelled out
                        # so the commit-site audit can tell this from a site that
                        # forgot them.
                        canonical=None,
                    )
                    _owner.mark_unavailable(f"superseded by rebuilt block #{block_number}")
                    _owner.promote(_proposal, _prepared)
                except Exception as e:
                    _dispose_quietly(_proposal)
                    print(f"[ERROR][chain_state] Could not commit rebuilt block #{block_number}: {e}")
                    return RebuildResult(ok=False, stopped_at_block=block_number,
                                         reason=f"commit failed: {e}")

            # 6. Atomically Replace In-Memory State
            with _balance_lock, _sequence_lock, _rules_lock:
                _balances.clear()
                _balances.update(next_snapshot.metadata["balances"])
                _sequence_numbers.clear()
                _sequence_numbers.update(next_snapshot.metadata["sequence_numbers"])
                _last_transfer_ts.update(next_snapshot.metadata.get("last_transfer_ts", {}) or {})
                
                _lifecycle_manager = next_snapshot.metadata["lifecycle_manager"]
                
                new_app_rules = next_snapshot.tau_bytes.decode('utf-8', errors='ignore')
                if new_app_rules != _application_rules_state:
                    _application_rules_state = new_app_rules
                    
                _consensus_rules_state = next_snapshot.metadata["consensus_rules_state"]
                _tau_engine_state_hash = next_snapshot.state_hash

            if _enabled:
                _sync_inprocess_consensus(_prepared)

            total_transactions_processed += len(apply_result.accepted_tx_ids)
            
            # Log results
            if apply_result.invalid_tx_ids:
                print(f"[WARN][chain_state]   {len(apply_result.invalid_tx_ids)} transactions logically invalid in block #{block_number}")
            
            print(f"[DEBUG][chain_state]   Processed {len(apply_result.accepted_tx_ids)} accepted transactions")
            last_block_number = block_number

        except json.JSONDecodeError as e:
            print(f"[ERROR][chain_state] Failed to parse block #{block_idx}: {e}")
            _bn = (block_data.get('header') or {}).get('block_number') if isinstance(block_data, dict) else None
            return RebuildResult(ok=False, stopped_at_block=_bn, reason=f"json decode error: {e}")
        except KeyError as e:
            print(f"[ERROR][chain_state] Missing required field in block #{block_idx}: {e}")
            _bn = (block_data.get('header') or {}).get('block_number') if isinstance(block_data, dict) else None
            return RebuildResult(ok=False, stopped_at_block=_bn, reason=f"missing field: {e}")
        except Exception as e:
            print(f"[ERROR][chain_state] Unexpected error processing block #{block_idx}: {e}")
            _bn = (block_data.get('header') or {}).get('block_number') if isinstance(block_data, dict) else None
            return RebuildResult(ok=False, stopped_at_block=_bn, reason=f"unexpected error: {e}")

        # Update the last processed block hash after successfully processing a block
        _canonical_head_hash = block_data['block_hash']
    
    # Print final state summary
    print(f"[INFO][chain_state] Blockchain state reconstruction completed!")
    print(f"[INFO][chain_state] - Processed {len(block_rows)} blocks")
    print(f"[INFO][chain_state] - Processed {total_transactions_processed} transactions")
    
    with _balance_lock:
        non_zero_balances = {addr: bal for addr, bal in _balances.items() if bal > 0}
        print(f"[INFO][chain_state] - Final state: {len(non_zero_balances)} accounts with non-zero balances")
        for addr, balance in non_zero_balances.items():
            print(f"[INFO][chain_state]   {addr[:10]}... = {balance}")
    
    with _sequence_lock:
        active_sequences = {addr: seq for addr, seq in _sequence_numbers.items() if seq > 0}
        print(f"[INFO][chain_state] - Final state: {len(active_sequences)} accounts with sequence numbers")
        for addr, seq in active_sequences.items():
            print(f"[INFO][chain_state]   {addr[:10]}... seq = {seq}")

    return RebuildResult(ok=True, stopped_at_block=last_block_number)

def rebuild_state_from_blockchain(start_block=0) -> RebuildResult:
    return _rebuild_state_from_blockchain_internal(start_block)

def _hex_bytes(h: str) -> bytes:
    return bytes.fromhex(h)

def load_genesis(genesis_json_path: str, authority: bool = False):
    import json
    import os
    import db
    import block as block_module
    
    if not os.path.exists(genesis_json_path):
        raise FileNotFoundError(f"Missing genesis artifact: {genesis_json_path}")
        
    with open(genesis_json_path, "r", encoding="utf-8") as f:
        genesis_data = json.load(f)

    # Remember the artifact's pre-funded accounts for rebuild/reorg seeding,
    # regardless of whether the DB is fresh or already provisioned.
    global _genesis_accounts_state, _genesis_active_validators, _genesis_vote_quorum
    global _genesis_eligibility_mode, _genesis_fee_beneficiary, _genesis_faucet_amount
    global _genesis_approval_slots_active
    global _genesis_application_rules, _genesis_consensus_rules
    _genesis_accounts_state = {
        k: int(v) for k, v in genesis_data.get("accounts_state", {}).items()
    }
    _gmeta = genesis_data.get("consensus_meta", {}) or {}
    _genesis_active_validators = list(_gmeta.get("active_validators", []) or [])
    _genesis_vote_quorum = (_gmeta.get("mechanism_specific_metadata", {}) or {}).get("vote_quorum", "")
    _genesis_eligibility_mode = (_gmeta.get("mechanism_specific_metadata", {}) or {}).get("eligibility_mode", "")
    _genesis_fee_beneficiary = (_gmeta.get("mechanism_specific_metadata", {}) or {}).get("fee_beneficiary", "")
    from consensus.faucet import DEFAULT_FAUCET_AMOUNT, validate_faucet_amount
    _faucet = (_gmeta.get("mechanism_specific_metadata", {}) or {}).get(
        "faucet_amount", DEFAULT_FAUCET_AMOUNT)
    _faucet_err = validate_faucet_amount(_faucet)
    if _faucet_err:
        raise ValueError(f"FATAL: genesis faucet_amount {_faucet_err}: {_faucet!r}")
    _genesis_faucet_amount = _faucet
    _genesis_approval_slots_active = (
        (_gmeta.get("mechanism_specific_metadata", {}) or {}).get("approval_slots_active") is True
    )
    _genesis_application_rules = genesis_data.get("application_rules", "")
    _genesis_consensus_rules = genesis_data.get("consensus_rules", "")

    db.init_db()

    # 1. Evaluate if empty
    latest = db.get_canonical_head_block()
    
    if not latest:
        if db.get_genesis_hash():
            raise ValueError(
                "FATAL: Canonical head is missing or unreadable while blocks exist; "
                "refusing to re-provision genesis. Restore the database or resync the node."
            )
        print("[INFO][chain_state] No persistent state found, provisioning Genesis Block 0.")
        block_0_payload = genesis_data["block_0"]
        genesis_block = block_module.Block.from_dict(block_0_payload)
        db.add_block(genesis_block)
        
        # Load memory state
        with admission_window(), _balance_lock, _sequence_lock, _rules_lock:
            _balances.clear()
            _balances.update(genesis_data["accounts_state"])
            _sequence_numbers.clear()
            for addr in _balances.keys():
                _sequence_numbers[addr] = 0
                
            global _application_rules_state, _consensus_rules_state, _active_consensus_id, _tau_engine_state_hash, _canonical_head_hash
            _application_rules_state = genesis_data["application_rules"]
            _consensus_rules_state = genesis_data["consensus_rules"]
            _active_consensus_id = ""
            _canonical_head_hash = genesis_block.block_hash
            _tau_engine_state_hash = genesis_block.header.state_hash
            
            # Setup genesis consensus meta
            global _lifecycle_manager
            meta = genesis_data["consensus_meta"]
            _lifecycle_manager = ConsensusLifecycleManager(
                pending_updates=[],
                scheduled_updates=[],
                archival_updates=[],
                votes={}
            )
            _lifecycle_manager.active_validators = normalize_validator_set(meta["active_validators"])
            # Genesis may pin the quorum policy network-wide; overrides the local config knob.
            _lifecycle_manager.quorum_policy = meta.get("mechanism_specific_metadata", {}).get("vote_quorum", "")
            _lifecycle_manager.eligibility_mode = meta.get("mechanism_specific_metadata", {}).get("eligibility_mode", "")
            _lifecycle_manager.fee_beneficiary = meta.get("mechanism_specific_metadata", {}).get("fee_beneficiary", "")
            _lifecycle_manager.faucet_amount = _genesis_faucet_amount
            # A fresh chain may ship with co-signature approval slots already
            # reserved (scripts/gen_genesis.py --approval-slots). One-way, so
            # this only ever turns it on.
            if _genesis_approval_slots_active:
                _lifecycle_manager.activate_approval_slots()
                # Persist immediately, so a restart before the first block
                # still reads the flag back from the chain_state row.
                try:
                    db.set_chain_state_value("approval_slots_active", "1")
                except Exception:
                    logger.warning(
                        "could not persist approval_slots_active from genesis",
                        exc_info=True)
            _lifecycle_manager.recompute_approval_threshold()

        commit_state_to_db(genesis_block.block_hash, 0)
        print(f"[INFO][chain_state] Genesis provisioned. Block 0 Hash: {genesis_block.block_hash}")
        return

    # 2. Existing chain logic: Validate Genesis hash matches
    db_genesis_hash = db.get_genesis_hash()
    if not db_genesis_hash:
        raise ValueError("FATAL: Database initialized but Genesis Block 0 is missing!")

    expected_genesis_hash = genesis_data["block_0"]["hash"]
    db_genesis = db.get_block_by_hash(db_genesis_hash)
    if db_genesis_hash != expected_genesis_hash:
        header_derived_hash = ""
        try:
            expected_block = block_module.Block.from_dict(genesis_data["block_0"])
            header_derived_hash = block_module.sha256_hex(expected_block.header.canonical_bytes())
        except Exception:
            header_derived_hash = ""

        expected_header = genesis_data["block_0"].get("header", {})
        actual_header = (db_genesis or {}).get("header", {})
        headers_match = all(actual_header.get(key) == val for key, val in expected_header.items())

        if headers_match and db_genesis_hash in {"GENESIS", header_derived_hash} and db_genesis:
            if db.normalize_genesis_hash(db_genesis_hash, expected_genesis_hash, db_genesis):
                db_genesis_hash = expected_genesis_hash
                db_genesis = db.get_block_by_hash(db_genesis_hash)

    if db_genesis_hash != expected_genesis_hash:
        raise ValueError(f"FATAL: Database initialized but Genesis Block 0 mismatched! Expected: {expected_genesis_hash}, Found: {db_genesis_hash}")

    if not db_genesis:
        raise ValueError("FATAL: Database corrupted! Genesis hash found but block body missing.")

    # Validate header fields match exactly
    for key, expected_val in genesis_data["block_0"]["header"].items():
        actual_val = db_genesis.get("header", {}).get(key)
        if actual_val != expected_val:
            raise ValueError(f"FATAL: Genesis Block 0 header field '{key}' mismatched! Expected: {expected_val}, Found: {actual_val}")
    loaded = load_state_from_db()
    if loaded:
        if not _lifecycle_manager.active_validators:
            meta = genesis_data["consensus_meta"]
            genesis_validators = normalize_validator_set(meta.get("active_validators", []))
            if authority:
                # Only the commit protocol writes canonical state here, and it never
                # persists an empty set: an empty row on a committed chain is damage.
                if genesis_validators and db.latest_block_commit() is not None:
                    raise ValueError(
                        "FATAL: Persisted active validator set is missing or unreadable "
                        "on a committed chain; refusing to start. "
                        "Restore the database or resync the node."
                    )
            else:
                _lifecycle_manager.active_validators = genesis_validators
                _lifecycle_manager.recompute_approval_threshold()
                commit_state_to_db(_canonical_head_hash, latest["header"]["block_number"] if latest else 0)
        print(f"[INFO][chain_state] State loaded successfully. Last known block hash: '{_canonical_head_hash[:16]}...'")
    else:
        print("[WARN][chain_state] DB has blocks but no canonical state! Rebuilding.")
        rebuild = rebuild_state_from_blockchain(start_block=0)
        latest = db.get_canonical_head_block()
        if rebuild.ok and latest:
            commit_state_to_db(latest["block_hash"], latest["header"]["block_number"])
        elif not rebuild.ok:
            # Preserve "advertised head == applied-state head": commit only the
            # head we actually replayed (_canonical_head_hash), never the DB tip.
            good = db.get_block_by_hash(_canonical_head_hash) if _canonical_head_hash else None
            good_num = good['header']['block_number'] if good else 0
            logger.error(
                "[chain_state] Startup rebuild aborted at block #%s (reason=%s); "
                "committing last-good head %s... (num %s) instead of DB tip.",
                rebuild.stopped_at_block, rebuild.reason,
                (_canonical_head_hash or '')[:16], good_num,
            )
            if _canonical_head_hash:
                commit_state_to_db(_canonical_head_hash, good_num)
        
def get_balance(address_hex: str) -> int:
    """The spendable balance: the stored balance, or the pending faucet grant
    of an address with no account record."""
    with _balance_lock, _sequence_lock:
        return faucet.spendable(
            _balances, _sequence_numbers, address_hex, faucet.amount(_lifecycle_manager)
        )

def get_live_stake_balance(address: str) -> int:
    """Raw balance of the live map (no auto-faucet shim), for the advisory stake of
    eligibility dry-runs. Consensus verification reads parent-snapshot balances
    instead."""
    with _balance_lock:
        return int(_balances.get(address, 0))

def update_balances_after_transfer(from_address_hex: str, to_address_hex: str, amount: int) -> bool:
    """
    Updates balances for a transfer. Assumes validation (including sufficient funds)
    has already occurred.
    Returns True if update was successful, False otherwise (e.g., an unexpected issue).
    """
    if amount <= 0:
        print(f"[WARN][chain_state] Attempted to update balance with non-positive amount: {amount}")
        return False # Should have been caught by Tau

    grant = faucet.amount(_lifecycle_manager)
    with _balance_lock, _sequence_lock:
        current_from_balance = faucet.spendable(
            _balances, _sequence_numbers, from_address_hex, grant)

        # Enforce sufficient funds during balance updates to avoid negative balances
        if current_from_balance < amount:
            print(f"[ERROR][chain_state] Insufficient funds for {from_address_hex[:10]}... to send {amount}. Has: {current_from_balance}.")
            return False

        current_to_balance = faucet.spendable(
            _balances, _sequence_numbers, to_address_hex, grant)
        
        _balances[from_address_hex] = current_from_balance - amount
        _balances[to_address_hex] = current_to_balance + amount
        
        print(f"[INFO][chain_state] Balances updated: {from_address_hex[:10]}... now {_balances[from_address_hex]}, {to_address_hex[:10]}... now {_balances[to_address_hex]}")
        return True


@contextmanager
def get_all_state_locks():
    """
    Context manager to acquire all state locks (balances, sequences, rules)
    to ensure a consistent global snapshot.
    """
    with _balance_lock:
        with _sequence_lock:
            with _rules_lock:
                yield

def get_sequence_number(address_hex: str) -> int:
    """Returns the current sequence number for the given address (defaults to 0)."""
    with _sequence_lock:
        return _sequence_numbers.get(address_hex, 0)


@dataclass(frozen=True)
class _CommittedState:
    balances: dict
    sequences: dict
    lifecycle: ConsensusLifecycleManager
    application_rules: str
    consensus_rules: str
    active_consensus_id: str
    head_hash: str


def committed_view() -> _CommittedState:
    """The state of the last committed head, also while a rebuild runs.

    Call under _balance_lock, _sequence_lock and _rules_lock. Read it, never change it."""
    if _committed_state is not None:
        return _committed_state
    return _CommittedState(
        _balances, _sequence_numbers, _lifecycle_manager,
        _application_rules_state, _consensus_rules_state, _active_consensus_id,
        _canonical_head_hash,
    )


def get_committed_head_hash() -> str:
    """The hash of the last committed head, also while a rebuild runs."""
    with _balance_lock, _sequence_lock, _rules_lock:
        return committed_view().head_hash


def get_committed_sequence_number(address_hex: str) -> int:
    """The sequence number of the last committed head, also while a rebuild runs."""
    with _sequence_lock:
        held = _committed_state
        sequences = held.sequences if held is not None else _sequence_numbers
        return sequences.get(address_hex, 0)


def get_committed_lifecycle_manager() -> ConsensusLifecycleManager:
    """The lifecycle manager of the last committed head, also while a rebuild runs. Read only."""
    with _sequence_lock:
        held = _committed_state
        return held.lifecycle if held is not None else _lifecycle_manager


def get_committed_application_rules_state() -> str:
    """The application rules of the last committed head, also while a rebuild runs."""
    with _sequence_lock, _rules_lock:
        held = _committed_state
        return held.application_rules if held is not None else _application_rules_state


def get_committed_consensus_rules_state() -> str:
    """The consensus rules of the last committed head, also while a rebuild runs."""
    with _sequence_lock, _rules_lock:
        held = _committed_state
        return held.consensus_rules if held is not None else _consensus_rules_state


def get_committed_rules_state() -> str:
    """get_rules_state of the last committed head, also while a rebuild runs."""
    with _sequence_lock, _rules_lock:
        held = _committed_state
        if held is not None:
            return _restoreable_spec(held.application_rules, held.consensus_rules)
        return _restoreable_spec(_application_rules_state, _consensus_rules_state)


def get_committed_balance_view(address_hex: str) -> tuple:
    """(spendable balance, faucet_pending) of the last committed head, also while a rebuild runs."""
    with _balance_lock, _sequence_lock, _rules_lock:
        view = committed_view()
        grant = faucet.amount(view.lifecycle)
        return (
            faucet.spendable(view.balances, view.sequences, address_hex, grant),
            faucet.faucet_pending(view.balances, view.sequences, address_hex, grant),
        )


def get_committed_spendable_balance(address_hex: str) -> int:
    """The spendable balance of the last committed head, a pending faucet grant included."""
    return get_committed_balance_view(address_hex)[0]


@contextmanager
def _committed_state_held():
    """Keep the committed state for admission and RPC reads while a rebuild rewrites it."""
    global _committed_state, _rebuild_depth
    # The window keeps the start of a rebuild out of a sweep that runs.
    with admission_window(), _balance_lock, _sequence_lock, _rules_lock:
        if _rebuild_depth == 0:
            # A copy: a legacy governance tick changes the live manager.
            _committed_state = _CommittedState(
                dict(_balances), dict(_sequence_numbers), copy.deepcopy(_lifecycle_manager),
                _application_rules_state, _consensus_rules_state, _active_consensus_id,
                _canonical_head_hash,
            )
        _rebuild_depth += 1
    try:
        yield
    finally:
        with _sequence_lock:
            _rebuild_depth -= 1
            if _rebuild_depth == 0:
                _committed_state = None


def fetch_formula_from_dht(formula_hash: str) -> Optional[str]:
    """
    Retrieves a formula from the DHT using its hash.
    Returns the formula content as a string if found, None otherwise.
    """
    if not _dht_client or not _dht_client.dht:
        print("[WARN][chain_state] DHT client not available for formula retrieval")
        return None
        
    try:
        key = f"formula:{formula_hash}".encode('ascii')
        # We use get_value which should return the value if found
        # Note: libp2p KadDHT.get_value returns the value bytes
        # It's an async method usually, but here we might be in sync context?
        # Wait, chain_state is mostly sync.
        # If KadDHT methods are async, we might have a problem calling them from sync code.
        # But save_rules_state called value_store.put which is sync (in-memory store).
        # However, real DHT operations are async.
        # For now, let's assume we are accessing the local value store or we need to bridge to async.
        # But wait, save_rules_state used `_dht_client.dht.value_store.put`. That is the LOCAL storage.
        # If we want to retrieve from the network, we need `dht.get_value(key)`.
        # That is definitely async.
        # But maybe for this task, we just want to verify we can retrieve what we stored?
        # If we stored it in local value_store, we can retrieve it from local value_store.
        
        if hasattr(_dht_client, "get_record_sync"):
            val_bytes = _dht_client.get_record_sync(key)
            if val_bytes:
                return val_bytes.decode('utf-8')
            else:
                print(f"[DEBUG][chain_state] Formula {formula_hash} not found in DHT (local or network)")
                return None
        
        # Fallback for old clients (local check only)
        val = _dht_client.dht.value_store.get(key)
        if val:
            return val.decode('utf-8')
        else:
            print(f"[DEBUG][chain_state] Formula {formula_hash} not found in local DHT store")
            return None
            
    except Exception as e:
        print(f"[ERROR][chain_state] Failed to fetch formula from DHT: {e}")
        return None
        

def _normalize_spec_fragment(spec_text: str) -> str:
    text = (spec_text or "").strip()
    if text and not text.endswith("."):
        text += "."
    return text

def _preprocess_tau_spec_text(spec_text: str) -> str:
    return tau_native.TauInterface.preprocess_spec_text(spec_text or "")


def _load_tau_bootstrap_spec() -> str:
    try:
        with open(config.TAU_PROGRAM_FILE, "r", encoding="utf-8", errors="replace") as f:
            return _preprocess_tau_spec_text(f.read())
    except Exception:
        logger.exception("Failed to load Tau bootstrap program from %s", config.TAU_PROGRAM_FILE)
        return ""


def _restoreable_spec(application_rules: str, consensus_rules: str) -> str:
    """
    Returns a Tau-native restoreable spec. The application rules natively encode the
    entire spec (due to u state retention). No concatenation needed.
    """
    app = (application_rules or "").strip()
    return app if app else (consensus_rules or "").strip()


def get_rules_state() -> str:
    with _rules_lock:
        return _restoreable_spec(_application_rules_state, _consensus_rules_state)


def get_tau_restore_plan(use_persisted_state: bool = True) -> List[Dict[str, object]]:
    """
    Returns an ordered replay plan for i0 updates after the native interpreter has been
    initialized with `config.TAU_PROGRAM_FILE` (normally `genesis.tau`).
    """
    if use_persisted_state:
        with _rules_lock:
            consensus_snapshot = _consensus_rules_state or ""
            application_snapshot = _application_rules_state or ""
        return restore_plan_for(consensus_snapshot, application_snapshot)
    genesis_path = os.path.join(os.path.dirname(__file__), "data", "genesis.json")
    try:
        with open(genesis_path, "r", encoding="utf-8") as f:
            genesis_data = json.load(f)
    except Exception:
        logger.exception("Failed to load genesis data from %s", genesis_path)
        return []
    return restore_plan_for(genesis_data.get("consensus_rules", ""), "")


def restore_plan_for(consensus_rules: str, application_rules: str) -> List[Dict[str, object]]:
    """The restore plan for GIVEN rule state, not the module globals.

    A governance activation inside a proposal needs the POST-block plan -- the
    newly activated consensus rules and the block's application rules -- while
    the globals still describe the parent. Same construction as
    the startup plan, so a collapse at activation and a restart agree.
    """
    normalized_consensus = _preprocess_tau_spec_text(consensus_rules or "")
    application_units = [
        u for u in (application_rules or "").split("\n") if u.strip()
    ]
    application_unit_set = set(application_units)

    plan: List[Dict[str, object]] = []
    if normalized_consensus:
        plan.append({
            "label": "consensus_rules",
            "text": normalized_consensus,
            "persist": False,
        })
    for u_idx, unit in enumerate(application_units, start=1):
        plan.append({
            "label": f"application_rule_{u_idx}",
            "text": unit,
            "persist": False,
        })

    for idx, rule_text in enumerate(load_builtin_rules_from_disk(), start=1):
        normalized_rule = _preprocess_tau_spec_text(rule_text)
        if not normalized_rule:
            continue
        if normalized_rule in application_unit_set:
            continue
        plan.append({
            "label": f"builtin_rule_{idx}",
            "text": normalized_rule,
            "persist": True,
        })

    return plan


def replay_tau_restore_plan(plan: List[Dict[str, object]], *, source_prefix: str = "restore") -> bool:
    """Replay an ordered i0 restore plan into the live Tau interpreter.

    Shared by the startup bootstrap callback and the rebuild-from-genesis path
    so both reconstruct an IDENTICAL interpreter (consensus rules o6/o7 +
    application rules + builtin rules) and identical in-memory rule state. The
    rebuild path previously reset the interpreter to the application-only
    program file (`genesis.tau`) and skipped this replay, leaving o6/o7
    undefined -- so verifying a synced block's validity (`o6 = i10`) always
    returned 0 and aborted the rebuild. Returns True if any replayed unit was
    persistence-bearing (caller decides whether to commit).
    """
    if not plan:
        return False
    persist_needed = False
    for idx, entry in enumerate(plan, start=1):
        rule_text = str(entry.get("text") or "")
        label = str(entry.get("label") or f"rule_{idx}")
        should_persist = bool(entry.get("persist"))
        tau_manager.communicate_with_tau(
            rule_text=rule_text,
            target_output_stream_index=0,
            source=f"{source_prefix}:{label}",
            apply_rules_update=should_persist,
            wait_for_ready=False,
        )
        persist_needed = persist_needed or should_persist
    return persist_needed


# Consensus unit text the in-process interpreter currently holds under
# worker-backed authority; None until something was loaded.
_inprocess_consensus_text: Optional[str] = None


def advisory_restore_plan(use_persisted_state: bool = True) -> List[Dict[str, object]]:
    """The restore plan reduced to the consensus unit.

    The in-process interpreter is only a fallback for o6/o7 under worker-backed
    authority; user rules are the authority's business.
    """
    return [e for e in get_tau_restore_plan(use_persisted_state=use_persisted_state)
            if e.get("label") == "consensus_rules"]


def replay_advisory_restore_plan(plan: Optional[List[Dict[str, object]]] = None, *,
                                 source_prefix: str = "restore") -> bool:
    """Replay the consensus-only plan and record the text now loaded."""
    global _inprocess_consensus_text
    if plan is None:
        plan = advisory_restore_plan()
    persist_needed = replay_tau_restore_plan(plan, source_prefix=source_prefix)
    _inprocess_consensus_text = str(plan[0].get("text") or "") if plan else ""
    return persist_needed


def _inprocess_consensus_stale() -> bool:
    with _rules_lock:
        wanted = _preprocess_tau_spec_text(_consensus_rules_state or "")
    return wanted != _inprocess_consensus_text


def reload_consensus_interpreter_from_state(*, source_prefix: str = "activation") -> None:
    """Rebuild the live Tau interpreter from the CURRENT persisted rule state
    (single active consensus revision + application units + builtin rules),
    exactly as a freshly-started node does via the restore plan.

    Call this AFTER a governance activation has committed (so the module globals
    already hold the post-activation `_consensus_rules_state`). The live
    interpreter otherwise carries the CONJUNCTION of every revision ever routed
    through i0 by `engine.apply_block`; that accumulation diverges from the
    restart baseline (which loads only the last revision) and, for a heavy
    bv[384] membership rule, can wedge the SAT normalizer. Collapsing the live
    interpreter to the single active revision makes the running node's o6/o7
    verdicts identical to a restarted node's -- the invariant every consensus
    read relies on. Must be called with NO rule/balance locks held (the restore
    plan acquires `_rules_lock` itself)."""
    if not tau_manager.tau_ready.is_set():
        return
    authority_enabled = tau_authority.owner().enabled
    if authority_enabled and not _inprocess_consensus_stale():
        return
    try:
        with open(config.TAU_PROGRAM_FILE, "r", encoding="utf-8", errors="replace") as f:
            genesis_spec_text = f.read()
        tau_manager.restore_full_tau_spec(genesis_spec_text)
        if authority_enabled:
            replay_advisory_restore_plan(source_prefix=source_prefix)
        else:
            replay_tau_restore_plan(
                get_tau_restore_plan(use_persisted_state=True),
                source_prefix=source_prefix,
            )
        logger.info("[chain_state] Reloaded live consensus interpreter to the single "
                    "active revision after governance activation.")
    except Exception:
        logger.exception("[chain_state] Failed to reload consensus interpreter after "
                         "activation; live o6/o7 verdicts may diverge from a restart "
                         "until the node is restarted.")


def get_application_rules_state() -> str:
    with _rules_lock:
        return _application_rules_state

def save_application_rules_state(rules_content: str):
    global _application_rules_state
    with _rules_lock:
        _application_rules_state = rules_content or ""


def _persistable_update_payloads(lm) -> list:
    """Payload rows for `consensus_updates_v2`: PENDING *and* SCHEDULED updates
    (Phase 9C / Finding 2).

    Previously only PENDING updates' payloads were persisted. A node restarting
    in the window between an update being approved-and-scheduled and its
    activation height reloaded the scheduled (height, uid) entry but NOT the
    payload, so `process_height_transitions` at H found `uid not in
    update_payloads` and silently skipped applying the revision/patch -> fork
    from peers. Persisting scheduled payloads here is node-local durability: the
    pending vs scheduled *status* is tracked separately (the pending set and the
    scheduled list), so this does NOT change `consensus_meta_hash`.
    """
    uids = set(lm.pending_updates) | {uid for _, uid in lm.scheduled_updates}
    rows = []
    for uid in uids:
        u = lm.update_payloads.get(uid)
        if u is None:
            continue
        rows.append({
            "update_id": uid.hex() if isinstance(uid, bytes) else uid,
            "rule_revisions": u.rule_revisions,
            "activate_at_height": u.activate_at_height,
            "host_contract_patch": u.host_contract_patch,
            "proposer_pubkey": u.proposer_pubkey,
        })
    return rows

def _restore_rule_offers(lm) -> None:
    """Rebuild the rule-offer book and clause registry from the database.

    Split by status: `offered` rows go back into the live book (their
    offerer/recipient/expiry are consensus-bound), while every terminal row is
    replayed as a bare id in `resolved`, which is the part the state hash binds.
    The resolved set is never pruned -- see RuleOfferLifecycleManager.is_empty,
    where shrinking back to empty would silently revert the meta hash to the
    pre-feature preimage and fork the chain.
    """
    from consensus.rule_offers import STATUS_OFFERED, OfferEntry

    offered = {}
    resolved = set()
    payloads = {}
    statuses = {}
    for row in db.load_rule_offers():
        try:
            offer_id = bytes.fromhex(row["offer_id"])
        except (TypeError, ValueError):
            logger.warning("Skipping malformed rule offer id %r", row.get("offer_id"))
            continue
        if len(offer_id) != 32:
            logger.warning("Skipping rule offer id of wrong width %r", row.get("offer_id"))
            continue
        status = row.get("status") or STATUS_OFFERED
        statuses[offer_id] = status
        if row.get("rule_text"):
            payloads[offer_id] = row["rule_text"]
        if status == STATUS_OFFERED:
            offered[offer_id] = OfferEntry(
                offerer_pubkey=row["offerer_pubkey"],
                recipient_pubkey=row["recipient_pubkey"],
                expire_at_height=int(row.get("expire_at_height") or 0),
            )
        else:
            resolved.add(offer_id)

    clauses = ClauseRegistry({
        (row["acceptor_pubkey"], int(row["target_stream"])): row["clause_body"]
        for row in db.load_rule_clauses()
    })
    clauses.adopt_stored_token(db.load_rule_clauses_token())

    lm.rule_offers.offered = offered
    lm.rule_offers.resolved = resolved
    lm.rule_offers.accepted_clauses = clauses
    lm.rule_offers.terminal_status = statuses
    lm.rule_offers.offer_payloads = payloads


def _restore_approvals(lm) -> None:
    """Rebuild the approval-request book from the database.

    Open rows go back into the live book with their votes; every terminal row is
    replayed as a bare id in `resolved`, which is the part the state hash binds.
    The resolved set is never pruned -- see
    ApprovalRequestLifecycleManager.is_empty, where shrinking back to empty
    would revert the meta hash to the pre-feature preimage and fork the chain.

    `voted` is restored, not recomputed: it decides whether the parked transfer
    executes, so it is hash-bound state and losing it on restart would let a
    node disagree with its peers about which approvers have signed.
    """
    from consensus.approvals import ApprovalRequestEntry, STATUS_OPEN, STATUS_FAILED

    open_requests = {}
    resolved = set()
    statuses = {}
    details = {}

    def _index_map(raw, cast=str):
        try:
            parsed = json.loads(raw or "{}")
        except (TypeError, ValueError):
            return {}
        if not isinstance(parsed, dict):
            return {}
        out = {}
        for k, v in parsed.items():
            try:
                out[int(k)] = cast(v)
            except (TypeError, ValueError):
                continue
        return out

    for row in db.load_approval_requests():
        try:
            request_id = bytes.fromhex(row["request_id"])
        except (TypeError, ValueError):
            logger.warning("Skipping malformed approval request id %r", row.get("request_id"))
            continue
        if len(request_id) != 32:
            logger.warning("Skipping approval request id of wrong width %r", row.get("request_id"))
            continue

        status = int(row.get("status") or STATUS_OPEN)
        statuses[request_id] = status
        try:
            declined_raw = json.loads(row.get("declined_json") or "[]")
            declined = {int(d) for d in declined_raw} if isinstance(declined_raw, list) else set()
        except (TypeError, ValueError):
            declined = set()

        entry = ApprovalRequestEntry(
            sender_pubkey=row.get("sender_pubkey") or "",
            recipient_pubkey=row.get("recipient_pubkey") or "",
            amount=int(row.get("amount") or 0),
            expire_at_height=int(row.get("expire_at_height") or 0),
            approvers=_index_map(row.get("approvers_json")),
            custom_inputs=_index_map(row.get("custom_inputs_json")),
            voted=_index_map(row.get("voted_json")),
            declined=declined,
        )
        if status == STATUS_OPEN:
            open_requests[request_id] = entry
        else:
            resolved.add(request_id)
            details[request_id] = entry

    lm.approval_requests.open_requests = open_requests
    lm.approval_requests.resolved = resolved
    lm.approval_requests.terminal_status = statuses
    lm.approval_requests.resolved_details = details


def _restore_rule_change_requests(lm) -> None:
    """Rebuild the rule-change book, terminal requests included: their status is
    bound into the state root."""
    from consensus.approvals import RuleChangeRequestEntry, STATUS_OPEN

    def _index_map(raw):
        try:
            parsed = json.loads(raw or "{}")
        except (TypeError, ValueError):
            return {}
        out = {}
        for k, v in (parsed.items() if isinstance(parsed, dict) else ()):
            try:
                out[int(k)] = str(v)
            except (TypeError, ValueError):
                continue
        return out

    def _slot_set(raw):
        try:
            parsed = json.loads(raw or "[]")
        except (TypeError, ValueError):
            return set()
        return {int(s) for s in parsed if isinstance(s, int)} if isinstance(parsed, list) else set()

    entries = {}
    for row in db.load_rule_change_requests():
        try:
            request_id = bytes.fromhex(row["request_id"])
        except (TypeError, ValueError):
            logger.warning("Skipping malformed rule-change request id %r", row.get("request_id"))
            continue
        if len(request_id) != 32:
            logger.warning("Skipping rule-change request id of wrong width %r", row.get("request_id"))
            continue
        entries[request_id] = RuleChangeRequestEntry(
            sender_pubkey=row.get("sender_pubkey") or "",
            kind=int(row.get("kind") or 0),
            body=row.get("body") or "",
            offer_id=row.get("offer_id") or "",
            approvers=_index_map(row.get("approvers_json")),
            created_height=int(row.get("created_height") or 0),
            expire_at_height=int(row.get("expire_at_height") or 0),
            status=int(row.get("status") or STATUS_OPEN),
            voted=_index_map(row.get("voted_json")),
            declined=_slot_set(row.get("declined_json")),
            ready=bool(row.get("ready")),
            failure_reason=row.get("failure_reason") or "",
        )
    lm.approval_requests.rule_change_requests = entries


def _restore_retractables(lm) -> None:
    """Rehydrate the escrow book; a stored row that does not recompute its id is
    corruption and refuses to load rather than silently dropping escrowed funds."""
    from consensus.retractable import RetractableBook

    rows, resolved_count, resolved_acc = db.load_retractable_state()
    try:
        lm.retractable_transfers = RetractableBook.restore(rows, resolved_count, resolved_acc)
    except ValueError as exc:
        raise DatabaseError(f"corrupt retractable transfer state: {exc}") from exc


def save_effective_tau_spec(canonical_rule_text: str):
    """
    Append ONE canonical (full-width, pre-shrink) application rule to the raw
    application-rules accumulation. The accumulation -- not the interpreter's
    composed (and possibly shrunk) spec -- is the authoritative, hashed
    application-rules state, mirroring how consensus rules use
    `"\\n".join(rule_revisions)`. Because it is canonical full-width text, the
    consensus state hash is independent of the node-local shrink width.
    """
    global _application_rules_state
    unit = _preprocess_tau_spec_text(canonical_rule_text)
    if not unit:
        return
    with _rules_lock:
        units = [u for u in (_application_rules_state or "").split("\n") if u.strip()]
        if unit not in units:  # idempotent: dedup exact units (re-apply / replay)
            units.append(unit)
        _application_rules_state = "\n".join(units)
        snapshot = _application_rules_state
    try:
        db.set_chain_state_value("full_tau_spec", snapshot)
    except Exception:
        logger.exception("Failed to persist application-rules accumulation")
        
def save_consensus_rules_state(rules_content: str):
    global _consensus_rules_state
    with _rules_lock:
        _consensus_rules_state = rules_content or ""

def load_state_from_db() -> bool:
    """
    Loads chain state from the database into the in-memory caches.
    Returns True if accounts were found in the database, False if no state exists.
    """
    import db
    
    balances, sequences, app_rules, cons_rules, cons_id, last_processed_block_hash, pending_updates, votes, scheduled, archival = db.load_chain_state()
    
    def _update_id_bytes(value):
        if isinstance(value, bytes):
            return value
        return bytes.fromhex(value)

    votes_map = {}
    for v in votes:
        votes_map.setdefault(_update_id_bytes(v['update_id']), []).append(v['voter_pubkey'])
    
    global _sweep_owed
    if not balances and not last_processed_block_hash:
        with admission_window():
            _sweep_owed = True
        return False

    with admission_window(), _balance_lock, _sequence_lock, _rules_lock:
        _sweep_owed = True
        _balances.clear()
        _sequence_numbers.clear()
        _balances.update(balances)
        _sequence_numbers.update(sequences)
        
        global _application_rules_state, _consensus_rules_state, _active_consensus_id, _lifecycle_manager
        
        _application_rules_state = app_rules
        _consensus_rules_state = cons_rules
        _active_consensus_id = cons_id
        active_validators = []
        raw_active_validators = db.get_chain_state_value("active_validators", "")
        if raw_active_validators:
            try:
                loaded_active_validators = json.loads(raw_active_validators)
                if isinstance(loaded_active_validators, list):
                    active_validators = loaded_active_validators
            except json.JSONDecodeError:
                logger.warning("Ignoring malformed active_validators chain_state entry.")

        scheduled_updates = [(height, _update_id_bytes(uid)) for height, uid in scheduled]
        archival_updates = [_update_id_bytes(uid) for uid in archival]
        # `consensus_updates_v2` now stores payloads for pending AND scheduled
        # updates (Phase 9C). The PENDING *set* must exclude scheduled uids —
        # they are tracked in `scheduled_updates` and counting them as pending
        # too would corrupt `consensus_meta_hash` and re-run scheduling logic.
        _scheduled_uid_set = {uid for _, uid in scheduled_updates}
        pending_update_ids = [
            uid for uid in (_update_id_bytes(p['update_id']) for p in pending_updates)
            if uid not in _scheduled_uid_set
        ]

        _lifecycle_manager = ConsensusLifecycleManager(
            pending_updates=pending_update_ids,
            scheduled_updates=scheduled_updates,
            archival_updates=archival_updates,
            votes=votes_map,
            active_validators=active_validators
        )
        # Restore the quorum policy from the persisted canonical state so a node
        # reloading from disk reproduces the same threshold as a freshly-rebuilt
        # or freshly-synced peer — including a policy changed by an activated
        # governance patch. Legacy DBs written before quorum was persisted have
        # no 'quorum_policy' row; fall back to the genesis value (such a DB
        # cannot contain an activated quorum change, so genesis is correct). A
        # sentinel default distinguishes "row absent" from a persisted "".
        _MISSING = "\x00missing"
        persisted_quorum = db.get_chain_state_value("quorum_policy", _MISSING)
        _lifecycle_manager.quorum_policy = (
            _genesis_vote_quorum if persisted_quorum == _MISSING else persisted_quorum
        )
        persisted_mode = db.get_chain_state_value("eligibility_mode", _MISSING)
        _lifecycle_manager.eligibility_mode = (
            _genesis_eligibility_mode if persisted_mode == _MISSING else persisted_mode
        )
        _last_transfer_ts.clear()
        _last_transfer_ts.update(db.load_last_transfer_ts())
        persisted_beneficiary = db.get_chain_state_value("fee_beneficiary", _MISSING)
        _lifecycle_manager.fee_beneficiary = (
            _genesis_fee_beneficiary if persisted_beneficiary == _MISSING else persisted_beneficiary
        )
        # Never persisted: the genesis is the only source, on every load.
        _lifecycle_manager.faucet_amount = _genesis_faucet_amount
        persisted_budget = db.get_chain_state_value("max_rule_txs_per_block", _MISSING)
        if persisted_budget != _MISSING:
            try:
                _lifecycle_manager.max_rule_txs_per_block = int(persisted_budget)
            except (TypeError, ValueError):
                logger.warning(
                    "Ignoring malformed max_rule_txs_per_block chain_state entry %r",
                    persisted_budget,
                )
        _restore_shared_rule_budget(_lifecycle_manager, _MISSING)
        _lifecycle_manager.recompute_approval_threshold()

        # Rehydrate rule sharing. Both structures are bound into
        # consensus_meta_hash, so a miss here shows up as a state-hash mismatch
        # on the first block after a restart.
        _restore_rule_offers(_lifecycle_manager)
        _restore_approvals(_lifecycle_manager)
        _restore_rule_change_requests(_lifecycle_manager)
        _restore_retractables(_lifecycle_manager)
        # One-way activation flag: rehydrated BEFORE anything reads the reserved
        # stream set, so a restarted node does not briefly un-reserve i18..i25.
        persisted_slots = db.get_chain_state_value("approval_slots_active", _MISSING)
        # The genesis flag also counts: the flag is one-way, so a genesis that
        # turns it on keeps it on at every height.
        if _genesis_approval_slots_active or (
            persisted_slots is not _MISSING and str(persisted_slots) == "1"
        ):
            _lifecycle_manager.activate_approval_slots()
            if str(persisted_slots) != "1":
                try:
                    db.set_chain_state_value("approval_slots_active", "1")
                except Exception:
                    logger.warning(
                        "could not persist approval_slots_active from genesis",
                        exc_info=True)

        for p in pending_updates:
            update = ConsensusRuleUpdate(
                rule_revisions=p['rule_revisions'],
                activate_at_height=p['activate_at_height'],
                host_contract_patch=p.get('host_contract_patch'),
                proposer_pubkey=p.get('proposer_pubkey')
            )
            _lifecycle_manager.update_payloads[_update_id_bytes(p['update_id'])] = update

        global _tau_engine_state_hash
        _tau_engine_state_hash = ""
        
        global _canonical_head_hash
        _canonical_head_hash = last_processed_block_hash
        
    return True

def commit_state_to_db(block_hash: str, block_number: int):
    """
    Commits the in-memory state (balances, sequence numbers, rules, proposals, votes) to the database atomically,
    associating it with the provided block_hash.
    """
    # Snapshot state under locks
    with _balance_lock, _sequence_lock, _rules_lock:
        balances_snapshot = _balances.copy()
        sequences_snapshot = _sequence_numbers.copy()
        app_rules_snapshot = _application_rules_state
        cons_rules_snapshot = _consensus_rules_state
        cons_id_snapshot = _active_consensus_id
        pending_updates_list = _persistable_update_payloads(_lifecycle_manager)
        votes_list = [{"update_id": k.hex() if isinstance(k, bytes) else k, "voter_pubkey": pub.hex() if isinstance(pub, bytes) else pub} for k, v in _lifecycle_manager.votes.items() for pub in v]
        scheduled_list = [(h, uid.hex() if isinstance(uid, bytes) else uid) for h, uid in _lifecycle_manager.scheduled_updates]
        archival_list = [uid.hex() if isinstance(uid, bytes) else uid for uid in _lifecycle_manager.archival_updates]
        active_validators_list = sorted(normalize_validator_set(_lifecycle_manager.active_validators))
        quorum_policy_snapshot = _lifecycle_manager.quorum_policy
        eligibility_mode_snapshot = _lifecycle_manager.eligibility_mode
        fee_beneficiary_snapshot = _lifecycle_manager.fee_beneficiary
        last_transfer_ts_snapshot = dict(_last_transfer_ts)
        # Rule sharing. The offer book and clause registry are bound into
        # consensus_meta_hash, so they must be persisted in the SAME atomic
        # write as accounts: a node whose reloaded managers disagree with disk
        # computes a different state hash than a peer replaying from genesis.
        rule_offers_list = _lifecycle_manager.rule_offers.snapshot_offers()
        rule_clauses_list = _lifecycle_manager.rule_offers.clause_plan()
        max_rule_txs_snapshot = _lifecycle_manager.max_rule_txs_per_block
        shared_rule_budget_snapshot = _shared_rule_budget_state(_lifecycle_manager)
        approval_requests_list = _lifecycle_manager.approval_requests.snapshot_requests()
        rule_change_requests_list = (
            _lifecycle_manager.approval_requests.snapshot_rule_change_requests()
        )
        approval_slots_active_snapshot = _lifecycle_manager.approval_slots_active
        retractable_snapshot = _retractable_state(_lifecycle_manager)

    db.save_canonical_state_atomically(
        block_hash, block_number,
        balances_snapshot, sequences_snapshot,
        app_rules_snapshot, cons_rules_snapshot, cons_id_snapshot,
        pending_updates_list, votes_list, scheduled_list, archival_list,
        active_validators=active_validators_list,
        quorum_policy=quorum_policy_snapshot,
        eligibility_mode=eligibility_mode_snapshot,
        fee_beneficiary=fee_beneficiary_snapshot,
        last_transfer_ts=last_transfer_ts_snapshot,
        rule_offers=rule_offers_list,
        rule_clauses=rule_clauses_list,
        max_rule_txs_per_block=max_rule_txs_snapshot,
        shared_rule_budget=shared_rule_budget_snapshot,
        approval_requests=approval_requests_list,
        rule_change_requests=rule_change_requests_list,
        approval_slots_active=approval_slots_active_snapshot,
        retractable_transfers=retractable_snapshot,
    )

def tick_governance(height: int):
    """
    Called when a block is accepted at the given height. Let the ConsensusLifecycleManager
    execute precise transitions, and if any updates activate, apply them here.

    Production block application drives activation through `engine.apply_block`;
    this helper exists to support tests and out-of-band lifecycle ticks. Both
    paths must agree, so we route revisions through `i0` here as well.
    """
    # Legacy, outside any block: it steps the in-process interpreter directly.
    # Under worker-backed authority activation happens inside apply_block's
    # proposal, and this path would make the in-process interpreter authoritative.
    if tau_authority.owner().enabled:
        raise tau_authority.AuthorityUnavailable(
            "tick_governance is not available under worker-backed authority; "
            "activation runs inside the block's proposal"
        )
    global _active_consensus_id, _consensus_rules_state

    # Snapshot the activated set without holding _rules_lock across the Tau
    # call: the lock is non-reentrant, and even with apply_rules_update=False
    # we don't want to block readers of `_consensus_rules_state` /
    # `_application_rules_state` for the duration of pointwise revision.
    with _rules_lock:
        newly_active = _lifecycle_manager.process_height_transitions(height)

    if not newly_active:
        return

    # Route every activated revision through `i0` in declaration order. The
    # genesis routing advances the interpreter's spec revision, so the live
    # spec advances exactly like user_tx ops['0']
    # application-rule changes.
    #
    # Activation revisions intentionally do NOT trigger the rules-handler
    # (`apply_rules_update=False`): consensus provenance is updated via the
    # deterministic `"\n".join(rule_revisions)` tag written into
    # `_consensus_rules_state` below, not via the live spec extracted from
    # stdout. Letting the handler fire would briefly write a partially-
    # stripped intermediate into `_application_rules_state` and persist a
    # polluted `full_tau_spec` to the DB.
    import tau_manager
    for update in newly_active:
        logger.info("Governance activated consensus update: %s", update.update_id_hex)
        tag = f"governance_activation:{update.update_id_hex[:16]}"
        for rev in update.rule_revisions:
            if not isinstance(rev, str) or not rev.strip():
                continue
            tau_manager.communicate_with_tau(
                rule_text=rev,
                target_output_stream_index=0,
                source=tag,
                apply_rules_update=False,
            )

    last_update = newly_active[-1]
    with _rules_lock:
        # Provenance tag of the most recently activated revisions, used for
        # state hashing. Live spec lives in the Tau interpreter; the
        # post-block snapshot commit will not overwrite this.
        _consensus_rules_state = "\n".join(last_update.rule_revisions)
        _active_consensus_id = last_update.update_id_hex[:16]


def initialize_persistent_state(genesis_json_path: str = "data/genesis.json",
                                authority: bool = False):
    """
    Initializes persistent chain state from the database and verifies it against the blockchain.
    On first startup (no state and no blocks), initializes genesis state from the genesis artifact.
    On mismatch between stored state and blockchain, rebuilds and commits state; under
    worker-backed `authority` it raises instead, since only the commit protocol writes
    canonical state there.
    """
    print("[DEBUG][chain_state] > initialize_persistent_state started")
    
    load_genesis(genesis_json_path, authority=authority)

    print("[DEBUG][chain_state] Verifying consistency between loaded state and blockchain head...")
    latest = db.get_canonical_head_block()
    latest_hash = latest['block_hash'] if latest else ''
    latest_num = latest['header']['block_number'] if latest else 0
    
    if _canonical_head_hash != latest_hash:
        if authority:
            raise ValueError(
                f"FATAL: Canonical head '{_canonical_head_hash}' disagrees with its stored "
                f"block row '{latest_hash}'. Restore the database or resync the node."
            )
        print(f"[WARN][chain_state] State-DB mismatch! State hash: '{_canonical_head_hash[:16]}...', DB hash: '{latest_hash[:16]}...'.")
        print("[INFO][chain_state] Triggering full state rebuild due to mismatch.")
        rebuild = rebuild_state_from_blockchain(start_block=0)
        if rebuild.ok:
            print(f"[DEBUG][chain_state] Rebuild complete. Committing state with latest block hash: '{latest_hash[:16]}...'")
            commit_state_to_db(latest_hash, latest_num)
        else:
            # Do not advertise a head we never applied (Bug B). Commit the head
            # we actually replayed to keep advertised head == applied state.
            good = db.get_block_by_hash(_canonical_head_hash) if _canonical_head_hash else None
            good_num = good['header']['block_number'] if good else 0
            logger.error(
                "[chain_state] Startup rebuild aborted at block #%s (reason=%s); "
                "committing last-good head %s... (num %s) instead of DB tip %s....",
                rebuild.stopped_at_block, rebuild.reason,
                (_canonical_head_hash or '')[:16], good_num, (latest_hash or '')[:16],
            )
            if _canonical_head_hash:
                commit_state_to_db(_canonical_head_hash, good_num)
    else:
        print(f"[INFO][chain_state] Persistent state is consistent and up-to-date with the blockchain.")

    print("[DEBUG][chain_state] > initialize_persistent_state finished")


def load_builtin_rules_from_disk() -> list[str]:
    """
    Load built-in Tau rule statements from the local `rules/` directory.

    Each file is expected to contain one or more Tau rule statements. Lines starting with '#'
    are treated as comments and ignored.
    """
    import os

    rules_dir = os.path.join(os.path.dirname(__file__), "rules")
    if not os.path.isdir(rules_dir):
        return []

    rules: list[str] = []
    for fname in sorted(os.listdir(rules_dir)):
        path = os.path.join(rules_dir, fname)
        # Keep existing convention: only numeric-prefixed rule files are injected.
        if not (os.path.isfile(path) and fname and fname[0].isdigit()):
            continue
        with open(path, "r", encoding="utf-8") as f:
            # Read all lines, filter out comments, and join into a single Tau input.
            rule_text = " ".join([line.strip() for line in f if not line.strip().startswith("#")]).strip()
        if rule_text:
            rules.append(rule_text)
    return rules


def _resolve_fork(old_head_hash: str, new_head_hash: str,
                  genesis_hash: str) -> tuple[str, list[str], list[str]]:
    """Where the chain ending at `new_head_hash` leaves the one ending at
    `old_head_hash`: (ancestor, old_suffix, new_suffix), as db.find_fork_point
    returns it. The walk stops at the fork point, so a block that extends the
    head costs one step however deep the chain is.

    Raises db.ChainAncestryError when `new_head_hash` does not reach genesis.
    When it is the *current* head's lineage that is broken instead (no fork
    point, yet `new_head_hash` walks back to genesis by itself), that is logged
    at ERROR and genesis is taken as the fork point, so the node can still move
    onto the sound chain; the rebuild checks every block of it from genesis.
    """
    import db
    try:
        return db.find_fork_point(old_head_hash, new_head_hash)
    except db.ChainAncestryError as exc:
        if exc.side == "b":
            raise
        head_error = exc
    new_path = db.get_chain_path(new_head_hash, genesis_hash)
    logger.error(
        "[chain_state] Canonical head %s... has broken ancestry (%s: %s); %s... "
        "reaches genesis by itself, so it is treated as forking at genesis.",
        (old_head_hash or '')[:16], head_error.kind, head_error, new_head_hash[:16],
    )
    return genesis_hash, [], new_path


def _connects_to_canonical_chain(cand_hash: str, head_hash: str, genesis_hash: str) -> bool:
    """True if `cand_hash`'s lineage meets the chain ending at `head_hash`.

    A branch whose parent has not arrived yet is routine while syncing and is
    logged at DEBUG. A malformed or foreign lineage is logged at WARNING.
    """
    import db
    try:
        _resolve_fork(head_hash, cand_hash, genesis_hash)
        return True
    except db.ChainAncestryError as exc:
        if exc.kind == "missing":
            logger.debug("[chain_state] Candidate head %s... is not connected yet: %s",
                         cand_hash[:16], exc)
        else:
            logger.warning("[chain_state] Ignoring candidate head %s... (%s): %s",
                           cand_hash[:16], exc.kind, exc)
        return False


def _head_rank(cand: tuple[str, int]):
    """Fork-choice order, best first: the higher block, then the lower hash.

    A hash that is not hex can only belong to a stored block #0 (no other
    block_hash survives Block.from_dict unverified); it ranks last at its
    height rather than raising out of the sort.
    """
    block_hash, height = cand
    try:
        return (-height, 0, bytes.fromhex(block_hash))
    except ValueError:
        return (-height, 1, block_hash.encode())

def ingest_block(block: Block) -> IngestResult:
    import db, config
    body_ok, body_reason = block.verify_body()
    if not body_ok:
        logger.warning(
            "[chain_state] Block #%s %s... not ingested: its body does not match its header (%s).",
            block.header.block_number, block.block_hash[:16], body_reason,
        )
        return IngestResult('invalid', f"Block body verification failed: {body_reason}")
    # A fork that wins fork choice is replayed without re-checking proofs, so this is the only gate.
    if not block.verify_consensus_proof():
        logger.warning(
            "[chain_state] Block #%s %s... not ingested: its consensus proof does not verify.",
            block.header.block_number, block.block_hash[:16],
        )
        return IngestResult('invalid', "Block consensus proof verification failed")
    engine = TauConsensusEngine()
    # NOTE: legacy verify signature (no active_view): membership/stake gates and
    # the parent-state stake input do NOT run here. This pre-filter only checks
    # the Tau o6 verdict; canonical acceptance re-verifies with full parent
    # state via process_new_block / the rebuild path.
    try:
        header_ok = engine.verify_block_header(block)
    except Exception as exc:
        if not is_local_apply_error(exc):
            raise
        # No verdict: process_new_block checks the header again later.
        logger.error(
            "[chain_state] Block #%s %s...: the header pre-check stopped on a "
            "node-local error (%s: %s); the block is kept for a later check.",
            block.header.block_number, block.block_hash[:16], type(exc).__name__, exc,
        )
        header_ok = True
    if not header_ok:
        return IngestResult('invalid', "Block verification failed")
    
    existing = db.get_block_by_hash(block.block_hash)
    if existing:
        return IngestResult('known', "Block already exists")
    
    # Enforce parent linkage rules for non-genesis
    parent = db.get_block_by_hash(block.header.previous_hash)
    
    valid_ts, ts_reason = _validate_block_timestamp(block, parent)
    if not valid_ts:
        return IngestResult('invalid', f"Timestamp validation failed: {ts_reason}")

    if parent:
        parent_num = int(parent['header'].get('block_number', -1))
        if block.header.block_number != parent_num + 1:
            return IngestResult('invalid', f"Block number {block.header.block_number} is not +1 of parent {parent_num}")
    elif block.header.previous_hash != db.get_genesis_hash() and block.block_hash != db.get_genesis_hash():
        # Parent missing, store as orphan
        db.add_block(block)
        return IngestResult('orphan', f"Block stored as orphan (missing parent {block.header.previous_hash})")
        
    db.add_block(block)
    return IngestResult('added', "Block ingested to DB")

def maybe_update_canonical_head() -> Optional[bool]:
    """Evaluate candidate heads and reorg to the best one if it beats the
    current canonical head.

    Returns reorg_to's verdict: True if the head advanced, False if a reorg was
    attempted but ABORTED by a rebuild failure (head unchanged — a later
    candidate evaluation may retry), or None if there was nothing to do.
    """
    import db
    # The candidate scan is inside the lock too: reading candidates, picking the
    # best and comparing it against the head is a decision about the current
    # chain, and a writer landing a block mid-scan makes that decision stale.
    with _chain_lock:
        candidates = db.get_candidate_heads()
        if not candidates:
            return None

        genesis_hash = db.get_genesis_hash()
        current_head = db.get_canonical_head()
        current_hash = current_head.get('block_hash') if current_head else ''
        if current_hash and current_hash not in {h for h, _ in candidates}:
            # Staying put is always an option. A head with a child is not
            # childless, so without this a head whose only children are
            # rejected below would lose to the tip of an old fork beneath it.
            head_height = int((current_head.get('header') or {}).get('block_number', 0))
            candidates = [*candidates, (current_hash, head_height)]

        # Best first; the first candidate that connects is the best connected
        # one, so nothing ranked below it is walked. The head connects by
        # definition, so the tips of old forks below it -- walking one means
        # walking the head down to its height -- are never reached.
        best_hash = None
        for cand_hash, _height in sorted(candidates, key=_head_rank):
            if cand_hash == current_hash or _connects_to_canonical_chain(
                    cand_hash, current_hash or genesis_hash, genesis_hash):
                best_hash = cand_hash
                break

        if best_hash and best_hash != current_hash:
            return reorg_to(best_hash)
    return None

def _extend_through_commit_protocol(new_suffix, new_head_hash: str) -> bool:
    """Commit blocks that extend the head, in order, through process_new_block.

    Stops at the first block that does not commit; the blocks before it are
    durable, and the head stays at the last of them. Returns True only when the
    head reached `new_head_hash`.
    """
    import db

    applied = 0
    for block_hash in new_suffix:
        data = db.get_block_by_hash(block_hash)
        try:
            block = Block.from_dict(data) if data is not None else None
        except ValueError as exc:
            logger.error("[chain_state] stored block %s... is not a valid block: %s", block_hash[:16], exc)
            block = None
        if block is None or not _process_new_block_locked(block):
            logger.error(
                "[chain_state] extension to %s... stopped at %s...: the block did "
                "not commit", new_head_hash[:16], block_hash[:16],
            )
            break
        applied += 1
    return applied == len(new_suffix)


def _evict_settled_from_mempool(tx_hashes) -> None:
    """Remove the mempool rows that the applied chain settles: the transactions
    it holds, and each row whose sequence number its sender already used."""
    global _sweep_owed
    import db
    hashes = set(tx_hashes)
    owed, _sweep_owed = _sweep_owed, True
    if owed:
        hashes.update(db.get_settled_mempool_hashes())
    db.remove_mempool_by_hashes(list(hashes))
    with _sequence_lock:
        sequences = dict(_sequence_numbers)
    db.remove_mempool_stale_sequences(sequences)
    _sweep_owed = False


def settle_owed_sweep() -> bool:
    """Repeat an owed sweep. Returns False while the sweep stays owed. Call
    inside `admission_window`."""
    if not _sweep_owed:
        return True
    with _sequence_lock:
        # The sequences and the stored chain can name different heads.
        if _committed_state is not None:
            return False
    try:
        _evict_settled_from_mempool(())
    except Exception:
        logger.warning("Sweep of the settled mempool rows failed again", exc_info=True)
        return False
    return True


def _restore_prior_head(old_path, old_head_hash) -> None:
    """Replay `old_path` back into memory after a reorg abort.

    `old_path == []` (the prior head was genesis, or its own ancestry was
    broken) resets to the genesis baseline; a non-empty path replays the
    known-good canonical chain. The canonical rows are left alone: they still
    name the prior head.
    """
    restore = _rebuild_state_from_blockchain_internal(0, path_hashes=old_path)
    if restore is None or not restore.ok:
        logger.error(
            "[chain_state] Reorg abort recovery FAILED to restore prior head "
            "%s... (reason=%s). In-memory state may be inconsistent.",
            (old_head_hash or '')[:16],
            getattr(restore, 'reason', 'no result') if restore else 'no result',
        )


def reorg_to(new_head_hash: str) -> Optional[bool]:
    """Reorg the canonical head to `new_head_hash`.

    Callers must hold `_chain_lock` (`maybe_update_canonical_head` does). That is
    deliberately not asserted: tests drive `reorg_to` directly.

    Returns True if the head advanced (state rebuilt + committed), False if the
    reorg was ABORTED (the rebuild replay failed, or the canonical save failed;
    the canonical head is left unchanged and in-memory state is restored to the
    prior head), or None for a no-op (already at target, or the target's
    ancestry cannot be resolved -- logged at ERROR).
    """
    import db, config

    genesis_hash = db.get_genesis_hash()
    current_head = db.get_canonical_head()
    old_head_hash = current_head.get('block_hash') if current_head else genesis_hash

    if old_head_hash == new_head_hash:
        return None

    # Walk the two heads back only to where they meet. Walking each back to
    # genesis ran into get_chain_path's old 2000-block cap on any deeper chain,
    # and the ValueError was swallowed: every reorg, and every synced block,
    # became a silent no-op.
    try:
        ancestor, old_suffix, new_suffix = _resolve_fork(old_head_hash, new_head_hash, genesis_hash)
    except db.ChainAncestryError as exc:
        logger.error(
            "[chain_state] Reorg to %s... REFUSED: its ancestry does not reach "
            "the canonical chain (%s: %s). Canonical head stays at %s...",
            new_head_hash[:16], exc.kind, exc, (old_head_hash or '')[:16],
        )
        return None

    # Phase 2: Mempool Diffs
    old_txs = {}
    from block import compute_tx_hash
    for shash in old_suffix:
        b = db.get_block_by_hash(shash)
        if b:
            for tx in b.get('transactions', []):
                tx_id = compute_tx_hash(tx) if isinstance(tx, dict) else tx
                old_txs[tx_id] = tx
                
    new_txs = set()
    for shash in new_suffix:
        b = db.get_block_by_hash(shash)
        if b:
            for tx in b.get('transactions', []):
                tx_id = compute_tx_hash(tx) if isinstance(tx, dict) else tx
                new_txs.add(tx_id)
                
    # Phase 3: Apply State Rebuild
    db.reset_mempool_reservations()

    # A pure EXTENSION is not a reorg: nothing is rolled back. Every block a
    # peer sends that builds on this head used to take the full rebuild below --
    # which, with worker-backed authority, resets the committed journal and
    # derives it again from genesis, for every received block, and leaves the
    # committed metadata contradictory if the node dies part-way. Such a block is
    # committed the way a locally built one is: one block, one prepared commit.
    # The fork point must BE the current head: when the head's own ancestry is
    # broken, _resolve_fork treats the new chain as forking at genesis with an
    # empty old suffix, and that is a rebuild, not an extension.
    if (ancestor == old_head_hash and not old_suffix and new_suffix
            and tau_authority.owner().enabled):
        return _extend_through_commit_protocol(new_suffix, new_head_hash)

    # The rebuild replays from genesis, so it takes the whole path: the stretch
    # both chains share up to the fork point, then the new chain's own blocks.
    try:
        shared = db.get_chain_path(ancestor, genesis_hash)
    except db.ChainAncestryError as exc:
        logger.error(
            "[chain_state] Reorg to %s... REFUSED: the chain below fork point "
            "%s... does not reach genesis (%s: %s). Canonical head stays at %s...",
            new_head_hash[:16], ancestor[:16], exc.kind, exc, (old_head_hash or '')[:16],
        )
        return None
    new_path = shared + new_suffix
    old_path = shared + old_suffix

    # The hold also covers the restore of the prior head after an abort.
    with ExitStack() as publication:
        with _committed_state_held():
            try:
                committed = _rebuild_and_commit(new_head_hash, new_path, old_path, old_head_hash)
            finally:
                # Hold the window through publication and eviction.
                publication.enter_context(admission_window())
        if not committed:
            return False

        sweep_error = None
        try:
            _evict_settled_from_mempool(new_txs)
        except Exception as exc:
            # The owed mark repeats the sweep. The orphaned rows have
            # no other restore.
            sweep_error = exc

    # Phase 5: Mempool Restore
    orphaned = [tx for tx_id, tx in old_txs.items() if tx_id not in new_txs]
    if orphaned:
        try:
            from commands import sendtx
            sendtx.readmit_orphaned_transactions(orphaned)
        except Exception as e:
            logger.error(f"[chain_state] Failed to restore orphaned txs to mempool: {e}")

    if sweep_error is not None:
        raise sweep_error
    return True


def _rebuild_and_commit(new_head_hash, new_path, old_path, old_head_hash) -> bool:
    """Replay `new_path` and save it as the canonical state (phases 3 and 4 of
    `reorg_to`). Returns False after an abort that restored the prior head."""
    import db

    rebuild = _rebuild_state_from_blockchain_internal(0, path_hashes=new_path)

    # Phase 3b: Abort guard (Bug B). If the replay failed, the in-memory state
    # is frozen at the last block it replayed successfully — NOT at new_head.
    # Committing new_head here would advertise a head ahead of applied state
    # (the exact silent inconsistency that masked the mine-vs-replay
    # divergence). Instead: keep the DB canonical head where it was, restore
    # in-memory + live-interpreter state to the (known-good) prior head by
    # replaying it, and report failure. Mempool reservations were unreserved
    # above; they stay pending (no chain change), so no txs are lost.
    if rebuild is None or not rebuild.ok:
        stopped = getattr(rebuild, 'stopped_at_block', None)
        computed = getattr(rebuild, 'computed_hash', '') or ''
        stored = getattr(rebuild, 'stored_hash', '') or ''
        reason = getattr(rebuild, 'reason', 'unknown') if rebuild else 'no result'
        logger.error(
            "[chain_state] Reorg to %s... ABORTED: rebuild failed at block #%s "
            "(reason=%s, computed=%s..., stored=%s...). Canonical head NOT "
            "advanced; restoring prior head %s...",
            new_head_hash[:16], stopped, reason, computed[:16], stored[:16],
            (old_head_hash or '')[:16],
        )
        _restore_prior_head(old_path, old_head_hash)
        return False

    # Phase 4: Atomic Commit of Rebuilt State.
    # The replay above has already published the new head into memory. If this
    # save fails, disk is still the prior head, so memory has to go back there
    # before the error is reported. The locks must be released first: the
    # restore replays through the same locks, and they are not reentrant.
    try:
        with _balance_lock, _sequence_lock, _rules_lock:
            b = dict(_balances)
            s = dict(_sequence_numbers)
            app_r = _application_rules_state
            cons_r = _consensus_rules_state
            cons_id = _active_consensus_id
            pending_updates_list = _persistable_update_payloads(_lifecycle_manager)
            votes_list = [{"update_id": k.hex() if isinstance(k, bytes) else k, "voter_pubkey": pub.hex() if isinstance(pub, bytes) else pub} for k, v in _lifecycle_manager.votes.items() for pub in v]
            scheduled_list = [(h, uid.hex() if isinstance(uid, bytes) else uid) for h, uid in _lifecycle_manager.scheduled_updates]
            archival_list = [uid.hex() if isinstance(uid, bytes) else uid for uid in _lifecycle_manager.archival_updates]
            active_validators_list = sorted(normalize_validator_set(_lifecycle_manager.active_validators))
            rule_offers_list = _lifecycle_manager.rule_offers.snapshot_offers()
            rule_clauses_list = _lifecycle_manager.rule_offers.clause_plan()
            head_num = db.get_block_by_hash(new_head_hash)['header']['block_number']
            db.save_canonical_state_atomically(
                new_head_hash,
                head_num,
                b,
                s,
                app_r,
                cons_r,
                cons_id,
                pending_updates_list,
                votes_list,
                scheduled_list,
                archival_list,
                active_validators=active_validators_list,
                quorum_policy=_lifecycle_manager.quorum_policy,
                eligibility_mode=_lifecycle_manager.eligibility_mode,
                fee_beneficiary=_lifecycle_manager.fee_beneficiary,
                last_transfer_ts=dict(_last_transfer_ts),
                rule_offers=rule_offers_list,
                rule_clauses=rule_clauses_list,
                max_rule_txs_per_block=_lifecycle_manager.max_rule_txs_per_block,
                shared_rule_budget=_shared_rule_budget_state(_lifecycle_manager),
                approval_requests=_lifecycle_manager.approval_requests.snapshot_requests(),
                rule_change_requests=(
                    _lifecycle_manager.approval_requests.snapshot_rule_change_requests()
                ),
                approval_slots_active=_lifecycle_manager.approval_slots_active,
                retractable_transfers=_retractable_state(_lifecycle_manager),
            )
    except Exception as exc:
        logger.error(
            "[chain_state] Reorg to %s... ABORTED: canonical state save failed "
            "(%s). Canonical head NOT advanced; restoring prior head %s...",
            new_head_hash[:16], exc, (old_head_hash or '')[:16],
        )
        _restore_prior_head(old_path, old_head_hash)
        return False
    return True

