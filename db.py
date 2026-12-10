import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
from typing import Dict, List, Optional, Tuple
from contextlib import contextmanager

import config
import block as block_module
from consensus.lanes import LANE_FAST, LANE_SLOW, classify_lane_payload
from errors import DatabaseError


logger = logging.getLogger(__name__)

# Internal SQLite connection and lock for thread-safety
_db_conn = None
_db_lock = threading.Lock()

# Expected on-disk schema version. Bump only with an explicit migration path;
# init_db refuses to start on mismatch instead of silently dropping tables.
SCHEMA_VERSION = 1

# Default upper bound on pending mempool rows; enforced at insert time in
# add_mempool_tx. Overridden at runtime by config.MAX_MEMPOOL_TXS
# (env: TAU_MAX_MEMPOOL_TXS) via _configured_mempool_max(); this constant is
# only the fallback when config is unavailable or unset.
MEMPOOL_MAX_TXS = 5000


def _configured_mempool_max() -> int:
    """Effective cap on pending mempool rows.

    Reads the live, env-synced config value (config.MAX_MEMPOOL_TXS, fed by
    TAU_MAX_MEMPOOL_TXS) so the DB-layer eviction honors the same limit as the
    soft admission pre-check in commands/sendtx.py. Falls back to the module
    default if config is missing or non-positive.
    """
    limit = getattr(config, "MAX_MEMPOOL_TXS", None)
    if isinstance(limit, int) and limit > 0:
        return limit
    return MEMPOOL_MAX_TXS


def _is_hash_hex(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _rewrite_genesis_hash(
    conn: sqlite3.Connection,
    old_hash: str,
    canonical_hash: str,
    block_payload: dict,
) -> bool:
    if not old_hash or not _is_hash_hex(canonical_hash):
        return False

    payload = dict(block_payload or {})
    payload["block_hash"] = canonical_hash
    if "hash" in payload:
        payload["hash"] = canonical_hash
    normalized_block_data = json.dumps(payload)

    existing = conn.execute(
        "SELECT 1 FROM blocks WHERE block_hash = ? LIMIT 1",
        (canonical_hash,),
    ).fetchone()

    if existing and old_hash != canonical_hash:
        conn.execute(
            "UPDATE blocks SET block_data = ? WHERE block_hash = ?",
            (normalized_block_data, canonical_hash),
        )
        conn.execute(
            "DELETE FROM blocks WHERE block_hash = ? AND block_number = 0",
            (old_hash,),
        )
    else:
        conn.execute(
            """
            UPDATE blocks
            SET block_hash = ?, previous_hash = ?, block_data = ?
            WHERE block_hash = ? AND block_number = 0
            """,
            (
                canonical_hash,
                payload.get("header", {}).get("previous_hash", "0" * 64),
                normalized_block_data,
                old_hash,
            ),
        )

    conn.execute(
        "UPDATE blocks SET previous_hash = ? WHERE previous_hash = ?",
        (canonical_hash, old_hash),
    )
    conn.execute(
        "UPDATE chain_state SET value = ? WHERE key = 'canonical_head_hash' AND value = ?",
        (canonical_hash, old_hash),
    )
    conn.execute(
        "UPDATE peers SET genesis_hash = ? WHERE genesis_hash = ?",
        (canonical_hash, old_hash),
    )
    conn.execute(
        "UPDATE peers SET head_hash = ? WHERE head_hash = ?",
        (canonical_hash, old_hash),
    )
    return True


def normalize_genesis_hash(old_hash: str, canonical_hash: str, block_payload: dict) -> bool:
    """Rewrite a legacy block-0 hash and local references to the canonical artifact hash."""
    if _db_conn is None:
        init_db()
    with _locked_write():
        changed = _rewrite_genesis_hash(_db_conn, old_hash, canonical_hash, block_payload)
        if changed:
            _db_conn.commit()
            logger.info("Normalized legacy genesis hash %s to %s", old_hash, canonical_hash)
        return changed


def _normalize_legacy_genesis_row(conn: sqlite3.Connection) -> None:
    """
    Upgrade older databases that stored block 0 under the sentinel hash "GENESIS".
    Rewrites the row and all local references to the artifact hash when it is
    embedded in the stored block body. If not, load_genesis will repair it once
    data/genesis.json is available.
    """
    try:
        cur = conn.execute(
            "SELECT block_hash, block_data FROM blocks WHERE block_number = 0 LIMIT 1"
        )
        row = cur.fetchone()
    except sqlite3.Error:
        return

    if not row:
        return

    stored_hash, block_data_json = row
    if stored_hash != "GENESIS":
        return

    try:
        payload = json.loads(block_data_json)
    except Exception:
        logger.warning("Legacy genesis row found but block_data is invalid JSON; leaving untouched.")
        return

    canonical_hash = payload.get("block_hash") or payload.get("hash")
    if canonical_hash == "GENESIS" or not _is_hash_hex(canonical_hash):
        logger.info("Legacy genesis sentinel found without embedded artifact hash; deferring normalization.")
        return

    try:
        if _rewrite_genesis_hash(conn, "GENESIS", canonical_hash, payload):
            logger.info("Normalized legacy genesis sentinel hash to %s", canonical_hash)
    except sqlite3.Error:
        logger.warning("Failed to normalize legacy genesis row", exc_info=True)

def init_db():
    """Initializes the SQLite database, creating necessary tables."""
    global _db_conn
    data_dir = os.path.dirname(config.STRING_DB_PATH)
    conn = None
    try:
        if data_dir and not os.path.exists(data_dir):
            os.makedirs(str(data_dir), exist_ok=True)

        conn = sqlite3.connect(config.STRING_DB_PATH, check_same_thread=False, timeout=10.0)
        conn.execute('PRAGMA foreign_keys = ON;')
        conn.execute('PRAGMA journal_mode=WAL;')
        conn.execute('PRAGMA busy_timeout=5000;')
        with conn:
            # Legacy pre-Fork-Choice schema detector: refuse to start instead of wiping data.
            cur = conn.execute("PRAGMA table_info(blocks);")
            blocks_cols = {row[1]: row for row in cur.fetchall()}
            if blocks_cols and ("block_hash" not in blocks_cols or blocks_cols["block_hash"][5] != 1):
                raise DatabaseError(
                    f"Database schema at {config.STRING_DB_PATH} predates schema_version {SCHEMA_VERSION}; "
                    "manual migration required (or delete the DB to resync)."
                )

            conn.execute('''
                CREATE TABLE IF NOT EXISTS tau_strings (
                    id   INTEGER PRIMARY KEY AUTOINCREMENT,
                    text TEXT    NOT NULL UNIQUE
                );
            ''')
            # The shrink layer's OWN id space, deliberately not `tau_strings`.
            # That table's autoincrement is shared with
            # TauConsensusEngine._encode_yid (proposer, parent hash, claims json),
            # and the parent hash is unique per block -- so the sequence grows at
            # least one id per block no matter how many addresses exist. Interning
            # addresses there made the shrink bv width track the BLOCK count: a
            # node with 7 addresses drifted to bv[16], and past ~254 rows every
            # newly-seen address raised ShrinkWidthOverflow and re-exec'd the
            # process. Here ids are dense -- one per distinct interned value.
            #
            # Additive table: SCHEMA_VERSION stays put (a bump makes init_db
            # refuse to start and forces every live node to delete its DB).
            # Shrink ids are node-local and eval-only -- never in persisted spec,
            # block data or the state hash -- so an upgrading node just re-interns
            # lazily into this empty table, with new (denser) ids. Its old
            # `bv<width>:<hex>` rows in tau_strings become inert.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS tau_shrink_ids (
                    id  INTEGER PRIMARY KEY AUTOINCREMENT,
                    key TEXT    NOT NULL UNIQUE
                );
            ''')
            # The COMMITTED journal: the authoritative record of evaluator
            # execution. A reconstruction replays this, so it is the thing the
            # node's Tau state is defined by -- not the spec text, which was
            # measured to come back with the history gone.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS tau_journal_v1 (
                    seq        INTEGER PRIMARY KEY,
                    kind       TEXT NOT NULL,
                    phase      TEXT NOT NULL,
                    rule_text  TEXT,
                    inputs     TEXT NOT NULL DEFAULT '{}',
                    target     INTEGER,
                    accumulate INTEGER NOT NULL DEFAULT 1,
                    units      TEXT,
                    outcome    TEXT,
                    result_fp  TEXT,
                    identity   TEXT,
                    prev       TEXT,
                    link       TEXT NOT NULL,
                    tip        TEXT
                );
            ''')
            # Commit records. A durable answer to "did this exact block execution
            # cross the irreversible boundary", written in the SAME transaction as
            # the state it describes -- so a crash between the two is not
            # representable, and a restart can tell without guessing.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS block_commits_v1 (
                    execution_id TEXT PRIMARY KEY,
                    tip          TEXT NOT NULL,
                    parent       TEXT,
                    journal_head TEXT,
                    allocator_digest TEXT,
                    plan_id      TEXT,
                    -- The representation the committed journal was executed
                    -- under. Stored rather than re-derived: a proposal plans over
                    -- the candidates it CONSIDERED, rejected ones included, so a
                    -- plan derived later from committed history alone can differ
                    -- from the one that actually ran.
                    plan_json    TEXT,
                    spec_revision INTEGER,
                    time_point   INTEGER,
                    committed_at INTEGER NOT NULL
                );
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS mempool (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    tx_hash       TEXT    NOT NULL UNIQUE,
                    payload       TEXT    NOT NULL,
                    received_at   INTEGER NOT NULL,
                    status        TEXT    NOT NULL DEFAULT 'pending', -- pending, reserved
                    reserved_at   INTEGER NOT NULL DEFAULT 0,
                    batch_id      TEXT,
                    fee_limit     INTEGER NOT NULL DEFAULT 0,
                    estimated_fee INTEGER NOT NULL DEFAULT 0
                );
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS blocks (
                    block_hash    TEXT PRIMARY KEY,
                    block_number  INTEGER NOT NULL,
                    previous_hash TEXT NOT NULL,
                    timestamp     INTEGER NOT NULL,
                    block_data    TEXT NOT NULL
                );
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_blocks_number ON blocks(block_number);')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_blocks_prev_hash ON blocks(previous_hash);')
            
            conn.execute('''
                CREATE TABLE IF NOT EXISTS accounts (
                    address           TEXT PRIMARY KEY,
                    balance           INTEGER NOT NULL,
                    sequence_number   INTEGER NOT NULL DEFAULT 0,
                    -- Block timestamp of this account's previous transfer, 0 if
                    -- it has never sent one (issue #21). Deliberately NOT part
                    -- of compute_accounts_hash: it is derived from the accepted
                    -- transfer history, so any node whose value diverged must
                    -- already have accepted a different transfer set, which
                    -- diverges balance/sequence and trips the existing accounts
                    -- hash. Including it would be a coordinated fork for at most
                    -- one block of earlier detection.
                    last_transfer_ts  INTEGER NOT NULL DEFAULT 0
                );
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS chain_state (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS consensus_updates_v2 (
                    update_id TEXT PRIMARY KEY,
                    rule_revisions TEXT NOT NULL,
                    activate_at_height INTEGER NOT NULL,
                    host_contract_patch TEXT,
                    proposer_pubkey TEXT
                );
            ''')
            cur = conn.execute("PRAGMA table_info(accounts);")
            account_cols = {row[1] for row in cur.fetchall()}
            if account_cols and "last_transfer_ts" not in account_cols:
                # Additive: existing rows default to 0, which reads as "never
                # sent", so a cooldown rule admits the first send after upgrade.
                conn.execute(
                    "ALTER TABLE accounts ADD COLUMN last_transfer_ts INTEGER NOT NULL DEFAULT 0;"
                )
            cur = conn.execute("PRAGMA table_info(consensus_updates_v2);")
            consensus_update_cols = {row[1] for row in cur.fetchall()}
            if "proposer_pubkey" not in consensus_update_cols:
                conn.execute("ALTER TABLE consensus_updates_v2 ADD COLUMN proposer_pubkey TEXT;")
            conn.execute('''
                CREATE TABLE IF NOT EXISTS consensus_votes_v2 (
                    update_id TEXT NOT NULL,
                    voter_pubkey TEXT NOT NULL,
                    PRIMARY KEY (update_id, voter_pubkey)
                );
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS consensus_scheduled (
                    activation_height INTEGER NOT NULL,
                    update_id TEXT NOT NULL
                );
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS consensus_archival (
                    update_id TEXT PRIMARY KEY
                );
            ''')
            # Rule sharing. Additive tables: SCHEMA_VERSION stays put, since a
            # bump makes init_db refuse to start and forces every live node to
            # delete its database.
            #
            # The consensus-bound part of an offer is (offer_id, offerer,
            # recipient, expire_at_height) plus membership of the resolved set.
            # `rule_text` and `status` are node-local durability for the RPC
            # surface: they are re-derivable by replay and are NOT folded into
            # consensus_meta_hash, mirroring how governance update payloads are
            # persisted.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS rule_offers_v1 (
                    offer_id           TEXT PRIMARY KEY,
                    offerer_pubkey     TEXT NOT NULL,
                    recipient_pubkey   TEXT NOT NULL,
                    rule_text          TEXT NOT NULL,
                    expire_at_height   INTEGER NOT NULL,
                    status             TEXT NOT NULL DEFAULT 'offered'
                );
            ''')
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rule_offers_recipient_status "
                "ON rule_offers_v1(recipient_pubkey, status);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rule_offers_offerer_status "
                "ON rule_offers_v1(offerer_pubkey, status);"
            )
            # The accepted-clause registry: this IS the per-user specification,
            # and its root is bound into the state hash. One clause per
            # (acceptor, target stream); accepting again replaces it.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS rule_clauses_v1 (
                    acceptor_pubkey TEXT NOT NULL,
                    target_stream   INTEGER NOT NULL,
                    clause_body     TEXT NOT NULL,
                    PRIMARY KEY (acceptor_pubkey, target_stream)
                );
            ''')
            # Co-signature approval requests: parked transfers awaiting votes.
            # The book root (including which approvers have voted) is bound into
            # consensus_meta_hash, so this must be written in the same
            # transaction as accounts -- see save_canonical_state_atomically.
            #
            # `voted_json` is hash-bound state, not colour: it decides whether
            # the parked transfer executes. `status` on a resolved row and the
            # decline reasons are node-local.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS approval_requests_v1 (
                    request_id         TEXT PRIMARY KEY,
                    sender_pubkey      TEXT NOT NULL,
                    recipient_pubkey   TEXT NOT NULL,
                    amount             INTEGER NOT NULL,
                    expire_at_height   INTEGER NOT NULL,
                    approvers_json     TEXT NOT NULL DEFAULT '{}',
                    custom_inputs_json TEXT NOT NULL DEFAULT '{}',
                    voted_json         TEXT NOT NULL DEFAULT '{}',
                    declined_json      TEXT NOT NULL DEFAULT '[]',
                    status             INTEGER NOT NULL DEFAULT 0
                );
            ''')
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_requests_sender_status "
                "ON approval_requests_v1(sender_pubkey, status);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_requests_expiry "
                "ON approval_requests_v1(expire_at_height);"
            )
            # Rule-change requests, every status. Kept apart from
            # approval_requests_v1 so transfer queries never see them.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS rule_change_requests_v1 (
                    request_id       TEXT PRIMARY KEY,
                    sender_pubkey    TEXT NOT NULL,
                    kind             INTEGER NOT NULL,
                    body             TEXT NOT NULL DEFAULT '',
                    offer_id         TEXT NOT NULL DEFAULT '',
                    approvers_json   TEXT NOT NULL DEFAULT '{}',
                    voted_json       TEXT NOT NULL DEFAULT '{}',
                    declined_json    TEXT NOT NULL DEFAULT '[]',
                    ready            INTEGER NOT NULL DEFAULT 0,
                    created_height   INTEGER NOT NULL DEFAULT 0,
                    expire_at_height INTEGER NOT NULL,
                    status           INTEGER NOT NULL DEFAULT 0,
                    failure_reason   TEXT NOT NULL DEFAULT ''
                );
            ''')
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rule_change_requests_sender_status "
                "ON rule_change_requests_v1(sender_pubkey, status);"
            )
            rule_change_cols = {
                row[1] for row in conn.execute(
                    "PRAGMA table_info(rule_change_requests_v1);").fetchall()
            }
            if "failure_reason" not in rule_change_cols:
                conn.execute(
                    "ALTER TABLE rule_change_requests_v1 "
                    "ADD COLUMN failure_reason TEXT NOT NULL DEFAULT '';"
                )
            # Retractable transfers: the open escrow book. Bound into
            # consensus_meta_hash, so written in the same transaction as accounts.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS retractable_transfers_v1 (
                    retractable_id   TEXT PRIMARY KEY,
                    sender_pubkey    TEXT NOT NULL,
                    recipient_pubkey TEXT NOT NULL,
                    amount           INTEGER NOT NULL,
                    sequence_number  INTEGER NOT NULL,
                    release_kind     INTEGER NOT NULL,
                    release_at       INTEGER NOT NULL
                );
            ''')
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_retractable_sender "
                "ON retractable_transfers_v1(sender_pubkey);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_retractable_recipient "
                "ON retractable_transfers_v1(recipient_pubkey);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_retractable_release "
                "ON retractable_transfers_v1(release_kind, release_at);"
            )
            # Node-local diagnostics, keyed per block so a reorg needs no cleanup;
            # canonicality is resolved at query time like tx_index.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS retractable_events (
                    retractable_id TEXT NOT NULL,
                    block_hash     TEXT NOT NULL,
                    block_number   INTEGER NOT NULL,
                    outcome        TEXT NOT NULL,
                    PRIMARY KEY (retractable_id, block_hash, outcome)
                );
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS peers (
                    peer_id      TEXT PRIMARY KEY,
                    addrs_json   TEXT NOT NULL,
                    agent        TEXT,
                    network_id   TEXT,
                    genesis_hash TEXT,
                    head_number  INTEGER,
                    head_hash    TEXT,
                    last_seen    INTEGER
                );
            ''')
            # tx_index maps a transaction hash to the block(s) that contain it,
            # so gettxstatus can answer "confirmed" without scanning block bodies.
            # Keyed on (tx_hash, block_hash): a tx may appear in more than one
            # fork block; canonicality is resolved at query time, so the index
            # needs no maintenance across reorgs.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS tx_index (
                    tx_hash      TEXT NOT NULL,
                    block_hash   TEXT NOT NULL,
                    block_number INTEGER NOT NULL,
                    PRIMARY KEY (tx_hash, block_hash)
                );
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_tx_index_hash ON tx_index(tx_hash);')
            # mempool_dropped records txs that leave the mempool WITHOUT being
            # mined (expired, evicted under cap pressure, or rejected at apply),
            # so gettxstatus can distinguish "expired/evicted/rejected" from
            # "never seen". Self-pruning (24h TTL + row cap) on insert.
            # `reject_code` / `reject_detail` carry the apply receipt's machine
            # reason and log trail for `rejected` rows (NULL otherwise).
            conn.execute('''
                CREATE TABLE IF NOT EXISTS mempool_dropped (
                    tx_hash       TEXT PRIMARY KEY,
                    reason        TEXT NOT NULL,
                    dropped_at    INTEGER NOT NULL,
                    reject_code   TEXT,
                    reject_detail TEXT
                );
            ''')
            dropped_cols = {
                row[1] for row in conn.execute("PRAGMA table_info(mempool_dropped);").fetchall()
            }
            for col in ("reject_code", "reject_detail"):
                if col not in dropped_cols:
                    conn.execute(f"ALTER TABLE mempool_dropped ADD COLUMN {col} TEXT;")
            # rule_outcomes records what a block's apply did to each CONFIRMED
            # rule transaction (issue #42), so gettxstatus can serve the apply
            # outcome next to "confirmed" instead of leaving the wallet to
            # infer it. Node-local diagnostics, keyed per block like
            # retractable_events so a reorg needs no cleanup; canonicality is
            # resolved at query time like tx_index. Self-pruning on insert
            # (TTL + row cap) in the mempool_dropped style.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS rule_outcomes (
                    tx_hash      TEXT NOT NULL,
                    block_hash   TEXT NOT NULL,
                    block_number INTEGER NOT NULL,
                    outcome_json TEXT NOT NULL,
                    recorded_at  INTEGER NOT NULL,
                    PRIMARY KEY (tx_hash, block_hash)
                );
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_rule_outcomes_hash ON rule_outcomes(tx_hash);')
            # spec_snapshots records the shadow replay's normalized shared
            # spec after each block that changed the application-rules
            # accumulation (issue #42, step 2): the source the getaccountrules
            # view is served from, so the view is derived from what the
            # engine runs rather than from the append-only submitted text.
            # Keyed per block like rule_outcomes (canonicality resolved at
            # query time). Not pruned: the snapshots ARE the view's history,
            # and whether a horizon may be pruned is an open design question
            # for the maintainers.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS spec_snapshots (
                    block_hash      TEXT PRIMARY KEY,
                    block_number    INTEGER NOT NULL,
                    shadow_revision INTEGER,
                    normalized_text TEXT NOT NULL,
                    spec_sha256     TEXT NOT NULL,
                    recorded_at     INTEGER NOT NULL
                );
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_spec_snapshots_height ON spec_snapshots(block_number);')
            # spec_unit_feeds records, per block, the shadow replay's
            # per-unit steps (issue #42, step 3): each accumulation unit the
            # shadow fed in that block, the submitting transaction it was
            # attributed to (NULL when the block did not submit it -- a
            # restarted shadow's catch-up feed, or the baseline row below),
            # and the shadow's normalized spec right after the feed. A row
            # with unit_text NULL is the baseline: the shadow's spec before
            # its first recorded feed. The survival ledger is recomputed
            # from these rows at query time over canonical blocks only
            # (keyed per block like rule_outcomes / spec_snapshots), so a
            # reorg needs no reversal records: a displacing block that
            # leaves the canonical chain simply drops out of the replay.
            # Not pruned, like spec_snapshots: the rows ARE the ledger's
            # history, and the pruning horizon is the same open design
            # question.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS spec_unit_feeds (
                    block_hash      TEXT NOT NULL,
                    block_number    INTEGER NOT NULL,
                    step_index      INTEGER NOT NULL,
                    unit_text       TEXT,
                    tx_hash         TEXT,
                    account         TEXT,
                    spec_text_after TEXT NOT NULL,
                    recorded_at     INTEGER NOT NULL,
                    PRIMARY KEY (block_hash, step_index)
                );
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_spec_unit_feeds_height ON spec_unit_feeds(block_number);')
            # registry_snapshots records the clause-registry state after
            # each committed block (issue #42, review point 2), so the
            # registry half of getaccountrules can answer at the height
            # asked instead of labelling today's tip registry as
            # historical. One small row per block (hash + height); the
            # full state JSON is stored only on the first block that
            # produced that exact state (state_hash), later blocks with
            # the same state store NULL and resolve by hash. Storage is
            # therefore O(blocks x ~150 bytes + distinct registry states
            # x registry size): a block that changes no clause and no
            # rule-change request costs one hash row, never a registry
            # copy. Keyed per block like spec_snapshots; canonicality is
            # resolved at query time. Not pruned, like spec_snapshots.
            conn.execute('''
                CREATE TABLE IF NOT EXISTS registry_snapshots (
                    block_hash   TEXT PRIMARY KEY,
                    block_number INTEGER NOT NULL,
                    state_hash   TEXT NOT NULL,
                    state_json   TEXT,
                    recorded_at  INTEGER NOT NULL
                );
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_registry_snapshots_height ON registry_snapshots(block_number);')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_registry_snapshots_hash ON registry_snapshots(state_hash);')

            # Backfill tx_index for databases created before it existed: if the
            # index is empty but blocks exist, populate it once from stored block
            # bodies. Idempotent (INSERT OR IGNORE); runs only on the first init
            # after upgrade.
            have_index = conn.execute("SELECT 1 FROM tx_index LIMIT 1;").fetchone()
            have_blocks = conn.execute("SELECT 1 FROM blocks LIMIT 1;").fetchone()
            if not have_index and have_blocks:
                for b_hash, b_num, b_data in conn.execute(
                    "SELECT block_hash, block_number, block_data FROM blocks;"
                ).fetchall():
                    try:
                        b = json.loads(b_data)
                    except (ValueError, TypeError):
                        continue
                    tx_hashes = b.get("tx_ids")
                    if not tx_hashes:
                        tx_hashes = [
                            block_module.compute_tx_hash(tx)
                            for tx in (b.get("transactions") or [])
                        ]
                    for th in tx_hashes:
                        conn.execute(
                            "INSERT OR IGNORE INTO tx_index (tx_hash, block_hash, block_number) VALUES (?, ?, ?);",
                            (th, b_hash, b_num),
                        )



            # Migration: Check schema against requirements
            cur = conn.execute("PRAGMA table_info(mempool);")
            cols_info = {row[1]: row for row in cur.fetchall()}
            
            should_migrate = False
            if "tx_hash" not in cols_info: 
                should_migrate = True
            elif "reserved_at" in cols_info and cols_info["reserved_at"][3] == 0: 
                # Check 3rd index 'notnull': 0 means nullable (bad), 1 means NOT NULL (good)
                should_migrate = True
            
            if should_migrate:
                raise DatabaseError(
                    f"Database schema at {config.STRING_DB_PATH} predates schema_version {SCHEMA_VERSION}; "
                    "manual migration required (or delete the DB to resync)."
                )
            else:
                # Additive fee-model columns (existing rows default to 0 =
                # lowest priority; harmless on live nodes).
                for fee_col in ("fee_limit", "estimated_fee"):
                    if fee_col not in cols_info:
                        conn.execute(
                            f"ALTER TABLE mempool ADD COLUMN {fee_col} INTEGER NOT NULL DEFAULT 0;"
                        )

            # Lane separation. `lane` is a materialised cache of the pure
            # function consensus.lanes.classify_lane, used only for indexing
            # and quotas; `sender_pubkey` turns get_pending_sequence from a
            # full-table scan with a json.loads per row into an index lookup.
            cols_info = {row[1] for row in conn.execute("PRAGMA table_info(mempool);").fetchall()}
            lane_added = "lane" not in cols_info
            if lane_added:
                conn.execute(
                    "ALTER TABLE mempool ADD COLUMN lane INTEGER NOT NULL DEFAULT 0;"
                )
            sender_added = "sender_pubkey" not in cols_info
            if sender_added:
                conn.execute("ALTER TABLE mempool ADD COLUMN sender_pubkey TEXT;")
            if lane_added or sender_added:
                # One-shot backfill. DEFAULT 0 alone would misfile every
                # pre-existing rule transaction into the fast lane, letting it
                # keep competing with transfers for the same slots.
                _backfill_mempool_lanes(conn)

            conn.execute('''
                CREATE INDEX IF NOT EXISTS idx_mempool_pending_order
                ON mempool(status, estimated_fee DESC, received_at ASC);
            ''')
            conn.execute('''
                CREATE INDEX IF NOT EXISTS idx_mempool_lane_order
                ON mempool(status, lane, estimated_fee DESC, received_at ASC);
            ''')
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mempool_sender ON mempool(sender_pubkey);"
            )

            conn.execute('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);')
            row = conn.execute('SELECT version FROM schema_version LIMIT 1').fetchone()
            if row is None:
                conn.execute('INSERT INTO schema_version (version) VALUES (?)', (SCHEMA_VERSION,))
            elif row[0] != SCHEMA_VERSION:
                raise DatabaseError(
                    f"DB schema_version {row[0]} != expected {SCHEMA_VERSION}; refusing to start."
                )

            _normalize_legacy_genesis_row(conn)

    except (sqlite3.Error, OSError) as exc:
        if conn is not None:
            conn.close()
        raise DatabaseError(f"Failed to initialize database at {config.STRING_DB_PATH}: {exc}") from exc
    except BaseException:
        if conn is not None:
            conn.close()
        raise

    with _db_lock:
        old_conn, _db_conn = _db_conn, conn
    if old_conn is not None:
        old_conn.close()
    logger.info("Database initialized at %s", config.STRING_DB_PATH)

@contextmanager
def get_db_connection():
    """Provides thread-safe access to the global SQLite connection."""
    global _db_conn
    if _db_conn is None:
        init_db()
    # Provide the connection inside the global db lock
    with _db_lock:
        yield _db_conn

@contextmanager
def _locked_write():
    """Hold the db lock for a writer that commits itself.

    An error rolls the open transaction back, so a later commit on the shared
    connection cannot store a change that its caller saw fail.
    """
    with _db_lock:
        try:
            yield
        except BaseException:
            try:
                _db_conn.rollback()
            except Exception:
                logger.warning("Rollback of a failed write failed", exc_info=True)
            raise

def reset_mempool_reservations():
    """Unreserves all mempool transactions, returning them to the pending pool."""
    global _db_conn
    if _db_conn is None:
        init_db()
    with _locked_write():
        assert _db_conn is not None
        cur = _db_conn.cursor()
        cur.execute("UPDATE mempool SET status = 'pending', reserved_at = 0, batch_id = NULL")
        _db_conn.commit()

def get_string_id(text: str) -> str:
    """
    Returns a Tau-style ID ('y<id>') for the given text, inserting it if new.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _locked_write():
        cur = _db_conn.cursor()
        cur.execute('SELECT id FROM tau_strings WHERE text = ?', (text,))
        row = cur.fetchone()
        if row:
            id_num = row[0]
        else:
            cur.execute('INSERT INTO tau_strings(text) VALUES (?)', (text,))
            id_num = cur.lastrowid
            _db_conn.commit()
        return f'y{id_num}'

def get_shrink_id(key: str) -> int:
    """Interns a shrink key (`bv<width>:<hex>`) to its dense node-local id.

    Its own autoincrement, separate from get_string_id: ids here count distinct
    interned VALUES, so the shrink bv width follows the address count and not the
    block count (see the tau_shrink_ids comment in init_db). Returns the raw int,
    not the `y<id>` form -- a shrunk id is fed to the interpreter as a bare bv
    constant, never as a yid.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _locked_write():
        cur = _db_conn.cursor()
        cur.execute('SELECT id FROM tau_shrink_ids WHERE key = ?', (key,))
        row = cur.fetchone()
        if row:
            return int(row[0])
        cur.execute('INSERT INTO tau_shrink_ids(key) VALUES (?)', (key,))
        id_num = int(cur.lastrowid)
        _db_conn.commit()
        return id_num

def shrink_mapping_epoch() -> str:
    """A version that changes on ANY committed change to the intern mapping.

    A digest of the mapping ITSELF, not `(count, max)`: those are unchanged by a
    swap --

        before: A -> 1, B -> 2
        after:  A -> 2, B -> 1

    -- yet the mapping identity is different, and a proposal validated against the
    old one would publish into a table it no longer describes. The table is
    insert-only today, so a swap should be impossible; the guard costs one scan at
    block cadence and does not depend on that remaining true.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        return _mapping_epoch(_db_conn.cursor())


def _mapping_epoch(cur) -> str:
    """The epoch digest, on a cursor the caller already holds the lock for."""
    cur.execute('SELECT id, key FROM tau_shrink_ids ORDER BY id')
    digest = hashlib.sha256()
    count = 0
    for id_num, key in cur.fetchall():
        digest.update(f"{int(id_num)}\x00{key}\x00".encode("utf-8"))
        count += 1
    return f"{count}:{digest.hexdigest()[:32]}"


def _publish_shrink_rows(cur, delta: dict, expected_epoch: str) -> None:
    """Exact-id bindings, WITHOUT a transaction of its own.

    Callers own the transaction. `publish_shrink_ids` gives it one; the block
    commit puts these rows in the same transaction as the canonical snapshot,
    the journal delta and the tip -- otherwise a crash between the two leaves a
    published mapping for a block that does not exist, which is the one way to
    permanently burn ids for nothing.
    """
    current = _mapping_epoch(cur)
    if current != expected_epoch:
        raise ValueError(
            f"shrink mapping moved: expected epoch {expected_epoch}, found {current}"
        )
    for key, id_num in sorted(delta.items(), key=lambda kv: kv[1]):
        cur.execute('SELECT id FROM tau_shrink_ids WHERE key = ?', (key,))
        row = cur.fetchone()
        if row is not None:
            if int(row[0]) != int(id_num):
                raise ValueError(
                    f"{key!r} is already bound to {int(row[0])}, plan says {id_num}"
                )
            continue
        cur.execute('SELECT key FROM tau_shrink_ids WHERE id = ?', (int(id_num),))
        taken = cur.fetchone()
        if taken is not None:
            raise ValueError(f"id {id_num} already belongs to {taken[0]!r}")
        cur.execute('INSERT INTO tau_shrink_ids(id, key) VALUES (?, ?)',
                    (int(id_num), key))


def committed_journal_head():
    """(head link, sequence) of the committed journal, or (None, 0)."""
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT link, seq FROM tau_journal_v1 ORDER BY seq DESC LIMIT 1')
        row = cur.fetchone()
    if row is None:
        return None, 0
    return row[0], int(row[1])


def committed_journal_entries(limit=None):
    """The committed journal in order. This is what a reconstruction replays."""
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        return _journal_rows(_db_conn.cursor(), limit=limit)


def committed_journal_entries_after(seq):
    """The committed journal entries with sequence greater than `seq`, in
    order. The incremental form of committed_journal_entries for a consumer
    that tracks how far it has replayed (the spec shadow, issue #42)."""
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        return _journal_rows(_db_conn.cursor(), after_seq=int(seq))


def _journal_rows(cur, limit=None, after_seq=None):
    """The committed journal, on a cursor the caller already holds the lock for."""
    sql = ('SELECT seq, kind, phase, rule_text, inputs, target, accumulate, '
           'units, outcome, result_fp, identity, prev, link, tip '
           'FROM tau_journal_v1 ')
    if after_seq is not None:
        sql += f'WHERE seq > {int(after_seq)} '
    sql += 'ORDER BY seq'
    if limit is not None:
        sql += f' LIMIT {int(limit)}'
    cur.execute(sql)
    rows = cur.fetchall()
    out = []
    for r in rows:
        out.append({
            "seq": int(r[0]), "kind": r[1], "phase": r[2], "rule_text": r[3],
            "inputs": json.loads(r[4] or "{}"), "target": r[5],
            "accumulate": bool(r[6]),
            "units": [tuple(u) for u in json.loads(r[7] or "[]")],
            "outcome": r[8], "result_fingerprint": r[9],
            "identity": json.loads(r[10]) if r[10] else None,
            "prev": r[11], "link": r[12], "tip": r[13],
        })
    return out


def get_block_number(block_hash: str):
    """The height of a stored block, or None. The blocks table's indexed
    columns only -- no block_data parse."""
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            'SELECT block_number FROM blocks WHERE block_hash = ? LIMIT 1',
            (block_hash,),
        )
        row = cur.fetchone()
    return int(row[0]) if row else None


def committed_anchor(rows: bool = True) -> dict:
    """The committed journal and the mapping it was executed against, read as ONE.

    Under the same lock `commit_prepared_block` holds for its whole transaction,
    so the rows, the mapping epoch and the id high-water mark all describe the
    same committed state. Read separately, a block could commit in between and
    an evaluation would replay one history against another's mapping.

    `rows=False` reads only the identifying head, for a caller that already
    holds an evaluator and needs to know whether it is still current.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        if rows:
            entries = _journal_rows(cur)
            head = entries[-1]["link"] if entries else None
            sequence = entries[-1]["seq"] if entries else 0
        else:
            entries = None
            cur.execute('SELECT link, seq FROM tau_journal_v1 ORDER BY seq DESC LIMIT 1')
            row = cur.fetchone()
            head, sequence = (row[0], int(row[1])) if row else (None, 0)
        epoch = _mapping_epoch(cur)
        cur.execute('SELECT MAX(id) FROM tau_shrink_ids')
        row = cur.fetchone()
        high_water = int(row[0]) if row and row[0] is not None else 0
        cur.execute('SELECT plan_id, plan_json FROM block_commits_v1 '
                    'ORDER BY rowid DESC LIMIT 1')
        row = cur.fetchone()
        plan_id, plan_json = (row[0], row[1]) if row else (None, None)
    return {
        "rows": entries,
        "journal_head": head,
        "journal_sequence": sequence,
        "epoch": epoch,
        "high_water": high_water,
        # the representation the committed journal was executed under
        "plan_id": plan_id,
        "plan_json": plan_json,
    }


def find_block_commit(execution_id: str):
    """The durable answer to "did this exact execution cross the boundary"."""
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            'SELECT execution_id, tip, parent, journal_head, allocator_digest, '
            'plan_id, plan_json, spec_revision, time_point, committed_at '
            'FROM block_commits_v1 WHERE execution_id = ?', (execution_id,)
        )
        row = cur.fetchone()
    if row is None:
        return None
    keys = ("execution_id", "tip", "parent", "journal_head", "allocator_digest",
            "plan_id", "plan_json", "spec_revision", "time_point",
            "committed_at")
    return dict(zip(keys, row))


def latest_block_commit():
    """The most recent commit record, or None.

    The durable statement of what the node last committed. Startup checks the
    journal, the allocator and the tip against it before publishing readiness.
    The rowid gives the write order: `committed_at` is the wall clock and can
    step back, and records are only appended or all deleted together.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            'SELECT execution_id, tip, parent, journal_head, allocator_digest, '
            'plan_id, plan_json, spec_revision, time_point, committed_at '
            'FROM block_commits_v1 ORDER BY rowid DESC LIMIT 1'
        )
        row = cur.fetchone()
    if row is None:
        return None
    keys = ("execution_id", "tip", "parent", "journal_head", "allocator_digest",
            "plan_id", "plan_json", "spec_revision", "time_point",
            "committed_at")
    return dict(zip(keys, row))


def current_tip():
    """The canonical head hash, or None. Named for the commit protocol."""
    return get_chain_state_value("canonical_head_hash", "") or None


def reset_committed_journal() -> None:
    """Forget the committed journal and its commit records, in one transaction.

    For a full rebuild from genesis only: the journal is about to be re-derived
    by replaying the stored blocks through the commit protocol. The allocator's
    exact-id bindings are deliberately KEPT -- an id is never recycled, and a
    replay that needs a value finds it bound where it always was.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        with _db_conn:
            _db_conn.execute('DELETE FROM tau_journal_v1')
            _db_conn.execute('DELETE FROM block_commits_v1')


def commit_prepared_block(*, execution_id, tip, parent, journal_entries,
                          expected_journal_seq, allocation_delta, expected_epoch,
                          journal_head, allocator_digest, plan_id,
                          spec_revision=None, time_point=None,
                          canonical=None, block=None, plan_json=None,
                          timestamp=None) -> dict:
    """The irreversible step, as ONE transaction.

    Canonical snapshot, journal delta, exact-id allocator delta, commit record
    and tip become durable together or not at all. They share one SQLite file
    behind one connection, so this is a real transaction rather than a sequence
    of best-effort writes with a recovery story bolted on.

    Returns {"committed": True, ...} on success, or {"committed": False,
    "already": <record>} when this exact execution is already durable -- a retry
    must not apply fees or lifecycle changes a second time.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    import time as _time

    with _db_lock:
        cur = _db_conn.cursor()
        existing = cur.execute(
            'SELECT execution_id, tip, parent, journal_head, allocator_digest, '
            'plan_id, plan_json, spec_revision, time_point, committed_at '
            'FROM block_commits_v1 WHERE execution_id = ?', (execution_id,)
        ).fetchone()
        if existing is not None:
            keys = ("execution_id", "tip", "parent", "journal_head",
                    "allocator_digest", "plan_id", "plan_json", "spec_revision",
                    "time_point", "committed_at")
            return {"committed": False, "already": dict(zip(keys, existing))}

        with _db_conn:  # ONE transaction for everything below
            cur = _db_conn.cursor()

            # The journal must extend exactly the sequence the proposal was
            # built on. A gap or an overlap means some other execution committed
            # in between, and appending anyway would record a history that never
            # ran.
            row = cur.execute(
                'SELECT seq FROM tau_journal_v1 ORDER BY seq DESC LIMIT 1'
            ).fetchone()
            current_seq = int(row[0]) if row is not None else 0
            if current_seq != int(expected_journal_seq):
                raise ValueError(
                    f"journal base moved: expected sequence {expected_journal_seq}, "
                    f"found {current_seq}"
                )

            for entry in journal_entries:
                current_seq += 1
                # The entry's own sequence number is part of its hashed content,
                # so it must be the one stored. A mismatch means the delta was
                # recorded against a different base than the committed journal.
                if entry.get("seq") is not None and int(entry["seq"]) != current_seq:
                    raise ValueError(
                        f"journal entry carries sequence {entry['seq']}, the next "
                        f"committed sequence is {current_seq}"
                    )
                cur.execute(
                    'INSERT INTO tau_journal_v1 (seq, kind, phase, rule_text, '
                    'inputs, target, accumulate, units, outcome, result_fp, '
                    'identity, prev, link, tip) '
                    'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (current_seq, entry["kind"], entry["phase"],
                     entry.get("rule_text"),
                     json.dumps(entry.get("inputs") or {}, sort_keys=True),
                     entry.get("target"),
                     1 if entry.get("accumulate", True) else 0,
                     json.dumps([list(u) for u in (entry.get("units") or ())]),
                     entry.get("outcome"), entry.get("result_fingerprint"),
                     json.dumps(entry["identity"]) if entry.get("identity") else None,
                     entry.get("prev"), entry["link"], tip),
                )

            if allocation_delta:
                _publish_shrink_rows(cur, dict(allocation_delta), expected_epoch)

            if block is not None:
                _write_block_rows(cur, block)

            if canonical:
                _write_canonical_state_rows(**canonical)

            cur.execute(
                'INSERT INTO block_commits_v1 (execution_id, tip, parent, '
                'journal_head, allocator_digest, plan_id, plan_json, '
                'spec_revision, time_point, committed_at) '
                'VALUES (?,?,?,?,?,?,?,?,?,?)',
                (execution_id, tip, parent, journal_head, allocator_digest,
                 plan_id, plan_json, spec_revision, time_point,
                 int(timestamp if timestamp is not None else _time.time())),
            )

        _confirm_rule_clauses(canonical)

    return {"committed": True, "execution_id": execution_id, "tip": tip,
            "journal_head": journal_head, "allocator_digest": allocator_digest}


def commit_block_and_canonical_state(block, canonical: dict) -> None:
    """Persist a block and its canonical snapshot in ONE transaction.

    The same composition `commit_prepared_block` uses for its block row and
    canonical rows, without the journal and the commit record. The
    non-authority path has no worker to promote, and it has the same
    requirement: the block and the canonical head become durable together.
    Memory moves only after this returns.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        with _db_conn:
            _write_block_rows(_db_conn.cursor(), block)
            _write_canonical_state_rows(**canonical)
        _confirm_rule_clauses(canonical)


def publish_shrink_ids(delta: dict, expected_epoch: str) -> None:
    """Insert an exact set of (key -> id) bindings in ONE transaction.

    Exact, because the worker whose result was validated embedded THESE ids: a
    publication that renumbered them would commit a representation nobody
    evaluated. Aborts if the mapping moved underneath the proposal, or if any
    binding is no longer available.

    Standalone use only. The block commit calls `_publish_shrink_rows` directly
    so the bindings land in the same transaction as everything else they belong
    with.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _locked_write():
        _publish_shrink_rows(_db_conn.cursor(), delta, expected_epoch)
        _db_conn.commit()


def lookup_shrink_id(key: str):
    """The id already interned for `key`, or None. READ ONLY.

    Speculative evaluation needs to reuse committed ids without minting new ones:
    `get_shrink_id` inserts and commits, so a proposal that is later rejected
    would permanently burn capacity and move the mapping epoch.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT id FROM tau_shrink_ids WHERE key = ?', (key,))
        row = cur.fetchone()
        return int(row[0]) if row else None


def get_max_shrink_id() -> int:
    """Largest assigned shrink id (0 if none). Used to pick the smallest bv
    shrink width that covers the ids in use.

    Scoped to the shrink id space on purpose. This used to read `MAX(id)` from
    `tau_strings`, whose sequence the per-block consensus yids of
    TauConsensusEngine._encode_yid also draw from -- so the width grew with the
    chain instead of with the address count. tau_shrink_ids has no such sharing:
    its MAX is exactly the largest id the shrink layer has handed out.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT MAX(id) FROM tau_shrink_ids')
        row = cur.fetchone()
        return int(row[0]) if row and row[0] is not None else 0

def get_shrink_key_by_id(id_num: int) -> Optional[str]:
    """The `bv<width>:<hex>` key behind a dense shrink id, or None if unassigned.

    Diagnostics only (the leaked-shrunk-id output guard). The eval path is
    one-way: it interns values and never expands ids back.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT key FROM tau_shrink_ids WHERE id = ?', (int(id_num),))
        row = cur.fetchone()
        return row[0] if row else None

def get_text_by_id(yid: str) -> str:
    """
    Given a Tau-style ID ('y<id>'), returns the original text.
    Raises KeyError if ID not found.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    if not yid.startswith('y'):
        raise ValueError(f"Invalid Tau ID format: {yid}")
    try:
        id_num = int(yid[1:])
    except ValueError:
        raise ValueError(f"Invalid Tau ID format: {yid}")
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT text FROM tau_strings WHERE id = ?', (id_num,))
        row = cur.fetchone()
        if row:
            return row[0]
        else:
            raise KeyError(f"No text found for Tau ID: {yid}")

def _slow_lane_cap(total_cap: int) -> int:
    """How many pending slow-lane transactions the mempool will hold.

    A fraction of the total cap rather than an absolute count, so it tracks
    however the operator sized the mempool. At least 1, so the slow lane is
    never completely closed.
    """
    fraction = getattr(config, "MEMPOOL_RULE_LANE_MAX_FRACTION", 0.1)
    try:
        fraction = float(fraction)
    except (TypeError, ValueError):
        fraction = 0.1
    fraction = min(max(fraction, 0.0), 1.0)
    return max(1, int(total_cap * fraction))


def _sender_of_payload(payload: str) -> Optional[str]:
    """Sender public key from a mempool payload, or None if unreadable."""
    try:
        sender = json.loads(payload).get("sender_pubkey")
    except (ValueError, TypeError, AttributeError):
        return None
    return sender if isinstance(sender, str) else None


def _backfill_mempool_lanes(conn) -> None:
    """Populate `lane`/`sender_pubkey` for rows written before the columns
    existed. Exception-safe: this runs inside init_db, so a failure here must
    not stop the node from starting -- a mis-filed row costs a quota slot, not
    correctness.
    """
    try:
        rows = conn.execute("SELECT id, payload FROM mempool").fetchall()
    except sqlite3.Error:
        logger.warning("Could not read mempool for lane backfill", exc_info=True)
        return
    for row_id, payload in rows:
        try:
            conn.execute(
                "UPDATE mempool SET lane = ?, sender_pubkey = ? WHERE id = ?",
                (classify_lane_payload(payload), _sender_of_payload(payload), row_id),
            )
        except sqlite3.Error:
            logger.warning("Skipping lane backfill for mempool row %s", row_id, exc_info=True)
    if rows:
        logger.info("Backfilled transaction lanes for %d mempool rows", len(rows))


def _head_block_number_locked(cur) -> Optional[int]:
    """Canonical tip height on an OPEN cursor. None when there is no head yet.

    `_db_lock` is a plain Lock, so the prune cannot call get_canonical_head():
    it takes the same lock and would deadlock. Two reads on the caller's cursor
    instead.
    """
    cur.execute("SELECT value FROM chain_state WHERE key = ?", ("canonical_head_hash",))
    row = cur.fetchone()
    if not row or not row[0]:
        return None
    cur.execute("SELECT block_number FROM blocks WHERE block_hash = ? LIMIT 1", (row[0],))
    row = cur.fetchone()
    if not row or row[0] is None:
        return None
    try:
        return int(row[0])
    except (TypeError, ValueError):
        return None

def add_mempool_tx(tx_data: str, tx_hash: str, received_at: int,
                   fee_limit: int = 0, estimated_fee: int = 0,
                   lane: int | None = None):
    """Adds data to the mempool. Prefixes with 'json:' if it looks like JSON."""
    if _db_conn is None:
        init_db()
    
    # Ensure canonical JSON payload (no 'json:' prefix needed if we are strict, but maintaining for now if callers depend on it)
    # Actually, the plan says "no json: prefix needed". Let's clean it up.
    # The caller is expected to provide canonical JSON. 
    # But wait, sendtx currently sends "json:..." or just raw string.
    # We will strip it here to be safe or assuming caller does it.
    # The plan says: "payload TEXT NOT NULL (canonical JSON string, no “json:” prefix needed)"
    
    payload = tx_data
    if payload.startswith("json:"):
        payload = payload[5:]

    # Derived here as well as passed in, so any caller that predates lanes
    # still files its row correctly rather than defaulting into the fast lane.
    row_lane = classify_lane_payload(payload) if lane is None else int(lane)
    row_sender = _sender_of_payload(payload)

    with _locked_write():
        cur = _db_conn.cursor()

        # Prune expired pending txs (expiration_time is epoch seconds inside the JSON payload).
        # Record their hashes as 'expired' first so gettxstatus can report them.
        import time as _time
        now_s = int(_time.time())
        now_ms = int(_time.time() * 1000)
        try:
            # Collect victims' hashes first (for the dropped-tx audit), then
            # delete. Both use json_extract; a malformed-JSON row raises
            # OperationalError, handled by the Python fallback below.
            expired_hashes = [
                r[0] for r in cur.execute(
                    "SELECT tx_hash FROM mempool WHERE status='pending' "
                    "AND CAST(json_extract(payload, '$.expiration_time') AS INTEGER) < ?",
                    (now_s,),
                ).fetchall()
            ]
            cur.execute(
                "DELETE FROM mempool WHERE status='pending' "
                "AND CAST(json_extract(payload, '$.expiration_time') AS INTEGER) < ?",
                (now_s,),
            )
        except sqlite3.Error:
            # JSON1 unavailable OR a non-JSON payload: Python-side fallback.
            expired_ids = []
            expired_hashes = []
            for row in cur.execute("SELECT id, tx_hash, payload FROM mempool WHERE status='pending'").fetchall():
                try:
                    exp = json.loads(row[2]).get("expiration_time")
                    if isinstance(exp, int) and exp < now_s:
                        expired_ids.append(row[0])
                        expired_hashes.append(row[1])
                except (ValueError, TypeError):
                    continue
            if expired_ids:
                marks = ",".join("?" for _ in expired_ids)
                cur.execute(f"DELETE FROM mempool WHERE id IN ({marks})", tuple(expired_ids))
        _record_dropped_locked(cur, expired_hashes, "expired", now_ms)

        # The same prune by HEIGHT. A transaction is dead once the next block
        # would be at or past its expire_at_height: block apply refuses it from
        # there on, so holding it only wastes a mempool slot. Rows written
        # before heights existed have no such field and json_extract returns
        # NULL, which fails the comparison and leaves them to the clock prune.
        by_height_hashes = []
        try:
            next_height = int((_head_block_number_locked(cur) or 0)) + 1
        except Exception:
            next_height = None
        if next_height is not None:
            try:
                by_height_hashes = [
                    r[0] for r in cur.execute(
                        "SELECT tx_hash FROM mempool WHERE status='pending' "
                        "AND CAST(json_extract(payload, '$.expire_at_height') AS INTEGER) <= ?",
                        (next_height,),
                    ).fetchall()
                ]
                cur.execute(
                    "DELETE FROM mempool WHERE status='pending' "
                    "AND CAST(json_extract(payload, '$.expire_at_height') AS INTEGER) <= ?",
                    (next_height,),
                )
            except sqlite3.Error:
                by_height_ids = []
                by_height_hashes = []
                for row in cur.execute(
                    "SELECT id, tx_hash, payload FROM mempool WHERE status='pending'"
                ).fetchall():
                    try:
                        exp = json.loads(row[2]).get("expire_at_height")
                    except (ValueError, TypeError):
                        continue
                    if isinstance(exp, int) and not isinstance(exp, bool) and exp <= next_height:
                        by_height_ids.append(row[0])
                        by_height_hashes.append(row[1])
                if by_height_ids:
                    marks = ",".join("?" for _ in by_height_ids)
                    cur.execute(f"DELETE FROM mempool WHERE id IN ({marks})", tuple(by_height_ids))
            if by_height_hashes:
                _record_dropped_locked(cur, by_height_hashes, "expired", now_ms)

        # Cap the pending mempool; evict oldest pending only (never reserved — the miner holds them).
        # Count pending-only (matching count_mempool_txs / the soft sendtx pre-check) so the
        # configured limit means the same thing on both the soft and hard paths.
        cap = _configured_mempool_max()
        def _evict(overflow: int, lane: Optional[int]) -> None:
            """Drop `overflow` oldest pending rows, optionally within one lane."""
            if overflow <= 0:
                return
            lane_clause = "" if lane is None else " AND lane = ?"
            params = (lane, overflow) if lane is not None else (overflow,)
            evicted_hashes = [
                r[0] for r in cur.execute(
                    "SELECT tx_hash FROM mempool WHERE status='pending'"
                    + lane_clause + " ORDER BY received_at ASC LIMIT ?",
                    params,
                ).fetchall()
            ]
            if not evicted_hashes:
                return
            cur.execute(
                "DELETE FROM mempool WHERE id IN ("
                "SELECT id FROM mempool WHERE status='pending'" + lane_clause
                + " ORDER BY received_at ASC LIMIT ?)",
                params,
            )
            _record_dropped_locked(cur, evicted_hashes, "evicted", now_ms)

        # Quota-first eviction. The slow lane gets a bounded share of the
        # mempool, and overflow inside it is evicted from ITS OWN rows. Plain
        # global FIFO would let a burst of rule transactions evict queued,
        # fee-paying transfers -- the exact starvation the lanes exist to
        # prevent.
        slow_cap = _slow_lane_cap(cap)
        slow_pending = cur.execute(
            "SELECT COUNT(*) FROM mempool WHERE status='pending' AND lane = ?",
            (LANE_SLOW,),
        ).fetchone()[0]
        pending = cur.execute("SELECT COUNT(*) FROM mempool WHERE status='pending'").fetchone()[0]
        if pending >= cap or slow_pending > slow_cap or (
                row_lane == LANE_SLOW and slow_pending >= slow_cap):
            # A block holds a settled row, so it leaves before any
            # pending row is evicted.
            settled = _settled_mempool_hashes_locked(cur)
            if settled:
                marks = ",".join("?" for _ in settled)
                cur.execute(f"DELETE FROM mempool WHERE tx_hash IN ({marks})", tuple(settled))
                slow_pending = cur.execute(
                    "SELECT COUNT(*) FROM mempool WHERE status='pending' AND lane = ?",
                    (LANE_SLOW,),
                ).fetchone()[0]
        if row_lane == LANE_SLOW and slow_pending >= slow_cap:
            _evict(slow_pending - slow_cap + 1, LANE_SLOW)
        elif slow_pending > slow_cap:
            # Cap lowered under an existing backlog: trim it before considering
            # the global cap, so the slow lane cannot hold the fast lane out.
            _evict(slow_pending - slow_cap, LANE_SLOW)

        pending = cur.execute("SELECT COUNT(*) FROM mempool WHERE status='pending'").fetchone()[0]
        if pending >= cap:
            overflow = pending - cap + 1
            # Prefer trimming the slow lane if it is over quota; otherwise fall
            # back to global oldest-first, matching the historical behaviour.
            slow_pending = cur.execute(
                "SELECT COUNT(*) FROM mempool WHERE status='pending' AND lane = ?",
                (LANE_SLOW,),
            ).fetchone()[0]
            slow_excess = min(overflow, max(0, slow_pending - slow_cap))
            _evict(slow_excess, LANE_SLOW)
            _evict(overflow - slow_excess, None)

        # Idempotency: INSERT OR IGNORE
        cur.execute('''
            INSERT OR IGNORE INTO mempool (tx_hash, payload, received_at, status, fee_limit, estimated_fee, lane, sender_pubkey)
            VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)
        ''', (tx_hash, payload, received_at, int(fee_limit), int(estimated_fee),
              int(row_lane), row_sender))
        _db_conn.commit()
        
def count_mempool_txs() -> int:
    """Returns the number of pending transactions in the mempool."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM mempool WHERE status='pending'")
        row = cur.fetchone()
        return row[0] if row else 0

def get_pending_sequence(sender_pubkey: str, below: Optional[int] = None) -> Optional[int]:
    """
    Returns the highest sequence_number for a given sender currently in the mempool.
    With `below`, only sequence numbers under it count.
    Returns None if the sender has no such pending transactions.
    """
    if _db_conn is None:
        init_db()
    
    max_seq = None
    with _db_lock:
        cur = _db_conn.cursor()
        # Narrowed by the indexed sender_pubkey column instead of scanning the
        # whole table and json.loads-ing every row. That scan ran once per
        # sendtx while holding the single global DB lock, and cost tens of
        # milliseconds at a full mempool -- more with large rule payloads.
        #
        # Rows written before the column existed have it NULL; they are picked
        # up by the fallback below so the answer stays correct on an upgraded
        # database whose backfill could not run.
        rows = cur.execute(
            'SELECT payload FROM mempool WHERE sender_pubkey = ?',
            (sender_pubkey,),
        ).fetchall()
        legacy = cur.execute(
            'SELECT payload FROM mempool WHERE sender_pubkey IS NULL'
        ).fetchall()

        # Deliberately covers every status: a tx already reserved for a block,
        # or awaiting validation, still owns its sequence number. A future
        # status that is NOT admission-validated must be excluded here, or it
        # would bump a sender's expected sequence number.
        for (payload,) in list(rows) + list(legacy):
            try:
                data = json.loads(payload)
                if data.get('sender_pubkey') == sender_pubkey:
                    seq = data.get('sequence_number')
                    if isinstance(seq, int) and (below is None or seq < below):
                        if max_seq is None or seq > max_seq:
                            max_seq = seq
            except Exception:
                continue

    return max_seq


def pending_retract_tx_hashes(sender_pubkey: str, retractable_id: str) -> List[str]:
    """Mempool hashes of retract_transfer txs by this sender for this id, any status."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        rows = _db_conn.execute(
            'SELECT tx_hash, payload FROM mempool WHERE sender_pubkey = ? OR sender_pubkey IS NULL',
            (sender_pubkey,),
        ).fetchall()
    found = []
    for tx_hash, payload in rows:
        try:
            data = json.loads(payload)
        except Exception:
            continue
        if (data.get('tx_type') == 'retract_transfer'
                and data.get('sender_pubkey') == sender_pubkey
                and data.get('retractable_id') == retractable_id):
            found.append(tx_hash)
    return found


def get_pending_sequences(sender_pubkey: str) -> set:
    """Every sequence number this sender holds in the mempool, any status."""
    if _db_conn is None:
        init_db()

    found = set()
    with _db_lock:
        cur = _db_conn.cursor()
        rows = cur.execute(
            'SELECT payload FROM mempool WHERE sender_pubkey = ? OR sender_pubkey IS NULL',
            (sender_pubkey,),
        ).fetchall()
    for (payload,) in rows:
        try:
            data = json.loads(payload)
            seq = data.get('sequence_number')
            if data.get('sender_pubkey') == sender_pubkey and isinstance(seq, int):
                found.add(seq)
        except Exception:
            continue
    return found


def mempool_has_room(lane: int) -> bool:
    """True when a row in `lane` fits without add_mempool_tx evicting anyone."""
    if _db_conn is None:
        init_db()
    cap = _configured_mempool_max()
    slow = int(lane) == LANE_SLOW
    slow_cap = _slow_lane_cap(cap)
    with _db_lock:
        cur = _db_conn.cursor()
        pending = cur.execute("SELECT COUNT(*) FROM mempool WHERE status='pending'").fetchone()[0]
        slow_pending = cur.execute(
            "SELECT COUNT(*) FROM mempool WHERE status='pending' AND lane = ?",
            (LANE_SLOW,),
        ).fetchone()[0] if slow else 0
        if pending >= cap or (slow and slow_pending >= slow_cap):
            # The insert removes the settled rows first, and that evicts nobody.
            settled = _settled_mempool_hashes_locked(cur)
            if settled:
                marks = ",".join("?" for _ in settled)
                lanes = [row[0] for row in cur.execute(
                    f"SELECT lane FROM mempool WHERE status='pending' AND tx_hash IN ({marks})",
                    tuple(settled)).fetchall()]
                pending -= len(lanes)
                slow_pending -= lanes.count(LANE_SLOW)
        if pending >= cap:
            return False
        if slow:
            return slow_pending < slow_cap
    return True


def get_min_pending_sequence(sender_pubkey: str) -> Optional[int]:
    """Lowest sequence number this sender has waiting in the mempool.

    Used by the block builder to detect a sequence GAP: lane quotas can leave a
    sender's lower-numbered transaction behind while including a higher one,
    which the engine then hard-rejects for a sequence mismatch.
    """
    if _db_conn is None:
        init_db()

    min_seq = None
    with _db_lock:
        cur = _db_conn.cursor()
        rows = cur.execute(
            'SELECT payload FROM mempool WHERE sender_pubkey = ? OR sender_pubkey IS NULL',
            (sender_pubkey,),
        ).fetchall()
        for (payload,) in rows:
            try:
                data = json.loads(payload)
                if data.get('sender_pubkey') != sender_pubkey:
                    continue
                seq = data.get('sequence_number')
                if isinstance(seq, int) and (min_seq is None or seq < min_seq):
                    min_seq = seq
            except Exception:
                continue
    return min_seq

# --- Dropped-tx audit (issue #11: gettxstatus) ---
_DROPPED_TTL_MS = 24 * 60 * 60 * 1000  # keep drop records ~24h
_DROPPED_MAX_ROWS = 5000


_REJECT_DETAIL_MAX_CHARS = 500


def _record_dropped_locked(cur, tx_hashes, reason: str, now_ms: int, details=None) -> None:
    """Record dropped tx hashes with the given reason, then self-prune. Uses the
    provided cursor (caller already holds _db_lock).

    `details` optionally maps tx_hash -> (code, detail): the apply receipt's
    machine reason (e.g. `rule_not_applied`) and its human-readable log
    trail, truncated to _REJECT_DETAIL_MAX_CHARS."""
    if not tx_hashes:
        return
    details = details or {}
    for th in tx_hashes:
        code, detail = details.get(th) or (None, None)
        if isinstance(detail, str) and len(detail) > _REJECT_DETAIL_MAX_CHARS:
            detail = detail[:_REJECT_DETAIL_MAX_CHARS]
        cur.execute(
            "INSERT OR REPLACE INTO mempool_dropped "
            "(tx_hash, reason, dropped_at, reject_code, reject_detail) VALUES (?, ?, ?, ?, ?)",
            (th, reason, now_ms, code, detail),
        )
    # TTL prune, then cap to the newest rows.
    cur.execute("DELETE FROM mempool_dropped WHERE dropped_at < ?", (now_ms - _DROPPED_TTL_MS,))
    cur.execute(
        "DELETE FROM mempool_dropped WHERE tx_hash IN ("
        "SELECT tx_hash FROM mempool_dropped ORDER BY dropped_at DESC, tx_hash "
        "LIMIT -1 OFFSET ?)",
        (_DROPPED_MAX_ROWS,),
    )


def record_dropped_txs(tx_hashes, reason: str, details=None) -> None:
    """Public: record txs that left the mempool without being mined (e.g.
    rejected at block apply). Acquires the db lock. `details` as in
    `_record_dropped_locked`."""
    if not tx_hashes:
        return
    if _db_conn is None:
        init_db()
    import time as _time
    now_ms = int(_time.time() * 1000)
    with _locked_write():
        cur = _db_conn.cursor()
        _record_dropped_locked(cur, list(tx_hashes), reason, now_ms, details)
        _db_conn.commit()


def get_dropped_tx(tx_hash: str) -> Optional[Dict]:
    """Return {'reason', 'dropped_at', 'reject_code', 'reject_detail'} for a
    dropped tx, or None. The reject_* fields are None unless recorded."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            "SELECT reason, dropped_at, reject_code, reject_detail "
            "FROM mempool_dropped WHERE tx_hash = ? LIMIT 1",
            (tx_hash,),
        )
        row = cur.fetchone()
    if not row:
        return None
    return {
        "reason": row[0],
        "dropped_at": row[1],
        "reject_code": row[2],
        "reject_detail": row[3],
    }


# --- Confirmed rule-tx outcomes (issue #42: gettxstatus) ---
_RULE_OUTCOME_TTL_MS = 7 * 24 * 60 * 60 * 1000  # keep outcome records ~7 days
_RULE_OUTCOME_MAX_ROWS = 20000

# Read deadline for one getaccountrules request (issue #42): the
# ledger recompute is O(feed steps x fragments) over rows loaded
# whole, and the gap scan / canonicality walks scale with history
# too, so without a bound a long history makes the read arbitrarily
# slow. One absolute deadline is shared by the registry/spec
# snapshot getters' canonicality walks, the feed-gap scan, the
# ledger row load and the recompute; on expiry the caller withholds
# the affected half and labels it deadline_exceeded, instead of
# answering a partial result as complete. The metadata fetchalls
# (candidate hash/height rows) and single-row payload loads are
# individual SQLite queries and cannot be interrupted mid-query;
# the deadline is checked immediately after each, and periodically
# inside every walk/recompute loop.
# 5 s is ~3.3x the upper end of the measured synthetic worst case
# in evidence/measure_view_costs.py (1,000 steps, spec growing to
# ~1,000 fragments, ~1.0-1.5 s across repeated runs on the
# reporting machine -- far beyond the default shared-rule
# budget's fragment count).
LEDGER_READ_DEADLINE_SECONDS = 5.0


class LedgerDeadlineExceeded(Exception):
    """A getaccountrules read phase exceeded the shared deadline."""


def _check_read_deadline(deadline, what: str) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise LedgerDeadlineExceeded(
            f"{what} exceeded the read deadline")


def _resolve_deadline(deadline, deadline_seconds=None):
    """Absolute monotonic deadline: the caller's shared one if
    given, else a fresh LEDGER_READ_DEADLINE_SECONDS budget."""
    if deadline is not None:
        return deadline
    if deadline_seconds is None:
        deadline_seconds = LEDGER_READ_DEADLINE_SECONDS
    return time.monotonic() + deadline_seconds


def _canonical_hashes_at_heights(cur, heights,
                                 deadline=None) -> Dict[int, str]:
    """{height: canonical block_hash} for the given heights, in ONE
    walk back from the canonical head.

    The per-candidate alternative (get_canonical_confirmation per
    block) walks head->height once per candidate, so a ledger read
    over n blocks costs O(n x average distance) block lookups. This
    walk is O(head - min height) lookups total, however many heights
    are asked about. Heights above the head, or unreachable because
    a block row is missing, are simply absent from the result.
    Caller must hold _db_lock. The walk is deadline-checked every
    256 steps (and before it starts), so holding the lock through
    the walk is bounded by the deadline plus at most 256 indexed
    lookups; on expiry LedgerDeadlineExceeded propagates and the
    caller's lock context releases _db_lock.
    """
    _check_read_deadline(deadline, "canonicality walk")
    wanted = {int(h) for h in heights}
    if not wanted:
        return {}
    head_hash_row = cur.execute(
        "SELECT value FROM chain_state WHERE key = 'canonical_head_hash'"
    ).fetchone()
    head_num_row = cur.execute(
        "SELECT value FROM chain_state WHERE key = 'canonical_head_number'"
    ).fetchone()
    if not head_hash_row or not head_hash_row[0]:
        return {}
    try:
        head_number = int(head_num_row[0]) if head_num_row else -1
    except (TypeError, ValueError):
        return {}
    found: Dict[int, str] = {}
    current = head_hash_row[0]
    number = head_number
    floor = min(wanted)
    visited = set()
    steps = 0
    while number >= floor and current and current not in visited:
        steps += 1
        if steps % 256 == 0:
            _check_read_deadline(deadline, "canonicality walk")
        visited.add(current)
        if number in wanted:
            found[number] = current
            if len(found) == len(wanted):
                break
        if number == floor:
            break
        row = cur.execute(
            "SELECT previous_hash FROM blocks WHERE block_hash = ? LIMIT 1",
            (current,),
        ).fetchone()
        if not row:
            break
        current = row[0]
        number -= 1
    return found


def record_rule_outcomes(block_hash: str, block_number: int, records) -> None:
    """Record the rule outcomes a block's apply produced, then self-prune.

    `records` is an iterable of (tx_hash, outcome) pairs, outcome being the
    rule_outcome dict the apply path put on the transaction's receipt
    (account / path / outcome / evidence). Patterned on the dropped-tx
    machinery above (TTL prune, then cap to the newest rows), but keyed per
    block like retractable_events. Diagnostic only: a failure is logged and
    never reaches block commit.
    """
    records = list(records or [])
    if not records:
        return
    try:
        if _db_conn is None:
            init_db()
        import time as _time
        now_ms = int(_time.time() * 1000)
        with _db_lock:
            cur = _db_conn.cursor()
            for tx_hash, outcome in records:
                cur.execute(
                    "INSERT OR REPLACE INTO rule_outcomes "
                    "(tx_hash, block_hash, block_number, outcome_json, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (tx_hash, block_hash, int(block_number),
                     json.dumps(outcome, sort_keys=True), now_ms),
                )
            cur.execute(
                "DELETE FROM rule_outcomes WHERE recorded_at < ?",
                (now_ms - _RULE_OUTCOME_TTL_MS,),
            )
            cur.execute(
                "DELETE FROM rule_outcomes WHERE rowid IN ("
                "SELECT rowid FROM rule_outcomes "
                "ORDER BY recorded_at DESC, tx_hash "
                "LIMIT -1 OFFSET ?)",
                (_RULE_OUTCOME_MAX_ROWS,),
            )
            _db_conn.commit()
    except Exception:
        # Roll back: a partial record must not be flushed by a
        # later unrelated commit on this connection.
        try:
            with _db_lock:
                if _db_conn is not None:
                    _db_conn.rollback()
        except Exception:
            pass
        logger.exception("could not record rule outcomes")


def get_rule_outcome(tx_hash: str, block_hash: str) -> Optional[Dict]:
    """Return the recorded rule outcome for a confirmed tx in a specific
    block -- {'tx_hash', 'block_height', 'account', 'path', 'outcome',
    'evidence'} -- or None.

    Keyed by block as well as tx: the same tx applied in a fork block can
    have a different outcome (its evidence is parent-state-relative), and
    the caller (gettxstatus) has already resolved which block is canonical.
    """
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            "SELECT block_number, outcome_json FROM rule_outcomes "
            "WHERE tx_hash = ? AND block_hash = ? LIMIT 1",
            (tx_hash, block_hash),
        )
        row = cur.fetchone()
    if not row:
        return None
    try:
        outcome = json.loads(row[1])
    except (ValueError, TypeError):
        return None
    return {"tx_hash": tx_hash, "block_height": row[0], **outcome}


def record_spec_snapshot(block_hash: str, block_number: int, shadow_revision,
                         normalized_text: str, spec_sha256: str) -> bool:
    """Persist one shadow-replay snapshot (issue #42, step 2).

    Diagnostic/view data only, like record_rule_outcomes: a failure is
    logged and never reaches block commit. Returns False on failure so
    the commit-path recorder can fail closed (drop the shadow) instead
    of advancing its journal cursor past a snapshot that was never
    persisted -- a missing snapshot must not be silently skipped over.
    """
    try:
        if _db_conn is None:
            init_db()
        import time as _time
        now_ms = int(_time.time() * 1000)
        with _db_lock:
            _db_conn.execute(
                "INSERT OR REPLACE INTO spec_snapshots "
                "(block_hash, block_number, shadow_revision, normalized_text, "
                "spec_sha256, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
                (block_hash, int(block_number),
                 None if shadow_revision is None else int(shadow_revision),
                 normalized_text, spec_sha256, now_ms),
            )
            _db_conn.commit()
        return True
    except Exception:
        # Roll back: a partial record must not be flushed by a
        # later unrelated commit on this connection.
        try:
            with _db_lock:
                if _db_conn is not None:
                    _db_conn.rollback()
        except Exception:
            pass
        logger.exception("could not record spec snapshot")
        return False


def get_spec_snapshot_at(height: Optional[int] = None,
                         deadline=None) -> Optional[Dict]:
    """Return the newest CANONICAL shadow snapshot at or before `height`
    (the newest overall when `height` is None), or None.

    A snapshot is recorded only for blocks that changed the accumulation,
    so the newest snapshot at or before a height IS the shared-spec state
    at that height. A snapshot recorded for a fork block is skipped,
    never served. Returns {'height', 'block_hash', 'shadow_revision',
    'normalized_text', 'sha256'}.

    Read bound: candidate metadata (hash, height) for every snapshot
    at or before the height is fetchall'ed newest first -- one
    uninterruptible query over small rows, stated as such -- then
    canonicality is resolved in one deadline-checked walk back from
    the head (_canonical_hashes_at_heights), and only the served
    row's normalized_text is loaded, not every snapshot's text.
    `deadline` is the caller's shared absolute read deadline; when
    omitted a fresh LEDGER_READ_DEADLINE_SECONDS budget applies.
    """
    deadline = _resolve_deadline(deadline)
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        if height is None:
            cur.execute(
                "SELECT block_hash, block_number FROM spec_snapshots "
                "ORDER BY block_number DESC, recorded_at DESC"
            )
        else:
            cur.execute(
                "SELECT block_hash, block_number FROM spec_snapshots "
                "WHERE block_number <= ? "
                "ORDER BY block_number DESC, recorded_at DESC",
                (int(height),),
            )
        candidates = cur.fetchall()
        canonical = _canonical_hashes_at_heights(
            cur, [number for _hash, number in candidates],
            deadline=deadline)
        for block_hash, block_number in candidates:
            if canonical.get(block_number) != block_hash:
                continue
            row = cur.execute(
                "SELECT shadow_revision, normalized_text, spec_sha256 "
                "FROM spec_snapshots WHERE block_hash = ? LIMIT 1",
                (block_hash,),
            ).fetchone()
            if row is None:
                return None
            return {
                "height": block_number,
                "block_hash": block_hash,
                "shadow_revision": row[0],
                "normalized_text": row[1],
                "sha256": row[2],
            }
    return None


def record_registry_snapshot(block_hash: str, block_number: int,
                             state: Dict) -> bool:
    """Persist the clause-registry state after one committed block.

    `state` is {'clauses': [load_rule_clauses-shaped rows],
    'rule_change_requests': [load_rule_change_requests-shaped rows],
    'rule_clauses_root': hex or None}. The canonical JSON of the state
    is hashed; the full JSON is stored only when no earlier row carries
    that hash, so an unchanged registry costs one hash row per block
    (see the table comment in init_db for the storage bound). Returns
    False on failure; the caller is best-effort and never lets this
    reach block commit.
    """
    try:
        if _db_conn is None:
            init_db()
        import time as _time
        now_ms = int(_time.time() * 1000)
        state_json = json.dumps(state, sort_keys=True, separators=(",", ":"))
        state_hash = hashlib.sha256(state_json.encode("utf-8")).hexdigest()
        with _db_lock:
            cur = _db_conn.cursor()
            # Exclude this block's own row: re-recording the same block
            # (a rebuild) must not replace its full JSON with NULL on
            # the strength of itself being the known copy.
            known = cur.execute(
                "SELECT 1 FROM registry_snapshots "
                "WHERE state_hash = ? AND state_json IS NOT NULL "
                "AND block_hash != ? LIMIT 1",
                (state_hash, block_hash),
            ).fetchone()
            cur.execute(
                "INSERT OR REPLACE INTO registry_snapshots "
                "(block_hash, block_number, state_hash, state_json, "
                "recorded_at) VALUES (?, ?, ?, ?, ?)",
                (block_hash, int(block_number), state_hash,
                 None if known else state_json, now_ms),
            )
            _db_conn.commit()
        return True
    except Exception:
        # Roll back: a partial record must not be flushed by a
        # later unrelated commit on this connection.
        try:
            with _db_lock:
                if _db_conn is not None:
                    _db_conn.rollback()
        except Exception:
            pass
        logger.exception("could not record registry snapshot")
        return False


def get_registry_snapshot_at(height: Optional[int] = None,
                             deadline=None) -> Optional[Dict]:
    """Return the registry state at `height` (the tip when None), or None.

    The newest CANONICAL registry snapshot at or before `height` is
    returned, labelled with its own height: a snapshot is recorded
    for every committed block, so when recording is intact the
    returned height IS the asked height. A returned height below
    the asked height therefore means that block's snapshot write
    failed (or predates the feature) -- the caller must not present
    the older state as the asked height's; getaccountrules answers
    not_recorded for such a gap instead of serving it relabelled.
    A snapshot recorded for a fork block is skipped, never served.
    None means no snapshot can serve the height (before the first
    recorded block). Returns {'height', 'block_hash', 'state_hash',
    'clauses', 'rule_change_requests', 'rule_clauses_root'}.

    Read bound: candidate metadata (hash, height, state_hash) for
    every snapshot at or before the height is fetchall'ed newest
    first -- one uninterruptible query over small rows, stated as
    such -- then canonicality is resolved in one deadline-checked
    walk back from the head, and only the served state's JSON is
    loaded (by state_hash), not every distinct registry state ever
    recorded. `deadline` is the caller's shared absolute read
    deadline; when omitted a fresh budget applies.
    """
    deadline = _resolve_deadline(deadline)
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        if height is None:
            cur.execute(
                "SELECT block_hash, block_number, state_hash "
                "FROM registry_snapshots "
                "ORDER BY block_number DESC, recorded_at DESC"
            )
        else:
            cur.execute(
                "SELECT block_hash, block_number, state_hash "
                "FROM registry_snapshots WHERE block_number <= ? "
                "ORDER BY block_number DESC, recorded_at DESC",
                (int(height),),
            )
        candidates = cur.fetchall()
        canonical = _canonical_hashes_at_heights(
            cur, [number for _hash, number, _state in candidates],
            deadline=deadline)
        for block_hash, block_number, state_hash in candidates:
            if canonical.get(block_number) != block_hash:
                continue
            row = cur.execute(
                "SELECT state_json FROM registry_snapshots "
                "WHERE state_hash = ? AND state_json IS NOT NULL "
                "LIMIT 1",
                (state_hash,),
            ).fetchone()
            if row is None:
                return None
            try:
                state = json.loads(row[0])
            except (ValueError, TypeError):
                return None
            return {
                "height": block_number,
                "block_hash": block_hash,
                "state_hash": state_hash,
                "clauses": state.get("clauses") or [],
                "rule_change_requests": state.get("rule_change_requests") or [],
                "rule_clauses_root": state.get("rule_clauses_root"),
            }
    return None


def record_spec_unit_feeds(block_hash: str, block_number: int, steps) -> bool:
    """Persist one block's shadow-feed steps (issue #42, step 3).

    `steps` is an iterable of {unit_text, tx_hash, account,
    spec_text_after} dicts in feed order; a step with unit_text None is
    the baseline (the shadow's spec before its first recorded feed).
    Diagnostic/view data only, like record_spec_snapshot: a failure is
    logged and never reaches block commit.
    """
    steps = list(steps or [])
    if not steps:
        return True
    try:
        if _db_conn is None:
            init_db()
        import time as _time
        now_ms = int(_time.time() * 1000)
        with _db_lock:
            cur = _db_conn.cursor()
            for index, step in enumerate(steps):
                cur.execute(
                    "INSERT OR REPLACE INTO spec_unit_feeds "
                    "(block_hash, block_number, step_index, unit_text, "
                    "tx_hash, account, spec_text_after, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (block_hash, int(block_number), index,
                     step.get("unit_text"), step.get("tx_hash"),
                     step.get("account"), step.get("spec_text_after") or "",
                     now_ms),
                )
            _db_conn.commit()
        return True
    except Exception:
        # Roll back: a partial record must not be flushed by a
        # later unrelated commit on this connection.
        try:
            with _db_lock:
                if _db_conn is not None:
                    _db_conn.rollback()
        except Exception:
            pass
        logger.exception("could not record spec unit feeds")
        return False


def get_survival_ledger(height: Optional[int] = None,
                        account: Optional[str] = None,
                        deadline_seconds: Optional[float] = None,
                        deadline=None
                        ) -> List[Dict]:
    """The per-unit survival ledger (issue #42, step 3), recomputed by
    replaying the canonical blocks' recorded shadow feeds.

    For every shared-spec unit the shadow ever fed (on the canonical
    chain, at or before `height` when given), the ledger answers what a
    current-spec view cannot: is the unit still in force, was part of it
    displaced (and what fragment survives), or was it displaced entirely
    -- and which transaction did the displacing.

    Identity is (unit text, submitting account), not text alone
    (review point 5): the same exact text sent by a second account is
    that account's own entry, attributed to its first feed, so each
    account's view lists its own submission. A resend by the SAME
    account keeps the entry's first-feed attribution; only its
    fragments and displacer move. Steps no transaction submitted -- a
    journal RESET's stored units, a restarted shadow's catch-up feeds
    -- carry account None and form their own unattributed entry; they
    still move every attributed entry's status, which is how a reset
    collapse (A,B,A -> A,B) reads in each account's ledger.
    Registry-routed units never enter the shadow, so they are never in
    this ledger; a rule transaction rejected at apply records no
    journal revision and no feed step, so it is absent here too -- it
    reads through gettxstatus's rule_outcome / dropped branch instead.

    Status taxonomy (review point 4), derived per entry from the
    fragments the unit determines (below) against the spec text at the
    served height:

    * ``in_force`` -- the unit changed the spec when fed and every
      fragment it determines is still present verbatim.
    * ``no_change`` -- the unit never changed the spec when fed (it was
      already in force, e.g. the same text another account installed,
      or a fragment of a larger unit) and its fragments are still
      present. Its apply outcome reads ACCEPTED_NOOP in gettxstatus.
    * ``partially_displaced`` -- some determined fragments survive
      (``surviving_fragment``), the rest were displaced.
    * ``displaced`` -- no determined fragment survives.

    ``holds`` (review point 3) is True exactly for ``in_force`` and
    ``no_change``: every fragment the unit determines is present
    verbatim in the normalized spec at the served height. The mechanism
    is the shadow feed itself, not a read-time engine call: at commit,
    each journal revision is fed to the shadow driver --
    ``TauInterface.communicate(rule_text=unit,
    target_output_stream_index=0, apply_rules_update=False)`` in
    consensus.shadow_spec.TauInterfaceShadowDriver.feed, on the
    shadow's state after the previous journal entries -- and
    ``get_current_spec()`` right after the feed is persisted as the
    step's ``spec_text_after``. A unit's determined fragments are read
    off that step: the fragments the step introduced or changed, plus
    the fragments at the keys the unit itself assigns (so a no-change
    unit still determines the fragment that was already there, and a
    later displacement of that fragment displaces the no-change entry
    too). ``holds`` then compares those fragments against the final
    step text at the served height. A fragment the engine kept as a
    top-level alternative of a disjunctive fragment (two units
    meeting on one output, kept as alternatives instead of the later
    overwriting the earlier) survives verbatim in that form and is
    not displaced; only a later step that rewrites the disjunction
    away displaces it, and that step is named as the displacer.
    The disjunctive fragment is keyed by the output its alternatives
    assign, parenthesized or not, and a disjunction of
    always-wrapped alternatives (``always ( a ) || always ( b )``)
    is normalized to the same fragment with a and b as its
    alternatives -- an alternative body that is a conjunction is
    kept whole as one alternative, so its conjuncts do not survive
    verbatim as separate fragments (consensus.shadow_spec.
    split_spec_fragments) -- so a third unit assigning that output
    over an unchanged disjunction still determines a fragment: its
    own alternative when it is present verbatim as one (it then
    survives a collapse to that alternative in plain form and is
    displaced by a collapse to the other), or the whole disjunction
    when it is only entailed by an alternative and not verbatim
    present (a collapse to either plain alternative then displaces
    it, including the one that still entails it -- ``holds`` reads
    the formula text, not evaluator behaviour). Cost: one communicate + one
    get_current_spec per journal revision at commit; the read is
    O(feed steps at or before the height x fragments per step) of
    plain text diffing, with no engine call.

    Because only canonical blocks are replayed, a reorg that drops a
    displacing block restores the earlier unit's status exactly --
    reversal is a consequence of the replay, not a stored record.

    Returns entries in first-feed order: {'unit', 'tx_hash', 'account',
    'block_height', 'status', 'effect', 'holds', 'replaced_by',
    'surviving_fragment', 'displacer_tx_hash',
    'displacer_block_height'}. `account` filters to one submitter
    (unattributed entries carry account None and match no filter).

    Read bound: the recompute runs under a wall-clock deadline
    (the caller's shared absolute `deadline`, or `deadline_seconds`
    from now, default LEDGER_READ_DEADLINE_SECONDS; the row load
    is one uninterruptible fetchall checked immediately after, the
    canonicality walk is checked every 256 steps, and the diff
    loop every 32 feed steps, so one step's diff can overrun it
    by that step's cost). On expiry LedgerDeadlineExceeded is
    raised and NO partial ledger is returned -- a partial ledger
    presented as complete would read missing units as displaced.
    Canonicality is resolved in one walk back from the head, not
    one walk per block. There is no cache and no pagination: a
    read that cannot finish inside the deadline is withheld and
    labelled by the caller, and materializing the ledger at commit
    (or a pruning horizon) remains the open design question.
    """
    # The deadline starts before the row load: the load is one
    # fetchall and cannot be interrupted mid-query, but if it eats
    # the budget the recompute raises before diffing instead of
    # adding a full replay on top of a slow load.
    deadline = _resolve_deadline(deadline, deadline_seconds)
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        if height is None:
            cur.execute(
                "SELECT block_hash, block_number, step_index, unit_text, "
                "tx_hash, account, spec_text_after FROM spec_unit_feeds "
                "ORDER BY block_number ASC, step_index ASC"
            )
        else:
            cur.execute(
                "SELECT block_hash, block_number, step_index, unit_text, "
                "tx_hash, account, spec_text_after FROM spec_unit_feeds "
                "WHERE block_number <= ? "
                "ORDER BY block_number ASC, step_index ASC",
                (int(height),),
            )
        rows = cur.fetchall()

    from consensus.shadow_spec import (
        fragment_alternatives, split_spec_fragments)

    if time.monotonic() > deadline:
        raise LedgerDeadlineExceeded(
            f"survival ledger row load exceeded the read deadline "
            f"({len(rows)} feed steps)")
    with _db_lock:
        canonical = _canonical_hashes_at_heights(
            _db_conn.cursor(),
            [row[1] for row in rows],
            deadline=deadline)
    _check_read_deadline(deadline, "survival ledger canonicality")

    def _is_canonical(block_hash: str, block_number: int) -> bool:
        return canonical.get(block_number) == block_hash

    fragments: Dict[str, str] = {}   # fragment key -> current text
    # fragment key -> entry keys determining it. A set, because two
    # accounts submitting the same text co-determine its fragments: a
    # later displacement must mark both entries, not just the first.
    owners: Dict[str, set] = {}
    units: Dict[Tuple[str, Optional[str]], Dict] = {}
    # Fragment alternatives repeat across steps (an unchanged
    # fragment is re-examined at every later step), so parse each
    # distinct fragment text once per read. Capped: past the cap the
    # parse simply repeats, so a history of all-distinct fragments
    # cannot grow this without bound.
    alternatives_cache: Dict[str, list] = {}

    def _alternatives(text: str) -> list:
        cached = alternatives_cache.get(text)
        if cached is None:
            cached = fragment_alternatives(text)
            if len(alternatives_cache) < 8192:
                alternatives_cache[text] = cached
        return cached

    started = False
    for index, (block_hash, block_number, _step, unit_text, tx_hash,
                acct, text_after) in enumerate(rows):
        if index % 32 == 0 and time.monotonic() > deadline:
            raise LedgerDeadlineExceeded(
                f"survival ledger recompute exceeded the read "
                f"deadline at feed step {index} of {len(rows)}")
        if not _is_canonical(block_hash, block_number):
            continue
        if unit_text is None:
            # Baseline row. Only the replay's first row may set the
            # initial fragment map: a later baseline belongs to a
            # restarted shadow's catch-up block, and honouring it would
            # rewind the replay to genesis mid-chain.
            if not started:
                fragments = dict(split_spec_fragments(text_after))
                started = True
            continue
        started = True
        # No dedup: the steps are the journal's feeds in order, and a
        # unit fed again (a resend after displacement, or the same text
        # from a second account) is a real step -- it restores the
        # unit's fragments and displaces the current owners in turn.
        entry_key = (unit_text, acct)
        new_fragments = dict(split_spec_fragments(text_after))
        entry = units.setdefault(entry_key, {
            "unit": unit_text,
            "tx_hash": tx_hash,
            "account": acct,
            "block_height": block_number,
            "fragments": {},
            "changed_spec": False,
            "displacer_tx_hash": None,
            "displacer_block_height": None,
        })
        # Alternatives kept by the engine: when two units meet on one
        # output, the normalized spec may keep both as a disjunction
        # instead of the later unit overwriting the earlier fragment.
        # An earlier fragment present verbatim as a top-level
        # alternative of a new fragment is NOT displaced by this step
        # (a last-writer fold would read it as displaced); its owners
        # co-own the disjunctive fragment, so a later step that
        # rewrites the disjunction away still names that step as
        # their displacer.
        kept_as_alternative = {}
        for new_key, new_text in new_fragments.items():
            for alternative in _alternatives(new_text):
                kept_as_alternative.setdefault(alternative, new_key)
        # Displacement: a fragment another entry determines whose text
        # this step changed -- or that vanished from the spec -- is
        # displaced, and this step's transaction is its displacer
        # (tx_hash None for a reset/catch-up step: the height still
        # names where it happened).
        for key, old_text in fragments.items():
            if key not in new_fragments or new_fragments[key] != old_text:
                if old_text in kept_as_alternative:
                    continue
                for owner in owners.get(key, ()):
                    if owner != entry_key:
                        units[owner]["displacer_tx_hash"] = tx_hash
                        units[owner]["displacer_block_height"] = block_number
        # Determined fragments: what this step introduced or changed,
        # plus the fragments at the keys the unit itself assigns --
        # the second half is what gives a no-change unit fragments to
        # hold or lose, instead of a vacuous in_force forever.
        determined = {}
        for key, text in new_fragments.items():
            if key not in fragments or fragments[key] != text:
                determined[key] = text
        if determined:
            entry["changed_spec"] = True
        unit_fragments = dict(split_spec_fragments(unit_text))
        for key in unit_fragments:
            if key in new_fragments:
                determined.setdefault(key, new_fragments[key])
        # If this step's determined fragment is a disjunction that
        # keeps this unit's own fragment as one alternative, the
        # unit determines THAT alternative, not the whole
        # disjunction: a later rewrite to the other alternative in
        # plain form must displace this unit, and a rewrite to its
        # own alternative must keep it in force.
        for key, text in list(determined.items()):
            for unit_key, unit_fragment in unit_fragments.items():
                if unit_fragment in _alternatives(text):
                    del determined[key]
                    determined[unit_key] = unit_fragment
                    break
        # Transfer kept-alternative owners BEFORE the determined
        # assignment below overwrites owners[unit_key] with this
        # entry alone.
        for key, old_text in fragments.items():
            new_key = kept_as_alternative.get(old_text)
            if new_key is not None and new_key != key:
                owners.setdefault(new_key, set()).update(
                    owners.get(key, ()))
        for key, text in determined.items():
            if key in owners and (
                    new_fragments.get(key) == fragments.get(key)
                    or fragments.get(key)
                    in _alternatives(new_fragments.get(key, ""))):
                # The fragment at this key is unchanged by this
                # step, or the previous fragment survives verbatim
                # as an alternative of the new one: this entry
                # co-determines the key alongside its existing
                # owners instead of replacing them. Replacing them
                # lost the earlier owners' displacer naming when a
                # disjunction keyed by its assigned output was
                # introduced over a plain fragment, and when a
                # third unit determined one alternative (or the
                # whole disjunction) over an unchanged spec.
                owners[key].add(entry_key)
            else:
                owners[key] = {entry_key}
            entry["fragments"][key] = text
        for _key, text in determined.items():
            new_key = kept_as_alternative.get(text)
            if new_key is not None:
                owners.setdefault(new_key, set()).add(entry_key)
        for key in list(fragments):
            if key not in new_fragments:
                owners.pop(key, None)
        fragments = new_fragments

    # A determined fragment survives verbatim as a fragment of the
    # final spec, or as a top-level alternative inside one (the
    # engine kept both units on that output; see above).
    final_alternatives = set()
    for text in fragments.values():
        final_alternatives.update(_alternatives(text))

    def _survives(key, text):
        return fragments.get(key) == text or text in final_alternatives

    entries: List[Dict] = []
    for entry in units.values():
        determined = entry["fragments"]
        surviving = [text for key, text in determined.items()
                     if _survives(key, text)]
        lost = [key for key, text in determined.items()
                if not _survives(key, text)]
        if not lost:
            status = "in_force" if entry["changed_spec"] else "no_change"
            surviving_fragment = None
            displacer_tx = displacer_height = None
        elif surviving:
            status = "partially_displaced"
            surviving_fragment = " && ".join(surviving)
            displacer_tx = entry["displacer_tx_hash"]
            displacer_height = entry["displacer_block_height"]
        else:
            status = "displaced"
            surviving_fragment = None
            displacer_tx = entry["displacer_tx_hash"]
            displacer_height = entry["displacer_block_height"]
        entries.append({
            "unit": entry["unit"],
            "effect": status,
            "holds": status in ("in_force", "no_change"),
            "replaced_by": ({"tx_hash": displacer_tx, "block_height": displacer_height} if displacer_tx is not None else None),
            "tx_hash": entry["tx_hash"],
            "account": entry["account"],
            "block_height": entry["block_height"],
            "status": status,
            "surviving_fragment": surviving_fragment,
            "displacer_tx_hash": displacer_tx,
            "displacer_block_height": displacer_height,
        })
    if account is not None:
        entries = [e for e in entries if (e["account"] or "") == account]
    return entries


def ledger_feed_gaps(height: Optional[int] = None,
                     deadline_seconds: Optional[float] = None,
                     deadline=None) -> List[int]:
    """Heights at or before `height` whose canonical spec snapshot
    has NO recorded survival-feed rows -- the ledger over those
    heights is incomplete and must be labelled, not served as
    complete.

    Every block the shadow snapshots also records its feed steps
    (chain_state._record_survival_feeds writes at least a marker
    row, including for an empty reset), so a canonical snapshot
    block with zero feed rows means the feed write failed, or the
    snapshot came from a restarted shadow's catch-up over a block
    whose feeds this node never recorded. Either way the units
    that block fed are missing from the ledger while the snapshot
    text already reflects them: serving the ledger unlabelled
    would read those units as absent/displaced. Returns the gap
    heights ascending.

    Read bound: ONE combined query fetchall'es every snapshot's
    (hash, height, has-feed-rows) metadata at or before the height
    -- no per-snapshot query -- then canonicality is one
    deadline-checked walk; the gap filtering itself runs after
    _db_lock is released. The fetchall is one uninterruptible
    query over small rows, checked immediately after via the
    walk's opening deadline check. `deadline` is the caller's
    shared absolute read deadline; when omitted a fresh
    LEDGER_READ_DEADLINE_SECONDS budget applies, so the scan is
    never outside a budget.
    """
    deadline = _resolve_deadline(deadline, deadline_seconds)
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        query = (
            "SELECT s.block_hash, s.block_number, EXISTS ("
            "SELECT 1 FROM spec_unit_feeds f "
            "WHERE f.block_hash = s.block_hash) "
            "FROM spec_snapshots s ")
        if height is None:
            cur.execute(query + "ORDER BY s.block_number ASC")
        else:
            cur.execute(
                query + "WHERE s.block_number <= ? "
                "ORDER BY s.block_number ASC",
                (int(height),))
        snapshots = cur.fetchall()
        canonical = _canonical_hashes_at_heights(
            cur, [number for _hash, number, _has in snapshots],
            deadline=deadline)
    _check_read_deadline(deadline, "survival ledger gap scan")
    return [number for block_hash, number, has_feeds in snapshots
            if canonical.get(number) == block_hash and not has_feeds]

def get_tx_block_locations(tx_hash: str) -> List[Dict]:
    """Return [{'block_hash', 'block_number'}] for every block containing tx_hash
    (may span fork blocks). Canonicality is resolved separately."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            "SELECT block_hash, block_number FROM tx_index WHERE tx_hash = ? "
            "ORDER BY block_number ASC",
            (tx_hash,),
        )
        return [{"block_hash": r[0], "block_number": r[1]} for r in cur.fetchall()]


def get_canonical_confirmation(block_hash: str, block_number: int) -> tuple[bool, int]:
    """Return (is_canonical, canonical_head_number). A block is canonical iff
    walking back from the canonical head by (head_number - block_number) steps
    lands on `block_hash`. Uses the blocks table's indexed columns (no JSON
    parse). Returns (False, -1) if there is no canonical head."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        return _canonical_confirmation_locked(_db_conn.cursor(), block_hash, block_number)


def get_canonical_tx_location(tx_hash: str) -> Optional[Dict]:
    """Return {'block_hash', 'block_number', 'head_number'} of the first canonical
    block that holds tx_hash, or None."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        return _canonical_tx_location_locked(_db_conn.cursor(), tx_hash)


def _canonical_tx_location_locked(cur, tx_hash: str) -> Optional[Dict]:
    for block_hash, block_number in cur.execute(
            "SELECT block_hash, block_number FROM tx_index WHERE tx_hash = ? "
            "ORDER BY block_number ASC", (tx_hash,)).fetchall():
        is_canonical, head_number = _canonical_confirmation_locked(cur, block_hash, block_number)
        if is_canonical:
            return {"block_hash": block_hash, "block_number": block_number,
                    "head_number": head_number}
    return None


def _canonical_confirmation_locked(cur, block_hash: str, block_number: int) -> tuple[bool, int]:
    head_hash_row = cur.execute(
        "SELECT value FROM chain_state WHERE key = 'canonical_head_hash'"
    ).fetchone()
    head_num_row = cur.execute(
        "SELECT value FROM chain_state WHERE key = 'canonical_head_number'"
    ).fetchone()
    if not head_hash_row or not head_hash_row[0]:
        return (False, -1)
    head_hash = head_hash_row[0]
    try:
        head_number = int(head_num_row[0]) if head_num_row else -1
    except (ValueError, TypeError):
        head_number = -1
    if head_number < block_number:
        return (False, head_number)
    # Walk back from the head to the target height.
    current = head_hash
    steps = head_number - block_number
    visited = set()
    for _ in range(steps):
        if not current or current in visited:
            return (False, head_number)
        visited.add(current)
        row = cur.execute(
            "SELECT previous_hash FROM blocks WHERE block_hash = ? LIMIT 1",
            (current,),
        ).fetchone()
        if not row:
            return (False, head_number)
        current = row[0]
    return (current == block_hash, head_number)


def get_mempool_entry(tx_hash: str) -> Optional[Dict]:
    """Single-row variant of get_mempool_entries, keyed by tx_hash."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            "SELECT tx_hash, payload, received_at, status, fee_limit, estimated_fee "
            "FROM mempool WHERE tx_hash = ? LIMIT 1",
            (tx_hash,),
        )
        row = cur.fetchone()
    if not row:
        return None
    return {
        "tx_hash": row[0],
        "payload": row[1],
        "received_at": row[2],
        "status": row[3],
        "fee_limit": row[4],
        "estimated_fee": row[5],
    }


def get_mempool_txs_for_address(address: str) -> List[Dict]:
    """Return pending/reserved mempool txs that touch `address` as sender or as a
    party in any operations["1"] transfer triple. Each entry carries per-tx
    amount_out (sum sent by address) and amount_in (sum received by address).
    Expired-but-unpruned rows are skipped (they can never apply)."""
    if _db_conn is None:
        init_db()
    import time as _time
    now_s = int(_time.time())
    out: List[Dict] = []
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            "SELECT tx_hash, payload, status, received_at, fee_limit, estimated_fee "
            "FROM mempool ORDER BY received_at ASC"
        )
        rows = cur.fetchall()
    for tx_hash, payload, status, received_at, fee_limit, estimated_fee in rows:
        try:
            data = json.loads(payload)
        except Exception:
            continue
        exp = data.get("expiration_time")
        if isinstance(exp, int) and exp < now_s:
            continue  # expired but not yet pruned; excluded from pending view
        sender = data.get("sender_pubkey")
        transfers = (data.get("operations") or {}).get("1") or []
        amount_out = 0
        amount_in = 0
        touches = (sender == address)
        if data.get("tx_type") == "retractable_transfer":
            # A queued park debits its sender when mined; the recipient gets
            # nothing until release, so it never counts as incoming.
            try:
                park_amount = int(data.get("amount"))
            except (ValueError, TypeError):
                park_amount = 0
            if sender == address and park_amount > 0:
                amount_out += park_amount
        if isinstance(transfers, list):
            for tr in transfers:
                if not (isinstance(tr, (list, tuple)) and len(tr) == 3):
                    continue
                frm, to, amt = tr
                try:
                    amt_i = int(amt)
                except (ValueError, TypeError):
                    continue
                if frm == address:
                    amount_out += amt_i
                    touches = True
                if to == address:
                    amount_in += amt_i
                    touches = True
        if not touches:
            continue
        out.append({
            "tx_hash": tx_hash,
            "status": status,
            "received_at": received_at,
            "fee_limit": fee_limit,
            "estimated_fee": estimated_fee,
            "sender_pubkey": sender,
            "sequence_number": data.get("sequence_number"),
            "tx_type": data.get("tx_type", "user_tx"),
            "expiration_time": exp,
            "amount_out": amount_out,
            "amount_in": amount_in,
        })
    return out


def get_mempool_txs() -> list:
    """
    Deprecated: Use reserve_mempool_txs for mining.
    This just returns all payloads for legacy support / debugging.
    """
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT payload FROM mempool ORDER BY received_at')
        return [row[0] for row in cur.fetchall()]


def get_mempool_entries() -> List[Dict]:
    """
    Returns rich mempool rows for inspection: tx_hash, payload, received_at, status.
    Ordered by received_at ASC (FIFO).
    """
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            'SELECT tx_hash, payload, received_at, status, fee_limit, estimated_fee '
            'FROM mempool ORDER BY received_at ASC'
        )
        return [
            {
                "tx_hash": row[0],
                "payload": row[1],
                "received_at": row[2],
                "status": row[3],
                "fee_limit": row[4],
                "estimated_fee": row[5],
            }
            for row in cur.fetchall()
        ]

def reserve_mempool_txs(limit: int = 1000, max_age_seconds: int = 60,
                        slow_limit: int | None = None,
                        exclude_hashes=None) -> List[Dict]:
    """
    Selects pending transactions from the mempool AND releases stale
    reservations (older than max_age_seconds).

    Selection is LANE-AWARE. The fast lane (coin transfers) is filled first,
    then the slow lane (rule-bearing transactions) up to `slow_limit`. Without
    a quota a burst of rule work occupies the whole block and every queued
    transfer waits for it -- and fee priority cannot fix that, because a rule
    emits its own o8 user fee and can therefore price itself to the front of
    the queue. Ordering WITHIN each lane is unchanged, so the existing
    determinism and fee-priority properties still hold.

    `slow_limit=None` means no cap, preserving the pre-lane behaviour for
    callers that have no per-block budget of their own.

    `exclude_hashes` are never selected and take no slot in either lane, so a
    row the caller will not build on cannot crowd out one it can.

    Returns a list of dicts: {'id': int, 'tx_hash': str, 'payload': str},
    fast-lane rows first, at most `limit` in total.
    """
    import uuid
    import time
    if _db_conn is None:
        init_db()
    
    batch_id = str(uuid.uuid4())
    reservations = []
    now_ms = int(time.time() * 1000)
    stale_threshold = now_ms - (max_age_seconds * 1000)
    
    with _locked_write():
        cur = _db_conn.cursor()

        # 1. Release stale reservations
        # Ensure we handle NULL reserved_at by checking for > 0 (assuming we only set it to non-null on reservation)
        # But for safety, checking (reserved_at IS NOT NULL AND reserved_at < ?) is better.
        cur.execute('''
            UPDATE mempool 
            SET status='pending', batch_id=NULL, reserved_at=0
            WHERE status='reserved' AND (reserved_at IS NULL OR reserved_at = 0 OR reserved_at < ?)
        ''', (stale_threshold,))
        released = cur.rowcount
        if released > 0:
            logger.info("Released %s stale mempool reservations", released)

        # 2. Select pending, fast lane first.
        # Fee priority: highest admission-time fee estimate first (declared
        # fee_limit alone is free to inflate, so it only tie-breaks), then
        # arrival order, then id for full determinism.
        _LANE_ORDER = (
            "ORDER BY estimated_fee DESC, fee_limit DESC, received_at ASC, id ASC"
        )

        excluded = frozenset(exclude_hashes or ())

        def _select(lane: int, count: int):
            if count <= 0:
                return []
            # Over-fetch and filter, rather than NOT IN, so the exclusion list
            # is not bound by SQLite's limit on bound variables.
            rows = cur.execute(
                "SELECT id, tx_hash, payload FROM mempool "
                "WHERE status = 'pending' AND lane = ? " + _LANE_ORDER + " LIMIT ?",
                (lane, count + len(excluded)),
            ).fetchall()
            if excluded:
                rows = [row for row in rows if row[1] not in excluded]
            return rows[:count]

        fast_rows = _select(LANE_FAST, limit)
        slow_budget = limit - len(fast_rows)
        if slow_limit is not None:
            slow_budget = min(slow_budget, int(slow_limit))
        slow_rows = _select(LANE_SLOW, slow_budget)

        # Fast lane first so the block body puts transfers ahead of rule work.
        # Selection is proposer-local policy -- validators replay the stored
        # body order -- so this cannot fork; it is the same kind of choice as
        # fee ordering. commands/createblock then restores per-sender sequence
        # order within the slots each sender occupies.
        rows = list(fast_rows) + list(slow_rows)

        if not rows:
            _db_conn.commit()
            return []

        # 3. Mark reserved
        ids = [row[0] for row in rows]
        placeholders = ','.join(['?'] * len(ids))
        cur.execute(f'''
            UPDATE mempool 
            SET status = 'reserved', reserved_at = ?, batch_id = ? 
            WHERE id IN ({placeholders})
        ''', (now_ms, batch_id, *ids))
        
        _db_conn.commit()
        
        for row in rows:
            reservations.append({
                'id': row[0],
                'tx_hash': row[1],
                'payload': row[2]
            })
            
    return reservations

def unreserve_mempool_txs(tx_ids: list[int]):
    """
    Reverts specified reserved transactions back to 'pending' state.
    Used when block creation/execution fails for transient reasons (e.g. miner error),
    preserving the transactions for the next attempt.
    """
    if not tx_ids:
        return
        
    try:
        with _locked_write():
            placeholders = ','.join('?' for _ in tx_ids)
            # Set reserved_at=0 to align with NOT NULL schema
            _db_conn.execute(f'''
                UPDATE mempool 
                SET status='pending', batch_id=NULL, reserved_at=0
                WHERE id IN ({placeholders})
            ''', tx_ids)
            _db_conn.commit()
            logger.info("Unreserved %s transactions (returned to pending).", len(tx_ids))
    except Exception as e:
        logger.error("Failed to unreserve transactions: %s", e)

def remove_transactions(tx_ids: List[int]):
    """
    Permanently deletes specific transactions (e.g. processed ones) from the mempool.
    """
    if not tx_ids:
        return
    if _db_conn is None:
        init_db()
        
    with _locked_write():
        cur = _db_conn.cursor()
        placeholders = ','.join(['?'] * len(tx_ids))
        cur.execute(f'DELETE FROM mempool WHERE id IN ({placeholders})', tuple(tx_ids))
        _db_conn.commit()
        logger.debug("Removed %s transactions from mempool", len(tx_ids))

def remove_mempool_by_hashes(tx_hashes: List[str]) -> int:
    """
    Removes mempool transactions matching the provided tx_hash list.
    Returns the number of rows removed.
    """
    if not tx_hashes:
        return 0
    if _db_conn is None:
        init_db()
    with _locked_write():
        cur = _db_conn.cursor()
        placeholders = ",".join(["?"] * len(tx_hashes))
        cur.execute(f"DELETE FROM mempool WHERE tx_hash IN ({placeholders})", tuple(tx_hashes))
        _db_conn.commit()
        removed = cur.rowcount or 0
        logger.debug("Removed %s transactions from mempool by hash", removed)
        return removed

def get_settled_mempool_hashes() -> List[str]:
    """The hashes of the mempool rows that a canonical block holds."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        return _settled_mempool_hashes_locked(_db_conn.cursor())

def count_settled_pending_mempool_txs() -> int:
    """The pending rows of `count_mempool_txs` that a canonical block holds."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        settled = _settled_mempool_hashes_locked(cur)
        if not settled:
            return 0
        marks = ",".join("?" for _ in settled)
        return cur.execute(
            f"SELECT COUNT(*) FROM mempool WHERE status='pending' AND tx_hash IN ({marks})",
            tuple(settled)).fetchone()[0]

def _settled_mempool_hashes_locked(cur) -> List[str]:
    indexed = cur.execute(
        "SELECT m.tx_hash, t.block_hash, t.block_number FROM mempool m "
        "JOIN tx_index t ON t.tx_hash = m.tx_hash"
    ).fetchall()
    if not indexed:
        return []
    lowest = min(number for _, _, number in indexed)
    canonical = _canonical_path_locked(cur, lowest)
    return list({tx_hash for tx_hash, block_hash, number in indexed
                 if canonical.get(number) == block_hash})

def _canonical_path_locked(cur, lowest: int) -> Dict[int, str]:
    """{height: block hash} of the canonical chain, from its head to `lowest`."""
    state = dict(cur.execute(
        "SELECT key, value FROM chain_state "
        "WHERE key IN ('canonical_head_hash', 'canonical_head_number')").fetchall())
    current = state.get("canonical_head_hash")
    path: Dict[int, str] = {}
    try:
        head_number = int(state["canonical_head_number"])
    except (KeyError, ValueError, TypeError):
        return path
    if not current:
        return path
    visited = set()
    for height in range(head_number, lowest - 1, -1):
        path[height] = current
        if not current or current in visited:
            break
        visited.add(current)
        row = cur.execute(
            "SELECT previous_hash FROM blocks WHERE block_hash = ?", (current,)).fetchone()
        if row is None:
            break
        current = row[0]
    return path

def remove_mempool_stale_sequences(chain_sequences: Dict[str, int]) -> int:
    """Remove each mempool row whose sequence number is below the chain sequence
    of its sender. Returns the number of rows removed.

    A removed row that no canonical block holds is recorded as `evicted`.
    """
    if not chain_sequences:
        return 0
    if _db_conn is None:
        init_db()
    with _locked_write():
        cur = _db_conn.cursor()
        stale = []
        for row_id, tx_hash, sender, payload in cur.execute(
                "SELECT id, tx_hash, sender_pubkey, payload FROM mempool").fetchall():
            if sender is not None and chain_sequences.get(sender, 0) <= 0:
                continue
            try:
                data = json.loads(payload)
            except (ValueError, TypeError):
                continue
            if not isinstance(data, dict):
                continue
            seq = data.get("sequence_number")
            if isinstance(seq, int) and seq < chain_sequences.get(data.get("sender_pubkey"), 0):
                stale.append((row_id, tx_hash))
        if not stale:
            return 0
        ids = [row_id for row_id, _ in stale]
        cur.execute(f"DELETE FROM mempool WHERE id IN ({','.join('?' * len(ids))})", tuple(ids))
        unsealed = [tx_hash for _, tx_hash in stale
                    if _canonical_tx_location_locked(cur, tx_hash) is None]
        import time as _time
        _record_dropped_locked(cur, unsealed, "evicted", int(_time.time() * 1000))
        _db_conn.commit()
        logger.debug("Removed %s mempool transactions with a used sequence number", len(stale))
        return len(stale)

def clear_mempool():
    """Clears all transactions from the mempool."""
    if _db_conn is None:
        init_db()
    with _locked_write():
        cur = _db_conn.cursor()
        cur.execute('DELETE FROM mempool')
        _db_conn.commit()
        logger.info("Mempool cleared.")

def _write_block_rows(cur, new_block) -> None:
    """The block row and its tx index, WITHOUT a transaction of its own.

    Callers own the transaction. `add_block` gives it one;
    `commit_block_and_canonical_state` puts these rows in the same transaction
    as the canonical snapshot; the prepared block commit puts them with the
    journal delta, the allocator delta and the commit record -- so a crash
    cannot leave a block whose canonical head, or whose evaluator history, was
    never recorded.
    """
    block_data_json = json.dumps(new_block.to_dict())
    # OR IGNORE: a block received from a peer is STORED by ingestion before fork
    # choice decides to commit it, and a block's hash is its content -- the row
    # already there is this block.
    cur.execute(
        'INSERT OR IGNORE INTO blocks (block_hash, block_number, previous_hash, timestamp, block_data) VALUES (?, ?, ?, ?, ?)',
        (
            new_block.block_hash,
            new_block.header.block_number,
            new_block.header.previous_hash,
            new_block.header.timestamp,
            block_data_json,
        )
    )
    tx_hashes = getattr(new_block, "tx_ids", None) or [
        block_module.compute_tx_hash(tx)
        for tx in (getattr(new_block, "transactions", None) or [])
    ]
    for th in tx_hashes:
        cur.execute(
            'INSERT OR IGNORE INTO tx_index (tx_hash, block_hash, block_number) VALUES (?, ?, ?)',
            (th, new_block.block_hash, new_block.header.block_number),
        )


def add_block(new_block: block_module.Block):
    """Adds a new block to the database.

    A duplicate block hash is ignored. Ingestion stores a block before fork
    choice decides to commit it, and a block's hash is its content, so the row
    already there is this block.
    """
    if _db_conn is None:
        init_db()

    with _db_lock:
        with _db_conn:
            _write_block_rows(_db_conn.cursor(), new_block)
        logger.info("Added block #%s to database", new_block.header.block_number)

def get_canonical_head_block() -> Optional[Dict]:
    """Retrieves the canonical head block from the database."""
    return get_canonical_head()

def get_block_by_hash(block_hash: str) -> Optional[Dict]:
    """Return the block with the given hash as a parsed dict, or None if missing."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT block_data FROM blocks WHERE block_hash = ? LIMIT 1', (block_hash,))
        row = cur.fetchone()
    if not row:
        return None
    try:
        return json.loads(row[0])
    except json.JSONDecodeError:
        logger.debug("Stored block hash %s contains invalid JSON", block_hash, exc_info=True)
        return None

def get_genesis_hash() -> str:
    """Return the hash of block 0 if it exists, otherwise empty string."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT block_hash FROM blocks WHERE block_number = 0 LIMIT 1')
        row = cur.fetchone()
    if row:
        return row[0]
    return ""

def _parse_block_data_rows(rows) -> List[Dict]:
    """JSON-decode block_data blobs. Callers must not hold `_db_lock`."""
    out: List[Dict] = []
    for (block_json,) in rows:
        try:
            out.append(json.loads(block_json))
        except Exception:
            continue
    return out


def get_all_blocks() -> List[Dict]:
    """Returns all blocks ordered by block_number ascending as parsed dicts."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT block_data FROM blocks ORDER BY block_number ASC')
        rows = cur.fetchall()
    return _parse_block_data_rows(rows)


def get_block_count() -> int:
    """Number of rows in `blocks` (canonical and stale forks)."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT COUNT(*) FROM blocks')
        row = cur.fetchone()
    return int(row[0] if row else 0)


def get_recent_blocks(limit: int) -> List[Dict]:
    """Highest-numbered `limit` blocks, returned in ascending block_number order.

    Uses SQL LIMIT so a `getblocks N` poller does not parse the whole chain
    under `_db_lock`. Forks are included, matching `get_all_blocks()`.
    """
    if limit < 1:
        return []
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            'SELECT block_data FROM blocks ORDER BY block_number DESC LIMIT ?',
            (int(limit),),
        )
        rows = cur.fetchall()
    blocks = _parse_block_data_rows(rows)
    blocks.reverse()
    return blocks


def get_blocks_in_height_range(start: int, count: int) -> Tuple[List[Dict], Optional[int]]:
    """Rows with `start <= block_number < start + count`, ascending, forks included.

    Also returns the lowest block number above the range, or None when no row
    is above it, so a pager can continue across gaps without a second guess.
    """
    if _db_conn is None:
        init_db()
    # Clamp to the SQLite INTEGER range: start and count may each be at its top.
    end = min(int(start) + max(int(count), 0), 2**63 - 1)
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            'SELECT block_data FROM blocks WHERE block_number >= ? AND block_number < ? '
            'ORDER BY block_number ASC',
            (int(start), end),
        )
        rows = cur.fetchall()
        cur.execute('SELECT MIN(block_number) FROM blocks WHERE block_number >= ?', (end,))
        row = cur.fetchone()
    next_start = int(row[0]) if row and row[0] is not None else None
    return _parse_block_data_rows(rows), next_start

def get_canonical_blocks_at_or_after_height(block_number: int) -> List[Dict]:
    """
    Returns canonical blocks with block_number >= the given number, ordered by block_number ASC.
    """
    head = get_canonical_head()
    if not head:
        return []
    head_hash = head.get('block_hash')
    if not head_hash:
        return []
        
    import config
    path = get_chain_path(head_hash, get_genesis_hash())
    path_hashes = set(path)
    path_hashes.add(get_genesis_hash())
    if not path_hashes:
        return []
        
    out: List[Dict] = []
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT block_data, block_hash FROM blocks WHERE block_number >= ? ORDER BY block_number ASC', (block_number,))
        rows = cur.fetchall()
    for block_json, b_hash in rows:
        if b_hash in path_hashes:
            try:
                out.append(json.loads(block_json))
            except Exception:
                continue
    return out

def load_last_transfer_ts() -> Dict[str, int]:
    """Per-account timestamp of the previous transfer (issue #21).

    Loaded separately rather than widening load_chain_state's 10-tuple, which
    every caller unpacks positionally. Absent rows read as 0 = "never sent", so
    a cooldown rule admits the first send after an upgrade.
    """
    if _db_conn is None:
        init_db()
    out: Dict[str, int] = {}
    with _db_lock:
        cur = _db_conn.execute(
            'SELECT address, last_transfer_ts FROM accounts WHERE last_transfer_ts > 0'
        )
        for address, ts in cur.fetchall():
            out[address] = int(ts or 0)
    return out


def load_chain_state() -> tuple[Dict[str, int], Dict[str, int], str, str, str, str, List[Dict], List[Dict], List[tuple[int, str]], List[str]]:
    """
    Loads the persisted chain state.
    Returns: (balances, sequence_numbers, application_rules, consensus_rules, active_consensus_id, canonical_head_hash, pending_updates, votes, scheduled, archival)
    """
    if _db_conn is None:
        init_db()
    
    balances: Dict[str, int] = {}
    sequences: Dict[str, int] = {}
    application_rules = ""
    consensus_rules = ""
    active_consensus_id = ""
    canonical_head_hash = ""
    pending_updates: List[Dict] = []
    votes: List[Dict] = []
    scheduled: List[tuple[int, str]] = []
    archival: List[str] = []

    with _db_lock:
        cur = _db_conn.execute('SELECT address, balance, sequence_number FROM accounts')
        for address, balance, seq in cur.fetchall():
            balances[address] = balance
            sequences[address] = seq
        
        cur = _db_conn.execute(
            'SELECT key, value FROM chain_state WHERE key IN (?, ?, ?, ?, ?)',
            ('current_rules', 'application_rules', 'consensus_rules', 'active_consensus_id', 'canonical_head_hash')
        )
        entries = dict(cur.fetchall())
        application_rules = entries.get('application_rules', entries.get('current_rules', ''))
        consensus_rules = entries.get('consensus_rules', '')
        active_consensus_id = entries.get('active_consensus_id', 'tau_poa_v1')
        canonical_head_hash = entries.get('canonical_head_hash', '')
        
        try:
            cur = _db_conn.execute('SELECT update_id, rule_revisions, activate_at_height, host_contract_patch, proposer_pubkey FROM consensus_updates_v2')
            for row in cur.fetchall():
                pending_updates.append({
                    'update_id': row[0],
                    'rule_revisions': json.loads(row[1]),
                    'activate_at_height': row[2],
                    'host_contract_patch': json.loads(row[3]) if row[3] else None,
                    'proposer_pubkey': row[4],
                })
                
            cur = _db_conn.execute('SELECT update_id, voter_pubkey FROM consensus_votes_v2')
            for row in cur.fetchall():
                votes.append({
                    'update_id': row[0],
                    'voter_pubkey': row[1]
                })

            cur = _db_conn.execute('SELECT activation_height, update_id FROM consensus_scheduled')
            for row in cur.fetchall():
                scheduled.append((row[0], row[1]))

            cur = _db_conn.execute('SELECT update_id FROM consensus_archival')
            for row in cur.fetchall():
                archival.append(row[0])
        except sqlite3.OperationalError:
            pass # Pre-migration fallback ignored, we just clear legacy proposals
            
    return balances, sequences, application_rules, consensus_rules, active_consensus_id, canonical_head_hash, pending_updates, votes, scheduled, archival


def get_chain_state_value(key: str, default: str = "") -> str:
    if _db_conn is None:
        init_db()

    with _db_lock:
        cur = _db_conn.execute(
            "SELECT value FROM chain_state WHERE key = ? LIMIT 1",
            (key,),
        )
        row = cur.fetchone()
    if not row:
        return default
    return row[0] if row[0] is not None else default


def set_chain_state_value(key: str, value: str) -> None:
    if _db_conn is None:
        init_db()

    with _db_lock:
        with _db_conn:
            _db_conn.execute(
                "INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)",
                (key, value),
            )


def save_canonical_state_atomically(head_hash: str, head_num: int, balances: Dict[str, int], sequences: Dict[str, int], application_rules: str, consensus_rules: str, active_consensus_id: str, pending_updates: List[Dict], votes: List[Dict], scheduled: List[tuple[int, str]], archival: List[str], active_validators: List[str] | None = None, quorum_policy: str | None = None, eligibility_mode: str | None = None, fee_beneficiary: str | None = None, last_transfer_ts: Dict[str, int] | None = None, rule_offers: List[Dict] | None = None, rule_clauses: List[Dict] | None = None, max_rule_txs_per_block: int | None = None, approval_requests: List[Dict] | None = None, approval_slots_active: bool | None = None, retractable_transfers: Dict | None = None, rule_change_requests: List[Dict] | None = None, shared_rule_budget: Dict | None = None):
    """
    Saves the chain state to the database atomically with Full Replace semantics for accounts, and new v2 update tracking.

    A thin wrapper around `_write_canonical_state_rows` so the SAME row
    writes can also run inside a LARGER transaction -- the block commit needs
    the canonical snapshot, the journal delta, the allocator delta and the tip
    to become durable together or not at all, and a nested `with _db_conn:`
    would commit this half early.
    """
    if _db_conn is None:
        init_db()

    with _db_lock:
        with _db_conn:  # Transaction
            _write_canonical_state_rows(
                head_hash=head_hash,
                head_num=head_num,
                balances=balances,
                sequences=sequences,
                application_rules=application_rules,
                consensus_rules=consensus_rules,
                active_consensus_id=active_consensus_id,
                pending_updates=pending_updates,
                votes=votes,
                scheduled=scheduled,
                archival=archival,
                active_validators=active_validators,
                quorum_policy=quorum_policy,
                eligibility_mode=eligibility_mode,
                fee_beneficiary=fee_beneficiary,
                last_transfer_ts=last_transfer_ts,
                rule_offers=rule_offers,
                rule_clauses=rule_clauses,
                max_rule_txs_per_block=max_rule_txs_per_block,
                approval_requests=approval_requests,
                approval_slots_active=approval_slots_active,
                retractable_transfers=retractable_transfers,
                rule_change_requests=rule_change_requests,
                shared_rule_budget=shared_rule_budget,
            )
        _confirm_rule_clauses({'rule_clauses': rule_clauses})


_CLAUSE_TOKEN_KEY = 'rule_clauses_token'


def _read_rule_clauses_token() -> str | None:
    row = _db_conn.execute(
        'SELECT value FROM chain_state WHERE key = ?', (_CLAUSE_TOKEN_KEY,)
    ).fetchone()
    return row[0] if row else None


def _insert_clause_rows(rows: List[Dict]) -> None:
    _db_conn.executemany(
        'INSERT OR REPLACE INTO rule_clauses_v1 '
        '(acceptor_pubkey, target_stream, clause_body) VALUES (?, ?, ?)',
        [(r['acceptor_pubkey'], int(r['target_stream']), r['clause_body']) for r in rows],
    )


def _write_rule_clauses(rule_clauses) -> None:
    """Write the registry rows inside the caller's transaction.

    A plan whose token matches the one stored in the same transaction as the
    table writes only its changed keys; anything else rewrites the table. The
    stored token is part of the transaction, so a rollback leaves both alone.
    """
    if isinstance(rule_clauses, list):
        _db_conn.execute('DELETE FROM rule_clauses_v1')
        _insert_clause_rows(rule_clauses)
        _db_conn.execute('DELETE FROM chain_state WHERE key = ?', (_CLAUSE_TOKEN_KEY,))
        return
    plan = rule_clauses
    if plan.token is not None and plan.token == _read_rule_clauses_token():
        for (acceptor, stream), body in plan.changes:
            if body is None:
                _db_conn.execute(
                    'DELETE FROM rule_clauses_v1 '
                    'WHERE acceptor_pubkey = ? AND target_stream = ?',
                    (acceptor, int(stream)),
                )
            else:
                _db_conn.execute(
                    'INSERT OR REPLACE INTO rule_clauses_v1 '
                    '(acceptor_pubkey, target_stream, clause_body) VALUES (?, ?, ?)',
                    (acceptor, int(stream), body),
                )
    else:
        _db_conn.execute('DELETE FROM rule_clauses_v1')
        _insert_clause_rows(plan.full_rows())
    _db_conn.execute(
        'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
        (_CLAUSE_TOKEN_KEY, plan.new_token),
    )


def _confirm_rule_clauses(canonical) -> None:
    plan = (canonical or {}).get('rule_clauses')
    if plan is not None and not isinstance(plan, list):
        plan.confirm()


def _write_canonical_state_rows(head_hash: str, head_num: int, balances: Dict[str, int], sequences: Dict[str, int], application_rules: str, consensus_rules: str, active_consensus_id: str, pending_updates: List[Dict], votes: List[Dict], scheduled: List[tuple[int, str]], archival: List[str], active_validators: List[str] | None = None, quorum_policy: str | None = None, eligibility_mode: str | None = None, fee_beneficiary: str | None = None, last_transfer_ts: Dict[str, int] | None = None, rule_offers: List[Dict] | None = None, rule_clauses: List[Dict] | None = None, max_rule_txs_per_block: int | None = None, approval_requests: List[Dict] | None = None, approval_slots_active: bool | None = None, retractable_transfers: Dict | None = None, rule_change_requests: List[Dict] | None = None, shared_rule_budget: Dict | None = None):
    """The row writes, WITHOUT a transaction of its own.

    Callers own the transaction. `save_canonical_state_atomically` gives it
    one; the block commit puts these writes in the same transaction as the
    journal delta, the allocator delta and the tip.
    """
    _db_conn.execute(
        'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
        ('application_rules', application_rules)
    )
    _db_conn.execute(
        'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
        ('consensus_rules', consensus_rules)
    )
    _db_conn.execute(
        'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
        ('active_consensus_id', active_consensus_id)
    )
    _db_conn.execute(
        'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
        ('canonical_head_hash', head_hash)
    )
    _db_conn.execute(
        'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
        ('canonical_head_number', str(head_num))
    )
    if active_validators is not None:
        _db_conn.execute(
            'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
            ('active_validators', json.dumps(sorted(active_validators)))
        )
    if quorum_policy is not None:
        # Persist the (possibly governance-activated) quorum policy so a
        # node reloading from disk reproduces the same approval threshold
        # as a freshly-rebuilt or freshly-synced peer. Stored verbatim,
        # including "" (genesis did not pin) — get_chain_state_value
        # returns its default only when the row is absent.
        _db_conn.execute(
            'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
            ('quorum_policy', quorum_policy)
        )
    if eligibility_mode is not None:
        # Persist the (possibly governance-activated) eligibility mode so a
        # node reloading from disk reproduces the same proposer-eligibility
        # regime as a freshly-rebuilt or freshly-synced peer. Stored
        # verbatim, including "" (genesis did not pin).
        _db_conn.execute(
            'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
            ('eligibility_mode', eligibility_mode)
        )
    if fee_beneficiary is not None:
        # Same reasoning as eligibility_mode: a node reloading from disk
        # must route the levy exactly as a freshly-synced peer does, or
        # the two compute different balances. Stored verbatim, including
        # "" (no beneficiary pinned -> credit the proposer).
        _db_conn.execute(
            'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
            ('fee_beneficiary', fee_beneficiary)
        )

    _db_conn.execute('DELETE FROM accounts')
    # Persist a row for EVERY account that has a balance OR a sequence
    # number. Iterating balances.items() alone dropped "sequence-only"
    # accounts — validators who submitted a governance tx (proposal or
    # vote) but hold no funds, so they exist in `sequences` (seq
    # incremented) but never in `balances`. compute_consensus_state_hash's
    # accounts_hash keys on balances∪sequences, so losing those rows on
    # persist made a node reload a state with a SMALLER account set than
    # a from-genesis replay reconstructs. The node would then mine the
    # next block against that reduced state, producing a state hash that
    # every follower's replay rejected (Bug A / Phase 9B: the
    # mine-vs-replay divergence at the first post-restart block).
    # The key union must cover every per-account map, or an account
    # present in only one of them is dropped on restart (Bug A above).
    _lts = last_transfer_ts or {}
    for address in set(balances.keys()) | set(sequences.keys()) | set(_lts.keys()):
        _db_conn.execute(
            'INSERT INTO accounts (address, balance, sequence_number, last_transfer_ts) '
            'VALUES (?, ?, ?, ?)',
            (address, int(balances.get(address, 0)), int(sequences.get(address, 0)),
             int(_lts.get(address, 0)))
        )

    # Full Replace v2 arrays
    _db_conn.execute('DELETE FROM consensus_updates_v2')
    for p in pending_updates:
        _db_conn.execute(
            'INSERT INTO consensus_updates_v2 (update_id, rule_revisions, activate_at_height, host_contract_patch, proposer_pubkey) VALUES (?, ?, ?, ?, ?)',
            (
                p['update_id'],
                json.dumps(p['rule_revisions']),
                p['activate_at_height'],
                json.dumps(p['host_contract_patch']) if p['host_contract_patch'] else None,
                p.get('proposer_pubkey'),
            )
        )

    _db_conn.execute('DELETE FROM consensus_votes_v2')
    for v in votes:
        _db_conn.execute(
            'INSERT INTO consensus_votes_v2 (update_id, voter_pubkey) VALUES (?, ?)',
            (v['update_id'], v['voter_pubkey'])
        )

    _db_conn.execute('DELETE FROM consensus_scheduled')
    for activation_height, update_id in scheduled:
        _db_conn.execute(
            'INSERT INTO consensus_scheduled (activation_height, update_id) VALUES (?, ?)',
            (activation_height, update_id)
        )

    _db_conn.execute('DELETE FROM consensus_archival')
    for uid in archival:
        _db_conn.execute(
            'INSERT INTO consensus_archival (update_id) VALUES (?)',
            (uid,)
        )

    # Rule sharing, same full-replace semantics and same transaction as
    # accounts. Both must be written here: the offer book and clause
    # registry are bound into consensus_meta_hash, so a node whose
    # in-memory managers disagree with disk computes a different state
    # hash after a restart than a peer replaying from genesis.
    if rule_offers is not None:
        _db_conn.execute('DELETE FROM rule_offers_v1')
        for offer in rule_offers:
            _db_conn.execute(
                'INSERT OR REPLACE INTO rule_offers_v1 '
                '(offer_id, offerer_pubkey, recipient_pubkey, rule_text, '
                'expire_at_height, status) VALUES (?, ?, ?, ?, ?, ?)',
                (
                    offer['offer_id'],
                    offer.get('offerer_pubkey', ''),
                    offer.get('recipient_pubkey', ''),
                    offer.get('rule_text', ''),
                    int(offer.get('expire_at_height', 0)),
                    offer.get('status', 'offered'),
                )
            )

    if rule_clauses is not None:
        _write_rule_clauses(rule_clauses)

    # Approval requests, same full-replace semantics and same
    # transaction as accounts, for the same reason: the request book root
    # is bound into consensus_meta_hash, so a node whose in-memory
    # manager disagrees with disk computes a different state hash after a
    # restart than a peer replaying from genesis.
    if approval_requests is not None:
        _db_conn.execute('DELETE FROM approval_requests_v1')
        for req in approval_requests:
            _db_conn.execute(
                'INSERT OR REPLACE INTO approval_requests_v1 '
                '(request_id, sender_pubkey, recipient_pubkey, amount, '
                'expire_at_height, approvers_json, custom_inputs_json, '
                'voted_json, declined_json, status) '
                'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (
                    req['request_id'],
                    req.get('sender_pubkey', ''),
                    req.get('recipient_pubkey', ''),
                    int(req.get('amount', 0)),
                    int(req.get('expire_at_height', 0)),
                    req.get('approvers_json', '{}'),
                    req.get('custom_inputs_json', '{}'),
                    req.get('voted_json', '{}'),
                    req.get('declined_json', '[]'),
                    int(req.get('status', 0)),
                )
            )

    if rule_change_requests is not None:
        _db_conn.execute('DELETE FROM rule_change_requests_v1')
        for req in rule_change_requests:
            _db_conn.execute(
                'INSERT OR REPLACE INTO rule_change_requests_v1 '
                '(request_id, sender_pubkey, kind, body, offer_id, approvers_json, '
                'voted_json, declined_json, ready, created_height, '
                'expire_at_height, status, failure_reason) '
                'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (
                    req['request_id'],
                    req.get('sender_pubkey', ''),
                    int(req.get('kind', 0)),
                    req.get('body', ''),
                    req.get('offer_id', ''),
                    req.get('approvers_json', '{}'),
                    req.get('voted_json', '{}'),
                    req.get('declined_json', '[]'),
                    int(req.get('ready', 0)),
                    int(req.get('created_height', 0)),
                    int(req.get('expire_at_height', 0)),
                    int(req.get('status', 0)),
                    req.get('failure_reason', '') or '',
                )
            )

    if approval_slots_active is not None:
        # One-way activation flag. Persisted so a restart does not
        # silently un-reserve i18..i25 and let a sender write their own
        # approval slots.
        _db_conn.execute(
            'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
            ('approval_slots_active', '1' if approval_slots_active else '0')
        )

    if retractable_transfers is not None:
        _write_retractable_rows(retractable_transfers)

    if max_rule_txs_per_block is not None:
        # Governance-activated value; persisted verbatim so a reload
        # reproduces the same per-block budget as a from-genesis replay.
        _db_conn.execute(
            'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
            ('max_rule_txs_per_block', str(int(max_rule_txs_per_block)))
        )

    if shared_rule_budget is not None:
        # Limits and usage counters ride the same atomic write as the accounts
        # so a reload reproduces the hashed values exactly.
        import json as _json
        for key, value in (
            ('shared_rule_limits', _json.dumps(
                shared_rule_budget['limits'], sort_keys=True, separators=(',', ':'))),
            ('shared_rule_count', str(int(shared_rule_budget['count']))),
            ('shared_rule_nodes', str(int(shared_rule_budget['nodes']))),
        ):
            _db_conn.execute(
                'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
                (key, value)
            )


def _write_retractable_rows(state: Dict) -> None:
    """Full replace of the open escrow rows plus the resolved commitment."""
    _db_conn.execute('DELETE FROM retractable_transfers_v1')
    for row in state['rows']:
        _db_conn.execute(
            'INSERT INTO retractable_transfers_v1 '
            '(retractable_id, sender_pubkey, recipient_pubkey, amount, '
            'sequence_number, release_kind, release_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (
                row['retractable_id'],
                row['sender_pubkey'],
                row['recipient_pubkey'],
                int(row['amount']),
                int(row['sequence_number']),
                int(row['release_kind']),
                int(row['release_at']),
            )
        )
    _db_conn.execute(
        'INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
        (
            'retractable_resolved',
            json.dumps({'count': int(state['resolved_count']), 'acc': state['resolved_acc']}),
        )
    )


def load_retractable_state() -> tuple[List[tuple], int, bytes]:
    """(open rows, resolved_count, resolved_acc) exactly as stored.

    Rows are (id_bytes, sender, recipient, amount, sequence, kind, release_at),
    ordered by id. Absent rows mean an empty book and a zero commitment.
    """
    if _db_conn is None:
        init_db()
    with _db_lock:
        rows = _db_conn.execute(
            'SELECT retractable_id, sender_pubkey, recipient_pubkey, amount, '
            'sequence_number, release_kind, release_at '
            'FROM retractable_transfers_v1 ORDER BY retractable_id'
        ).fetchall()
        raw = _db_conn.execute(
            "SELECT value FROM chain_state WHERE key = 'retractable_resolved'"
        ).fetchone()
    count, acc = 0, bytes(32)
    if raw and raw[0]:
        parsed = json.loads(raw[0])
        count, acc = int(parsed['count']), bytes.fromhex(parsed['acc'])
    return (
        [
            (bytes.fromhex(r[0]), r[1], r[2], int(r[3]), int(r[4]), int(r[5]), int(r[6]))
            for r in rows
        ],
        count,
        acc,
    )


def get_open_retractables(address: str, role: str = "all") -> List[Dict]:
    """Open retractable transfers sent by (`out`), addressed to (`in`) or either
    side of (`all`) this address, oldest release first."""
    if _db_conn is None:
        init_db()
    if role == "out":
        where, params = "sender_pubkey = ?", (address,)
    elif role == "in":
        where, params = "recipient_pubkey = ?", (address,)
    else:
        where, params = "sender_pubkey = ? OR recipient_pubkey = ?", (address, address)
    with _db_lock:
        rows = _db_conn.execute(
            'SELECT retractable_id, sender_pubkey, recipient_pubkey, amount, '
            'sequence_number, release_kind, release_at FROM retractable_transfers_v1 '
            f'WHERE {where} ORDER BY release_kind, release_at, retractable_id',
            params,
        ).fetchall()
    return [
        {
            "retractable_id": r[0], "sender_pubkey": r[1], "recipient_pubkey": r[2],
            "amount": int(r[3]), "sequence_number": int(r[4]),
            "release_kind": int(r[5]), "release_at": int(r[6]),
        }
        for r in rows
    ]


def record_retractable_events(block_hash: str, block_number: int, events) -> None:
    """Node-local history of what a block did to retractable transfers.

    Diagnostic only: a failure is logged and never reaches block commit.
    """
    if not events:
        return
    try:
        if _db_conn is None:
            init_db()
        with _db_lock:
            with _db_conn:
                _db_conn.executemany(
                    'INSERT OR IGNORE INTO retractable_events '
                    '(retractable_id, block_hash, block_number, outcome) VALUES (?, ?, ?, ?)',
                    [(rid, block_hash, int(block_number), outcome) for rid, outcome in events],
                )
    except Exception:
        logger.exception("could not record retractable events")


def get_canonical_retractable_events(retractable_id: str) -> List[Dict]:
    """Events for this id recorded by blocks on the canonical chain, oldest first."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        rows = _db_conn.execute(
            'SELECT block_hash, block_number, outcome FROM retractable_events '
            'WHERE retractable_id = ? ORDER BY block_number ASC',
            (retractable_id,),
        ).fetchall()
    out = []
    for block_hash, block_number, outcome in rows:
        canonical, _ = get_canonical_confirmation(block_hash, int(block_number))
        if canonical:
            out.append(
                {"block_hash": block_hash, "block_number": int(block_number), "outcome": outcome}
            )
    return out


def has_due_retractables(next_height: int, now: int) -> bool:
    """True if an open retractable transfer is releasable at this height or time.

    A hint for the miner thread: reads persisted rows only, never the in-memory
    manager, and the block builder re-checks under the chain lock.
    """
    if _db_conn is None:
        init_db()
    try:
        with _db_lock:
            row = _db_conn.execute(
                'SELECT 1 FROM retractable_transfers_v1 WHERE '
                '(release_kind = 0 AND release_at <= ?) OR '
                '(release_kind = 1 AND release_at <= ?) LIMIT 1',
                (int(next_height), int(now)),
            ).fetchone()
    except Exception:
        return False
    return row is not None


def load_approval_requests() -> List[Dict]:
    """All approval-request rows, open and resolved. Ordered by id so a reload is
    deterministic."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.execute(
            'SELECT request_id, sender_pubkey, recipient_pubkey, amount, '
            'expire_at_height, approvers_json, custom_inputs_json, voted_json, '
            'declined_json, status FROM approval_requests_v1 ORDER BY request_id'
        )
        return [
            {
                "request_id": r[0],
                "sender_pubkey": r[1],
                "recipient_pubkey": r[2],
                "amount": int(r[3]),
                "expire_at_height": int(r[4]),
                "approvers_json": r[5],
                "custom_inputs_json": r[6],
                "voted_json": r[7],
                "declined_json": r[8],
                "status": int(r[9]),
            }
            for r in cur.fetchall()
        ]


def load_rule_change_requests() -> List[Dict]:
    """All rule-change request rows in every status, ordered by id."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.execute(
            'SELECT request_id, sender_pubkey, kind, body, offer_id, approvers_json, '
            'voted_json, declined_json, ready, created_height, '
            'expire_at_height, status, failure_reason '
            'FROM rule_change_requests_v1 ORDER BY request_id'
        )
        return [
            {
                "request_id": r[0],
                "sender_pubkey": r[1],
                "kind": int(r[2]),
                "body": r[3],
                "offer_id": r[4],
                "approvers_json": r[5],
                "voted_json": r[6],
                "declined_json": r[7],
                "ready": int(r[8]),
                "created_height": int(r[9]),
                "expire_at_height": int(r[10]),
                "status": int(r[11]),
                "failure_reason": r[12] or "",
            }
            for r in cur.fetchall()
        ]


def load_rule_offers() -> List[Dict]:
    """Rows of the persisted offer book, newest-status agnostic.

    Deliberately a standalone loader rather than another element of
    load_chain_state's already-wide tuple return.
    """
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            'SELECT offer_id, offerer_pubkey, recipient_pubkey, rule_text, '
            'expire_at_height, status FROM rule_offers_v1'
        )
        return [
            {
                'offer_id': row[0],
                'offerer_pubkey': row[1],
                'recipient_pubkey': row[2],
                'rule_text': row[3],
                'expire_at_height': int(row[4] or 0),
                'status': row[5],
            }
            for row in cur.fetchall()
        ]


def load_rule_clauses() -> List[Dict]:
    """Rows of the persisted accepted-clause registry."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute(
            'SELECT acceptor_pubkey, target_stream, clause_body FROM rule_clauses_v1'
        )
        return [
            {
                'acceptor_pubkey': row[0],
                'target_stream': int(row[1]),
                'clause_body': row[2],
            }
            for row in cur.fetchall()
        ]

def load_rule_clauses_token() -> str | None:
    """Token naming the registry state the clause table currently holds."""
    if _db_conn is None:
        init_db()
    with _db_lock:
        return _read_rule_clauses_token()


def get_candidate_heads() -> List[tuple[str, int]]:
    """
    Returns a list of (block_hash, block_number) for all blocks that do not have any known children.
    """
    if _db_conn is None:
        init_db()
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('''
            SELECT block_hash, block_number 
            FROM blocks 
            WHERE block_hash NOT IN (
                SELECT previous_hash FROM blocks
            )
        ''')
        return cur.fetchall()

def get_canonical_head() -> Optional[Dict]:
    """
    Returns the block pointed to by canonical_head_hash, or None if not set.
    """
    if _db_conn is None:
        init_db()
    
    canonical_hash = None
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT value FROM chain_state WHERE key = ?', ('canonical_head_hash',))
        row = cur.fetchone()
        if row:
            canonical_hash = row[0]
            
    if not canonical_hash:
        return None
        
    return get_block_by_hash(canonical_hash)

def get_canonical_locator(max_entries: int = 32) -> List[str]:
    """
    Returns a list of block hashes representing the canonical chain, starting from
    the canonical head, with exponential backoff steps, ending at Genesis.
    """
    if _db_conn is None:
        init_db()

    genesis_hash = get_genesis_hash()
    canonical_hash = None
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT value FROM chain_state WHERE key = ?', ('canonical_head_hash',))
        row = cur.fetchone()
        if row:
            canonical_hash = row[0]

    import config
    if not canonical_hash:
        return [genesis_hash]

    locator = []
    step = 1
    current_hash = canonical_hash
    
    visited = set()
    with _db_lock:
        cur = _db_conn.cursor()
        while current_hash and len(locator) < max_entries:
            if current_hash in visited:
                break
            visited.add(current_hash)
            locator.append(current_hash)
            
            for _ in range(step):
                cur.execute('SELECT previous_hash FROM blocks WHERE block_hash = ?', (current_hash,))
                row = cur.fetchone()
                if not row or not row[0]:
                    # Check if genesis config hash
                    if current_hash != genesis_hash:
                        current_hash = None
                    break
                current_hash = row[0]
                if current_hash in visited:
                    break
                if current_hash == genesis_hash:
                    break
            
            if len(locator) > 10:
                step *= 2
                
    if genesis_hash not in locator and len(locator) < max_entries:
        locator.append(genesis_hash)
        
    return locator

class ChainAncestryError(ValueError):
    """An ancestry walk could not connect a block to the one it was looking for.

    `kind` says why:
      "missing"  -- a block on the way is not stored: an orphan branch whose
                    parent has not arrived yet (routine while syncing), or a
                    row lost from the DB
      "corrupt"  -- the stored links are malformed: a cycle, or a block whose
                    parent's block_number is not its own minus one
      "disjoint" -- the lineage is complete but never reaches the target: it
                    roots at another height-0 block
      "depth"    -- the caller's max_depth ran out first
    `side` is set by find_fork_point: "a" or "b" for the lineage at fault, None
    when both are well formed but share no ancestor.
    """

    def __init__(self, message: str, *, kind: str,
                 block_hash: Optional[str] = None, side: Optional[str] = None):
        super().__init__(message)
        self.kind = kind
        self.block_hash = block_hash
        self.side = side


def get_chain_path(start_hash: str, target_ancestor: str, max_depth: Optional[int] = None) -> List[str]:
    """
    Walks backwards from start_hash to target_ancestor. Returns the path in chronological order
    (target_ancestor+1 ... start_hash).

    Unbounded unless max_depth is given: a walk to genesis is as long as the
    chain, and the callers that replay or serve the canonical chain need all of
    it. (A fixed cap of 2000 used to stop every such walk on a deeper chain.) To
    find where two chains diverge, use find_fork_point, which stops there.
    Raises ChainAncestryError (a ValueError) if target_ancestor is not found or
    the path exceeds max_depth.
    """
    if _db_conn is None:
        init_db()
        
    path = []
    current_hash = start_hash
    visited = set()
    
    with _db_lock:
        cur = _db_conn.cursor()
        while current_hash != target_ancestor:
            if current_hash in visited:
                raise ChainAncestryError(
                    f"Cycle detected in blockchain graph at {current_hash}",
                    kind="corrupt", block_hash=current_hash)
            visited.add(current_hash)
            
            if max_depth is not None and len(path) > max_depth:
                raise ChainAncestryError(
                    f"Ancestry search exceeded max_depth of {max_depth}",
                    kind="depth", block_hash=current_hash)
                
            path.append(current_hash)
            
            cur.execute('SELECT previous_hash, block_number FROM blocks WHERE block_hash = ?', (current_hash,))
            row = cur.fetchone()
            if not row:
                raise ChainAncestryError(
                    f"Block not found during ancestry walk: {current_hash} (searching for {target_ancestor})",
                    kind="missing", block_hash=current_hash)
            
            if not row[0] or row[1] == 0:
                raise ChainAncestryError(
                    f"Target ancestor {target_ancestor} not found in path from {start_hash}",
                    kind="disjoint", block_hash=current_hash)
                
            current_hash = row[0]
            
    path.reverse()
    return path


def find_fork_point(hash_a: str, hash_b: str) -> tuple[str, List[str], List[str]]:
    """
    Walks hash_a and hash_b back until their lineages meet. Returns
    (ancestor, a_path, b_path): each path is in chronological order, ancestor+1
    ... start, like get_chain_path, and is empty when that start IS the ancestor.

    The higher block steps down until the two are level, then both step
    together, so the cost is the distance to the fork point, not the depth of the
    chain. Every step checks that the parent's block_number is one less than the
    child's: that is what makes lining up by height sound, and it rules out
    cycles.

    Raises ChainAncestryError: kind "missing" when a lineage reaches a block that
    is not stored, "corrupt" when a parent's block_number is not the child's
    minus one (side names the lineage), "disjoint" when both reach height 0 on
    different blocks (side None).
    """
    if _db_conn is None:
        init_db()

    with _db_lock:
        cur = _db_conn.cursor()

        def link(block_hash: str, side: str) -> tuple[str, int]:
            cur.execute('SELECT previous_hash, block_number FROM blocks WHERE block_hash = ?', (block_hash,))
            row = cur.fetchone()
            if not row:
                raise ChainAncestryError(
                    f"Block not found during ancestry walk: {block_hash}",
                    kind="missing", block_hash=block_hash, side=side)
            return row[0], int(row[1])

        def step(block_hash: str, prev_hash: str, number: int, side: str) -> tuple[str, str, int]:
            parent_prev, parent_number = link(prev_hash, side)
            if parent_number != number - 1:
                raise ChainAncestryError(
                    f"Block {block_hash} is #{number} but its parent {prev_hash} is #{parent_number}",
                    kind="corrupt", block_hash=block_hash, side=side)
            return prev_hash, parent_prev, parent_number

        a, b = hash_a, hash_b
        a_prev, a_num = link(a, "a")
        b_prev, b_num = link(b, "b")
        a_path: List[str] = []
        b_path: List[str] = []
        while a != b:
            if a_num == 0 and b_num == 0:
                raise ChainAncestryError(
                    f"{hash_a} and {hash_b} share no ancestor: their chains root at {a} and {b}",
                    kind="disjoint", block_hash=b)
            level = a_num == b_num
            if a_num > b_num or level:
                a_path.append(a)
                a, a_prev, a_num = step(a, a_prev, a_num, "a")
            if b_num > a_num or level:
                b_path.append(b)
                b, b_prev, b_num = step(b, b_prev, b_num, "b")

    a_path.reverse()
    b_path.reverse()
    return a, a_path, b_path



# --- Peerstore DB-backed functions ---
from typing import Optional, Dict, List

def upsert_peer_basic(peer_id: str,
                      addrs: List[str],
                      agent: Optional[str] = None,
                      network_id: Optional[str] = None,
                      genesis_hash: Optional[str] = None,
                      head_number: Optional[int] = None,
                      head_hash: Optional[str] = None,
                      last_seen: Optional[int] = None) -> None:
    """
    Insert or update a peer entry with basic metadata. Addresses are stored as JSON array of strings.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    payload = {
        "agent": agent,
        "network_id": network_id,
        "genesis_hash": genesis_hash,
        "head_number": head_number,
        "head_hash": head_hash,
        "last_seen": last_seen,
    }
    with _locked_write():
        cur = _db_conn.cursor()
        cur.execute('''
            INSERT INTO peers (peer_id, addrs_json, agent, network_id, genesis_hash, head_number, head_hash, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(peer_id) DO UPDATE SET
                addrs_json=excluded.addrs_json,
                agent=COALESCE(excluded.agent, peers.agent),
                network_id=COALESCE(excluded.network_id, peers.network_id),
                genesis_hash=COALESCE(excluded.genesis_hash, peers.genesis_hash),
                head_number=COALESCE(excluded.head_number, peers.head_number),
                head_hash=COALESCE(excluded.head_hash, peers.head_hash),
                last_seen=COALESCE(excluded.last_seen, peers.last_seen)
        ''', (peer_id, json.dumps(addrs), payload["agent"], payload["network_id"], payload["genesis_hash"],
              payload["head_number"], payload["head_hash"], payload["last_seen"]))
        _db_conn.commit()

def load_peers_basic() -> Dict[str, List[str]]:
    """
    Returns a mapping peer_id -> list(addrs as strings) from the database.
    """
    global _db_conn
    if _db_conn is None:
        init_db()
    out: Dict[str, List[str]] = {}
    with _db_lock:
        cur = _db_conn.cursor()
        cur.execute('SELECT peer_id, addrs_json FROM peers')
        for pid, addrs_json in cur.fetchall():
            try:
                arr = json.loads(addrs_json) if addrs_json else []
                if isinstance(arr, list):
                    out[str(pid)] = [str(x) for x in arr]
            except Exception:
                continue
    return out
