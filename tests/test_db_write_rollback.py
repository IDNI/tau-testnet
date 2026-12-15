"""A failed write or commit of a db.py writer leaves no open change."""
import json
import logging
import sqlite3
import time

import pytest

import block as block_module
import db
import tau_shrink

SENDER = "aa" * 48
TABLES = ("mempool", "mempool_dropped", "tau_strings", "tau_shrink_ids", "peers",
          "chain_state", "blocks", "tx_index", "accounts")


class FlakyCursor(sqlite3.Cursor):
    def execute(self, sql, *args):
        marker = self.connection.fail_sql
        if marker and marker in sql:
            self.connection.fail_sql = None
            raise sqlite3.OperationalError("execute failed")
        return super().execute(sql, *args)


class FlakyConnection(sqlite3.Connection):
    """A failed commit keeps the transaction open, as a busy SQLite does."""
    fail_commit = None
    fail_rollback = False
    fail_sql = None

    def cursor(self, factory=FlakyCursor):
        return super().cursor(factory)

    def execute(self, sql, *args):
        return self.cursor().execute(sql, *args)

    def commit(self):
        if self.fail_commit is not None:
            error, self.fail_commit = self.fail_commit, None
            raise error
        super().commit()

    def rollback(self):
        if self.fail_rollback:
            raise sqlite3.OperationalError("rollback failed")
        super().rollback()


@pytest.fixture
def conn(temp_database):
    db._db_conn.close()
    flaky = sqlite3.connect(temp_database, check_same_thread=False, factory=FlakyConnection)
    flaky.execute("PRAGMA foreign_keys = ON")
    db._db_conn = flaky
    return flaky


def _dump(conn):
    return {t: conn.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall() for t in TABLES}


def _payload(seq=0, expiration=None):
    return json.dumps({"sender_pubkey": SENDER, "sequence_number": seq,
                       "expiration_time": expiration or int(time.time()) + 1000,
                       "expire_at_height": 5000})


def _seed(conn):
    """One pending row, one stale reserved row, one expired row, one peer."""
    db.add_mempool_tx(_payload(0), "reserved", 1)
    conn.execute("UPDATE mempool SET status = 'reserved', reserved_at = 1")
    db.add_mempool_tx(_payload(1), "pending", 2)
    conn.execute(
        "INSERT INTO mempool (tx_hash, payload, received_at) VALUES ('expired', ?, 3)",
        (_payload(2, expiration=1),))
    conn.execute(
        "INSERT INTO blocks VALUES ('GENESIS', 0, ?, 0, '{}')", ("0" * 64,))
    conn.commit()
    db.upsert_peer_basic("peer", [], genesis_hash="GENESIS")


WRITERS = {
    "add_mempool_tx": lambda: db.add_mempool_tx(_payload(3), "new", 4),
    "reset_mempool_reservations": db.reset_mempool_reservations,
    "record_dropped_txs": lambda: db.record_dropped_txs(["gone"], "rejected"),
    "reserve_mempool_txs": lambda: db.reserve_mempool_txs(),
    "reserve_mempool_txs_no_rows": lambda: db.reserve_mempool_txs(limit=0),
    "remove_transactions": lambda: db.remove_transactions([1]),
    "remove_mempool_by_hashes": lambda: db.remove_mempool_by_hashes(["pending"]),
    "remove_mempool_stale_sequences": lambda: db.remove_mempool_stale_sequences({SENDER: 1}),
    "clear_mempool": db.clear_mempool,
    "get_string_id": lambda: db.get_string_id("text"),
    "get_shrink_id": lambda: db.get_shrink_id("bv8:01"),
    "upsert_peer_basic": lambda: db.upsert_peer_basic("peer2", []),
    "normalize_genesis_hash": lambda: db.normalize_genesis_hash("GENESIS", "ab" * 32, {}),
}

# The statement that fails after an earlier statement of the same writer.
LATE_STATEMENTS = {
    "add_mempool_tx": "INSERT OR IGNORE INTO mempool",
    "record_dropped_txs": "DELETE FROM mempool_dropped WHERE dropped_at",
    "reserve_mempool_txs": "SET status = 'reserved'",
    "remove_mempool_stale_sequences": "INTO mempool_dropped",
    "normalize_genesis_hash": "UPDATE peers SET head_hash",
}


def _assert_nothing_left(conn, path, before):
    assert not conn.in_transaction
    assert _dump(conn) == before
    db.set_chain_state_value("other", "writer")
    second = sqlite3.connect(path)
    try:
        after = _dump(second)
    finally:
        second.close()
    after["chain_state"].remove(("other", "writer"))
    assert after == before


@pytest.mark.parametrize("name", WRITERS)
def test_a_failed_commit_leaves_no_change(conn, temp_database, name):
    _seed(conn)
    before = _dump(conn)
    conn.fail_commit = sqlite3.OperationalError("commit failed")
    with pytest.raises(sqlite3.OperationalError, match="commit failed"):
        WRITERS[name]()
    _assert_nothing_left(conn, temp_database, before)


@pytest.mark.parametrize("name", LATE_STATEMENTS)
def test_a_failed_statement_leaves_no_change(conn, temp_database, name):
    _seed(conn)
    before = _dump(conn)
    conn.fail_sql = LATE_STATEMENTS[name]
    with pytest.raises(sqlite3.OperationalError, match="execute failed"):
        WRITERS[name]()
    _assert_nothing_left(conn, temp_database, before)


def test_a_failed_unreserve_is_logged_and_leaves_no_change(conn, temp_database, caplog):
    _seed(conn)
    before = _dump(conn)
    conn.fail_commit = sqlite3.OperationalError("commit failed")
    with caplog.at_level(logging.ERROR, logger="db"):
        db.unreserve_mempool_txs([1])
    assert "Failed to unreserve transactions: commit failed" in caplog.text
    _assert_nothing_left(conn, temp_database, before)


def test_an_interrupt_leaves_no_change(conn, temp_database):
    _seed(conn)
    before = _dump(conn)
    conn.fail_commit = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        db.clear_mempool()
    _assert_nothing_left(conn, temp_database, before)


def test_the_expired_and_evicted_rows_come_back(conn, temp_database, monkeypatch):
    _seed(conn)
    monkeypatch.setattr(db, "_configured_mempool_max", lambda: 1)
    before = _dump(conn)
    conn.fail_commit = sqlite3.OperationalError("commit failed")
    with pytest.raises(sqlite3.OperationalError):
        WRITERS["add_mempool_tx"]()
    _assert_nothing_left(conn, temp_database, before)
    WRITERS["add_mempool_tx"]()
    assert {r[1] for r in _dump(conn)["mempool"]} == {"reserved", "new"}
    assert {r[0]: r[1] for r in conn.execute("SELECT tx_hash, reason FROM mempool_dropped")} \
        == {"expired": "expired", "pending": "evicted"}


def test_a_failed_rollback_keeps_the_first_error(conn, caplog):
    _seed(conn)
    conn.fail_commit = sqlite3.OperationalError("commit failed")
    conn.fail_rollback = True
    with caplog.at_level(logging.WARNING, logger="db"):
        with pytest.raises(sqlite3.OperationalError, match="commit failed"):
            db.clear_mempool()
    assert "Rollback of a failed write failed" in caplog.text


@pytest.mark.parametrize("seeded", [False, True])
def test_a_reserve_with_no_row_to_give_commits_its_release(conn, temp_database, seeded):
    if seeded:
        _seed(conn)
    assert db.reserve_mempool_txs(exclude_hashes=["reserved", "pending", "expired"]) == []
    assert not conn.in_transaction
    second = sqlite3.connect(temp_database, timeout=0)
    try:
        second.execute("INSERT INTO chain_state VALUES ('second', 'writer')")
        second.commit()
        rows = second.execute("SELECT DISTINCT status FROM mempool").fetchall()
    finally:
        second.close()
    assert rows == ([("pending",)] if seeded else [])


@pytest.mark.parametrize("intern, ids", [
    (db.get_shrink_id, (1, 2)),
    (db.get_string_id, ("y1", "y2")),
])
def test_a_failed_id_goes_to_the_next_key_only(conn, intern, ids):
    conn.fail_commit = sqlite3.OperationalError("commit failed")
    with pytest.raises(sqlite3.OperationalError):
        intern("first")
    assert intern("second") == ids[0]
    assert intern("first") == ids[1]
    conn.rollback()
    assert (intern("second"), intern("first")) == ids


def test_the_shrink_layer_keeps_no_id_of_a_failed_commit(conn):
    conn.fail_commit = sqlite3.OperationalError("commit failed")
    with pytest.raises(tau_shrink.ShrinkUnavailable):
        tau_shrink.intern_value("11", 8)
    ids = [tau_shrink.intern_value(value, 8) for value in ("22", "11")]
    assert ids == [1, 2]


def test_a_failed_block_commit_rolls_back(conn, temp_database):
    """A deferred foreign key makes the COMMIT of SQLite itself fail."""
    conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
    conn.execute("CREATE TABLE child (pid INTEGER REFERENCES parent(id) "
                 "DEFERRABLE INITIALLY DEFERRED)")
    conn.execute("CREATE TRIGGER orphan AFTER INSERT ON blocks "
                 "BEGIN INSERT INTO child VALUES (99); END")
    conn.commit()
    before = _dump(conn)
    blk = block_module.Block.create(
        block_number=1, previous_hash="00" * 32, transactions=[],
        proposer_pubkey="a" * 96, timestamp=1_700_000_000)
    canonical = dict(
        head_hash=blk.block_hash, head_num=1, balances={SENDER: 5}, sequences={},
        application_rules="", consensus_rules="", active_consensus_id="",
        pending_updates=[], votes=[], scheduled=[], archival=[])
    with pytest.raises(sqlite3.IntegrityError):
        db.commit_block_and_canonical_state(blk, canonical)
    _assert_nothing_left(conn, temp_database, before)
