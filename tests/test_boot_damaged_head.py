"""Boot guards for a damaged head row."""
import json

import pytest

import chain_state
import config
import db
from commands import createblock

GENESIS = "data/genesis.json"


def _head_hash():
    return db.get_chain_state_value("canonical_head_hash", "")


@pytest.fixture
def chain_at_block_1(node_state, monkeypatch):
    # The genesis validator makes block 1, so a replay accepts it.
    with open("data/test_miner.key", encoding="utf-8") as f:
        monkeypatch.setattr(config, "MINER_PRIVKEY", f.read().strip())
    chain_state.load_genesis(GENESIS)
    createblock.create_block_from_mempool(allow_empty=True)
    assert db.get_canonical_head_block()["header"]["block_number"] == 1


def _set_head_json(change):
    """Replace the JSON of the head row by `change(block)`. Return its hash column."""
    head = _head_hash()
    with db._db_lock:
        (data,) = db._db_conn.execute(
            "SELECT block_data FROM blocks WHERE block_hash = ?", (head,)).fetchone()
        block = json.loads(data)
        block = change(block)
        db._db_conn.execute("UPDATE blocks SET block_data = ? WHERE block_hash = ?",
                            (json.dumps(block), head))
        db._db_conn.commit()
    return head


def _set_head_column(new_hash):
    """Give the head row another hash column. Its JSON keeps the real hash."""
    head = _head_hash()
    with db._db_lock:
        for sql in ("UPDATE blocks SET block_hash = ? WHERE block_hash = ?",
                    "UPDATE canonical_heights SET block_hash = ? WHERE block_hash = ?",
                    "UPDATE chain_state SET value = ? WHERE value = ?"):
            db._db_conn.execute(sql, (new_hash, head))
        db._db_conn.commit()
    return new_hash


UNREADABLE_HEAD = "FATAL: Canonical head is missing or unreadable"


def _boot_error():
    try:
        chain_state.initialize_persistent_state(GENESIS)
    except ValueError as exc:
        return str(exc)
    return ""


@pytest.mark.parametrize("damaged", ["json", "column", "not_an_object"])
def test_a_head_row_whose_json_hash_differs_from_its_column_stops_the_boot(
        chain_at_block_1, damaged):
    if damaged == "json":
        head = _set_head_json(lambda block: dict(block, block_hash="cd" * 32))
    elif damaged == "not_an_object":
        head = _set_head_json(lambda block: [])
    else:
        head = _set_head_column("cd" * 32)
    error = _boot_error()
    # A rebuild never commits a head hash that names no block row.
    assert db.get_block_by_hash(_head_hash()) is not None, _head_hash()
    assert _head_hash() == head
    assert UNREADABLE_HEAD in error, error


def test_a_head_row_json_with_no_block_hash_stops_the_boot(chain_at_block_1):
    head = _set_head_json(lambda block: {k: v for k, v in block.items() if k != "block_hash"})
    with pytest.raises(ValueError, match=UNREADABLE_HEAD):
        chain_state.initialize_persistent_state(GENESIS)
    assert _head_hash() == head


def test_the_startup_check_commits_no_head_without_a_readable_row(
        chain_at_block_1, monkeypatch):
    head = _set_head_json(lambda block: dict(block, block_hash="cd" * 32))
    # The genesis check stops first, so skip it to reach the startup check.
    monkeypatch.setattr(chain_state, "load_genesis", lambda *a, **k: None)
    with pytest.raises(ValueError, match=UNREADABLE_HEAD):
        chain_state.initialize_persistent_state(GENESIS)
    assert _head_hash() == head
