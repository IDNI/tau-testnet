"""A rebuild refuses a genesis row whose JSON hash differs from its column, in each mode."""
import json
import threading
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_manager
from block import Block

REASON = "block 0 does not match the genesis hash"


def _exec(sql, *args):
    with db._db_lock:
        db._db_conn.execute(sql, args)
        db._db_conn.commit()


def _change_genesis_json_hash():
    genesis_hash = db.get_genesis_hash()
    changed = dict(db.get_block_by_hash(genesis_hash), block_hash="ef" * 32)
    _exec("UPDATE blocks SET block_data = ? WHERE block_number = 0", json.dumps(changed))
    assert db.get_genesis_hash() == genesis_hash
    return changed["block_hash"]


def _rebuild_results():
    results = []
    real = chain_state._rebuild_state_from_blockchain_internal

    def rebuild(*a, **k):
        results.append(real(*a, **k))
        return results[-1]

    with patch.object(chain_state, "_rebuild_state_from_blockchain_internal", rebuild):
        chain_state.rebuild_state_from_blockchain(0)
    return results


@pytest.fixture
def tau_not_ready(node_state):
    tau_manager.tau_ready.clear()
    yield
    tau_manager.tau_ready.set()


@pytest.fixture
def mode(request, node_state):
    """The rebuild mode: under authority, on the in-process interpreter, or with Tau not ready."""
    if request.param == "authority":
        import tau_authority as auth

        owner = auth.AuthoritativeTauOwner(ready=threading.Event())
        owner.enabled = True
        owner.rebuild_genesis = lambda genesis_hash, **k: None
        owner.for_replay = lambda store: owner
        auth.reset(owner)
        yield request.param
        auth.reset(None)
    elif request.param == "tau-not-ready":
        request.getfixturevalue("tau_not_ready")
        yield request.param
    else:
        yield request.param


def _assert_refused(results, changed_hash):
    assert len(results) == 1 and not results[0].ok, results
    assert (results[0].stopped_at_block, results[0].reason) == (0, REASON)
    assert results[0].state.canonical_head_hash != changed_hash
    assert chain_state._canonical_head_hash != changed_hash


def test_a_changed_genesis_row_stops_the_rebuild_when_tau_is_not_ready(tau_not_ready):
    child = Block.create(1, db.get_genesis_hash(), [], "0" * 96)
    db.add_block(child)
    db.set_chain_state_value("canonical_head_hash", child.block_hash)
    changed_hash = _change_genesis_json_hash()
    _assert_refused(_rebuild_results(), changed_hash)


@pytest.mark.parametrize("head", ["", "ab" * 32])
def test_the_canonical_walk_is_empty_without_a_stored_head_row(node_state, head):
    db.set_chain_state_value("canonical_head_hash", head)
    assert db.get_canonical_blocks_at_or_after_height(0) == []


@pytest.mark.parametrize("mode", ["authority", "interpreter", "tau-not-ready"], indirect=True)
def test_a_changed_genesis_row_as_the_head_stops_the_rebuild(mode):
    assert db.get_chain_state_value("canonical_head_hash", "") == db.get_genesis_hash()
    changed_hash = _change_genesis_json_hash()
    _assert_refused(_rebuild_results(), changed_hash)


GENESIS = "data/genesis.json"


@pytest.mark.parametrize("mode", ["interpreter", "tau-not-ready"], indirect=True)
def test_the_start_stops_at_the_head_check_on_a_changed_genesis_head_row(mode):
    genesis_hash = db.get_genesis_hash()
    _change_genesis_json_hash()
    with pytest.raises(ValueError, match="FATAL: Canonical head is missing or unreadable"):
        chain_state.initialize_persistent_state(GENESIS)
    assert db.get_chain_state_value("canonical_head_hash", "") == genesis_hash


@pytest.mark.parametrize("mode", ["interpreter", "tau-not-ready"], indirect=True)
def test_the_start_stops_when_the_rebuild_refuses_the_genesis_row(mode, monkeypatch):
    child = Block.create(1, db.get_genesis_hash(), [], "0" * 96)
    db.add_block(child)
    db.set_chain_state_value("canonical_head_hash", child.block_hash)
    _change_genesis_json_hash()
    # The genesis check stops on this row, so skip it to reach the rebuild.
    monkeypatch.setattr(chain_state, "load_genesis", lambda *a, **k: None)
    monkeypatch.setattr(chain_state, "_canonical_head_hash", "")
    with pytest.raises(ValueError, match=rf"refused block #0 \({REASON}\) and replayed no block"):
        chain_state.initialize_persistent_state(GENESIS)
    assert db.get_chain_state_value("canonical_head_hash", "") == child.block_hash


def test_the_start_commits_the_last_good_head_when_a_later_block_is_refused(node_state, monkeypatch):
    genesis_hash = db.get_genesis_hash()
    child = Block.create(1, genesis_hash, [], "0" * 96)
    db.add_block(child)
    db.set_chain_state_value("canonical_head_hash", child.block_hash)
    monkeypatch.setattr(chain_state, "load_genesis", lambda *a, **k: None)
    monkeypatch.setattr(chain_state, "_canonical_head_hash", "ab" * 32)
    monkeypatch.setattr(chain_state, "_replay_header_refusal",
                        lambda engine, view, block: block.block_hash)
    chain_state.initialize_persistent_state(GENESIS)
    assert chain_state._canonical_head_hash == genesis_hash
    assert db.get_chain_state_value("canonical_head_hash", "") == genesis_hash
