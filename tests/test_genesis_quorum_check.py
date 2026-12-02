"""The node refuses an invalid vote_quorum of the genesis and of the stored quorum_policy row."""
import copy
import json
import types
from pathlib import Path

import pytest

import chain_state
import db
from errors import ChainStateRefused

SOURCE = Path(__file__).resolve().parent.parent / "networks" / "tau-testnet-v2" / "genesis.json"

INVALID = ["count:0", "foo", "count:3\n", 3, None, ["majority"]]
VALID = ["majority", "supermajority", "count:3"]


@pytest.fixture
def fresh_state(temp_database, monkeypatch):
    for name, value in list(vars(chain_state).items()):
        if name.startswith("_") and not name.startswith("__") and not callable(value) \
                and not isinstance(value, types.ModuleType):
            fresh = copy.copy(value) if isinstance(value, (dict, list, set)) else value
            monkeypatch.setattr(chain_state, name, fresh)
    return temp_database


def _genesis(tmp_path, **quorum):
    data = json.loads(SOURCE.read_text())
    meta = data["consensus_meta"]["mechanism_specific_metadata"]
    meta.pop("vote_quorum", None)
    meta.update(quorum)
    path = tmp_path / "genesis.json"
    path.write_text(json.dumps(data))
    return str(path)


@pytest.mark.parametrize("value", INVALID, ids=repr)
def test_the_genesis_load_refuses_an_invalid_vote_quorum(fresh_state, tmp_path, value):
    with pytest.raises(ChainStateRefused, match="genesis vote_quorum must be") as info:
        chain_state.load_genesis(_genesis(tmp_path, vote_quorum=value))
    assert repr(value) in str(info.value)
    assert db.get_canonical_head_block() is None


@pytest.mark.parametrize("value", VALID + [""], ids=repr)
def test_the_genesis_load_keeps_a_valid_vote_quorum(fresh_state, tmp_path, value):
    chain_state.load_genesis(_genesis(tmp_path, vote_quorum=value))
    assert chain_state._genesis_vote_quorum == value
    assert chain_state._lifecycle_manager.quorum_policy == value


def test_a_genesis_without_vote_quorum_does_not_pin(fresh_state, tmp_path):
    chain_state.load_genesis(_genesis(tmp_path))
    assert chain_state._lifecycle_manager.quorum_policy == ""
    assert chain_state._lifecycle_manager.effective_quorum_policy() == "supermajority"


def _restart_with_row(tmp_path, stored):
    chain_state.load_genesis(_genesis(tmp_path, vote_quorum="majority"))
    if stored is None:
        with db._db_lock:
            db._db_conn.execute("DELETE FROM chain_state WHERE key = 'quorum_policy'")
            db._db_conn.commit()
    else:
        db.set_chain_state_value("quorum_policy", stored)
    return chain_state.load_state_from_db()


@pytest.mark.parametrize("stored", ["count:0", "foo", "count:3\n"], ids=repr)
def test_the_restore_refuses_an_invalid_stored_quorum_policy(fresh_state, tmp_path, stored):
    with pytest.raises(ChainStateRefused, match="stored quorum_policy must be") as info:
        _restart_with_row(tmp_path, stored)
    assert repr(stored) in str(info.value)


@pytest.mark.parametrize("stored", VALID + [""], ids=repr)
def test_the_restore_keeps_a_valid_stored_quorum_policy(fresh_state, tmp_path, stored):
    assert _restart_with_row(tmp_path, stored) is True
    assert chain_state._lifecycle_manager.quorum_policy == stored


def test_the_restore_without_a_row_takes_the_genesis_value(fresh_state, tmp_path):
    assert _restart_with_row(tmp_path, None) is True
    assert chain_state._lifecycle_manager.quorum_policy == "majority"
