"""`getnetwork` gives a wallet what it signs against: the values of the loaded genesis."""
import json
from types import SimpleNamespace

import chain_state
import config
import db
from app.container import ServiceContainer
from commands import getnetwork

GENESIS_PATH = "data/genesis.json"


def _container():
    return SimpleNamespace(db=db, settings=config.settings)


def test_getnetwork_returns_the_values_of_the_loaded_genesis(temp_database, monkeypatch):
    monkeypatch.setattr(chain_state, "_lifecycle_manager", chain_state._lifecycle_manager)
    with open(GENESIS_PATH, encoding="utf-8") as f:
        genesis = json.load(f)
    chain_state.load_genesis(GENESIS_PATH)

    reply = json.loads(getnetwork.execute("getnetwork", _container()))

    assert reply["status"] == "ok"
    assert reply["data"] == {
        "network_id": config.settings.network.network_id,
        "genesis_hash": genesis["block_0"]["hash"],
        "signature_version": "TAU_TX_V1",
    }
    assert bytes.fromhex(reply["data"]["genesis_hash"]) == chain_state.get_genesis_hash_bytes()


def test_getnetwork_without_a_genesis_is_an_error(temp_database):
    reply = json.loads(getnetwork.execute("getnetwork", _container()))
    assert reply["status"] == "error"
    assert reply["error"]["code"] == "NO_GENESIS"


def test_getnetwork_takes_no_arguments(temp_database):
    reply = json.loads(getnetwork.execute("getnetwork extra", _container()))
    assert reply["error"]["code"] == "INVALID_PARAMS"


def test_getnetwork_is_a_registered_command():
    assert ServiceContainer.build().command_handlers["getnetwork"] is getnetwork
