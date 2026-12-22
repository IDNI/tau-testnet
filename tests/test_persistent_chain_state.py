import json

import pytest

import chain_state
import db

GENESIS = "data/genesis.json"


@pytest.fixture(autouse=True)
def isolated_store(temp_database, isolated_chain_state, monkeypatch):
    for name in ("_sweep_owed", "_committed_head_hashes"):
        monkeypatch.setattr(chain_state, name, getattr(chain_state, name))
    monkeypatch.setattr(chain_state, "_refused_blocks", {})


def _genesis_artifact():
    with open(GENESIS, encoding="utf-8") as f:
        return json.load(f)


def _stored_accounts():
    with db._db_lock:
        return dict(db._db_conn.execute("SELECT address, balance FROM accounts").fetchall())


def test_load_state_empty():
    assert chain_state.load_state_from_db() is False


def test_commit_and_load_roundtrip():
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state._balances['addr'] = 123
    chain_state._sequence_numbers['addr'] = 5
    chain_state.save_application_rules_state('rules-xyz')
    chain_state.commit_state_to_db('blockhash1', 1)

    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state.save_application_rules_state('rules-bad')
    chain_state._canonical_head_hash = 'cd' * 32

    assert chain_state.load_state_from_db() is True
    assert chain_state.get_balance('addr') == 123
    assert chain_state.get_sequence_number('addr') == 5
    assert chain_state.get_rules_state() == 'rules-xyz'
    assert chain_state._canonical_head_hash == 'blockhash1'


def test_initialize_persistent_state_empty_db_creates_genesis():
    artifact = _genesis_artifact()
    genesis_hash = artifact["block_0"]["hash"]
    assert db.get_canonical_head_block() is None

    chain_state.initialize_persistent_state(GENESIS)

    head = db.get_canonical_head_block()
    assert (head["block_hash"], head["header"]["block_number"]) == (genesis_hash, 0)
    assert chain_state._canonical_head_hash == genesis_hash
    for address, balance in artifact["accounts_state"].items():
        assert chain_state.get_balance(address) == int(balance)
        assert chain_state.get_sequence_number(address) == 0
    assert _stored_accounts() == {a: int(b) for a, b in artifact["accounts_state"].items()}


def test_initialize_persistent_state_with_block_and_mismatch(monkeypatch):
    artifact = _genesis_artifact()
    genesis_hash = artifact["block_0"]["hash"]
    chain_state.initialize_persistent_state(GENESIS)
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state._balances['addrX'] = 50
    chain_state._sequence_numbers['addrX'] = 2
    chain_state.save_application_rules_state('oldrules')
    chain_state.commit_state_to_db(genesis_hash, 0)
    assert 'addrX' in _stored_accounts()

    # The head row and the stored state share one key: only memory can disagree.
    real_load_genesis = chain_state.load_genesis

    def load_with_stale_head(*args, **kwargs):
        real_load_genesis(*args, **kwargs)
        chain_state._canonical_head_hash = 'ab' * 32

    monkeypatch.setattr(chain_state, "load_genesis", load_with_stale_head)
    chain_state.initialize_persistent_state(GENESIS)

    assert chain_state.get_balance('addrX') == 0
    assert chain_state.get_sequence_number('addrX') == 0
    for address, balance in artifact["accounts_state"].items():
        assert chain_state.get_balance(address) == int(balance)
    assert chain_state.get_application_rules_state() == artifact["application_rules"]
    assert chain_state._canonical_head_hash == genesis_hash
    assert db.get_chain_state_value("canonical_head_hash", "") == genesis_hash
    assert _stored_accounts() == {a: int(b) for a, b in artifact["accounts_state"].items()}
