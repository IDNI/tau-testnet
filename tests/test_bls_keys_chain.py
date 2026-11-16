"""chain_genesis_hash of bls_keys stores a fixed block 0, and load_genesis must not hide it."""
import pytest

import chain_state
import db
from bls_keys import TEST_GENESIS_HASH, chain_genesis_hash


def test_a_database_without_a_genesis_gets_the_fixed_test_block_0(temp_database):
    assert db.get_genesis_hash() == ""
    assert chain_genesis_hash() == TEST_GENESIS_HASH
    assert db.get_genesis_hash() == TEST_GENESIS_HASH.hex()


def test_a_loaded_genesis_is_the_test_chain(temp_database, isolated_chain_state):
    chain_state.load_genesis("data/genesis.json")
    assert chain_genesis_hash() == bytes.fromhex(db.get_genesis_hash())
    assert chain_genesis_hash() != TEST_GENESIS_HASH


def test_load_genesis_after_the_fixed_test_block_0_names_the_helper(
        temp_database, isolated_chain_state):
    chain_genesis_hash()
    with pytest.raises(AssertionError, match=r"bls_keys\.chain_genesis_hash"):
        chain_state.load_genesis("data/genesis.json")
