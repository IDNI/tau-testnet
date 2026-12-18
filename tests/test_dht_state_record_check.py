"""A node stores a `state:<block hash>` record only when its accounts fit that block."""
from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Dict, Optional
from unittest.mock import MagicMock

import pytest

import chain_state
import db
from block import Block
from chain_state import compute_accounts_hash
from consensus.state import compute_consensus_state_hash
from network.config import NetworkConfig
from network.dht_manager import DHTManager

CONS_RULES = b"consensus rules"
APP_RULES = b"application rules"
META_HASH = bytes(range(32))
BALANCES = {"alice": 100, "bob": 5}
SEQUENCES = {"alice": 1}


class _InMemoryValueStore:
    def __init__(self) -> None:
        self.store: Dict[bytes, bytes] = {}

    def put(self, key: bytes, value: bytes, validity: float = 0.0):  # noqa: ARG002
        self.store[key] = value

    def get(self, key: bytes) -> Optional[bytes]:
        return self.store.get(key)


def _table(balances, sequences):
    return {addr: {"balance": balances.get(addr, 0), "sequence": sequences.get(addr, 0)}
            for addr in set(balances) | set(sequences)}


def _record(block_hash, accounts):
    return json.dumps({"block_hash": block_hash, "accounts": accounts},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def _block(state_hash, number=1):
    return Block.create(number, "0" * 64, [], "", state_hash=state_hash, timestamp=1)


def _tau_state(acc_hash, cons=CONS_RULES, app=APP_RULES, meta=META_HASH):
    state_hash = compute_consensus_state_hash(cons, app, acc_hash, meta)
    payload = json.dumps({
        "consensus_rules": cons.decode("utf-8"),
        "application_rules": app.decode("utf-8"),
        "meta_hash": meta.hex(),
        "accounts_hash": acc_hash.hex(),
    }).encode("utf-8")
    return state_hash, payload


@pytest.fixture
def blocks(monkeypatch):
    """Stored blocks, each on the canonical chain."""
    known: Dict[str, dict] = {}
    monkeypatch.setattr(db, "get_block_by_hash", lambda h: known.get(h))
    monkeypatch.setattr(db, "is_canonical_block", lambda h: h in known, raising=False)
    return known


@pytest.fixture
def dht():
    config = MagicMock(spec=NetworkConfig)
    config.isolated = False
    manager = DHTManager(config)
    manager._dht = MagicMock()
    manager._dht.value_store = _InMemoryValueStore()
    manager._setup_dht_validators()
    return manager


@pytest.fixture
def chain(dht, blocks):
    """A block whose tau_state record is in the local store."""
    state_hash, payload = _tau_state(compute_accounts_hash(BALANCES, SEQUENCES))
    assert dht.put_record_sync(f"tau_state:{state_hash}".encode("ascii"), payload)
    block = _block(state_hash)
    blocks[block.block_hash] = block.to_dict()
    return block


def _put_state(dht, block_hash, accounts):
    return dht.put_record_sync(f"state:{block_hash}".encode("ascii"), _record(block_hash, accounts))


def _stored_state(dht, block_hash):
    return dht._dht.value_store.get(dht._encode_dht_key("state", block_hash))


def test_record_with_the_accounts_of_its_block_is_stored(dht, chain):
    assert _put_state(dht, chain.block_hash, _table(BALANCES, SEQUENCES)) is True

    assert _stored_state(dht, chain.block_hash) == _record(chain.block_hash, _table(BALANCES, SEQUENCES))


@pytest.mark.parametrize("value", [
    b"always (o5[t] = { 1 }:bv).", b"", b"\xff\xfe", b"null", b'["a"]', b'"text"',
], ids=["tau-text", "empty", "not-utf8", "json-null", "json-list", "json-str"])
def test_raw_bytes_under_their_own_state_hash_are_refused(dht, value):
    from consensus.state import compute_state_hash

    key = f"state:{compute_state_hash(value)}".encode("ascii")

    assert dht.put_record_sync(key, value) is False
    assert dht._dht.value_store.get(key) is None


@pytest.mark.parametrize("inner", ["ab" * 32, "", None], ids=["other-hash", "empty", "null"])
def test_record_that_names_another_block_under_a_real_key_is_refused(dht, chain, inner):
    key = f"state:{chain.block_hash}".encode("ascii")

    assert dht.put_record_sync(key, _record(inner, _table(BALANCES, SEQUENCES))) is False
    assert _stored_state(dht, chain.block_hash) is None


def test_fake_balance_under_a_real_block_is_refused(dht, chain):
    accounts = _table({**BALANCES, "bob": 5000}, SEQUENCES)

    assert _put_state(dht, chain.block_hash, accounts) is False
    assert _stored_state(dht, chain.block_hash) is None


def test_fake_sequence_under_a_real_block_is_refused(dht, chain):
    accounts = _table(BALANCES, {"alice": 0})

    assert _put_state(dht, chain.block_hash, accounts) is False
    assert _stored_state(dht, chain.block_hash) is None


def test_extra_account_under_a_real_block_is_refused(dht, chain):
    accounts = _table({**BALANCES, "mallory": 1}, SEQUENCES)

    assert _put_state(dht, chain.block_hash, accounts) is False


def test_record_of_an_unknown_block_is_refused(dht, chain):
    other = _block(chain.header.state_hash, number=2)
    asked = []
    dht.set_committed_accounts_hash_source(lambda s: asked.append(s))

    assert _put_state(dht, other.block_hash, _table(BALANCES, SEQUENCES)) is False
    assert _stored_state(dht, other.block_hash) is None
    assert asked == []


def test_stored_block_under_another_hash_is_refused(dht, chain, blocks):
    fake_hash = "f" * 64
    blocks[fake_hash] = chain.to_dict()

    assert _put_state(dht, fake_hash, _table(BALANCES, SEQUENCES)) is False


@pytest.mark.parametrize("row", [None, ["not", "a", "block"]], ids=["missing", "list"])
def test_canonical_block_with_no_readable_row_is_refused(dht, chain, monkeypatch, row):
    monkeypatch.setattr(db, "get_block_by_hash", lambda _h: row)

    assert dht._stored_block_state_hash(chain.block_hash) is None
    assert _put_state(dht, chain.block_hash, _table(BALANCES, SEQUENCES)) is False


def test_block_zero_under_another_key_is_refused(dht, chain, blocks):
    row = _block(chain.header.state_hash, number=0).to_dict()
    row["block_hash"] = "a0" * 32
    blocks["b0" * 32] = row

    assert _put_state(dht, "b0" * 32, _table(BALANCES, SEQUENCES)) is False


def test_stored_header_that_does_not_hash_to_the_key_is_refused(dht, chain, blocks):
    row = chain.to_dict()
    row["header"] = {**row["header"], "timestamp": 99}
    blocks[chain.block_hash] = row

    assert _put_state(dht, chain.block_hash, _table(BALANCES, SEQUENCES)) is False


def test_block_zero_under_the_hash_of_its_artifact_passes(dht, chain, blocks):
    artifact_hash = "a0" * 32
    row = _block(chain.header.state_hash, number=0).to_dict()
    row["block_hash"] = artifact_hash
    blocks[artifact_hash] = row

    assert _put_state(dht, artifact_hash, _table(BALANCES, SEQUENCES)) is True


@pytest.mark.parametrize("header", [None, ["not", "a", "header"], "header"],
                         ids=["null", "list", "str"])
def test_a_header_that_is_not_a_dict_raises(header):
    from block import BlockHeader

    with pytest.raises(AttributeError):
        BlockHeader.from_dict(header)
    with pytest.raises(AttributeError):
        Block.from_dict({"header": header})


def test_block_from_dict_with_no_header_gives_block_zero():
    from block import EMPTY_STATE_HASH

    block = Block.from_dict({"block_hash": "ab" * 32})

    assert (block.header.block_number, block.header.state_hash) == (0, EMPTY_STATE_HASH)


def test_stored_row_with_a_header_that_is_not_a_dict_is_refused(dht, chain, blocks):
    row = chain.to_dict()
    row["header"] = None
    blocks[chain.block_hash] = row

    assert _put_state(dht, chain.block_hash, _table(BALANCES, SEQUENCES)) is False


def test_known_block_with_no_verified_accounts_hash_is_refused(dht, blocks):
    state_hash, _ = _tau_state(compute_accounts_hash(BALANCES, SEQUENCES))
    block = _block(state_hash)
    blocks[block.block_hash] = block.to_dict()

    assert _put_state(dht, block.block_hash, _table(BALANCES, SEQUENCES)) is False


def test_tau_state_record_that_fails_its_check_gives_no_accounts_hash(dht, blocks):
    fake = {"alice": 1_000_000}
    state_hash, _ = _tau_state(compute_accounts_hash(BALANCES, SEQUENCES))
    _, forged = _tau_state(compute_accounts_hash(fake, {}))
    dht._dht.value_store.store[dht._encode_dht_key("tau_state", state_hash)] = forged
    block = _block(state_hash)
    blocks[block.block_hash] = block.to_dict()

    assert _put_state(dht, block.block_hash, _table(fake, {})) is False


def _canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")


@pytest.mark.parametrize("encode", [
    lambda r: _canonical({**r, "accounts": list(r["accounts"].items())}),
    lambda r: _canonical({**r, "accounts": {**r["accounts"], "bob": {"balance": "5", "sequence": 0}}}),
    lambda r: _canonical({**r, "accounts": {**r["accounts"], "bob": {"balance": 5.0, "sequence": 0}}}),
    lambda r: _canonical({**r, "accounts": {**r["accounts"], "bob": {"balance": 5, "sequence": False}}}),
    lambda r: _canonical({**r, "accounts": {**r["accounts"], "bob": {"balance": 5}}}),
    lambda r: _canonical({**r, "accounts": {**r["accounts"], "bob": {"balance": 5, "sequence": 0, "x": 1}}}),
    lambda r: _canonical({**r, "accounts": {**r["accounts"], "bob": 5}}),
    lambda r: _canonical({**r, "extra": 1}),
    # A reader that keeps the first key sees no accounts.
    lambda r: b'{"accounts":{},' + _canonical(r)[1:],
    lambda r: json.dumps(r, sort_keys=True).encode("utf-8"),
    lambda r: json.dumps(r, separators=(",", ":")).encode("utf-8"),
    lambda r: _canonical(r) + b"\n",
], ids=["accounts-list", "balance-str", "balance-float", "sequence-bool", "no-sequence",
        "extra-row-key", "bare-balance", "extra-key", "duplicate-key", "spaced",
        "unsorted-keys", "trailing-newline"])
def test_record_of_a_wrong_form_is_refused(dht, chain, encode):
    record = {"block_hash": chain.block_hash, "accounts": _table(BALANCES, SEQUENCES)}
    key = f"state:{chain.block_hash}".encode("ascii")

    assert dht.put_record_sync(key, encode(record)) is False
    assert _stored_state(dht, chain.block_hash) is None


def test_committed_state_source_gives_the_accounts_hash(dht, blocks):
    acc_hash = compute_accounts_hash(BALANCES, SEQUENCES)
    state_hash, _ = _tau_state(acc_hash)
    block = _block(state_hash)
    blocks[block.block_hash] = block.to_dict()
    asked = []
    dht.set_committed_accounts_hash_source(
        lambda s: asked.append(s) or (acc_hash if s == state_hash else None))

    assert _put_state(dht, block.block_hash, _table(BALANCES, SEQUENCES)) is True
    assert _put_state(dht, block.block_hash, _table({"alice": 9}, {})) is False
    assert asked == [state_hash, state_hash]


@pytest.fixture
def head(monkeypatch, blocks, dht):
    """chain_state holds BALANCES and SEQUENCES at a head block whose header names their state."""
    for name in ("_balances", "_sequence_numbers", "_last_transfer_ts"):
        monkeypatch.setattr(chain_state, name, dict(getattr(chain_state, name)))
    for name in ("_canonical_head_hash", "_tau_engine_state_hash", "_application_rules_state",
                 "_consensus_rules_state", "_active_consensus_id", "_dht_client", "_committed_state"):
        monkeypatch.setattr(chain_state, name, getattr(chain_state, name))
    monkeypatch.setattr(chain_state, "_committed_head_hashes", None, raising=False)
    chain_state._committed_state = None
    chain_state._balances.clear()
    chain_state._balances.update(BALANCES)
    chain_state._sequence_numbers.clear()
    chain_state._sequence_numbers.update(SEQUENCES)
    chain_state._consensus_rules_state = CONS_RULES.decode("utf-8")
    chain_state._application_rules_state = APP_RULES.decode("utf-8")
    state_hash = compute_consensus_state_hash(
        CONS_RULES, APP_RULES, compute_accounts_hash(BALANCES, SEQUENCES),
        chain_state._lifecycle_manager.consensus_meta_hash())
    block = _block(state_hash)
    blocks[block.block_hash] = block.to_dict()
    chain_state._canonical_head_hash = block.block_hash
    return block


def test_own_head_publish_is_stored_and_fetched(dht, head):
    chain_state.set_dht_client(dht)

    assert _stored_state(dht, head.block_hash) == _record(head.block_hash, _table(BALANCES, SEQUENCES))
    assert chain_state.fetch_accounts_snapshot(head.block_hash) == (
        BALANCES, {addr: SEQUENCES.get(addr, 0) for addr in BALANCES})


def test_own_head_record_passes_with_only_the_committed_state(dht, head, monkeypatch):
    monkeypatch.setattr(chain_state, "publish_tau_state_snapshot", lambda *a, **k: True)

    chain_state.set_dht_client(dht)

    assert _stored_state(dht, head.block_hash) == _record(head.block_hash, _table(BALANCES, SEQUENCES))


def test_own_head_record_passes_when_the_head_moves_before_the_check(dht, head, monkeypatch):
    monkeypatch.setattr(chain_state, "committed_accounts_hash", lambda _s: None, raising=False)

    chain_state.set_dht_client(dht)

    assert _stored_state(dht, head.block_hash) == _record(head.block_hash, _table(BALANCES, SEQUENCES))


def _set_db_head(block_hash, number):
    with db._db_lock:
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) VALUES ('canonical_head_hash', ?)",
            (block_hash,))
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) VALUES ('canonical_head_number', ?)",
            (str(number),))
        db._db_conn.commit()


@pytest.fixture
def stored_chain(temp_database):
    """genesis -> a1 -> a2 (head), a fork b1 at height 1 and an orphan at height 3."""
    genesis = Block.create(0, "0" * 64, [], "", state_hash="10" * 32, timestamp=1)
    a1 = Block.create(1, genesis.block_hash, [], "", state_hash="11" * 32, timestamp=2)
    b1 = Block.create(1, genesis.block_hash, [], "", state_hash="21" * 32, timestamp=3)
    a2 = Block.create(2, a1.block_hash, [], "", state_hash="12" * 32, timestamp=4)
    orphan = Block.create(3, "ee" * 32, [], "", state_hash="13" * 32, timestamp=5)
    for block in (genesis, a1, b1, a2, orphan):
        db.add_block(block)
    _set_db_head(a2.block_hash, 2)
    return {"genesis": genesis, "a1": a1, "b1": b1, "a2": a2, "orphan": orphan}


@pytest.mark.parametrize("name, canonical", [
    ("genesis", True), ("a1", True), ("a2", True), ("b1", False), ("orphan", False),
])
def test_is_canonical_block(stored_chain, name, canonical):
    assert db.is_canonical_block(stored_chain[name].block_hash) is canonical


def test_is_canonical_block_of_an_unknown_block_or_with_no_head(stored_chain):
    assert db.is_canonical_block("ab" * 32) is False
    _set_db_head("", 0)

    assert db.is_canonical_block(stored_chain["genesis"].block_hash) is False


def test_is_canonical_block_walks_only_at_a_height_with_a_fork(stored_chain, monkeypatch):
    walked = []
    walk = db._canonical_confirmation_locked
    monkeypatch.setattr(db, "_canonical_confirmation_locked",
                        lambda cur, h, n: walked.append(h) or walk(cur, h, n))

    assert db.is_canonical_block(stored_chain["a2"].block_hash) is True
    assert db.is_canonical_block(stored_chain["genesis"].block_hash) is True
    assert walked == []
    assert db.is_canonical_block(stored_chain["a1"].block_hash) is True
    assert walked == [stored_chain["a1"].block_hash]


def test_is_canonical_block_with_a_fork_at_the_head_height(stored_chain):
    b2 = Block.create(2, stored_chain["b1"].block_hash, [], "", state_hash="22" * 32, timestamp=6)
    db.add_block(b2)

    assert db.is_canonical_block(stored_chain["a2"].block_hash) is True
    assert db.is_canonical_block(b2.block_hash) is False


def _block_with_tau_state(dht, number, previous_hash, accounts):
    state_hash, payload = _tau_state(compute_accounts_hash(*accounts))
    assert dht.put_record_sync(f"tau_state:{state_hash}".encode("ascii"), payload)
    block = Block.create(number, previous_hash, [], "", state_hash=state_hash, timestamp=number + 10)
    db.add_block(block)
    return block


@pytest.mark.parametrize("where, number", [
    ("orphan", 1), ("orphan", 2), ("orphan", 5), ("fork", 1),
], ids=["orphan-below-head", "orphan-at-head-height", "orphan-above-head", "fork"])
def test_record_of_a_stored_block_off_the_canonical_chain_is_refused(dht, stored_chain, where,
                                                                     number):
    previous = "ee" * 32 if where == "orphan" else stored_chain["genesis"].block_hash
    block = _block_with_tau_state(dht, number, previous, (BALANCES, SEQUENCES))

    assert _put_state(dht, block.block_hash, _table(BALANCES, SEQUENCES)) is False
    assert _stored_state(dht, block.block_hash) is None


def test_record_of_a_stored_canonical_block_passes(dht, stored_chain):
    block = _block_with_tau_state(dht, 3, stored_chain["a2"].block_hash, (BALANCES, SEQUENCES))
    _set_db_head(block.block_hash, 3)

    assert _put_state(dht, block.block_hash, _table(BALANCES, SEQUENCES)) is True


@pytest.fixture
def walks(monkeypatch):
    walked = []
    walk = db._canonical_confirmation_locked
    monkeypatch.setattr(db, "_canonical_confirmation_locked",
                        lambda cur, h, n: walked.append(h) or walk(cur, h, n))
    return walked


def test_record_with_wrong_accounts_runs_no_canonical_test(dht, stored_chain, monkeypatch):
    fork = _block_with_tau_state(dht, 1, stored_chain["genesis"].block_hash, (BALANCES, SEQUENCES))
    tested = []
    monkeypatch.setattr(db, "is_canonical_block", lambda h: tested.append(h) or True)

    assert _put_state(dht, fork.block_hash, _table({"alice": 9}, {})) is False
    assert tested == []


def test_repeated_record_of_a_fork_block_walks_once_for_each_head(dht, stored_chain, walks):
    fork = _block_with_tau_state(dht, 1, stored_chain["genesis"].block_hash, (BALANCES, SEQUENCES))

    assert _put_state(dht, fork.block_hash, _table(BALANCES, SEQUENCES)) is False
    assert _put_state(dht, fork.block_hash, _table(BALANCES, SEQUENCES)) is False
    assert walks == [fork.block_hash]

    a3 = Block.create(3, stored_chain["a2"].block_hash, [], "", state_hash="14" * 32, timestamp=7)
    db.add_block(a3)
    _set_db_head(a3.block_hash, 3)

    assert _put_state(dht, fork.block_hash, _table(BALANCES, SEQUENCES)) is False
    assert walks == [fork.block_hash, fork.block_hash]


def test_canonical_results_follow_a_reorg_to_a_fork(stored_chain, walks):
    a1, b1 = stored_chain["a1"].block_hash, stored_chain["b1"].block_hash
    assert (db.is_canonical_block(a1), db.is_canonical_block(b1)) == (True, False)

    _set_db_head(b1, 1)

    assert (db.is_canonical_block(a1), db.is_canonical_block(b1)) == (False, True)
    assert walks == [a1, b1, a1, b1]


def test_canonical_results_are_bounded_and_drop_the_oldest(stored_chain, walks, monkeypatch):
    monkeypatch.setattr(db, "CANONICAL_RESULTS_MAX", 2)
    a1, b1 = stored_chain["a1"].block_hash, stored_chain["b1"].block_hash
    genesis = stored_chain["genesis"].block_hash

    for block_hash in (a1, b1, genesis):
        db.is_canonical_block(block_hash)

    assert list(db._canonical_results) == [b1, genesis]
    assert db.is_canonical_block(a1) is True
    assert walks == [a1, b1, a1]


def test_canonical_results_belong_to_one_database(stored_chain, walks, tmp_path):
    import config

    a1 = stored_chain["a1"].block_hash
    assert db.is_canonical_block(a1) is True
    old_path = config.STRING_DB_PATH
    config.set_database_path(str(tmp_path / "other.sqlite"))
    try:
        db.init_db()
        for block in stored_chain.values():
            db.add_block(block)
        _set_db_head(stored_chain["a2"].block_hash, 2)

        assert db.is_canonical_block(a1) is True
        assert walks == [a1, a1]
    finally:
        config.set_database_path(old_path)
        db.init_db()


def test_a_genesis_rewrite_drops_the_canonical_results(stored_chain):
    genesis = stored_chain["genesis"]
    artifact = Block.create(0, "0" * 64, [], "", state_hash="10" * 32, timestamp=9)
    db.add_block(artifact)
    assert db.is_canonical_block(artifact.block_hash) is False

    assert db.normalize_genesis_hash(genesis.block_hash, artifact.block_hash,
                                     genesis.to_dict()) is True

    assert db.is_canonical_block(artifact.block_hash) is True
    assert db.is_canonical_block(genesis.block_hash) is False


class _NoLock:
    def __enter__(self):
        raise AssertionError("the DHT check takes a state lock")

    def __exit__(self, *exc):
        return False


def test_committed_accounts_hash_takes_no_state_lock(monkeypatch):
    acc_hash = compute_accounts_hash(BALANCES, SEQUENCES)
    monkeypatch.setattr(chain_state, "_committed_head_hashes", ("s" * 64, acc_hash), raising=False)
    for name in ("_balance_lock", "_sequence_lock", "_rules_lock"):
        monkeypatch.setattr(chain_state, name, _NoLock())

    assert chain_state.committed_accounts_hash("s" * 64) == acc_hash
    assert chain_state.committed_accounts_hash("t" * 64) is None


@pytest.fixture
def memory(monkeypatch):
    for name in ("_balances", "_sequence_numbers", "_last_transfer_ts"):
        monkeypatch.setattr(chain_state, name, dict(getattr(chain_state, name)))
    for name in ("_canonical_head_hash", "_tau_engine_state_hash", "_application_rules_state",
                 "_consensus_rules_state", "_active_consensus_id", "_lifecycle_manager"):
        monkeypatch.setattr(chain_state, name, getattr(chain_state, name))
    monkeypatch.setattr(chain_state, "_committed_head_hashes", None, raising=False)


def _own_hashes(balances, sequences, lifecycle):
    acc_hash = compute_accounts_hash(balances, sequences)
    return compute_consensus_state_hash(CONS_RULES, APP_RULES, acc_hash,
                                        lifecycle.consensus_meta_hash()), acc_hash


def test_a_block_swap_sets_the_committed_head_hashes(memory):
    chain_state._committed_head_hashes = ("aa" * 32, b"old accounts hash")
    lifecycle = chain_state._lifecycle_manager
    snapshot = SimpleNamespace(state_hash="ff" * 32, tau_bytes=APP_RULES, metadata={
        "balances": dict(BALANCES), "sequence_numbers": dict(SEQUENCES),
        "lifecycle_manager": lifecycle, "consensus_rules_state": CONS_RULES.decode("utf-8"),
    })

    chain_state._swap_in_memory_state(snapshot, SimpleNamespace(block_hash="cd" * 32))

    state_hash, acc_hash = _own_hashes(BALANCES, SEQUENCES, lifecycle)
    assert getattr(chain_state, "_committed_head_hashes", None) == (state_hash, acc_hash)
    assert chain_state.committed_accounts_hash(state_hash) == acc_hash
    assert chain_state.committed_accounts_hash("ff" * 32) is None
    assert chain_state.committed_accounts_hash("aa" * 32) is None


def _swap_snapshot(state_hash, pair):
    return SimpleNamespace(state_hash=state_hash, tau_bytes=APP_RULES, metadata={
        "balances": dict(BALANCES), "sequence_numbers": dict(SEQUENCES),
        "lifecycle_manager": chain_state._lifecycle_manager,
        "consensus_rules_state": CONS_RULES.decode("utf-8"),
        "state_and_accounts_hash": pair,
    })


def _no_hash(*_a, **_k):
    raise AssertionError("the swap hashes the account table")


def test_a_block_swap_takes_the_pair_of_its_apply(memory, monkeypatch):
    pair = ("ff" * 32, b"accounts hash of the apply")
    monkeypatch.setattr(chain_state, "compute_accounts_hash", _no_hash)

    chain_state._swap_in_memory_state(_swap_snapshot("ff" * 32, pair),
                                      SimpleNamespace(block_hash="cd" * 32))

    assert chain_state._committed_head_hashes == pair


@pytest.mark.parametrize("pair", [
    ("aa" * 32, b"accounts hash of the parent"), ("ff" * 32, "not bytes"), ("ff" * 32,), None,
], ids=["other-state", "str-hash", "short", "none"])
def test_a_block_swap_hashes_memory_without_a_pair_of_this_state(memory, pair):
    chain_state._swap_in_memory_state(_swap_snapshot("ff" * 32, pair),
                                      SimpleNamespace(block_hash="cd" * 32))

    assert chain_state._committed_head_hashes == _own_hashes(
        BALANCES, SEQUENCES, chain_state._lifecycle_manager)


@pytest.mark.parametrize("engine_hash, used", [("ff" * 32, True), ("ee" * 32, False)],
                         ids=["same-state", "other-state"])
def test_a_replay_publish_takes_the_pair_of_its_last_apply(memory, monkeypatch, engine_hash, used):
    pair = ("ff" * 32, b"accounts hash of the apply")
    state = chain_state._ReplayState()
    state.balances = dict(BALANCES)
    state.sequence_numbers = dict(SEQUENCES)
    state.application_rules = APP_RULES.decode("utf-8")
    state.consensus_rules = CONS_RULES.decode("utf-8")
    state.tau_engine_state_hash = engine_hash
    state.applied_hashes = pair
    if used:
        monkeypatch.setattr(chain_state, "compute_accounts_hash", _no_hash)

    chain_state._publish_replay_state(state)

    expected = pair if used else _own_hashes(BALANCES, SEQUENCES, state.lifecycle_manager)
    assert chain_state._committed_head_hashes == expected


def test_a_replay_publish_sets_the_committed_head_hashes(memory):
    state = chain_state._ReplayState()
    state.balances = dict(BALANCES)
    state.sequence_numbers = dict(SEQUENCES)
    state.application_rules = APP_RULES.decode("utf-8")
    state.consensus_rules = CONS_RULES.decode("utf-8")
    state.canonical_head_hash = "cd" * 32

    chain_state._publish_replay_state(state)

    state_hash, acc_hash = _own_hashes(BALANCES, SEQUENCES, state.lifecycle_manager)
    assert getattr(chain_state, "_committed_head_hashes", None) == (state_hash, acc_hash)
    assert chain_state.committed_accounts_hash(state_hash) == acc_hash


def test_a_load_from_the_database_sets_the_committed_head_hashes(memory, temp_database):
    chain_state._balances.clear()
    chain_state._balances.update(BALANCES)
    chain_state._sequence_numbers.clear()
    chain_state._sequence_numbers.update(SEQUENCES)
    chain_state._application_rules_state = APP_RULES.decode("utf-8")
    chain_state._consensus_rules_state = CONS_RULES.decode("utf-8")
    chain_state.commit_state_to_db("cd" * 32, 1)
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()

    assert chain_state.load_state_from_db() is True

    state_hash, acc_hash = _own_hashes(chain_state._balances, chain_state._sequence_numbers,
                                       chain_state._lifecycle_manager)
    assert compute_accounts_hash(BALANCES, SEQUENCES) == acc_hash
    assert getattr(chain_state, "_committed_head_hashes", None) == (state_hash, acc_hash)
    assert chain_state.committed_accounts_hash(state_hash) == acc_hash


def test_a_genesis_load_sets_the_committed_head_hashes(memory, temp_database):
    chain_state.load_genesis("data/genesis.json")

    with chain_state._balance_lock, chain_state._sequence_lock, chain_state._rules_lock:
        acc_hash = compute_accounts_hash(chain_state._balances, chain_state._sequence_numbers)
        state_hash = compute_consensus_state_hash(
            chain_state._consensus_rules_state.encode("utf-8"),
            chain_state._application_rules_state.encode("utf-8"),
            acc_hash, chain_state._lifecycle_manager.consensus_meta_hash())
    assert getattr(chain_state, "_committed_head_hashes", None) == (state_hash, acc_hash)
    assert chain_state.committed_accounts_hash(state_hash) == acc_hash
