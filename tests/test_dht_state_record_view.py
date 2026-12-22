"""A `state:<block hash>` record holds the accounts of that block."""
from __future__ import annotations

import json
import threading
from types import SimpleNamespace

import pytest

import chain_state

HEAD_A = "a" * 64
HEAD_B = "b" * 64
ACCOUNTS_A = ({"alice": 100}, {"alice": 1})
ACCOUNTS_B = ({"alice": 40, "bob": 60}, {"alice": 2})


class _FakeDht:
    def __init__(self):
        self.dht = object()
        self.records = {}

    def put_record_sync(self, key, value):
        self.records[key] = value
        return True


class _HookedLock:
    """A lock that runs `hook` once, right before its first acquire."""

    def __init__(self, hook):
        self._lock = threading.Lock()
        self._hook = hook

    def __enter__(self):
        hook, self._hook = self._hook, None
        if hook is not None:
            hook()
        return self._lock.__enter__()

    def __exit__(self, *exc):
        return self._lock.__exit__(*exc)


@pytest.fixture
def node(monkeypatch):
    for name in ("_balances", "_sequence_numbers", "_last_transfer_ts"):
        monkeypatch.setattr(chain_state, name, dict(getattr(chain_state, name)))
    for name in ("_canonical_head_hash", "_tau_engine_state_hash", "_application_rules_state",
                 "_consensus_rules_state", "_active_consensus_id", "_dht_client"):
        monkeypatch.setattr(chain_state, name, getattr(chain_state, name))
    monkeypatch.setattr(chain_state, "_committed_head_hashes", None, raising=False)
    _set_memory(HEAD_A, *ACCOUNTS_A)
    dht = _FakeDht()
    chain_state._dht_client = dht
    return dht


def _set_memory(head, balances, sequences):
    chain_state._balances.clear()
    chain_state._balances.update(balances)
    chain_state._sequence_numbers.clear()
    chain_state._sequence_numbers.update(sequences)
    chain_state._canonical_head_hash = head


def _table(balances, sequences):
    return {addr: {"balance": balances.get(addr, 0), "sequence": sequences.get(addr, 0)}
            for addr in set(balances) | set(sequences)}


def _state_records(dht):
    out = {}
    for key, value in dht.records.items():
        if key.startswith(b"state:"):
            out[key.decode("ascii")[len("state:"):]] = json.loads(value)
    return out


def _apply_swap_to_b():
    snapshot = SimpleNamespace(
        metadata={
            "balances": dict(ACCOUNTS_B[0]),
            "sequence_numbers": dict(ACCOUNTS_B[1]),
            "lifecycle_manager": chain_state._lifecycle_manager,
            "consensus_rules_state": chain_state._consensus_rules_state,
        },
        tau_bytes=(chain_state._application_rules_state or "").encode("utf-8"),
        state_hash="",
    )
    chain_state._swap_in_memory_state(snapshot, SimpleNamespace(block_hash=HEAD_B))


def _assert_each_record_fits_its_block(dht):
    expected = {HEAD_A: _table(*ACCOUNTS_A), HEAD_B: _table(*ACCOUNTS_B)}
    records = _state_records(dht)
    assert records
    for head, record in records.items():
        assert record["block_hash"] == head
        assert record["accounts"] == expected[head]


def test_publish_without_a_swap_keeps_the_head_record(node):
    assert chain_state.rehydrate_dht_state() is True

    assert _state_records(node) == {HEAD_A: {"block_hash": HEAD_A, "accounts": _table(*ACCOUNTS_A)}}
    tau_keys = [key for key in node.records if key.startswith(b"tau_state:")]
    assert tau_keys == [f"tau_state:{chain_state._tau_engine_state_hash}".encode("ascii")]


def test_publish_without_a_head_writes_no_record(node):
    chain_state._canonical_head_hash = ""

    assert chain_state.rehydrate_dht_state() is True

    assert node.records == {}


def test_direct_accounts_publish_reads_memory(node):
    assert chain_state.publish_accounts_snapshot(HEAD_A) is True

    assert _state_records(node) == {HEAD_A: {"block_hash": HEAD_A, "accounts": _table(*ACCOUNTS_A)}}


def test_block_apply_before_the_account_read_gives_no_mixed_record(node, monkeypatch):
    monkeypatch.setattr(chain_state, "_balance_lock", _HookedLock(_apply_swap_to_b))

    assert chain_state.rehydrate_dht_state() is True

    assert chain_state._canonical_head_hash == HEAD_B
    _assert_each_record_fits_its_block(node)


def test_reorg_swap_before_the_account_read_gives_no_mixed_record(node, monkeypatch):
    replay = chain_state._ReplayState()
    replay.balances, replay.sequence_numbers = dict(ACCOUNTS_B[0]), dict(ACCOUNTS_B[1])
    replay.canonical_head_hash = HEAD_B
    dht, chain_state._dht_client = chain_state._dht_client, None
    monkeypatch.setattr(chain_state, "_balance_lock",
                        _HookedLock(lambda: chain_state._publish_replay_state(replay)))

    chain_state.set_dht_client(dht)

    assert chain_state._canonical_head_hash == HEAD_B
    _assert_each_record_fits_its_block(node)
