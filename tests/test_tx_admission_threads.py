"""Fee-bearing transactions of peers run in their own threads.

Each test blocks the own threads, then looks at other work. `_queue_tx` is
replaced, or it calls the real admission for one chosen payload.
"""
import json
import threading
import time
from unittest.mock import patch

import multiaddr
import pytest
import trio

from network import service as network_service
from network.config import NetworkConfig
from network.service import NetworkService
from commands import sendtx
from bls_keys import SK_ALICE, pubkey_hex, sign_payload

pytestmark = pytest.mark.trio

OWN_THREADS = 8
BOUND = 20

TRANSFER = {"sender_pubkey": "ab" * 48, "sequence_number": 0,
            "operations": {"1": [["ab" * 48, "cd" * 48, "1"]]}}
VOTE = {"tx_type": "consensus_rule_vote", "update_id": "ab" * 32, "approve": True}


class _Blocking:
    """Stands in for `_queue_tx`. Each transfer waits until `release` is set."""

    def __init__(self):
        self.release = threading.Event()
        self.lock = threading.Lock()
        self.started = []
        self.other = {}

    def __call__(self, payload, propagate=True):
        for text, action in self.other.items():
            if payload == text:
                return action()
        with self.lock:
            self.started.append(payload)
        self.release.wait(BOUND)
        return {"ok": True}


@pytest.fixture
def service():
    # The limiter must also work for a service that never ran __init__.
    svc = NetworkService.__new__(NetworkService)
    svc._queue_tx = _Blocking()
    yield svc
    svc._queue_tx.release.set()


def _gossip(tx):
    return {"payload": json.dumps(tx)}


def _transfer(n):
    return {**TRANSFER, "sequence_number": n}


async def _fill(svc, nursery, count=OWN_THREADS):
    """Start `count` transfers and wait until the own threads are full."""
    for n in range(count):
        nursery.start_soon(svc._on_transaction_gossip, _gossip(_transfer(n)))
    with trio.fail_after(BOUND):
        while len(svc._queue_tx.started) < min(count, OWN_THREADS):
            await trio.sleep(0.01)


class _Stream:
    def __init__(self, request):
        self.request = json.dumps(request).encode()
        self.written = []

    async def read(self, n=None):
        data, self.request = self.request, b""
        return data

    async def write(self, data):
        self.written.append(json.loads(data))

    async def close(self):
        pass

    async def reset(self):
        pass


async def test_the_types_with_no_slot_are_the_known_types_with_no_fee():
    assert network_service._NO_SLOT_TX_TYPES == {
        "consensus_rule_update", "consensus_rule_vote", "transfer_vote",
        "rule_change_cancel", "retract_transfer"}
    assert network_service.TX_ADMISSION_THREADS == OWN_THREADS


async def test_eight_transfers_run_at_once_and_the_next_one_waits(service):
    async with trio.open_nursery() as nursery:
        await _fill(service, nursery, OWN_THREADS + 2)
        await trio.sleep(0.3)
        assert len(service._queue_tx.started) == OWN_THREADS
        service._queue_tx.release.set()
    assert len(service._queue_tx.started) == OWN_THREADS + 2


async def test_a_vote_and_a_block_ingest_do_not_wait_for_transfers(service):
    # The default limiter has as many threads as the transfers take.
    trio.to_thread.current_default_thread_limiter().total_tokens = OWN_THREADS
    vote = []
    service._queue_tx.other[json.dumps(VOTE)] = lambda: vote.append("ran")
    async with trio.open_nursery() as nursery:
        await _fill(service, nursery, OWN_THREADS + 2)
        with trio.move_on_after(5) as scope:
            await service._on_governance_gossip(_gossip(VOTE))
            ingested = await trio.to_thread.run_sync(service._ingest_blocks, [], "peer")
        waited = scope.cancelled_caught
        service._queue_tx.release.set()
    assert not waited
    assert vote == ["ran"] and ingested == 0


@pytest.mark.parametrize("tx, waits", [
    pytest.param(VOTE, False, id="vote"),
    pytest.param(json.dumps(VOTE), False, id="vote-text"),
    pytest.param(_transfer(99), True, id="transfer"),
    pytest.param(json.dumps(_transfer(99)), True, id="transfer-text"),
    pytest.param("'" + json.dumps(VOTE) + "'", True, id="quoted-vote"),
    pytest.param("{not json", True, id="unreadable"),
    pytest.param({**VOTE, "tx_type": "no_such_type"}, True, id="unknown-type"),
    pytest.param(None, True, id="no-text"),
])
async def test_a_stream_transaction_takes_the_threads_of_its_type(service, tx, waits):
    trio.to_thread.current_default_thread_limiter().total_tokens = OWN_THREADS * 2
    ran = []
    blocking = service._queue_tx

    def queue(payload, propagate=True):
        if payload == tx:
            ran.append(payload)
            return {"ok": True, "tx_hash": "h"}
        return blocking(payload, propagate)

    queue.started, queue.release = blocking.started, blocking.release
    service._queue_tx = queue
    stream = _Stream({"tx": tx})
    async with trio.open_nursery() as nursery:
        await _fill(service, nursery)
        nursery.start_soon(service._handle_tx, stream)
        with trio.move_on_after(0.5 if waits else 5):
            while not stream.written:
                await trio.sleep(0.01)
        answered = bool(stream.written)
        blocking.release.set()
    assert answered is not waits
    assert ran == [tx]
    assert stream.written == [{"ok": True, "result": {"ok": True, "tx_hash": "h"}}]


async def test_a_transaction_that_expires_in_the_thread_wait_is_expired(service):
    # Admission compares whole seconds: this expires in 2 to 3 seconds.
    tx = {"tx_type": "user_tx", "sender_pubkey": pubkey_hex(SK_ALICE), "sequence_number": 0,
          "expiration_time": int(time.time()) + 2, "expire_at_height": 50, "fee_limit": "0",
          "operations": {"1": []}}
    sign_payload(tx, SK_ALICE)
    text = json.dumps(tx)
    answers = []

    def admit():
        with patch("commands.sendtx.chain_state.get_committed_sequence_number", return_value=7), \
                patch("commands.sendtx.db.get_pending_sequences", return_value=set()):
            answers.append(sendtx.queue_transaction(text, propagate=False))

    service._queue_tx.other[text] = admit
    async with trio.open_nursery() as nursery:
        await _fill(service, nursery)
        nursery.start_soon(service._on_transaction_gossip, {"payload": text})
        await trio.sleep(3.2)
        service._queue_tx.release.set()
    assert [a["code"] for a in answers] == ["TX_EXPIRED"]


async def test_a_stop_drops_the_transactions_that_wait_for_a_thread():
    svc = NetworkService(NetworkConfig(
        network_id="testnet", listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]))
    svc._queue_tx = _Blocking()
    try:
        await svc.start()
        await _fill(svc, svc._nursery, OWN_THREADS + 2)
        await svc.stop()
        await trio.sleep(0.5)
        svc._queue_tx.release.set()
        await trio.sleep(0.5)
        assert len(svc._queue_tx.started) == OWN_THREADS
        assert svc._tx_limiter.statistics().borrowed_tokens == 0
        assert svc._tx_limiter.statistics().tasks_waiting == 0
    finally:
        svc._queue_tx.release.set()
        await svc.stop()
