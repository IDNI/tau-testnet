"""Malformed peer input must not end the network service; long-lived loops stay fatal."""
from __future__ import annotations

import json
import logging
import uuid
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import multiaddr
import pytest
import trio

from conftest import connect_peers, wait_for_addrs
from network.config import NetworkConfig
from network.gossip import GossipManager
from network.libp2p_compat import generate_seed, keypair_from_seed, read_json_object
from network.gossip_payloads import block_announce, decode_tx_payload, peer_advert
from network.protocols import (
    TAU_GOSSIP_TOPIC_APPROVALS,
    TAU_GOSSIP_TOPIC_BLOCKS,
    TAU_GOSSIP_TOPIC_GOVERNANCE,
    TAU_GOSSIP_TOPIC_PEERS,
    TAU_GOSSIP_TOPIC_RETRACTABLE,
    TAU_GOSSIP_TOPIC_RULES,
    TAU_GOSSIP_TOPIC_TRANSACTIONS,
    TAU_PROTOCOL_HANDSHAKE,
    TAU_PROTOCOL_SYNC,
)
from network.service import NetworkService

pytestmark = pytest.mark.trio

PROBE_TOPIC = "probe/alive/1"


@pytest.fixture
def gm():
    host_manager = MagicMock()
    host_manager.host = None
    return GossipManager(host_manager, MagicMock())


@pytest.fixture
def svc():
    cfg = MagicMock(spec=NetworkConfig)
    cfg.network_id = "test-net"
    cfg.agent = "test-agent"
    cfg.genesis_hash = "genesis_local"
    cfg.bootstrap_peers = []
    cfg.dht_bootstrap_peers = []
    cfg.peer_advertisement_interval = 0
    cfg.MINER_PUBKEY = ""
    cfg.isolated = False
    with patch("network.service.HostManager") as host_manager_cls, \
         patch("network.service.DHTManager"), \
         patch("network.service.DiscoveryManager"), \
         patch("network.service.GossipManager"):
        host = MagicMock()
        host.get_id.return_value = "local_peer"
        host_manager_cls.return_value.host = host
        service = NetworkService(cfg)
        service.get_id = MagicMock(return_value="local_peer")
        service._ensure_peer_id = lambda p: p
        return service


def _warnings(caplog, name=None):
    formatter = logging.Formatter()
    return [
        r
        for r in caplog.records
        if r.levelno == logging.WARNING and (name is None or name in formatter.format(r))
    ]


def _recorder(seen):
    async def handler(envelope):
        seen.append(envelope["message_id"])

    return handler


# --------------------------------------------------------------------------
# GossipManager
# --------------------------------------------------------------------------


async def test_failing_handler_does_not_end_the_nursery(gm, caplog):
    caplog.set_level(logging.WARNING)
    sibling_done = trio.Event()

    async def failing(envelope):
        await trio.sleep(0)
        raise AttributeError("handler bug")

    async def sibling():
        await trio.sleep(0.05)
        sibling_done.set()

    gm.subscribe("tau/test/1", failing)
    async with trio.open_nursery() as nursery:
        gm.set_nursery(nursery)
        nursery.start_soon(sibling)
        await gm.receive({"message_id": "m1", "topic": "tau/test/1", "payload": {}})

    assert sibling_done.is_set()
    assert len(_warnings(caplog, "AttributeError")) == 1


async def test_sync_handler_failure_does_not_block_other_handlers(gm):
    seen = []
    errors = []

    def good(envelope):
        seen.append(envelope["message_id"])

    def bad(envelope):
        errors.append(1)
        raise ValueError("handler bug")

    gm.subscribe("tau/test/2", good)
    gm.subscribe("tau/test/2", bad)
    async with trio.open_nursery() as nursery:
        gm.set_nursery(nursery)
        await gm.receive({"message_id": "m2", "topic": "tau/test/2", "payload": {}})

    assert seen == ["m2"]
    assert errors == [1]


async def test_cancelled_handler_cleans_up_without_a_warning(gm, caplog):
    caplog.set_level(logging.WARNING)
    entered = trio.Event()
    cleaned = []

    async def parked(envelope):
        entered.set()
        try:
            await trio.sleep_forever()
        finally:
            cleaned.append(1)

    gm.subscribe("tau/test/3", parked)
    async with trio.open_nursery() as nursery:
        gm.set_nursery(nursery)
        await gm.receive({"message_id": "m3", "topic": "tau/test/3", "payload": {}})
        await entered.wait()
        nursery.cancel_scope.cancel()

    assert cleaned == [1]
    assert _warnings(caplog) == []


@pytest.mark.parametrize(
    "envelope",
    [
        pytest.param(["not", "a", "dict"], id="non-dict-envelope"),
        pytest.param(
            {"message_id": ["x"], "topic": "tau/test/4", "payload": {}}, id="list-message-id"
        ),
    ],
)
async def test_receive_drops_malformed_envelopes(gm, envelope):
    seen = []
    gm.subscribe("tau/test/4", _recorder(seen))
    async with trio.open_nursery() as nursery:
        gm.set_nursery(nursery)
        await gm.receive(envelope)
    assert seen == []


async def test_handle_rpc_skips_malformed_entries_and_keeps_valid_ones(gm):
    seen = []
    gm.subscribe("tau/test/5", _recorder(seen))
    rpc = {
        "subscriptions": [
            {"topic": ["x"], "subscribe": True},
            5,
            {"topic": "t2", "subscribe": "yes"},
            {"topic": "t-ok", "subscribe": True},
        ],
        "messages": [{"message_id": "m5", "topic": "tau/test/5", "payload": {"a": 1}}],
    }
    async with trio.open_nursery() as nursery:
        gm.set_nursery(nursery)
        await gm.handle_rpc(rpc, "peerX")

    assert gm._peer_topics.get("peerX") == {"t-ok"}
    assert seen == ["m5"]


# --------------------------------------------------------------------------
# Service handlers
# --------------------------------------------------------------------------


@pytest.mark.parametrize("payload", [123, [1], "5", "[1]", "null"])
async def test_block_announce_with_non_object_payload_starts_no_sync(svc, payload):
    svc._try_block_sync = AsyncMock()
    await svc._handle_block_gossip(
        {"via": "peerA", "message_id": "b", "topic": "tau/blocks/2.0.0", "payload": payload}
    )
    svc._try_block_sync.assert_not_awaited()


def _advert_setup(svc):
    dht = MagicMock()
    svc._dht_manager.dht = dht
    svc._discovery_manager.ingest_peer_entries = MagicMock(return_value=[])
    svc._nursery = MagicMock()
    return dht


@pytest.mark.parametrize(
    "payload",
    [
        7,
        [1],
        "{}",
        {"dht_providers": 5},
        {"dht_providers": None},
        {"dht_providers": [5]},
        {"dht_providers": [{"key": "k", "providers": 5}]},
        {"dht_providers": [{"key": "k", "providers": "ab"}]},
        {"dht_providers": [{"key": "k", "providers": [5]}]},
    ],
    ids=[
        "int",
        "list",
        "string",
        "providers-int",
        "providers-null",
        "entry-int",
        "provider-list-int",
        "provider-list-string",
        "provider-entry-int",
    ],
)
async def test_peer_advert_with_malformed_shape_is_dropped(svc, payload):
    dht = _advert_setup(svc)
    await svc._on_peer_advertisement(
        {"payload": payload, "topic": "tau/peers/2.0.0", "message_id": "a"}
    )
    dht.provider_store.add_provider.assert_not_called()
    svc._nursery.start_soon.assert_not_called()


async def test_valid_peer_advert_registers_the_provider(svc):
    from libp2p.peer.id import ID

    dht = _advert_setup(svc)
    svc._ensure_peer_id = ID.from_base58
    peer = ID.from_pubkey(keypair_from_seed(generate_seed()).public_key).to_base58()
    payload = {
        "dht_providers": [
            {
                "key": "/state/abc",
                "providers": [{"peer_id": peer, "addrs": ["/ip4/127.0.0.1/tcp/4001"]}],
            }
        ]
    }
    await svc._on_peer_advertisement(
        {"payload": payload, "topic": "tau/peers/2.0.0", "message_id": "a"}
    )
    dht.provider_store.add_provider.assert_called_once()


async def test_failing_host_loop_still_stops_the_service(svc):
    async def run_loop():
        await trio.sleep(0)
        raise RuntimeError("host loop died")

    svc._host_manager.run_loop = run_loop
    with pytest.raises(BaseExceptionGroup) as excinfo:
        await svc._run_loop()
    assert excinfo.group_contains(RuntimeError)


# --------------------------------------------------------------------------
# Real libp2p nodes
# --------------------------------------------------------------------------


@asynccontextmanager
async def _two_nodes(*, prepare_attacker=None):
    listen = multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")
    victim, attacker = (
        NetworkService(NetworkConfig(network_id="testnet", listen_addrs=[listen]))
        for _ in range(2)
    )
    started = []
    try:
        for node in (victim, attacker):
            await node.start()
            started.append(node)
            await wait_for_addrs(node.host)
        probe_seen = trio.Event()

        async def on_probe(envelope):
            probe_seen.set()

        await victim.join_gossip_topic(PROBE_TOPIC, on_probe)
        if prepare_attacker is not None:
            prepare_attacker(victim, attacker)
        await connect_peers(attacker.host, victim.host)
        yield victim, attacker, probe_seen
    finally:
        for node in started:
            await node.stop()


async def _send_frame(attacker, victim, topic, payload):
    message_id = uuid.uuid4().hex
    frame = json.dumps(
        {
            "peer_id": "attacker",
            "rpc": {
                "messages": [
                    {"message_id": message_id, "topic": topic, "payload": payload}
                ]
            },
        }
    ).encode()
    await attacker._gossip_manager._send_gossip(victim.host.get_id(), frame)
    return message_id


async def _assert_victim_answers_probe(attacker, victim, probe_seen):
    await _send_frame(attacker, victim, PROBE_TOPIC, {"alive": True})
    with trio.fail_after(5):
        await probe_seen.wait()


@pytest.mark.usefixtures("isolate_db")
@pytest.mark.parametrize(
    ("topic", "payload"),
    [
        pytest.param("tau/blocks/2.0.0", 123, id="block-int"),
        pytest.param("tau/blocks/2.0.0", [1], id="block-list"),
        pytest.param("tau/peers/2.0.0", 7, id="advert-int"),
        pytest.param(
            "tau/peers/2.0.0", {"dht_peers": [], "dht_providers": 5}, id="advert-providers-int"
        ),
    ],
)
async def test_poison_gossip_frame_leaves_node_serving(topic, payload):
    async with _two_nodes() as (victim, attacker, probe_seen):
        await _send_frame(attacker, victim, topic, payload)
        await trio.sleep(0.5)
        await _assert_victim_answers_probe(attacker, victim, probe_seen)


@pytest.mark.usefixtures("isolate_db")
async def test_malformed_sync_reply_leaves_node_serving():
    served = trio.Event()

    def prepare(victim, attacker):
        async def handshake(stream):
            await read_json_object(stream, 65535, read_timeout=5)
            reply = {
                "network_id": victim._config.network_id,
                "genesis_hash": victim._genesis_hash,
                "head_number": 5,
                "head_hash": "ab" * 32,
                "agent": "x",
                "node_id": str(attacker.host.get_id()),
            }
            await stream.write(json.dumps(reply).encode())
            await stream.close()

        async def sync(stream):
            await read_json_object(stream, 1 << 20, read_timeout=5)
            await stream.write(b'{"headers": 5}')
            await stream.close()
            served.set()

        attacker.host.set_stream_handler(TAU_PROTOCOL_HANDSHAKE, handshake)
        attacker.host.set_stream_handler(TAU_PROTOCOL_SYNC, sync)

    async with _two_nodes(prepare_attacker=prepare) as (victim, attacker, probe_seen):
        with trio.fail_after(20):
            await served.wait()
        await trio.sleep(0.5)
        await _assert_victim_answers_probe(attacker, victim, probe_seen)


# --------------------------------------------------------------------------
# Relay gate
# --------------------------------------------------------------------------


@pytest.fixture
def relay_gm():
    host = MagicMock()
    host.get_id.return_value = "self-peer"
    host.get_connected_peers.return_value = ["peerB"]
    host_manager = MagicMock()
    host_manager.host = host
    manager = GossipManager(host_manager, MagicMock())
    manager._send_gossip = AsyncMock()
    return manager


async def _deliver(manager, topic, payload, *, validator=None, message_id="m"):
    seen = []

    async def handler(envelope):
        seen.append(envelope["payload"])

    manager.subscribe(topic, handler, validator=validator)
    async with trio.open_nursery() as nursery:
        manager.set_nursery(nursery)
        await manager.receive({"message_id": message_id, "topic": topic, "payload": payload})
    return seen


def _assert_dropped(manager, seen, message_id="m"):
    assert seen == []
    assert manager._send_gossip.await_count == 0
    assert message_id not in manager._seen


def _assert_relayed_once(manager, seen, payload):
    assert seen == [payload]
    assert manager._send_gossip.await_count == 1
    assert manager._send_gossip.await_args.args[0] == "peerB"


@pytest.mark.parametrize(
    ("topic", "validator", "payload"),
    [
        *(
            pytest.param(TAU_GOSSIP_TOPIC_BLOCKS, block_announce, p, id=f"block-{p!r}")
            for p in (123, [1], "5", "[1]", "null")
        ),
        pytest.param(TAU_GOSSIP_TOPIC_PEERS, peer_advert, 7, id="advert-int"),
        pytest.param(TAU_GOSSIP_TOPIC_PEERS, peer_advert, [1], id="advert-list"),
        pytest.param(TAU_GOSSIP_TOPIC_PEERS, peer_advert, "{}", id="advert-empty-json"),
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS, peer_advert, '{"dht_peers": []}', id="advert-no-providers"
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS, peer_advert, {"dht_providers": 5}, id="advert-providers-int"
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS, peer_advert, {"dht_providers": None}, id="advert-providers-none"
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS, peer_advert, {"dht_providers": [5]}, id="advert-provider-int"
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS,
            peer_advert,
            {"dht_providers": [{"key": "k", "providers": 5}]},
            id="advert-list-int",
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS,
            peer_advert,
            {"dht_providers": [{"key": "k", "providers": "ab"}]},
            id="advert-list-str",
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS,
            peer_advert,
            {"dht_providers": [{"key": "k", "providers": [5]}]},
            id="advert-entry-int",
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_GOVERNANCE,
            decode_tx_payload,
            json.dumps(["update_id", "approve", {"tx_type": "consensus_rule_vote"}]),
            id="governance-list",
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_RETRACTABLE,
            decode_tx_payload,
            json.dumps(["recipient_pubkey", "amount", {"tx_type": "retractable_transfer"}]),
            id="retractable-list",
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_TRANSACTIONS,
            decode_tx_payload,
            '{"a": "\ud800"}',
            id="transaction-lone-surrogate",
        ),
    ],
)
async def test_malformed_core_payload_is_neither_handled_nor_relayed(
    relay_gm, topic, validator, payload
):
    seen = await _deliver(relay_gm, topic, payload, validator=validator)
    _assert_dropped(relay_gm, seen)


@pytest.mark.parametrize(
    ("topic", "validator", "payload"),
    [
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS, peer_advert, {"dht_peers": [], "dht_providers": []}, id="advert-empty"
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_PEERS,
            peer_advert,
            {"dht_providers": [{"key": "/state/x", "providers": [{"peer_id": "p", "addrs": []}]}]},
            id="advert-provider",
        ),
        pytest.param(TAU_GOSSIP_TOPIC_BLOCKS, block_announce, {}, id="block-empty-dict"),
        pytest.param(TAU_GOSSIP_TOPIC_BLOCKS, block_announce, "{}", id="block-empty-json"),
        pytest.param(
            TAU_GOSSIP_TOPIC_BLOCKS,
            block_announce,
            {"headers": [], "tip_hash": "ab"},
            id="block-headers",
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_TRANSACTIONS, decode_tx_payload, {"tx_type": "user_tx"}, id="tx-dict"
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_TRANSACTIONS, decode_tx_payload, '{"tx_type": "user_tx"}', id="tx-json"
        ),
        pytest.param(
            TAU_GOSSIP_TOPIC_TRANSACTIONS,
            decode_tx_payload,
            'json:{"tx_type": "user_tx"}',
            id="tx-prefixed-json",
        ),
    ],
)
async def test_valid_core_payload_is_handled_and_relayed(relay_gm, topic, validator, payload):
    seen = await _deliver(relay_gm, topic, payload, validator=validator)
    _assert_relayed_once(relay_gm, seen, payload)


@pytest.mark.parametrize("payload", [5, "[1]", "x"])
async def test_core_topic_without_validator_drops_non_objects(relay_gm, payload):
    seen = await _deliver(relay_gm, "tau/test/9/1.0.0", payload)
    _assert_dropped(relay_gm, seen)


@pytest.mark.parametrize("payload", [{"a": 1}, '{"a": 1}'])
async def test_core_topic_without_validator_relays_objects(relay_gm, payload):
    seen = await _deliver(relay_gm, "tau/test/9/1.0.0", payload)
    _assert_relayed_once(relay_gm, seen, payload)


async def test_non_core_topic_is_not_validated(relay_gm):
    relay_gm._peer_topics["peerB"] = {"other/topic/1"}
    seen = await _deliver(relay_gm, "other/topic/1", 5)
    _assert_relayed_once(relay_gm, seen, 5)


async def test_subscribing_without_a_validator_keeps_the_existing_one(relay_gm):
    first_seen = []
    second_seen = []

    async def first(envelope):
        first_seen.append(envelope["payload"])

    async def second(envelope):
        second_seen.append(envelope["payload"])

    relay_gm.subscribe(TAU_GOSSIP_TOPIC_PEERS, first, validator=peer_advert)
    relay_gm.subscribe(TAU_GOSSIP_TOPIC_PEERS, second)
    async with trio.open_nursery() as nursery:
        relay_gm.set_nursery(nursery)
        await relay_gm.receive(
            {"message_id": "m", "topic": TAU_GOSSIP_TOPIC_PEERS, "payload": {"dht_providers": 5}}
        )
    assert first_seen == [] and second_seen == []
    assert relay_gm._send_gossip.await_count == 0


async def test_raising_validator_rejects_the_message(relay_gm):
    def explode(payload):
        raise RuntimeError("boom")

    seen = await _deliver(relay_gm, "tau/test/10/1.0.0", {"a": 1}, validator=explode)
    _assert_dropped(relay_gm, seen)


@asynccontextmanager
async def _line_of_three():
    listen = multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")
    a, b, c = (
        NetworkService(NetworkConfig(network_id="testnet", listen_addrs=[listen]))
        for _ in range(3)
    )
    started = []
    try:
        for node in (a, b, c):
            await node.start()
            started.append(node)
            await wait_for_addrs(node.host)
        await connect_peers(a.host, b.host)
        await connect_peers(c.host, b.host)
        yield a, b, c
    finally:
        for node in started:
            await node.stop()


@pytest.mark.usefixtures("isolate_db")
async def test_relay_forwards_valid_adverts_and_drops_malformed_ones():
    async with _line_of_three() as (a, b, c):
        assert b._gossip_manager._validators == {
            TAU_GOSSIP_TOPIC_TRANSACTIONS: decode_tx_payload,
            TAU_GOSSIP_TOPIC_GOVERNANCE: decode_tx_payload,
            TAU_GOSSIP_TOPIC_RULES: decode_tx_payload,
            TAU_GOSSIP_TOPIC_APPROVALS: decode_tx_payload,
            TAU_GOSSIP_TOPIC_RETRACTABLE: decode_tx_payload,
            TAU_GOSSIP_TOPIC_BLOCKS: block_announce,
            TAU_GOSSIP_TOPIC_PEERS: peer_advert,
        }

        sent_to_c = []
        original_send = b._gossip_manager._send_gossip

        async def recording_send(peer_id, payload):
            if str(peer_id) == str(c.host.get_id()):
                frame = json.loads(payload)
                sent_to_c.extend(m["message_id"] for m in frame["rpc"]["messages"])
            await original_send(peer_id, payload)

        b._gossip_manager._send_gossip = recording_send

        malformed_id = await _send_frame(
            a, b, TAU_GOSSIP_TOPIC_PEERS, {"dht_peers": [], "dht_providers": 5}
        )
        valid_id = await _send_frame(
            a, b, TAU_GOSSIP_TOPIC_PEERS, {"dht_peers": [], "dht_providers": []}
        )
        with trio.fail_after(10):
            while valid_id not in sent_to_c:
                await trio.sleep(0.05)
        await trio.sleep(0.5)
        assert malformed_id not in sent_to_c
