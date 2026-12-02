"""An isolated node dials no peer: no bootstrap list, no stored peer, no learned peer."""

import json
from unittest.mock import AsyncMock, MagicMock, patch

import multiaddr
import pytest
import trio
from libp2p.peer.id import ID
from libp2p.peer.peerstore import PeerStore

import config
import db
from app.container import ServiceContainer
from network import libp2p_compat
from network.config import NetworkConfig
from network.dht_manager import DHTManager
from network.discovery import DiscoveryManager
from network.host import HostManager
from network.service import NetworkService

STORED_PEER_ID = "12D3KooWDpWEYxBy8y84AssrPSLaq9DxC7Lncmn5wERJnAWZFnYC"
STORED_PEER_ADDR = "/ip4/127.0.0.1/tcp/4001"
BOOTSTRAP = [{"peer_id": STORED_PEER_ID, "addrs": [STORED_PEER_ADDR]}]


def _start_host(tmp_path, isolated: bool):
    cfg = NetworkConfig(
        network_id="test-isolated",
        listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")],
        peerstore_path=str(tmp_path / "peerstore"),
        isolated=isolated,
        genesis_hash="test",
    )
    manager = HostManager(cfg)
    trio.run(manager.start)
    return manager.host.get_peerstore()


def _store_peer():
    db.upsert_peer_basic(STORED_PEER_ID, [STORED_PEER_ADDR])


def test_isolated_host_does_not_seed_stored_peers(temp_database, tmp_path):
    _store_peer()

    peerstore = _start_host(tmp_path, isolated=True)

    assert ID.from_base58(STORED_PEER_ID) not in peerstore.peers_with_addrs()
    assert peerstore.peers_with_addrs() == []
    assert db.load_peers_basic() == {STORED_PEER_ID: [STORED_PEER_ADDR]}


def test_normal_host_seeds_stored_peers(temp_database, tmp_path):
    _store_peer()

    peerstore = _start_host(tmp_path, isolated=False)

    pid = ID.from_base58(STORED_PEER_ID)
    assert pid in peerstore.peers_with_addrs()
    assert [str(a) for a in peerstore.addrs(pid)] == [STORED_PEER_ADDR]


def _network_config(monkeypatch, isolated: str | None):
    monkeypatch.setenv("TAU_BOOTSTRAP_PEERS", '[{"peer_id": "%s", "addrs": ["%s"]}]' % (STORED_PEER_ID, STORED_PEER_ADDR))
    monkeypatch.setenv("TAU_DHT_BOOTSTRAP", '[{"peer_id": "%s", "addrs": ["%s"]}]' % (STORED_PEER_ID, STORED_PEER_ADDR))
    if isolated is None:
        monkeypatch.delenv("TAU_NETWORK_ISOLATED", raising=False)
    else:
        monkeypatch.setenv("TAU_NETWORK_ISOLATED", isolated)
    settings = config.load_settings()
    container = ServiceContainer.build(settings=settings, overrides={"ephemeral_identity": True})
    return settings, container.build_network_config()


def test_isolated_env_drops_bootstrap_lists(monkeypatch):
    settings, cfg = _network_config(monkeypatch, "true")

    assert settings.network.isolated is True
    assert cfg.isolated is True
    assert cfg.bootstrap_peers == []
    assert cfg.dht_bootstrap_peers == []


def test_default_keeps_bootstrap_lists(monkeypatch):
    settings, cfg = _network_config(monkeypatch, None)

    assert settings.network.isolated is False
    assert cfg.isolated is False
    assert [p.peer_id for p in cfg.bootstrap_peers] == [STORED_PEER_ID]
    assert [p.peer_id for p in cfg.dht_bootstrap_peers] == [STORED_PEER_ID]


# An isolated node must not keep the addresses that an inbound peer gives.

LEARNED_PEER_ID = "12D3KooWGDLLqCzoFGDoSaT5N8rVUd2Cy38udv1NNbKJm6JM8Dqd"
LEARNED_PEER_ADDR = "/ip4/10.0.0.7/tcp/4001"
# The address policy drops a loopback address that a peer sends in dht_peers.
DHT_PEER_PUBLIC_ADDR = "/ip4/34.251.82.246/tcp/4001"
GENESIS = "genesis_local"


def _net_config(isolated: bool) -> NetworkConfig:
    return NetworkConfig(
        network_id="test-net",
        listen_addrs=[],
        isolated=isolated,
        genesis_hash=GENESIS,
        peer_advertisement_interval=0,
    )


def _service(isolated: bool) -> NetworkService:
    with patch("network.service.HostManager") as host_manager_cls, \
         patch("network.service.DHTManager"), \
         patch("network.service.DiscoveryManager"), \
         patch("network.service.GossipManager"):
        host = MagicMock()
        host.get_id.return_value = "local_peer"
        host.get_peerstore.return_value.addrs.return_value = []
        host_manager_cls.return_value.host = host
        svc = NetworkService(_net_config(isolated))
    svc.get_id = MagicMock(return_value="local_peer")
    dht = svc._dht_manager.dht
    dht.routing_table.add_peer = AsyncMock()
    dht.peer_routing.find_peer = AsyncMock(return_value=None)
    return svc


def _added_peer_ids(svc) -> list:
    return [str(c.args[0]) for c in svc.host.get_peerstore.return_value.add_addrs.call_args_list]


def _inbound_handshake_stream(payload: dict, peer: str):
    stream = MagicMock()
    stream.read = AsyncMock(return_value=json.dumps(payload).encode())
    stream.write = AsyncMock()
    stream.close = AsyncMock()
    stream.muxed_conn.peer_id = peer
    return stream


@pytest.mark.parametrize("isolated", [True, False])
def test_inbound_connect_stores_remote_addr_only_when_not_isolated(isolated):
    svc = _service(isolated)
    conn = MagicMock()
    conn.muxed_conn.peer_id = LEARNED_PEER_ID
    conn.muxed_conn.secured_conn.get_remote_address.return_value = multiaddr.Multiaddr(LEARNED_PEER_ADDR)

    trio.run(svc._on_peer_connected, conn)

    assert _added_peer_ids(svc) == ([] if isolated else [LEARNED_PEER_ID])


@pytest.mark.parametrize("isolated", [True, False])
def test_outbound_handshake_writes_peers_table_only_when_not_isolated(isolated, monkeypatch):
    svc = _service(isolated)
    upserts = []
    monkeypatch.setattr(db, "upsert_peer_basic", lambda **kwargs: upserts.append(kwargs["peer_id"]))
    stream = MagicMock()
    stream.write = AsyncMock()
    stream.close = AsyncMock()
    reply = json.dumps({"network_id": "test-net", "genesis_hash": GENESIS}).encode()
    stream.read = AsyncMock(side_effect=[reply, b""])
    svc.host.new_stream = AsyncMock(return_value=stream)
    svc._build_handshake_payload = lambda: {"network_id": "test-net"}

    trio.run(svc._handshake_once, LEARNED_PEER_ID)

    assert upserts == ([] if isolated else [LEARNED_PEER_ID])


@pytest.mark.parametrize("isolated", [True, False])
def test_inbound_handshake_learns_dht_peers_only_when_not_isolated(isolated):
    svc = _service(isolated)
    svc._ensure_peer_route = AsyncMock()
    svc._build_handshake_payload = lambda: {"network_id": "test-net"}
    payload = {
        "network_id": "test-net",
        "genesis_hash": GENESIS,
        "dht_peers": [{"peer_id": STORED_PEER_ID, "addrs": [DHT_PEER_PUBLIC_ADDR]}],
    }

    trio.run(svc._handle_handshake, _inbound_handshake_stream(payload, LEARNED_PEER_ID))

    assert _added_peer_ids(svc) == ([] if isolated else [STORED_PEER_ID])
    assert svc._dht_manager.dht.routing_table.add_peer.await_count == (0 if isolated else 1)


@pytest.mark.parametrize("isolated", [True, False])
def test_peer_route_lookup_runs_only_when_not_isolated(isolated):
    svc = _service(isolated)

    trio.run(svc._ensure_peer_route, LEARNED_PEER_ID)

    assert svc._dht_manager.dht.peer_routing.find_peer.await_count == (0 if isolated else 1)


@pytest.mark.parametrize("isolated", [True, False])
def test_advertised_provider_lookup_runs_only_when_not_isolated(isolated):
    svc = _service(isolated)
    svc._discovery_manager.ingest_peer_entries = MagicMock()
    svc._nursery = MagicMock()
    envelope = {
        "payload": {
            "dht_peers": [],
            "dht_providers": [
                {"key": "/block/abc", "providers": [{"peer_id": STORED_PEER_ID, "addrs": [STORED_PEER_ADDR]}]}
            ],
        }
    }

    trio.run(svc._on_peer_advertisement, envelope)

    svc._dht_manager.dht.provider_store.add_provider.assert_called_once()
    assert svc._nursery.start_soon.call_count == (0 if isolated else 1)


@pytest.mark.parametrize("isolated", [True, False])
def test_peer_gossip_entries_learned_only_when_not_isolated(isolated):
    host_manager = MagicMock()
    discovery = DiscoveryManager(_net_config(isolated), host_manager, MagicMock())
    discovery.schedule_opportunistic_seed = MagicMock()

    ingested = discovery.ingest_peer_entries(
        [{"peer_id": STORED_PEER_ID, "addrs": [STORED_PEER_ADDR]}], "peer_gossip"
    )

    assert ingested == ([] if isolated else [STORED_PEER_ID])
    added = host_manager.host.get_peerstore.return_value.add_addrs.call_count
    assert added == (0 if isolated else 1)


@pytest.mark.parametrize("isolated", [True, False])
def test_dht_network_lookup_runs_only_when_not_isolated(isolated, monkeypatch):
    calls = []

    def fake_run(fn, *args, **kwargs):
        calls.append(fn)
        return None

    monkeypatch.setattr(libp2p_compat, "run_trio_from_thread", fake_run)
    manager = DHTManager(_net_config(isolated))
    manager._dht = MagicMock()
    manager._dht.value_store.get.return_value = None
    manager.set_trio_token(object())

    manager.get_record_sync(b"/state/abc")
    manager.put_record_sync(b"/state/abc", b"value")

    assert calls == ([] if isolated else [manager._dht.get_value, manager._dht.put_value])


IDENTIFY_ADDR_TTL = 7200


def _service_with_identify_addrs(isolated: bool):
    """A connected peer whose listen addresses libp2p identify stored."""
    svc = _service(isolated)
    peerstore = PeerStore()
    svc.host.get_peerstore.return_value = peerstore
    pid = ID.from_base58(LEARNED_PEER_ID)
    peerstore.add_addrs(pid, [multiaddr.Multiaddr(LEARNED_PEER_ADDR)], IDENTIFY_ADDR_TTL)
    return svc, peerstore, pid


def _conn(pid):
    conn = MagicMock()
    conn.muxed_conn.peer_id = pid
    conn.muxed_conn.secured_conn.get_remote_address.return_value = None
    return conn


@pytest.mark.parametrize("isolated", [True, False])
def test_last_disconnect_forgets_identify_addrs_only_when_isolated(isolated):
    svc, peerstore, pid = _service_with_identify_addrs(isolated)
    conn = _conn(pid)

    async def connect_then_disconnect():
        await svc._on_peer_connected(conn)
        await svc._on_peer_disconnected(conn)

    trio.run(connect_then_disconnect)

    assert peerstore.peers_with_addrs() == ([] if isolated else [pid])


def test_isolated_node_keeps_addrs_while_a_connection_stays_open():
    svc, peerstore, pid = _service_with_identify_addrs(isolated=True)
    first, second = _conn(pid), _conn(pid)

    async def two_connections_one_closes():
        await svc._on_peer_connected(first)
        await svc._on_peer_connected(second)
        await svc._on_peer_disconnected(first)

    trio.run(two_connections_one_closes)

    assert peerstore.peers_with_addrs() == [pid]
