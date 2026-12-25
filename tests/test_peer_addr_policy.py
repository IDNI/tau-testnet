"""A node does not store, dial or send non-public addrs of public peers."""

import logging
import socket
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import multiaddr
import pytest
from libp2p.crypto.ed25519 import create_new_key_pair
from libp2p.identity.identify.identify import _mk_identify_protobuf
from libp2p.identity.identify.pb.identify_pb2 import Identify
from libp2p.identity.update import update_peerstore_from_identify
from libp2p.peer.id import ID
from libp2p.peer.peerinfo import PeerInfo
from libp2p.peer.peerstore import PeerStore

from network.config import BootstrapPeer, NetworkConfig
from network.discovery import DiscoveryManager
from network.host import HostManager
from network import peer_addrs
from network.libp2p_compat import seed_peerstore_persisted
from network.peer_addrs import FilteringPeerStore, PeerAddrPolicy, is_public_addr
from network.service import NetworkService

PUBLIC = "/ip4/34.251.82.246/tcp/4001"
OTHER_PUBLIC = "/ip4/34.251.82.247/tcp/4001"
UNSPECIFIED = "/ip4/0.0.0.0/tcp/4001"
LOOPBACK = "/ip4/127.0.0.1/tcp/4001"
PRIVATE = "/ip4/10.0.0.5/tcp/4001"


def _new_pid() -> ID:
    return ID.from_pubkey(create_new_key_pair().public_key)


def _config(listen=("/ip4/0.0.0.0/tcp/4001",), bootstrap=(), allow=None) -> NetworkConfig:
    return NetworkConfig(
        network_id="addr-policy-test",
        listen_addrs=[multiaddr.Multiaddr(a) for a in listen],
        bootstrap_peers=list(bootstrap),
        allow_private_peer_addrs=allow,
        genesis_hash="g",
    )


def _boot_config(boot: ID, addr: str = PUBLIC, allow=None) -> NetworkConfig:
    return _config(bootstrap=[BootstrapPeer(str(boot), [multiaddr.Multiaddr(addr)])], allow=allow)


def _peerstore(config: NetworkConfig) -> FilteringPeerStore:
    return FilteringPeerStore(PeerAddrPolicy.from_config(config))


def _host_with(peerstore: PeerStore) -> MagicMock:
    host = MagicMock()
    host.get_peerstore.return_value = peerstore
    return host


def _stored(peerstore: PeerStore, pid: ID):
    try:
        return [str(a) for a in peerstore.addrs(pid)]
    except Exception:
        return []


@pytest.mark.parametrize(
    "addr,public",
    [
        (PUBLIC, True),
        (UNSPECIFIED, False),
        (LOOPBACK, False),
        (PRIVATE, False),
        ("/ip4/192.168.1.2/tcp/4001", False),
        ("/ip4/169.254.1.1/tcp/4001", False),
        ("/ip6/::/tcp/4001", False),
        ("/ip6/::1/tcp/4001", False),
        ("/ip6/fd00::1/tcp/4001", False),
        ("/ip6/fe80::1/tcp/4001", False),
        ("/ip6/::ffff:127.0.0.1/tcp/4001", False),
        ("/ip6/2a00:1450:4001::1/tcp/4001", True),
        ("/dns4/boot.example.org/tcp/4001", True),
    ],
)
def test_is_public_addr(addr, public):
    assert is_public_addr(addr) is public


def test_public_node_refuses_non_public_learned_addrs():
    policy = PeerAddrPolicy.from_config(_config())
    assert policy.allow_private is False
    pid = _new_pid()
    kept = policy.filter(pid, [UNSPECIFIED, LOOPBACK, PRIVATE, PUBLIC, "not an addr"])
    assert [str(a) for a in kept] == [PUBLIC]


def test_loopback_listener_means_local_network():
    policy = PeerAddrPolicy.from_config(_config(listen=["/ip4/127.0.0.1/tcp/0"]))
    assert policy.allow_private is True
    assert [str(a) for a in policy.filter(_new_pid(), [LOOPBACK, PRIVATE])] == [LOOPBACK, PRIVATE]


def test_unparsable_addrs_are_not_usable():
    cfg = SimpleNamespace(
        listen_addrs=["not an addr"],
        bootstrap_peers=[{"peer_id": str(_new_pid()), "addrs": ["not an addr"]}],
        dht_bootstrap_peers=[{"addrs": [PUBLIC]}],
    )
    policy = PeerAddrPolicy.from_config(cfg)
    assert policy.allow_private is False
    assert policy.is_usable(_new_pid(), "not an addr") is False


def test_explicit_setting_wins_over_auto():
    cfg = _config(listen=["/ip4/127.0.0.1/tcp/0"], allow=False)
    assert PeerAddrPolicy.from_config(cfg).allow_private is False
    assert PeerAddrPolicy.from_config(_config(allow=True)).allow_private is True


def test_configured_bootstrap_private_addr_stays_usable():
    boot = _new_pid()
    policy = PeerAddrPolicy.from_config(_boot_config(boot, PRIVATE, allow=False))
    assert policy.is_usable(boot, PRIVATE)
    assert policy.is_usable(boot, f"{PRIVATE}/p2p/{boot}")
    assert not policy.is_usable(boot, LOOPBACK)
    assert not policy.is_usable(_new_pid(), PRIVATE)


def test_configured_bootstrap_addr_with_p2p_suffix_stays_usable():
    boot = _new_pid()
    policy = PeerAddrPolicy.from_config(_boot_config(boot, f"{PRIVATE}/p2p/{boot}", allow=False))
    assert policy.is_usable(boot, PRIVATE)
    assert policy.is_usable(boot, f"{PRIVATE}/p2p/{boot}")
    assert not policy.is_usable(_new_pid(), PRIVATE)


@pytest.mark.parametrize(
    "raw,expected",
    [("true", True), ("1", True), ("false", False), ("auto", None), ("", None)],
)
def test_allow_private_peer_addrs_env_parse(monkeypatch, raw, expected):
    import config

    monkeypatch.setenv("TAU_ALLOW_PRIVATE_PEER_ADDRS", raw)
    assert config._overrides_from_env()["network"]["allow_private_peer_addrs"] is expected


def test_allow_private_peer_addrs_env_refuses_an_unknown_text(monkeypatch):
    import config
    from errors import ConfigurationError

    monkeypatch.setenv("TAU_ALLOW_PRIVATE_PEER_ADDRS", "ture")
    with pytest.raises(
        ConfigurationError, match="environment variable TAU_ALLOW_PRIVATE_PEER_ADDRS:"
    ):
        config._overrides_from_env()


def test_peerstore_stores_only_usable_addrs():
    peerstore = _peerstore(_config())
    pid = _new_pid()
    peerstore.add_addr(pid, multiaddr.Multiaddr(UNSPECIFIED), 600)
    assert _stored(peerstore, pid) == []
    peerstore.add_addrs(pid, [multiaddr.Multiaddr(a) for a in (LOOPBACK, PUBLIC)], 600)
    assert _stored(peerstore, pid) == [PUBLIC]


@pytest.mark.trio
async def test_host_manager_uses_filtering_peerstore():
    manager = HostManager(_config(listen=["/ip4/0.0.0.0/tcp/0"]))
    await manager.start()
    assert isinstance(manager.host.get_peerstore(), FilteringPeerStore)


def _identify(*addrs: str) -> Identify:
    return Identify(listen_addrs=[multiaddr.Multiaddr(a).to_bytes() for a in addrs])


@pytest.mark.trio
async def test_identify_with_unspecified_addr_stores_no_such_addr():
    peer = _new_pid()
    peerstore = _peerstore(_config())
    peerstore.add_addrs(peer, [multiaddr.Multiaddr(OTHER_PUBLIC)], 600)
    await update_peerstore_from_identify(peerstore, peer, _identify(UNSPECIFIED, LOOPBACK))
    assert _stored(peerstore, peer) == []


@pytest.mark.trio
async def test_identify_keeps_configured_bootstrap_addr_first():
    boot = _new_pid()
    peerstore = _peerstore(_boot_config(boot))
    peerstore.add_addrs(boot, [multiaddr.Multiaddr(PUBLIC)], 86400)
    await update_peerstore_from_identify(peerstore, boot, _identify(UNSPECIFIED, OTHER_PUBLIC))
    assert _stored(peerstore, boot) == [PUBLIC, OTHER_PUBLIC]


def test_clear_addrs_keeps_only_configured_bootstrap_addrs():
    boot, other = _new_pid(), _new_pid()
    peerstore = _peerstore(_boot_config(boot))
    peerstore.add_addrs(boot, [multiaddr.Multiaddr(OTHER_PUBLIC)], 600)
    peerstore.add_addrs(other, [multiaddr.Multiaddr(OTHER_PUBLIC)], 600)
    peerstore.clear_addrs(boot)
    peerstore.clear_addrs(other)
    assert _stored(peerstore, boot) == [PUBLIC]
    assert _stored(peerstore, other) == []


def test_peer_gossip_ingest_stores_only_public_addrs():
    peerstore = _peerstore(_config())
    host_manager = MagicMock()
    host_manager.host = _host_with(peerstore)
    discovery = DiscoveryManager(_config(), host_manager, MagicMock())
    bad, loop, good = _new_pid(), _new_pid(), _new_pid()

    discovery.ingest_peer_entries(
        [
            {"peer_id": str(bad), "addrs": [UNSPECIFIED]},
            {"peer_id": str(loop), "addrs": [LOOPBACK]},
            {"peer_id": str(good), "addrs": [UNSPECIFIED, PUBLIC]},
        ],
        "peer_gossip",
    )

    assert _stored(peerstore, bad) == []
    assert _stored(peerstore, loop) == []
    assert _stored(peerstore, good) == [PUBLIC]


def test_persisted_unspecified_addr_is_not_loaded():
    peerstore = _peerstore(_config())
    bad, good = _new_pid(), _new_pid()
    persistence = MagicMock()
    persistence.load.return_value = {str(bad): [UNSPECIFIED], str(good): [UNSPECIFIED, PUBLIC]}

    seed_peerstore_persisted(_host_with(peerstore), persistence)

    assert _stored(peerstore, bad) == []
    assert _stored(peerstore, good) == [PUBLIC]


def _service(config: NetworkConfig) -> NetworkService:
    import trio

    svc = object.__new__(NetworkService)
    svc._config = config
    svc._addr_policy = PeerAddrPolicy.from_config(config)
    svc._runner_stop = trio.Event()
    svc._dht_manager = MagicMock()
    svc._dht_manager.dht = None
    return svc


@pytest.mark.trio
async def test_opportunistic_seed_drops_loopback_of_public_peer():
    # A plain PeerStore: the call site filters, because the routing table
    # keeps its own copy of the addrs.
    peerstore = PeerStore()
    host = _host_with(peerstore)
    svc = _service(_config())
    pid = _new_pid()
    with patch.object(NetworkService, "host", new=property(lambda self: host)):
        await NetworkService._opportunistic_seed_peer(svc, pid, [LOOPBACK, PUBLIC])
    assert _stored(peerstore, pid) == [PUBLIC]


async def _dial_bootstrap(config: NetworkConfig, peerstore: FilteringPeerStore, boot: ID, configured):
    host = _host_with(peerstore)
    seen = {}

    async def connect(peer_info):
        seen["dial_order"] = _stored(peerstore, peer_info.peer_id)

    host.connect = connect
    svc = _service(config)
    with patch.object(NetworkService, "host", new=property(lambda self: host)), \
         patch.object(NetworkService, "get_id", lambda self: "self-id"):
        await NetworkService._connect_to_bootstrap_peer(
            svc, {"peer_id": str(boot), "addrs": list(configured)}
        )
    return seen["dial_order"]


@pytest.mark.trio
async def test_bootstrap_dial_uses_configured_addr_first_after_identify():
    boot = _new_pid()
    config = _boot_config(boot)
    peerstore = _peerstore(config)
    await update_peerstore_from_identify(peerstore, boot, _identify(UNSPECIFIED, OTHER_PUBLIC))

    order = await _dial_bootstrap(config, peerstore, boot, [PUBLIC])
    assert order == [PUBLIC, OTHER_PUBLIC]


@pytest.mark.trio
async def test_bootstrap_dial_at_configured_private_addr():
    boot = _new_pid()
    config = _boot_config(boot, PRIVATE, allow=False)
    peerstore = _peerstore(config)
    peerstore.add_addrs(boot, [multiaddr.Multiaddr(LOOPBACK)], 600)
    order = await _dial_bootstrap(config, peerstore, boot, [PRIVATE])
    assert order == [PRIVATE]


def _own_host(*bound: str) -> MagicMock:
    host = MagicMock()
    host.get_id.return_value = _new_pid()
    host.get_addrs.return_value = [multiaddr.Multiaddr(a) for a in bound]
    return host


def _advertised(config: NetworkConfig, host: MagicMock):
    svc = _service(config)
    with patch.object(NetworkService, "host", new=property(lambda self: host)):
        return NetworkService._self_advertised_addrs(svc)


def test_node_on_unspecified_addr_without_announce_sends_no_addr():
    assert _advertised(_config(), _own_host(UNSPECIFIED, LOOPBACK)) == []


def test_node_sends_its_announce_addr():
    config = _config()
    config.announce_addrs = [multiaddr.Multiaddr(PUBLIC)]
    assert _advertised(config, _own_host(UNSPECIFIED)) == [PUBLIC]


def test_node_sends_its_public_bound_addr():
    assert _advertised(_config(), _own_host(UNSPECIFIED, PUBLIC)) == [PUBLIC]


def test_local_network_node_sends_its_private_addr():
    assert _advertised(_config(listen=(PRIVATE,)), _own_host(PRIVATE)) == [PRIVATE]


def test_handshake_dht_peers_hold_only_usable_addrs():
    svc = _service(_config())
    mixed, local_only = _new_pid(), _new_pid()
    bucket = SimpleNamespace(peers=[
        PeerInfo(mixed, [multiaddr.Multiaddr(UNSPECIFIED), multiaddr.Multiaddr(PUBLIC)]),
        PeerInfo(local_only, [multiaddr.Multiaddr(LOOPBACK)]),
    ])
    svc._dht_manager = MagicMock()
    svc._dht_manager.routing_table.buckets = [bucket]
    svc._dht_manager.dht.value_store.get.return_value = None
    host = _own_host(UNSPECIFIED)
    with patch.object(NetworkService, "host", new=property(lambda self: host)), \
         patch.object(NetworkService, "get_id", lambda self: host.get_id()):
        payload = NetworkService._build_handshake_payload(svc)
    assert payload["dht_peers"] == [{"peer_id": str(mixed), "addrs": [PUBLIC]}]


def test_dht_self_provider_entry_holds_only_usable_addrs():
    from network.dht_manager import DHTManager

    dm = DHTManager(_config())
    dm._dht = MagicMock()
    dm._host = _own_host(UNSPECIFIED, PUBLIC)
    assert dm.put_record_sync(b"state:abc", b"v")
    (_, provider), _ = dm._dht.provider_store.add_provider.call_args
    assert [str(a) for a in provider.addrs] == [PUBLIC]


def _dns_boot_config(*addrs: str, allow=None) -> NetworkConfig:
    return _config(
        bootstrap=[BootstrapPeer(str(_new_pid()), [multiaddr.Multiaddr(a) for a in addrs])], allow=allow
    )


def _resolver(table):
    calls = []

    def resolve(name, family):
        calls.append((name, family))
        if name not in table:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return table[name]

    resolve.calls = calls
    return resolve


def _policy_lines(caplog, level):
    return [
        r.getMessage() for r in caplog.records
        if r.name == "network.peer_addrs" and r.levelno == level
    ]


@pytest.mark.parametrize(
    "addr,family,ip",
    [
        ("/dns4/bootnode/tcp/4001", socket.AF_INET, "172.18.0.2"),
        ("/dns6/bootnode/tcp/4001", socket.AF_INET6, "fd00::2"),
        ("/dns/bootnode/tcp/4001", socket.AF_UNSPEC, "172.18.0.2"),
    ],
)
def test_dns_bootstrap_name_at_private_ip_means_local_network(caplog, addr, family, ip):
    caplog.set_level(logging.INFO, logger="network.peer_addrs")
    resolve = _resolver({"bootnode": ["not an ip", ip]})
    policy = PeerAddrPolicy.from_config(_dns_boot_config(addr), resolve=resolve)
    assert policy.allow_private is True
    assert resolve.calls == [("bootnode", family)]
    assert _policy_lines(caplog, logging.INFO) == [
        f"Peer addr policy allow_private=True (bootstrap address {addr} resolves to {ip})"
    ]


def test_dns_bootstrap_name_at_public_ip_keeps_public_policy(caplog):
    caplog.set_level(logging.INFO, logger="network.peer_addrs")
    resolve = _resolver({"boot.example.org": ["34.251.82.246"]})
    policy = PeerAddrPolicy.from_config(_dns_boot_config("/dns4/boot.example.org/tcp/4001"), resolve=resolve)
    assert policy.allow_private is False
    assert _policy_lines(caplog, logging.WARNING) == []
    assert _policy_lines(caplog, logging.INFO) == [
        "Peer addr policy allow_private=False (no private listen or bootstrap address)"
    ]


def test_unresolved_bootstrap_name_logs_a_warning(caplog):
    caplog.set_level(logging.INFO, logger="network.peer_addrs")
    resolve = _resolver({})
    policy = PeerAddrPolicy.from_config(_dns_boot_config("/dns4/bootnode/tcp/4001"), resolve=resolve)
    assert policy.allow_private is False
    assert _policy_lines(caplog, logging.WARNING) == [
        "Bootstrap name bootnode does not resolve; peer addr policy allow_private=False"
    ]


def test_private_ip_bootstrap_after_a_dns_addr_decides_with_no_lookup(caplog):
    caplog.set_level(logging.INFO, logger="network.peer_addrs")
    resolve = _resolver({})
    cfg = _dns_boot_config("/dns4/bootnode/tcp/4001", PRIVATE)
    assert PeerAddrPolicy.from_config(cfg, resolve=resolve).allow_private is True
    assert resolve.calls == []
    assert _policy_lines(caplog, logging.WARNING) == []
    assert _policy_lines(caplog, logging.INFO) == [
        f"Peer addr policy allow_private=True (bootstrap address {PRIVATE})"
    ]


def test_hung_resolver_is_bounded(caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger="network.peer_addrs")
    monkeypatch.setattr(peer_addrs, "BOOTSTRAP_RESOLVE_TIMEOUT", 0.2)
    release = threading.Event()

    def hung(name, family):
        release.wait(10)
        return ["172.18.0.2"]

    started = time.monotonic()
    try:
        policy = PeerAddrPolicy.from_config(_dns_boot_config("/dns4/bootnode/tcp/4001"), resolve=hung)
        elapsed = time.monotonic() - started
    finally:
        release.set()
    assert policy.allow_private is False
    assert elapsed < 0.2 + 1
    assert _policy_lines(caplog, logging.WARNING) == [
        "Bootstrap name bootnode does not resolve within 0.2 s; peer addr policy allow_private=False"
    ]


def test_hung_name_does_not_hide_a_later_private_name(monkeypatch):
    monkeypatch.setattr(peer_addrs, "BOOTSTRAP_RESOLVE_TIMEOUT", 0.2)
    release = threading.Event()

    def resolve(name, family):
        if name == "hung":
            release.wait(10)
        return ["172.18.0.2"]

    cfg = _dns_boot_config("/dns4/hung/tcp/4001", "/dns4/bootnode/tcp/4001")
    try:
        policy = PeerAddrPolicy.from_config(cfg, resolve=resolve)
    finally:
        release.set()
    assert policy.allow_private is True


@pytest.mark.parametrize("allow", [True, False])
def test_explicit_setting_does_not_resolve(caplog, allow):
    caplog.set_level(logging.INFO, logger="network.peer_addrs")

    def resolve(name, family):
        raise AssertionError("resolver called")

    policy = PeerAddrPolicy.from_config(_dns_boot_config("/dns4/bootnode/tcp/4001", allow=allow), resolve=resolve)
    assert policy.allow_private is allow
    assert _policy_lines(caplog, logging.INFO) == [
        f"Peer addr policy allow_private={allow} (setting TAU_ALLOW_PRIVATE_PEER_ADDRS)"
    ]


def test_listen_addr_reason():
    with patch("network.peer_addrs.logger") as log:
        PeerAddrPolicy.from_config(_config(listen=[LOOPBACK]))
    log.info.assert_called_once_with(
        "Peer addr policy allow_private=%s (%s)", True, f"listen address {LOOPBACK}"
    )


def test_default_resolver_raises_oserror_for_a_bad_name(monkeypatch):
    def bad_name(*args, **kwargs):
        raise UnicodeError("label too long")

    monkeypatch.setattr(peer_addrs.socket, "getaddrinfo", bad_name)
    with pytest.raises(OSError):
        peer_addrs._resolve_ips("x", socket.AF_INET)


@pytest.mark.trio
async def test_node_start_decides_and_logs_one_time(caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger="network.peer_addrs")
    calls = []

    def getaddrinfo(name, port, family=0, type=0, *args):
        calls.append(name)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.18.0.2", 0))]

    monkeypatch.setattr(peer_addrs.socket, "getaddrinfo", getaddrinfo)
    cfg = _dns_boot_config("/dns4/bootnode/tcp/4001")
    cfg.listen_addrs = [multiaddr.Multiaddr("/ip4/0.0.0.0/tcp/0")]
    svc = NetworkService(cfg)
    await svc._host_manager.start()
    assert svc._host_manager.host.get_peerstore().addr_policy is svc._addr_policy
    assert svc._dht_manager._addr_policy is svc._addr_policy
    assert svc._addr_policy.allow_private is True
    assert calls == ["bootnode"]
    assert len(_policy_lines(caplog, logging.INFO)) == 1


async def _identify_listen_addrs(config: NetworkConfig, *bound: str):
    manager = HostManager(config)
    await manager.start()
    host = manager.host
    with patch.object(host, "get_transport_addrs", return_value=[multiaddr.Multiaddr(a) for a in bound]):
        message = _mk_identify_protobuf(host, None)
    return [str(multiaddr.Multiaddr(a)).split("/p2p/", 1)[0] for a in message.listen_addrs], message


@pytest.mark.trio
async def test_identify_of_node_with_public_bound_addr_sends_only_that_addr():
    sent, _ = await _identify_listen_addrs(_config(), UNSPECIFIED, LOOPBACK, PRIVATE, PUBLIC)
    assert sent == [PUBLIC]


@pytest.mark.trio
async def test_identify_sends_the_announce_addr():
    config = _config()
    config.announce_addrs = [multiaddr.Multiaddr(OTHER_PUBLIC)]
    sent, _ = await _identify_listen_addrs(config, UNSPECIFIED, PUBLIC)
    assert sent == [OTHER_PUBLIC]


@pytest.mark.trio
async def test_identify_skips_an_announce_item_that_does_not_parse(caplog):
    config = _config()
    config.announce_addrs = ["not-a-multiaddr", OTHER_PUBLIC]
    sent, _ = await _identify_listen_addrs(config, UNSPECIFIED, PUBLIC)
    assert sent == [OTHER_PUBLIC]
    assert "not-a-multiaddr" in caplog.text


@pytest.mark.trio
async def test_identify_with_no_parsable_announce_item_sends_usable_bound_addrs():
    config = _config()
    config.announce_addrs = ["not-a-multiaddr"]
    sent, _ = await _identify_listen_addrs(config, UNSPECIFIED, PUBLIC)
    assert sent == [PUBLIC]


@pytest.mark.trio
async def test_identify_without_usable_addr_sends_transport_addrs_that_receiver_drops():
    sent, message = await _identify_listen_addrs(_config(), UNSPECIFIED, LOOPBACK)
    assert sent == [UNSPECIFIED, LOOPBACK]
    sender = _new_pid()
    receiver_store = _peerstore(_config(listen=(PUBLIC,)))
    await update_peerstore_from_identify(receiver_store, sender, message)
    assert _stored(receiver_store, sender) == []


@pytest.mark.trio
@pytest.mark.parametrize("listen,allow", [((PRIVATE,), None), ((UNSPECIFIED,), True)])
async def test_identify_of_local_network_node_keeps_private_addrs(listen, allow):
    sent, _ = await _identify_listen_addrs(_config(listen=listen, allow=allow), PRIVATE, LOOPBACK)
    assert sent == [PRIVATE, LOOPBACK]
