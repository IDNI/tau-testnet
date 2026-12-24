from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

import multiaddr

from config import (
    DEFAULT_BOOTSTRAP_REDIAL_INTERVAL,
    DEFAULT_BURST_PER_PEER,
    DEFAULT_HEAD_REANNOUNCE_INTERVAL,
    DEFAULT_RATE_LIMIT_PER_PEER,
)


@dataclass
class BootstrapPeer:
    peer_id: str
    addrs: List[multiaddr.Multiaddr]


@dataclass
class NetworkConfig:
    network_id: str
    listen_addrs: List[multiaddr.Multiaddr]
    bootstrap_peers: List[BootstrapPeer] = field(default_factory=list)
    # Advertised instead of bound listeners when set (NAT/public address).
    announce_addrs: List[multiaddr.Multiaddr] = field(default_factory=list)
    # Store and dial loopback/private addrs of other peers. None: decide from
    # the listen and bootstrap addrs (see PeerAddrPolicy.from_config).
    allow_private_peer_addrs: Optional[bool] = None
    agent: str = "tau-testnet/0.1"
    genesis_hash: str = ""
    peerstore_path: Optional[str] = None
    isolated: bool = False
    # Optional raw private key bytes for persistent identity (implementation-specific)
    identity_key: Optional[bytes] = None
    
    # Connection Limits
    conn_low_water: int = 50
    conn_high_water: int = 100
    conn_grace_period: float = 20.0
    max_connections: int = 200
    rate_limit_per_peer: float = DEFAULT_RATE_LIMIT_PER_PEER
    burst_per_peer: float = DEFAULT_BURST_PER_PEER

    dht_record_ttl: int = 24 * 60 * 60
    dht_validator_namespaces: List[str] = field(default_factory=lambda: ["block", "tx", "state"])
    dht_bootstrap_peers: List[BootstrapPeer] = field(default_factory=list)
    dht_refresh_interval: float = 60.0
    dht_bucket_refresh_interval: float = 0.0
    dht_bucket_refresh_limit: int = 8
    dht_stale_peer_threshold: float = 3600.0
    gossip_health_window: float = 120.0
    dht_opportunistic_cooldown: float = 120.0
    dht_handshake_max_peers: int = 16
    dht_handshake_max_providers: int = 16
    peer_advertisement_interval: float = 180.0
    peer_advertisement_max_peers: int = 16
    peer_advertisement_recent_window: float = 600.0
    # Seconds between two runs of a background loop; <= 0 disables the loop.
    bootstrap_redial_interval: float = DEFAULT_BOOTSTRAP_REDIAL_INTERVAL
    head_reannounce_interval: float = DEFAULT_HEAD_REANNOUNCE_INTERVAL

    def __post_init__(self) -> None:
        if self.genesis_hash:
            return
        try:
            import db
            self.genesis_hash = db.get_genesis_hash()
        except Exception:
            self.genesis_hash = ""
