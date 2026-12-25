"""Environment-aware configuration for the Tau Testnet server."""
from __future__ import annotations

import copy
import json
import logging
import math
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from errors import ConfigurationError


# Input files of the checkout, for example genesis.json and test_miner.key.
CHECKOUT_DATA_DIR = os.path.join(os.path.dirname(__file__), "data")


def _data_dir_from_env() -> str:
    return os.environ.get("TAU_DATA_DIR") or CHECKOUT_DATA_DIR


# Node state: status file, watchdog log, peerstore and identity key.
# TAU_DATA_DIR gives each node of one checkout its own folder.
DATA_DIR = _data_dir_from_env()
# Local-only (gitignored) directory holding throwaway test-miner keys
# (test_miner.key/.pub) and a matching local genesis. The "test" environment
# sources its miner identity from here so the mining/governance E2E suites can
# sign real blocks. On a fresh checkout / CI where data_local/ is absent the
# key loaders return None (MINER_PRIVKEY unset) and those tests skip cleanly.
DATA_LOCAL_DIR = os.path.join(os.path.dirname(__file__), "data_local")
DEFAULT_PROD_DB_PATH = "node.db"
DEFAULT_BOOTSTRAP_REDIAL_INTERVAL = 60.0
DEFAULT_HEAD_REANNOUNCE_INTERVAL = 10.0
DEFAULT_RATE_LIMIT_PER_PEER = 2.0
DEFAULT_BURST_PER_PEER = 10.0
DEFAULT_MEMPOOL_RULE_LANE_MAX_FRACTION = 0.1


def force_test_requested() -> bool:
    """True when TAU_FORCE_TEST asks for the mock engine. Only "1" counts."""
    return os.environ.get("TAU_FORCE_TEST") == "1"


def runtime_env() -> str:
    """The one reader of the env for the rules of the test mode."""
    return settings.env


def mock_engine_enabled() -> bool:
    """True when the manager runs the mock Tau engine: "1" and TAU_ENV=test."""
    return force_test_requested() and runtime_env() == "test"


@dataclass
class ServerSettings:
    host: str = "127.0.0.1"
    port: int = 65432
    buffer_size: int = 1024
    # Upper bound on a single newline-delimited RPC command the TCP handler will
    # buffer before rejecting (anti-DoS: a client that never sends a delimiter
    # cannot grow the buffer without limit). 4 MiB matches the CLI client's
    # read-side cap in tau_testnet_cli/rpc.py.
    max_rpc_command_bytes: int = 4 * 1024 * 1024

    def validate(self) -> None:
        if not self.host:
            raise ConfigurationError(f"Server host must be provided ({_env_name('server', 'host')}).")
        if not (0 <= self.port <= 65535):
            raise ConfigurationError(f"Invalid server port: {self.port} ({_env_name('server', 'port')})")
        if self.buffer_size <= 0:
            raise ConfigurationError(
                f"Buffer size must be positive ({_env_name('server', 'buffer_size')})."
            )
        if self.max_rpc_command_bytes < self.buffer_size:
            raise ConfigurationError(
                f"max_rpc_command_bytes must be >= buffer_size "
                f"({_env_name('server', 'max_rpc_command_bytes')}, "
                f"{_env_name('server', 'buffer_size')})."
            )


@dataclass
class TauSettings:
    program_file: str = 'genesis.tau'
    ready_signal: str = "Execution step: 0"
    comm_debug_path: Optional[str] = None

    def validate(self) -> None:
        if not self.program_file:
            raise ConfigurationError(
                f"Tau program file path must be provided ({_env_name('tau', 'program_file')})."
            )
        if not self.ready_signal:
            raise ConfigurationError(
                f"Tau ready signal must be provided ({_env_name('tau', 'ready_signal')})."
            )


@dataclass
class TimeoutSettings:
    process_timeout: int = 120
    comm_timeout: int = 60
    client_wait_timeout: int = 10
    shutdown_timeout: int = 1
    # Below the shipped client's socket timeout (tau_testnet_cli.rpc.DEFAULT_TIMEOUT = 75s),
    # or the client gives up before the structured ADMISSION_TIMEOUT arrives.
    # tau_native.admission_compile_timeout also caps it at comm_timeout.
    admission_budget: int = 60
    # Per Tau request while this node builds a block, so one slow transaction is
    # deferred instead of stalling the miner. Other requests get the worker
    # request ceiling.
    mining_budget: int = 60
    # Per Tau request while applying a received block; below mining_budget it
    # would refuse an honest miner's block.
    validation_ceiling: int = 600
    # Per request to a Tau worker that has no own limit: genesis, replays and
    # block-level work. None takes effective_worker_request_ceiling, so a raised
    # validation_ceiling alone never makes a node refuse to start.
    worker_request_ceiling: Optional[int] = None

    @property
    def effective_worker_request_ceiling(self) -> int:
        """The set value, else three validation ceilings and at least 1800 s,
        for a genesis build on a busy machine."""
        if self.worker_request_ceiling is not None:
            return self.worker_request_ceiling
        return max(1800, 3 * self.validation_ceiling)

    def validate(self) -> None:
        for name, value in asdict(self).items():
            if name == "worker_request_ceiling" and value is None:
                continue
            if value <= 0:
                raise ConfigurationError(
                    f"Timeout '{name}' ({_env_name('timeouts', name)}) "
                    f"must be greater than zero (got {value})."
                )
        if self.validation_ceiling < self.mining_budget:
            raise ConfigurationError(
                f"Timeout 'validation_ceiling' ({self.validation_ceiling}) must not be "
                f"below 'mining_budget' ({self.mining_budget}) "
                f"({_env_name('timeouts', 'validation_ceiling')}, "
                f"{_env_name('timeouts', 'mining_budget')})."
            )
        if self.effective_worker_request_ceiling < self.validation_ceiling:
            raise ConfigurationError(
                f"{_env_name('timeouts', 'worker_request_ceiling')} "
                f"({self.worker_request_ceiling}) must not be below "
                f"{_env_name('timeouts', 'validation_ceiling')} ({self.validation_ceiling})."
            )


@dataclass
class DatabaseSettings:
    path: str = DEFAULT_PROD_DB_PATH

    def validate(self) -> None:
        if not self.path:
            raise ConfigurationError(
                f"Database path must be configured ({_env_name('database', 'path')})."
            )


@dataclass
class NetworkSettings:
    network_id: str = "tau-local"
    listen: List[str] = field(default_factory=lambda: ["/ip4/0.0.0.0/tcp/0"])
    bootstrap_peers: List[Dict[str, Any]] = field(default_factory=list)
    # Multiaddrs advertised to peers instead of the bound listeners; set this
    # to your public address when behind NAT/port-forwarding.
    announce_addrs: List[str] = field(default_factory=list)
    # None: allow loopback/private peer addrs only on a local network.
    allow_private_peer_addrs: Optional[bool] = None
    peerstore_path: Optional[str] = None
    # Dial no peer: no bootstrap list, no stored peer, no learned address.
    isolated: bool = False
    # Optional path to a private key file for persistent libp2p identity
    identity_key_path: Optional[str] = None

    # Connection Limits
    conn_low_water: int = 50
    conn_high_water: int = 100
    max_connections: int = 200
    rate_limit_per_peer: float = DEFAULT_RATE_LIMIT_PER_PEER
    burst_per_peer: float = DEFAULT_BURST_PER_PEER

    # Seconds between two runs of a background loop; <= 0 disables the loop.
    bootstrap_redial_interval: float = DEFAULT_BOOTSTRAP_REDIAL_INTERVAL
    head_reannounce_interval: float = DEFAULT_HEAD_REANNOUNCE_INTERVAL

    def validate(self) -> None:
        if not self.network_id:
            raise ConfigurationError(
                f"Network ID must be configured ({_env_name('network', 'network_id')})."
            )
        env_key = _env_name('network', 'bootstrap_peers')
        for peer in self.bootstrap_peers:
            if not isinstance(peer, dict):
                raise ConfigurationError(f"Bootstrap peer entries must be dictionaries ({env_key}).")
            if "peer_id" not in peer or "addrs" not in peer:
                raise ConfigurationError(f"Invalid bootstrap peer entry: {peer} ({env_key})")
            if not isinstance(peer["addrs"], list):
                raise ConfigurationError(f"Bootstrap peer addrs must be a list: {peer} ({env_key})")


@dataclass
class LoggingSettings:
    level: str = "INFO"
    format: str = "%(asctime)s %(levelname)s [%(name)s] %(message)s"
    datefmt: str = "%Y-%m-%d %H:%M:%S"

    def validate(self) -> None:
        if not self.level:
            raise ConfigurationError(
                f"Logging level must be provided ({_env_name('logging', 'level')})."
            )
        if not self.format:
            raise ConfigurationError(
                f"Logging format must be provided ({_env_name('logging', 'format')})."
            )


@dataclass
class DHTSettings:
    record_ttl: int = 24 * 60 * 60
    validator_namespaces: List[str] = field(default_factory=lambda: ["block", "tx", "state"])
    bootstrap_peers: List[Dict[str, Any]] = field(default_factory=list)

    def validate(self) -> None:
        if self.record_ttl <= 0:
            raise ConfigurationError(
                f"DHT record TTL must be positive ({_env_name('dht', 'record_ttl')})."
            )
        for namespace in self.validator_namespaces:
            if not isinstance(namespace, str) or not namespace.strip():
                raise ConfigurationError(
                    f"Invalid DHT validator namespace: {namespace!r} "
                    f"({_env_name('dht', 'validator_namespaces')})"
                )
        env_key = _env_name('dht', 'bootstrap_peers')
        for peer in self.bootstrap_peers:
            if not isinstance(peer, dict):
                raise ConfigurationError(f"DHT bootstrap peer entries must be dictionaries ({env_key}).")
            if "peer_id" not in peer or "addrs" not in peer:
                raise ConfigurationError(f"Invalid DHT bootstrap peer entry: {peer} ({env_key})")
            if not isinstance(peer["addrs"], list):
                raise ConfigurationError(f"DHT bootstrap peer addrs must be a list: {peer} ({env_key})")


@dataclass
class AuthoritySettings:
    miner_pubkey: str = (
        "a1fe40d5e4f155a1af7cb5804ec1ecba9ee3fb1f594e8a7b398b7ed69a6b0ccfd5bb6fd6d8ff965f8e1eb98d5abe7d2b"
    )
    miner_pubkeys: List[str] = field(default_factory=list)
    miner_pubkey_path: Optional[str] = None
    miner_privkey: Optional[str] = None
    miner_privkey_path: Optional[str] = field(
        default_factory=lambda: os.path.join(CHECKOUT_DATA_DIR, "test_miner.key")
    )
    block_signature_scheme: str = "bls_g2"
    state_locator_namespace: str = "state"
    mining_enabled: bool = True
    open_governance_admission: bool = False
    # Vote quorum for governance updates: "supermajority" (2/3) or "majority" (1/2 + 1).
    # Must be identical across all nodes; genesis consensus_meta may override.
    validator_vote_quorum: str = "supermajority"
    # Allow non-loopback RPC clients to invoke createblock (off for safety;
    # validators mine via the internal SoleMiner loop, never via remote RPC).
    allow_remote_createblock: bool = False
    max_mempool_txs: int = 5000
    # Signature checks a single reorg may spend re-admitting the orphaned
    # branch's transactions while holding the chain lock (~0.4 s each); the
    # rest of that branch is dropped.
    reorg_restore_max_verify: int = 64
    # Share of the mempool the slow (rule-bearing) lane may occupy. Bounds how
    # much of the queue rule work can hold, so a burst of it cannot crowd out
    # fee-paying transfers. Node-local policy: it affects which transactions
    # this node keeps, never whether a block is valid.
    mempool_rule_lane_max_fraction: float = DEFAULT_MEMPOOL_RULE_LANE_MAX_FRACTION
    # Rule-bearing transactions the block builder will pack. Only a proposer
    # hint -- the consensus-enforced ceiling is the governance-patchable
    # max_rule_txs_per_block bound into the state hash. Kept separate so an
    # operator can be more conservative than consensus requires.
    block_max_rule_txs: int = 8
    # Node-local: after this many clauses of one sender that do not build at
    # admission, the sender gets one more failed build each cooldown.
    clause_build_failures: int = 10
    clause_build_cooldown: float = 60.0

    def validate(self) -> None:
        def env(key: str) -> str:
            return _env_name("authority", key)

        if self.mining_enabled:
            # Local miner identity is required when mining
            if not (isinstance(self.miner_pubkey, str) and len(self.miner_pubkey) == 96):
                raise ConfigurationError(
                    f"Authority miner_pubkey must be a 96-character hex string ({env('miner_pubkey')})."
                )
            try:
                bytes.fromhex(self.miner_pubkey)
            except ValueError as exc:
                raise ConfigurationError(
                    f"Authority miner_pubkey must be valid hexadecimal ({env('miner_pubkey')})."
                ) from exc
        for index, pubkey in enumerate(self.miner_pubkeys):
            if not (isinstance(pubkey, str) and len(pubkey) == 96 and pubkey == pubkey.lower()):
                raise ConfigurationError(
                    f"Authority miner_pubkeys[{index}] must be a 96-character lowercase hex string "
                    f"({env('miner_pubkeys')})."
                )
            try:
                bytes.fromhex(pubkey)
            except ValueError as exc:
                raise ConfigurationError(
                    f"Authority miner_pubkeys[{index}] must be valid hexadecimal ({env('miner_pubkeys')})."
                ) from exc
        if self.miner_privkey:
            if not (isinstance(self.miner_privkey, str) and len(self.miner_privkey) == 64):
                raise ConfigurationError(
                    f"Authority miner_privkey must be a 64-character hex string ({env('miner_privkey')})."
                )
            try:
                bytes.fromhex(self.miner_privkey)
            except ValueError as exc:
                raise ConfigurationError(
                    f"Authority miner_privkey must be valid hexadecimal ({env('miner_privkey')})."
                ) from exc
        if self.miner_privkey_path is not None:
            if not isinstance(self.miner_privkey_path, str) or not self.miner_privkey_path.strip():
                raise ConfigurationError(
                    "Authority miner_privkey_path must be a non-empty string or None "
                    f"({env('miner_privkey_path')})."
                )
        if self.miner_pubkey_path is not None:
            if not isinstance(self.miner_pubkey_path, str) or not self.miner_pubkey_path.strip():
                raise ConfigurationError(
                    "Authority miner_pubkey_path must be a non-empty string or None "
                    f"({env('miner_pubkey_path')})."
                )
        if not isinstance(self.block_signature_scheme, str) or not self.block_signature_scheme:
            raise ConfigurationError(
                "Authority block_signature_scheme must be a non-empty string "
                f"({env('block_signature_scheme')})."
            )
        if not isinstance(self.state_locator_namespace, str) or not self.state_locator_namespace.strip():
            raise ConfigurationError(
                "Authority state_locator_namespace must be a non-empty string "
                f"({env('state_locator_namespace')})."
            )
        if self.validator_vote_quorum not in ("supermajority", "majority"):
            raise ConfigurationError(
                "Authority validator_vote_quorum must be 'supermajority' or 'majority' "
                f"({env('validator_vote_quorum')})."
            )
        if isinstance(self.clause_build_failures, bool) or not isinstance(
                self.clause_build_failures, int) or self.clause_build_failures < 1:
            raise ConfigurationError(
                "Authority clause_build_failures must be an integer of 1 or more "
                f"({env('clause_build_failures')})."
            )
        if isinstance(self.clause_build_cooldown, bool) or not isinstance(
                self.clause_build_cooldown, (int, float)) or not 0 < self.clause_build_cooldown < float("inf"):
            raise ConfigurationError(
                "Authority clause_build_cooldown must be a finite number above 0 "
                f"({env('clause_build_cooldown')})."
            )


@dataclass
class Settings:
    env: str
    server: ServerSettings
    tau: TauSettings
    timeouts: TimeoutSettings
    database: DatabaseSettings
    network: NetworkSettings
    dht: DHTSettings
    logging: LoggingSettings
    authority: AuthoritySettings

    def validate(self) -> None:
        self.server.validate()
        self.tau.validate()
        self.timeouts.validate()
        self.database.validate()
        self.network.validate()
        self.dht.validate()
        self.logging.validate()
        self.authority.validate()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "env": self.env,
            "server": asdict(self.server),
            "tau": asdict(self.tau),
            "timeouts": asdict(self.timeouts),
            "database": asdict(self.database),
            "network": asdict(self.network),
            "dht": asdict(self.dht),
            "logging": asdict(self.logging),
            "authority": asdict(self.authority),
        }


BASE_DEFAULTS: Dict[str, Any] = {
    "server": asdict(ServerSettings()),
    "tau": asdict(TauSettings()),
    "timeouts": asdict(TimeoutSettings()),
    "database": asdict(DatabaseSettings()),
    "network": {
        "network_id": "tau-local",
        "listen": ["/ip4/0.0.0.0/tcp/0"],
        "bootstrap_peers": [],
        "announce_addrs": [],
        "allow_private_peer_addrs": None,
        "isolated": False,
        "conn_low_water": 50,
        "conn_high_water": 100,
        "max_connections": 200,
        "rate_limit_per_peer": DEFAULT_RATE_LIMIT_PER_PEER,
        "burst_per_peer": DEFAULT_BURST_PER_PEER,
        "bootstrap_redial_interval": DEFAULT_BOOTSTRAP_REDIAL_INTERVAL,
        "head_reannounce_interval": DEFAULT_HEAD_REANNOUNCE_INTERVAL,
    },
    "dht": asdict(DHTSettings()),
    "logging": asdict(LoggingSettings()),
    "authority": asdict(AuthoritySettings()),
}

ENVIRONMENT_OVERRIDES: Dict[str, Dict[str, Any]] = {
    "development": {},
    "test": {
        "logging": {"level": "DEBUG"},
        "timeouts": {
            "process_timeout": 60,
            "comm_timeout": 60,
            "client_wait_timeout": 5,
            "shutdown_timeout": 1,
        },
        "authority": {
            "miner_pubkey_path": os.path.join(DATA_LOCAL_DIR, "test_miner.pub"),
            "miner_privkey_path": os.path.join(DATA_LOCAL_DIR, "test_miner.key"),
        },
        "network": {
            "bootstrap_peers": [],
            # Tests must not inherit the persistent peerstore default.
            "peerstore_path": None,
        },
    },
    "production": {
        "logging": {"level": "WARNING"},
        "timeouts": {
            "client_wait_timeout": 15,
            "shutdown_timeout": 5,
        },
    },
}


def finite_float_setting(raw: str) -> float:
    """A float from an environment value; it must be a finite number."""
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError(f"not a finite number: {raw!r}")
    return value


def positive_float_setting(raw: str) -> float:
    """A float from an environment value; it must be finite and above 0."""
    value = finite_float_setting(raw)
    if value <= 0:
        raise ValueError(f"not greater than 0: {raw!r}")
    return value


def burst_setting(raw: str) -> float:
    """A connection burst from an environment value; it must be finite and at least 1."""
    value = finite_float_setting(raw)
    # A connection takes 1 token, and the burst is the bucket capacity.
    if value < 1:
        raise ValueError(f"less than 1: {raw!r}")
    return value


def seconds_setting(raw: str) -> float:
    """Seconds from an environment value; it must be a finite number."""
    # trio.sleep refuses nan and never wakes from inf.
    return finite_float_setting(raw)


def lock_timeout_setting(raw: str) -> float:
    """Lock wait seconds: finite, at least 0 (0 = try-lock)."""
    value = finite_float_setting(raw)
    if value < 0:
        raise ValueError(f"less than 0: {raw!r}")
    return value


_FLAG_TEXTS = {"true": True, "1": True, "yes": True, "false": False, "0": False, "no": False}


# The [[:space:]] set of docker/entrypoint.sh, so both read a flag alike.
_FLAG_SPACE = " \t\n\r\f\v"


def flag_setting(raw: str) -> bool:
    """A flag from an environment value; an empty value is False."""
    text = raw.strip(_FLAG_SPACE).lower()
    if not text:
        return False
    if text not in _FLAG_TEXTS:
        raise ValueError(f"not one of true, 1, yes, false, 0, no: {raw!r}")
    return _FLAG_TEXTS[text]


def private_addrs_setting(raw: str) -> Optional[bool]:
    """None for an empty value or auto, else a flag."""
    if raw.strip(_FLAG_SPACE).lower() in ("", "auto"):
        return None
    return flag_setting(raw)


def peer_list_setting(raw: str) -> List[Dict[str, Any]]:
    """A JSON list of peer objects from an environment value."""
    value = json.loads(raw)
    if not isinstance(value, list):
        raise ValueError(f"not a JSON list: {raw!r}")
    for index, peer in enumerate(value):
        if not isinstance(peer, dict):
            raise ValueError(f"item {index} is not a JSON object: {peer!r}")
    return value


_ENV_VALUE_CASTERS: Dict[str, Any] = {
    "TAU_HOST": ("server", "host", str),
    "TAU_PORT": ("server", "port", int),
    "TAU_BUFFER_SIZE": ("server", "buffer_size", int),
    "TAU_MAX_RPC_COMMAND_BYTES": ("server", "max_rpc_command_bytes", int),
    "TAU_PROGRAM_FILE": ("tau", "program_file", str),
    "TAU_READY_SIGNAL": ("tau", "ready_signal", str),
    "TAU_COMM_DEBUG_PATH": ("tau", "comm_debug_path", str),
    "TAU_PROCESS_TIMEOUT": ("timeouts", "process_timeout", int),
    "TAU_COMM_TIMEOUT": ("timeouts", "comm_timeout", int),
    "TAU_ADMISSION_BUDGET": ("timeouts", "admission_budget", int),
    "TAU_MINING_BUDGET": ("timeouts", "mining_budget", int),
    "TAU_VALIDATION_CEILING": ("timeouts", "validation_ceiling", int),
    "TAU_WORKER_REQUEST_CEILING": ("timeouts", "worker_request_ceiling", int),
    "TAU_CLIENT_WAIT_TIMEOUT": ("timeouts", "client_wait_timeout", int),
    "TAU_SHUTDOWN_TIMEOUT": ("timeouts", "shutdown_timeout", int),
    "TAU_DB_PATH": ("database", "path", str),
    "TAU_NETWORK_ID": ("network", "network_id", str),
    "TAU_NETWORK_LISTEN": ("network", "listen", lambda value: [addr.strip() for addr in value.split(',') if addr.strip()]),
    "TAU_ANNOUNCE_ADDRS": ("network", "announce_addrs", lambda value: [addr.strip() for addr in value.split(',') if addr.strip()]),
    "TAU_BOOTSTRAP_PEERS": ("network", "bootstrap_peers", peer_list_setting),
    "TAU_ALLOW_PRIVATE_PEER_ADDRS": ("network", "allow_private_peer_addrs", private_addrs_setting),
    "TAU_PEERSTORE_PATH": ("network", "peerstore_path", str),
    "TAU_NETWORK_ISOLATED": ("network", "isolated", flag_setting),
    "TAU_IDENTITY_KEY_PATH": ("network", "identity_key_path", str),
    "TAU_CONN_LOW_WATER": ("network", "conn_low_water", int),
    "TAU_CONN_HIGH_WATER": ("network", "conn_high_water", int),
    "TAU_MAX_CONNECTIONS": ("network", "max_connections", int),
    "TAU_BOOTSTRAP_REDIAL_INTERVAL": ("network", "bootstrap_redial_interval", seconds_setting),
    "TAU_HEAD_REANNOUNCE_INTERVAL": ("network", "head_reannounce_interval", seconds_setting),
    "TAU_MAX_MEMPOOL_TXS": ("authority", "max_mempool_txs", int),
    "TAU_REORG_RESTORE_MAX_VERIFY": ("authority", "reorg_restore_max_verify", int),
    "TAU_MEMPOOL_RULE_LANE_MAX_FRACTION": (
        "authority",
        "mempool_rule_lane_max_fraction",
        finite_float_setting,
    ),
    "TAU_BLOCK_MAX_RULE_TXS": ("authority", "block_max_rule_txs", int),
    "TAU_CLAUSE_BUILD_FAILURES": ("authority", "clause_build_failures", int),
    "TAU_CLAUSE_BUILD_COOLDOWN": (
        "authority",
        "clause_build_cooldown",
        positive_float_setting,
    ),
    # libp2p needs a finite rate above 0 and a burst of at least 1.
    "TAU_RATE_LIMIT_PER_PEER": ("network", "rate_limit_per_peer", positive_float_setting),
    "TAU_BURST_PER_PEER": ("network", "burst_per_peer", burst_setting),
    "TAU_DHT_TTL": ("dht", "record_ttl", int),
    "TAU_DHT_VALIDATORS": (
        "dht",
        "validator_namespaces",
        lambda value: [ns.strip() for ns in value.split(',') if ns.strip()],
    ),
    "TAU_DHT_BOOTSTRAP": ("dht", "bootstrap_peers", peer_list_setting),
    "TAU_LOG_LEVEL": ("logging", "level", str),
    "TAU_LOG_FORMAT": ("logging", "format", str),
    "TAU_LOG_DATEFMT": ("logging", "datefmt", str),
    "TAU_MINER_PUBKEY": ("authority", "miner_pubkey", str),
    "TAU_MINER_PUBKEYS": (
        "authority", 
        "miner_pubkeys", 
        lambda value: [pk.strip() for pk in value.split(',') if pk.strip()]
    ),
    "TAU_MINER_PUBKEY_PATH": ("authority", "miner_pubkey_path", str),
    "TAU_MINER_PRIVKEY": ("authority", "miner_privkey", str),
    "TAU_MINER_PRIVKEY_PATH": ("authority", "miner_privkey_path", str),
    "TAU_BLOCK_SIGNATURE_SCHEME": ("authority", "block_signature_scheme", str),
    "TAU_STATE_LOCATOR_NAMESPACE": ("authority", "state_locator_namespace", str),
    "TAU_MINING_ENABLED": ("authority", "mining_enabled", flag_setting),
    "TAU_GOVERNANCE_OPEN_ADMISSION": ("authority", "open_governance_admission", flag_setting),
    "TAU_VALIDATOR_VOTE_QUORUM": ("authority", "validator_vote_quorum", str),
    "TAU_ALLOW_REMOTE_CREATEBLOCK": ("authority", "allow_remote_createblock", flag_setting),
}


def _load_miner_privkey_from_path(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except FileNotFoundError:
        return None
    except OSError as exc:
        logging.getLogger(__name__).warning("Unable to read miner key file: %s", exc)
        return None

    if not raw:
        return None

    try:
        content = raw.decode("utf-8").strip()
    except UnicodeError:
        return None

    if not content:
        return None

    if content.startswith("0x"):
        content = content[2:].strip()

    if len(content) == 64:
        try:
            bytes.fromhex(content)
            return content
        except ValueError:
            return None

    match = re.search(r"[0-9a-fA-F]{64}", content)
    if match:
        candidate = match.group(0)
        try:
            bytes.fromhex(candidate)
            return candidate
        except ValueError:
            return None
    return None


def _load_miner_pubkey_from_path(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except FileNotFoundError:
        return None
    except OSError as exc:
        logging.getLogger(__name__).warning("Unable to read miner pubkey file: %s", exc)
        return None

    if not raw:
        return None

    try:
        content = raw.decode("utf-8").strip()
    except UnicodeError:
        return None

    if not content:
        return None

    if content.startswith("0x"):
        content = content[2:].strip()

    if len(content) == 96:
        try:
            bytes.fromhex(content)
            return content
        except ValueError:
            return None

    match = re.search(r"[0-9a-fA-F]{96}", content)
    if match:
        candidate = match.group(0)
        try:
            bytes.fromhex(candidate)
            return candidate
        except ValueError:
            return None
    return None


def _deep_merge(base: Dict[str, Any], overrides: Dict[str, Any]) -> Dict[str, Any]:
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key] = _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def _env_name(section: str, key: str) -> str:
    """The environment variable that sets `key` of `section`."""
    return next(env_key for env_key, (its_section, its_key, _) in _ENV_VALUE_CASTERS.items()
                if (its_section, its_key) == (section, key))


def _coerce_env_value(env_key: str, raw: str, caster: Any) -> Any:
    try:
        return caster(raw)
    except Exception as exc:
        raise ConfigurationError(f"Failed to coerce environment variable {env_key}: {exc}") from exc


def env_value(env_key: str, caster: Any, default: Any) -> Any:
    """Return `default` when `env_key` is unset, else the value that `caster` gives.

    Raises ConfigurationError that names `env_key` when `caster` refuses the value.
    """
    raw = os.environ.get(env_key)
    if raw is None:
        return default
    return _coerce_env_value(env_key, raw, caster)


def _overrides_from_env() -> Dict[str, Any]:
    overrides: Dict[str, Any] = {}
    for env_key, (section, key, caster) in _ENV_VALUE_CASTERS.items():
        raw = os.environ.get(env_key)
        if raw is None:
            continue
        overrides.setdefault(section, {})[key] = _coerce_env_value(env_key, raw, caster)
    return overrides


def _settings_from_dict(env: str, payload: Dict[str, Any]) -> Settings:
    return Settings(
        env=env,
        server=ServerSettings(**payload["server"]),
        tau=TauSettings(**payload["tau"]),
        timeouts=TimeoutSettings(**payload["timeouts"]),
        database=DatabaseSettings(**payload["database"]),
        network=NetworkSettings(**payload["network"]),
        dht=DHTSettings(**payload["dht"]),
        logging=LoggingSettings(**payload["logging"]),
        authority=AuthoritySettings(**payload["authority"]),
    )


def load_settings(env: Optional[str] = None, overrides: Optional[Dict[str, Any]] = None) -> Settings:
    env_name = (env or os.environ.get("TAU_ENV", "development")).lower()
    base = copy.deepcopy(BASE_DEFAULTS)
    base["network"]["peerstore_path"] = os.path.join(DATA_DIR, "peerstore")
    # Persist the libp2p identity here unless --ephemeral-identity is set.
    base["network"]["identity_key_path"] = os.path.join(DATA_DIR, "identity.key")
    env_specific = ENVIRONMENT_OVERRIDES.get(env_name, {})
    base = _deep_merge(base, copy.deepcopy(env_specific))
    base = _deep_merge(base, _overrides_from_env())
    if overrides:
        base = _deep_merge(base, overrides)
    settings_obj = _settings_from_dict(env_name, base)
    if not settings_obj.authority.miner_privkey:
        settings_obj.authority.miner_privkey = _load_miner_privkey_from_path(
            settings_obj.authority.miner_privkey_path
        )
    if settings_obj.authority.miner_pubkey_path:
        pub_from_file = _load_miner_pubkey_from_path(settings_obj.authority.miner_pubkey_path)
        if pub_from_file:
            if settings_obj.authority.miner_pubkey and settings_obj.authority.miner_pubkey != pub_from_file:
                logging.getLogger(__name__).warning(
                    "Overriding miner_pubkey with value from %s", settings_obj.authority.miner_pubkey_path
                )
            settings_obj.authority.miner_pubkey = pub_from_file

    settings_obj.validate()
    
    return settings_obj


def _sync_legacy_exports(current: Settings) -> None:
    global HOST, PORT, BUFFER_SIZE, MAX_RPC_COMMAND_BYTES
    global TAU_PROGRAM_FILE, TAU_READY_SIGNAL, COMM_DEBUG_PATH
    global PROCESS_TIMEOUT, COMM_TIMEOUT, CLIENT_WAIT_TIMEOUT, SHUTDOWN_TIMEOUT, ADMISSION_BUDGET
    global MINING_BUDGET, VALIDATION_CEILING, WORKER_REQUEST_CEILING
    global STRING_DB_PATH
    global BOOTSTRAP_PEERS, NETWORK_ID, NETWORK_LISTEN, PEERSTORE_PATH, peerstore_path
    global DHT_RECORD_TTL, DHT_VALIDATOR_NAMESPACES, DHT_BOOTSTRAP_PEERS
    global LOGGING
    global MINER_PUBKEY, MINER_PUBKEYS, MINER_PRIVKEY, BLOCK_SIGNATURE_SCHEME, STATE_LOCATOR_NAMESPACE
    global OPEN_GOVERNANCE_ADMISSION
    global MAX_MEMPOOL_TXS, MEMPOOL_RULE_LANE_MAX_FRACTION, BLOCK_MAX_RULE_TXS
    global REORG_RESTORE_MAX_VERIFY

    HOST = current.server.host
    PORT = current.server.port
    BUFFER_SIZE = current.server.buffer_size
    MAX_RPC_COMMAND_BYTES = current.server.max_rpc_command_bytes

    TAU_PROGRAM_FILE = current.tau.program_file
    TAU_READY_SIGNAL = current.tau.ready_signal
    COMM_DEBUG_PATH = current.tau.comm_debug_path

    PROCESS_TIMEOUT = current.timeouts.process_timeout
    COMM_TIMEOUT = current.timeouts.comm_timeout
    CLIENT_WAIT_TIMEOUT = current.timeouts.client_wait_timeout
    SHUTDOWN_TIMEOUT = current.timeouts.shutdown_timeout
    ADMISSION_BUDGET = current.timeouts.admission_budget
    MINING_BUDGET = current.timeouts.mining_budget
    VALIDATION_CEILING = current.timeouts.validation_ceiling
    WORKER_REQUEST_CEILING = current.timeouts.effective_worker_request_ceiling

    STRING_DB_PATH = current.database.path

    NETWORK_ID = current.network.network_id
    NETWORK_LISTEN = current.network.listen
    BOOTSTRAP_PEERS = current.network.bootstrap_peers
    PEERSTORE_PATH = current.network.peerstore_path
    peerstore_path = current.network.peerstore_path

    DHT_RECORD_TTL = current.dht.record_ttl
    DHT_VALIDATOR_NAMESPACES = current.dht.validator_namespaces
    DHT_BOOTSTRAP_PEERS = current.dht.bootstrap_peers

    LOGGING = current.logging
    MINER_PUBKEY = current.authority.miner_pubkey
    MINER_PUBKEYS = list(current.authority.miner_pubkeys)
    MINER_PRIVKEY = current.authority.miner_privkey
    BLOCK_SIGNATURE_SCHEME = current.authority.block_signature_scheme
    STATE_LOCATOR_NAMESPACE = current.authority.state_locator_namespace
    OPEN_GOVERNANCE_ADMISSION = current.authority.open_governance_admission
    MAX_MEMPOOL_TXS = current.authority.max_mempool_txs
    REORG_RESTORE_MAX_VERIFY = current.authority.reorg_restore_max_verify
    MEMPOOL_RULE_LANE_MAX_FRACTION = current.authority.mempool_rule_lane_max_fraction
    BLOCK_MAX_RULE_TXS = current.authority.block_max_rule_txs


def reload_settings(env: Optional[str] = None, overrides: Optional[Dict[str, Any]] = None) -> Settings:
    global settings, DATA_DIR
    DATA_DIR = _data_dir_from_env()
    settings = load_settings(env=env or settings.env, overrides=overrides)
    _sync_legacy_exports(settings)
    return settings


def set_database_path(path: str) -> None:
    if not path:
        raise ConfigurationError("Database path cannot be empty.")
    settings.database.path = path
    settings.database.validate()
    _sync_legacy_exports(settings)


settings: Settings = load_settings()
_sync_legacy_exports(settings)

__all__ = [
    "settings",
    "reload_settings",
    "env_value",
    "force_test_requested",
    "mock_engine_enabled",
    "runtime_env",
    "seconds_setting",
    "finite_float_setting",
    "positive_float_setting",
    "burst_setting",
    "lock_timeout_setting",
    "flag_setting",
    "private_addrs_setting",
    "peer_list_setting",
    "set_database_path",
    "Settings",
    "ServerSettings",
    "TauSettings",
    "TimeoutSettings",
    "DatabaseSettings",
    "NetworkSettings",
    "DHTSettings",
    "LoggingSettings",
    "AuthoritySettings",
    "DATA_DIR",
    "CHECKOUT_DATA_DIR",
    "DEFAULT_PROD_DB_PATH",
    "HOST",
    "PORT",
    "BUFFER_SIZE",
    "MAX_RPC_COMMAND_BYTES",
    "TAU_PROGRAM_FILE",
    "TAU_READY_SIGNAL",
    "COMM_DEBUG_PATH",
    "PROCESS_TIMEOUT",
    "COMM_TIMEOUT",
    "CLIENT_WAIT_TIMEOUT",
    "SHUTDOWN_TIMEOUT",
    "ADMISSION_BUDGET",
    "MINING_BUDGET",
    "VALIDATION_CEILING",
    "WORKER_REQUEST_CEILING",
    "STRING_DB_PATH",
    "BOOTSTRAP_PEERS",
    "NETWORK_ID",
    "NETWORK_LISTEN",
    "PEERSTORE_PATH",
    "peerstore_path",
    "DHT_RECORD_TTL",
    "DHT_VALIDATOR_NAMESPACES",
    "DHT_BOOTSTRAP_PEERS",
    "LOGGING",
    "MINER_PUBKEY",
    "MINER_PUBKEYS",
    "MINER_PRIVKEY",
    "BLOCK_SIGNATURE_SCHEME",
    "STATE_LOCATOR_NAMESPACE",
    "OPEN_GOVERNANCE_ADMISSION",
    "MAX_MEMPOOL_TXS",
    "REORG_RESTORE_MAX_VERIFY",
    "MEMPOOL_RULE_LANE_MAX_FRACTION",
    "BLOCK_MAX_RULE_TXS",
    "MAX_BLOCK_FUTURE_DRIFT_SECONDS",
    "BLOCK_PRODUCTION_LOCK_TIMEOUT",
    "CHAIN_INGEST_LOCK_TIMEOUT",
]

MAX_BLOCK_FUTURE_DRIFT_SECONDS = env_value('TAU_MAX_BLOCK_FUTURE_DRIFT', int, 120)

# Seconds a block producer waits for chain_state._chain_lock before giving up.
# 0 = try-lock. The server runs a thread per RPC connection, so queueing
# producers would pin one thread each for a multi-second round, and a producer
# that lost the race has nothing useful to contribute: it returns MINING_BUSY and
# the caller (or the miner's next tick) retries against the new head.
BLOCK_PRODUCTION_LOCK_TIMEOUT = env_value('TAU_BLOCK_PRODUCTION_LOCK_TIMEOUT', lock_timeout_setting, 0.0)

# Seconds the network sync ingest waits for the same lock. Bounded so a long
# reorg cannot park trio's worker-thread pool; on timeout the batch is skipped
# and the next gossip announce re-drives the sync.
CHAIN_INGEST_LOCK_TIMEOUT = env_value('TAU_CHAIN_INGEST_LOCK_TIMEOUT', lock_timeout_setting, 30.0)
