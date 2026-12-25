"""One rule for a bad environment value: the start stops and names the variable."""
from unittest.mock import MagicMock

import pytest
import trio

import config
from errors import ConfigurationError

INT_BAD = ["abc", "", "1.5", "nan", "inf"]
FINITE_FLOAT_BAD = ["abc", "", "nan", "NaN", "inf", "-inf", "1e999"]
POSITIVE_FLOAT_BAD = FINITE_FLOAT_BAD + ["0", "-0.0", "-1"]
BURST_BAD = POSITIVE_FLOAT_BAD + ["0.5", "1e-9", "0.999"]
JSON_BAD = [
    "abc", "", "[1", "5", "null", '"x"', '{"peer_id": "p", "addrs": []}',
    "[1]", '["x"]', "[null]", "[[]]",
]
FLAG_BAD = ["ture", "on", "off", "2", "y", "1.0", "true false", "\xa0true"]

BAD_BY_CASTER = {
    int: INT_BAD,
    config.finite_float_setting: FINITE_FLOAT_BAD,
    config.seconds_setting: FINITE_FLOAT_BAD,
    config.positive_float_setting: POSITIVE_FLOAT_BAD,
    config.burst_setting: BURST_BAD,
}
JSON_ENTRIES = {"TAU_BOOTSTRAP_PEERS", "TAU_DHT_BOOTSTRAP"}
PLAIN_FLAG_ENTRIES = {
    "TAU_NETWORK_ISOLATED",
    "TAU_MINING_ENABLED",
    "TAU_GOVERNANCE_OPEN_ADMISSION",
    "TAU_ALLOW_REMOTE_CREATEBLOCK",
}
FLAG_ENTRIES = PLAIN_FLAG_ENTRIES | {"TAU_ALLOW_PRIVATE_PEER_ADDRS"}
# Entries whose caster takes each text: a path, a name or a list.
ANY_TEXT_ENTRIES = {
    env_key
    for env_key, (_, _, caster) in config._ENV_VALUE_CASTERS.items()
    if caster is str
    or (caster not in BAD_BY_CASTER and env_key not in JSON_ENTRIES | FLAG_ENTRIES)
}


def _bad_cases():
    for env_key, (_, _, caster) in config._ENV_VALUE_CASTERS.items():
        if env_key in JSON_ENTRIES:
            bad = JSON_BAD
        elif env_key in FLAG_ENTRIES:
            bad = FLAG_BAD
        else:
            bad = BAD_BY_CASTER.get(caster, [])
        for raw in bad:
            yield env_key, raw


BAD_CASES = list(_bad_cases())


@pytest.fixture
def restore_settings(monkeypatch):
    yield
    monkeypatch.undo()
    config.reload_settings(env="test")


def test_each_number_entry_has_a_caster_that_refuses():
    lambdas = {
        env_key for env_key in ANY_TEXT_ENTRIES
        if config._ENV_VALUE_CASTERS[env_key][2] is not str
    }
    assert lambdas == {
        "TAU_NETWORK_LISTEN",
        "TAU_ANNOUNCE_ADDRS",
        "TAU_DHT_VALIDATORS",
        "TAU_MINER_PUBKEYS",
    }
    for env_key, (section, key, _) in config._ENV_VALUE_CASTERS.items():
        default = config.BASE_DEFAULTS[section].get(key)
        if isinstance(default, (int, float)) and not isinstance(default, bool):
            assert env_key not in ANY_TEXT_ENTRIES, env_key


@pytest.mark.parametrize("env_key, raw", BAD_CASES)
def test_a_bad_value_stops_the_start_with_the_variable_name(
    monkeypatch, restore_settings, env_key, raw
):
    monkeypatch.setenv(env_key, raw)
    with pytest.raises(ConfigurationError, match=f"environment variable {env_key}:"):
        config.reload_settings(env="test")


@pytest.mark.parametrize("raw", ["0", "-1"])
def test_a_rate_of_zero_or_less_stops_the_start(monkeypatch, restore_settings, raw):
    monkeypatch.setenv("TAU_RATE_LIMIT_PER_PEER", raw)
    expected = "environment variable TAU_RATE_LIMIT_PER_PEER: not greater than 0"
    with pytest.raises(ConfigurationError, match=expected):
        config.reload_settings(env="test")


@pytest.mark.parametrize("raw", ["0.5", "1e-9", "0.999", "0", "-1"])
def test_a_burst_below_one_stops_the_start(monkeypatch, restore_settings, raw):
    monkeypatch.setenv("TAU_BURST_PER_PEER", raw)
    expected = "environment variable TAU_BURST_PER_PEER: less than 1"
    with pytest.raises(ConfigurationError, match=expected):
        config.reload_settings(env="test")


@pytest.mark.parametrize("raw, expected", [("0.5", 0.5), (" 3 ", 3.0), ("1e-9", 1e-9)])
def test_a_rate_above_zero_is_kept(monkeypatch, restore_settings, raw, expected):
    monkeypatch.setenv("TAU_RATE_LIMIT_PER_PEER", raw)
    assert config.reload_settings(env="test").network.rate_limit_per_peer == expected


@pytest.mark.parametrize("raw, expected", [("1", 1.0), (" 3 ", 3.0), ("1.5", 1.5)])
def test_a_burst_of_one_or_more_is_kept(monkeypatch, restore_settings, raw, expected):
    monkeypatch.setenv("TAU_BURST_PER_PEER", raw)
    assert config.reload_settings(env="test").network.burst_per_peer == expected


def test_the_connection_grace_period_setting_is_gone(monkeypatch, restore_settings):
    import dataclasses

    from network.config import NetworkConfig

    monkeypatch.setenv("TAU_CONN_GRACE_PERIOD", "abc")
    network = config.reload_settings(env="test").network
    assert "TAU_CONN_GRACE_PERIOD" not in config._ENV_VALUE_CASTERS
    assert not hasattr(network, "conn_grace_period")
    assert "conn_grace_period" not in {f.name for f in dataclasses.fields(NetworkConfig)}


@pytest.mark.trio
@pytest.mark.parametrize("raw", ["0", "-1"])
@pytest.mark.parametrize("env_key, key, loop", [
    ("TAU_BOOTSTRAP_REDIAL_INTERVAL", "bootstrap_redial_interval", "_bootstrap_redial_loop"),
    ("TAU_HEAD_REANNOUNCE_INTERVAL", "head_reannounce_interval", "_head_reannounce_loop"),
])
async def test_a_loop_interval_of_zero_or_less_stops_the_loop(
    monkeypatch, restore_settings, env_key, key, loop, raw
):
    from network.service import NetworkService

    monkeypatch.setenv(env_key, raw)
    interval = getattr(config.reload_settings(env="test").network, key)
    assert interval == float(raw)
    svc = object.__new__(NetworkService)
    svc._config = MagicMock()
    setattr(svc._config, key, interval)
    # An enabled loop never returns, so the bound turns it into a failure.
    with trio.fail_after(2):
        await getattr(NetworkService, loop)(svc)


FLAG_VALID = [
    ("true", True), ("1", True), ("yes", True),
    ("TRUE", True), (" Yes ", True), ("tRuE\n", True),
    ("false", False), ("0", False), ("no", False),
    ("FALSE", False), (" No ", False), ("\t0 ", False),
]


@pytest.mark.parametrize("raw, expected", FLAG_VALID + [("", False), ("  ", False)])
@pytest.mark.parametrize("env_key", sorted(PLAIN_FLAG_ENTRIES))
def test_a_valid_flag_text_gives_its_value(monkeypatch, restore_settings, env_key, raw, expected):
    section, key, _ = config._ENV_VALUE_CASTERS[env_key]
    monkeypatch.setenv(env_key, raw)
    loaded = config.reload_settings(env="test")
    assert getattr(getattr(loaded, section), key) is expected


@pytest.mark.parametrize(
    "raw, expected",
    FLAG_VALID + [("", None), (" ", None), ("auto", None), (" AUTO ", None)],
)
def test_a_valid_private_addrs_text_gives_its_value(monkeypatch, restore_settings, raw, expected):
    monkeypatch.setenv("TAU_ALLOW_PRIVATE_PEER_ADDRS", raw)
    assert config.reload_settings(env="test").network.allow_private_peer_addrs is expected


PEER = {"peer_id": "12D3KooWExample", "addrs": ["/ip4/10.0.0.1/tcp/4001"]}


@pytest.mark.parametrize("raw, expected", [
    ("[]", []),
    (' [ ] ', []),
    ('[{"peer_id": "12D3KooWExample", "addrs": ["/ip4/10.0.0.1/tcp/4001"]}]', [PEER]),
])
@pytest.mark.parametrize("env_key", sorted(JSON_ENTRIES))
def test_a_valid_peer_list_gives_the_same_value(monkeypatch, restore_settings, env_key, raw, expected):
    section, key, _ = config._ENV_VALUE_CASTERS[env_key]
    monkeypatch.setenv(env_key, raw)
    assert getattr(getattr(config.reload_settings(env="test"), section), key) == expected


# (variable, value that the caster takes and validate() refuses, more env)
RANGE_CASES = [
    ("TAU_HOST", "", {}),
    ("TAU_PORT", "-1", {}),
    ("TAU_PORT", "65536", {}),
    ("TAU_BUFFER_SIZE", "0", {}),
    ("TAU_MAX_RPC_COMMAND_BYTES", "10", {}),
    ("TAU_BUFFER_SIZE", "8192", {"TAU_MAX_RPC_COMMAND_BYTES": "4096"}),
    ("TAU_PROGRAM_FILE", "", {}),
    ("TAU_READY_SIGNAL", "", {}),
    ("TAU_PROCESS_TIMEOUT", "0", {}),
    ("TAU_COMM_TIMEOUT", "-1", {}),
    ("TAU_ADMISSION_BUDGET", "0", {}),
    ("TAU_MINING_BUDGET", "0", {}),
    ("TAU_VALIDATION_CEILING", "0", {}),
    ("TAU_CLIENT_WAIT_TIMEOUT", "0", {}),
    ("TAU_SHUTDOWN_TIMEOUT", "0", {}),
    ("TAU_WORKER_REQUEST_CEILING", "0", {}),
    ("TAU_VALIDATION_CEILING", "30", {}),
    ("TAU_MINING_BUDGET", "700", {}),
    ("TAU_WORKER_REQUEST_CEILING", "100", {}),
    ("TAU_DB_PATH", "", {}),
    ("TAU_NETWORK_ID", "", {}),
    ("TAU_BOOTSTRAP_PEERS", "[{}]", {}),
    ("TAU_BOOTSTRAP_PEERS", '[{"peer_id": "p", "addrs": "a"}]', {}),
    ("TAU_DHT_BOOTSTRAP", '[{"addrs": []}]', {}),
    ("TAU_DHT_BOOTSTRAP", '[{"peer_id": "p", "addrs": "a"}]', {}),
    ("TAU_LOG_LEVEL", "", {}),
    ("TAU_LOG_FORMAT", "", {}),
    ("TAU_DHT_TTL", "0", {}),
    # Valid hex of the wrong length, so only the length check refuses it.
    ("TAU_MINER_PUBKEY", "ab" * 47, {"TAU_MINER_PUBKEY_PATH": "/nonexistent/miner.pub"}),
    ("TAU_MINER_PUBKEY", "zz" * 48, {"TAU_MINER_PUBKEY_PATH": "/nonexistent/miner.pub"}),
    ("TAU_MINER_PUBKEYS", "abc", {}),
    ("TAU_MINER_PUBKEYS", "zz" * 48, {}),
    ("TAU_MINER_PRIVKEY", "ab" * 31, {}),
    ("TAU_MINER_PRIVKEY", "zz" * 32, {}),
    ("TAU_MINER_PRIVKEY_PATH", " ", {}),
    ("TAU_MINER_PUBKEY_PATH", " ", {}),
    ("TAU_BLOCK_SIGNATURE_SCHEME", "", {}),
    ("TAU_STATE_LOCATOR_NAMESPACE", " ", {}),
    ("TAU_VALIDATOR_VOTE_QUORUM", "all", {}),
    ("TAU_CLAUSE_BUILD_FAILURES", "0", {}),
]


@pytest.mark.parametrize(
    "env_key, raw, more", RANGE_CASES, ids=[f"{c[0]}={c[1]!r}" for c in RANGE_CASES]
)
def test_a_range_check_names_the_variable(monkeypatch, restore_settings, env_key, raw, more):
    monkeypatch.setenv(env_key, raw)
    for name, value in more.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(ConfigurationError, match=rf"\b{env_key}\b") as info:
        config.reload_settings(env="test")
    assert "environment variable" not in str(info.value)


@pytest.mark.parametrize("settings, env_key", [
    (lambda: config.NetworkSettings(bootstrap_peers=[1]), "TAU_BOOTSTRAP_PEERS"),
    (lambda: config.DHTSettings(bootstrap_peers=[1]), "TAU_DHT_BOOTSTRAP"),
    (lambda: config.DHTSettings(validator_namespaces=[" "]), "TAU_DHT_VALIDATORS"),
    (lambda: config.AuthoritySettings(mining_enabled=False, clause_build_cooldown=0),
     "TAU_CLAUSE_BUILD_COOLDOWN"),
], ids=["bootstrap", "dht-bootstrap", "dht-validators", "cooldown"])
def test_a_check_that_the_caster_covers_names_the_variable(settings, env_key):
    with pytest.raises(ConfigurationError, match=rf"\({env_key}\)"):
        settings().validate()


def test_a_range_check_of_an_override_names_the_variable(restore_settings):
    with pytest.raises(ConfigurationError) as info:
        config.reload_settings(env="test", overrides={"server": {"port": -1}})
    assert str(info.value) == "Invalid server port: -1 (TAU_PORT)"
