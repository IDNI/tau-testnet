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
JSON_BAD = ["abc", "", "[1"]

BAD_BY_CASTER = {
    int: INT_BAD,
    config.finite_float_setting: FINITE_FLOAT_BAD,
    config.seconds_setting: FINITE_FLOAT_BAD,
    config.positive_float_setting: POSITIVE_FLOAT_BAD,
    config.burst_setting: BURST_BAD,
}
JSON_ENTRIES = {"TAU_BOOTSTRAP_PEERS", "TAU_DHT_BOOTSTRAP"}
# Entries whose caster takes each text: a path, a name, a list or a flag.
ANY_TEXT_ENTRIES = {
    env_key
    for env_key, (_, _, caster) in config._ENV_VALUE_CASTERS.items()
    if caster is str or (caster not in BAD_BY_CASTER and env_key not in JSON_ENTRIES)
}


def _bad_cases():
    for env_key, (_, _, caster) in config._ENV_VALUE_CASTERS.items():
        if env_key in JSON_ENTRIES:
            bad = JSON_BAD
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
        "TAU_ALLOW_PRIVATE_PEER_ADDRS",
        "TAU_NETWORK_ISOLATED",
        "TAU_DHT_VALIDATORS",
        "TAU_MINER_PUBKEYS",
        "TAU_MINING_ENABLED",
        "TAU_GOVERNANCE_OPEN_ADMISSION",
        "TAU_ALLOW_REMOTE_CREATEBLOCK",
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
