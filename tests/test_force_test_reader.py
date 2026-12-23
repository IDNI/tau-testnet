"""One reader for TAU_FORCE_TEST, and the network loop intervals in settings."""
import logging
from unittest.mock import MagicMock

import pytest
import trio

import config
import tau_manager
from commands import sendtx
from errors import ConfigurationError

# Each value of TAU_FORCE_TEST and whether it asks for the mock engine.
# None means that the variable is not set.
FORCE_TEST_VALUES = [
    ("1", True),
    ("0", False),
    ("true", False),
    ("True", False),
    (None, False),
]


def _set_force_test(monkeypatch, raw):
    if raw is None:
        monkeypatch.delenv("TAU_FORCE_TEST", raising=False)
    else:
        monkeypatch.setenv("TAU_FORCE_TEST", raw)


@pytest.mark.parametrize("raw, requested", FORCE_TEST_VALUES)
def test_config_reader_counts_only_1(monkeypatch, raw, requested):
    _set_force_test(monkeypatch, raw)
    assert config.force_test_requested() is requested


@pytest.mark.parametrize("raw, requested", FORCE_TEST_VALUES)
def test_manager_uses_the_mock_only_for_1(monkeypatch, raw, requested):
    _set_force_test(monkeypatch, raw)
    assert config.settings.env == "test"
    assert tau_manager.is_force_test_enabled() is requested


@pytest.mark.parametrize("raw, requested", FORCE_TEST_VALUES)
def test_server_refuses_production_only_for_1(monkeypatch, raw, requested):
    import server

    _set_force_test(monkeypatch, raw)
    container = type("C", (), {})()
    container.settings = type("S", (), {"env": "production"})()
    if requested:
        with pytest.raises(ConfigurationError, match="TAU_FORCE_TEST"):
            server._run_server(container)
    else:
        # The guard passes, and the next access (container.tau_manager)
        # raises AttributeError.
        with pytest.raises(AttributeError):
            server._run_server(container)


# Each TAU_ENV value and whether the loaded settings name the test env.
# load_settings lowercases the env but does not strip it. None means unset.
TAU_ENV_VALUES = [
    (None, False),
    ("test", True),
    ("TEST", True),
    (" test", False),
    ("", False),
    ("development", False),
    ("production", False),
]


@pytest.mark.parametrize("env, test_env", TAU_ENV_VALUES)
@pytest.mark.parametrize("raw, requested", FORCE_TEST_VALUES)
def test_sendtx_skips_the_preflight_only_when_the_mock_engine_runs(
    monkeypatch, caplog, env, test_env, raw, requested
):
    _set_force_test(monkeypatch, raw)
    if env is None:
        monkeypatch.delenv("TAU_ENV", raising=False)
    else:
        monkeypatch.setenv("TAU_ENV", env)
    monkeypatch.setattr(config, "settings", config.load_settings())
    monkeypatch.setattr(
        tau_manager, "_ignored_force_test_logged", False, raising=False
    )
    mock_engine = requested and test_env
    with caplog.at_level(logging.ERROR):
        skipped = sendtx._test_mode_was_requested()
    # The ignored-flag error belongs to the manager, not to each sendtx.
    assert "Ignoring TAU_FORCE_TEST" not in caplog.text
    assert skipped is mock_engine
    with caplog.at_level(logging.ERROR):
        assert tau_manager.is_force_test_enabled() is mock_engine
    ignored = "Ignoring TAU_FORCE_TEST" in caplog.text
    assert ignored is (requested and not test_env)
    assert config.mock_engine_enabled() is mock_engine


def _ignored_lines(caplog):
    return [r for r in caplog.records if "Ignoring TAU_FORCE_TEST" in r.getMessage()]


@pytest.fixture
def ignored_flag_outside_test_env(monkeypatch):
    monkeypatch.setenv("TAU_FORCE_TEST", "1")
    monkeypatch.setenv("TAU_ENV", "development")
    monkeypatch.setattr(config, "settings", config.load_settings())
    monkeypatch.setattr(
        tau_manager, "_ignored_force_test_logged", False, raising=False
    )


def test_the_ignored_flag_error_comes_once_per_process(
    caplog, ignored_flag_outside_test_env
):
    with caplog.at_level(logging.ERROR, logger="tau_manager"):
        assert tau_manager.is_force_test_enabled() is False
        assert tau_manager.is_force_test_enabled() is False
    assert len(_ignored_lines(caplog)) == 1


def test_the_ignored_flag_error_comes_once_from_parallel_calls(
    caplog, ignored_flag_outside_test_env
):
    import threading

    barrier = threading.Barrier(8, timeout=10)
    answers = []

    def call():
        barrier.wait()
        answers.append(tau_manager.is_force_test_enabled())

    threads = [threading.Thread(target=call, daemon=True) for _ in range(8)]
    with caplog.at_level(logging.ERROR, logger="tau_manager"):
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
    assert answers == [False] * 8
    assert len(_ignored_lines(caplog)) == 1


@pytest.fixture
def reload_after(monkeypatch):
    yield
    monkeypatch.delenv("TAU_BOOTSTRAP_REDIAL_INTERVAL", raising=False)
    monkeypatch.delenv("TAU_HEAD_REANNOUNCE_INTERVAL", raising=False)
    config.reload_settings(env="test")


def test_interval_defaults(monkeypatch, reload_after):
    monkeypatch.delenv("TAU_BOOTSTRAP_REDIAL_INTERVAL", raising=False)
    monkeypatch.delenv("TAU_HEAD_REANNOUNCE_INTERVAL", raising=False)
    network = config.reload_settings(env="test").network
    assert network.bootstrap_redial_interval == 60.0
    assert network.head_reannounce_interval == 10.0


@pytest.mark.parametrize("raw, expected", [("2.5", 2.5), (" 0 ", 0.0), ("-1", -1.0)])
def test_interval_env_names_set_the_fields(monkeypatch, reload_after, raw, expected):
    monkeypatch.setenv("TAU_BOOTSTRAP_REDIAL_INTERVAL", raw)
    monkeypatch.setenv("TAU_HEAD_REANNOUNCE_INTERVAL", raw)
    network = config.reload_settings(env="test").network
    assert network.bootstrap_redial_interval == expected
    assert network.head_reannounce_interval == expected


# Each raw interval value and whether the caster refuses it.
INTERVAL_VALUES = [
    ("2.5", False),
    (" 0 ", False),
    ("-1", False),
    ("abc", True),
    ("", True),
    ("nan", True),
    ("NaN", True),
    ("inf", True),
    ("-inf", True),
    ("1e999", True),
]


@pytest.mark.parametrize("raw, refused", INTERVAL_VALUES)
def test_seconds_setting_refuses_bad_and_not_finite_values(raw, refused):
    if refused:
        with pytest.raises(ValueError):
            config.seconds_setting(raw)
    else:
        assert config.seconds_setting(raw) == float(raw)


@pytest.mark.parametrize("raw, expected", [(None, 10.0), ("2.5", 2.5), (" 0 ", 0.0)])
def test_head_reannounce_interval_reads_through_settings(
    monkeypatch, reload_after, raw, expected
):
    if raw is None:
        monkeypatch.delenv("TAU_HEAD_REANNOUNCE_INTERVAL", raising=False)
    else:
        monkeypatch.setenv("TAU_HEAD_REANNOUNCE_INTERVAL", raw)
    network = config.reload_settings(env="test").network
    assert network.head_reannounce_interval == expected


@pytest.mark.parametrize("raw", [raw for raw, refused in INTERVAL_VALUES if refused])
@pytest.mark.parametrize(
    "env_key", ["TAU_BOOTSTRAP_REDIAL_INTERVAL", "TAU_HEAD_REANNOUNCE_INTERVAL"]
)
def test_a_bad_interval_stops_with_the_variable_name(monkeypatch, reload_after, env_key, raw):
    monkeypatch.setenv(env_key, raw)
    with pytest.raises(ConfigurationError, match=f"environment variable {env_key}:"):
        config.reload_settings(env="test")


def test_the_container_passes_the_intervals(monkeypatch, reload_after):
    from app.container import ServiceContainer

    monkeypatch.setenv("TAU_BOOTSTRAP_REDIAL_INTERVAL", "7")
    monkeypatch.setenv("TAU_HEAD_REANNOUNCE_INTERVAL", "3")
    config.reload_settings(env="test")
    cfg = ServiceContainer.build().build_network_config()
    assert cfg.bootstrap_redial_interval == 7.0
    assert cfg.head_reannounce_interval == 3.0


def test_network_config_defaults():
    import multiaddr
    from network.config import NetworkConfig

    cfg = NetworkConfig(
        network_id="n", listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")],
        genesis_hash="g",
    )
    assert cfg.bootstrap_redial_interval == 60.0
    assert cfg.head_reannounce_interval == 10.0


@pytest.mark.trio
async def test_a_zero_head_reannounce_interval_disables_the_loop(monkeypatch):
    from network.service import NetworkService

    monkeypatch.setenv("TAU_HEAD_REANNOUNCE_INTERVAL", "5")
    svc = object.__new__(NetworkService)
    svc._config = MagicMock()
    svc._config.head_reannounce_interval = 0.0
    # An enabled loop never returns, so the bound turns it into a failure.
    with trio.fail_after(2):
        await NetworkService._head_reannounce_loop(svc)
