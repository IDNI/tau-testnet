"""Float settings that must be finite: a bad value stops the start."""
import json

import pytest

import config
import db
from consensus.lanes import LANE_SLOW
from errors import ConfigurationError

A = "aa" * 48
B = "bb" * 48
FUTURE = 9999999999

FLOAT_ENTRIES = [
    ("TAU_MEMPOOL_RULE_LANE_MAX_FRACTION", "authority", "mempool_rule_lane_max_fraction", 0.1),
    ("TAU_RATE_LIMIT_PER_PEER", "network", "rate_limit_per_peer", 2.0),
    ("TAU_BURST_PER_PEER", "network", "burst_per_peer", 10.0),
]
BAD_VALUES = ["nan", "NaN", "inf", "-inf", "1e999", "abc", ""]


@pytest.fixture
def reload_after(monkeypatch):
    yield
    for env_key, _, _, _ in FLOAT_ENTRIES:
        monkeypatch.delenv(env_key, raising=False)
    config.reload_settings(env="test")


@pytest.mark.parametrize(
    "raw, refused",
    [("0.5", False), (" 2 ", False), ("-1", False)] + [(raw, True) for raw in BAD_VALUES],
)
def test_finite_float_setting_refuses_bad_and_not_finite_values(raw, refused):
    if refused:
        with pytest.raises(ValueError):
            config.finite_float_setting(raw)
    else:
        assert config.finite_float_setting(raw) == float(raw)


@pytest.mark.parametrize("raw", BAD_VALUES)
@pytest.mark.parametrize("env_key, section, key, default", FLOAT_ENTRIES)
def test_a_bad_float_setting_stops_with_the_variable_name(
    monkeypatch, reload_after, env_key, section, key, default, raw
):
    monkeypatch.setenv(env_key, raw)
    with pytest.raises(ConfigurationError, match=f"environment variable {env_key}:"):
        config.reload_settings(env="test")


@pytest.mark.parametrize("env_key, section, key, default", FLOAT_ENTRIES)
def test_a_finite_float_setting_is_kept(monkeypatch, reload_after, env_key, section, key, default):
    monkeypatch.setenv(env_key, "5")
    settings = config.reload_settings(env="test")
    assert getattr(getattr(settings, section), key) == 5.0


def test_the_lane_fraction_reaches_the_legacy_export(monkeypatch, reload_after):
    monkeypatch.setenv("TAU_MEMPOOL_RULE_LANE_MAX_FRACTION", "0.25")
    config.reload_settings(env="test")
    assert config.MEMPOOL_RULE_LANE_MAX_FRACTION == 0.25


@pytest.mark.parametrize(
    "fraction, cap",
    [
        (0.5, 10),
        (5.0, 20),
        (-1.0, 1),
        ("abc", 2),
    ],
)
def test_slow_lane_cap_clamps_the_fraction_and_uses_the_default_for_a_bad_one(
    monkeypatch, fraction, cap
):
    monkeypatch.setattr(config, "MEMPOOL_RULE_LANE_MAX_FRACTION", fraction, raising=False)
    assert db._slow_lane_cap(20) == cap


@pytest.fixture(params=["0.5", "7"])
def lane_fraction_env(request, monkeypatch):
    monkeypatch.setenv("TAU_MEMPOOL_RULE_LANE_MAX_FRACTION", request.param)
    config.reload_settings(env="test")
    yield request.param
    monkeypatch.delenv("TAU_MEMPOOL_RULE_LANE_MAX_FRACTION", raising=False)
    config.reload_settings(env="test")


def _coin(sender, seq=0):
    return json.dumps({
        "tx_type": "user_tx",
        "sender_pubkey": sender,
        "sequence_number": seq,
        "expiration_time": FUTURE,
        "expire_at_height": 5000,
        "fee_limit": "10",
        "operations": {"1": [[sender, B, 1]]},
    })


# lane_fraction_env comes first: its reload must not reset the database path.
def test_mempool_add_works_with_a_lane_fraction_from_the_environment(
    lane_fraction_env, temp_database, monkeypatch
):
    monkeypatch.setattr(config, "MAX_MEMPOOL_TXS", 20, raising=False)
    db.add_mempool_tx(_coin(A), "coin-a", 1000, fee_limit=10, estimated_fee=0)
    assert db.mempool_has_room(LANE_SLOW)
    with db.get_db_connection() as conn:
        rows = [r[0] for r in conn.execute("SELECT tx_hash FROM mempool").fetchall()]
    assert rows == ["coin-a"]
    assert db._slow_lane_cap(20) == {"0.5": 10, "7": 20}[lane_fraction_env]
