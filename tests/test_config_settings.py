import os

import pytest

import config
from errors import ConfigurationError


def test_test_environment_loaded_by_default():
    assert config.settings.env == "test"
    assert config.CLIENT_WAIT_TIMEOUT == config.settings.timeouts.client_wait_timeout == 5
    assert config.LOGGING.level.upper() == "DEBUG"


def test_reload_settings_switch_environment(monkeypatch):
    monkeypatch.setenv("TAU_ENV", "production")
    new_settings = config.reload_settings(env="production")
    assert new_settings.env == "production"
    assert config.LOGGING.level.upper() == "WARNING"

    # restore test environment for subsequent tests
    monkeypatch.setenv("TAU_ENV", "test")
    config.reload_settings(env="test")


def test_set_database_path(temp_database):
    expected = temp_database
    assert config.STRING_DB_PATH == expected


def test_authority_settings_defaults():
    # The "test" env sources its miner identity from data_local/ (gitignored).
    # When present, MINER_PUBKEY is that local test miner; absent (fresh
    # checkout / CI) it falls back to the built-in default.
    if config.MINER_PRIVKEY:
        with open(os.path.join(config.DATA_LOCAL_DIR, "test_miner.pub")) as fh:
            assert config.MINER_PUBKEY.strip().lower() == fh.read().strip().lower()
    else:
        assert len(config.MINER_PUBKEY) == 96 and config.MINER_PUBKEY == config.MINER_PUBKEY.lower()
    assert config.MINER_PUBKEYS == []
    assert config.STATE_LOCATOR_NAMESPACE == "state"
    assert config.BLOCK_SIGNATURE_SCHEME == "bls_g2"


def test_miner_pubkeys_env_exports_validator_set(monkeypatch):
    validator_one = "a" * 96
    validator_two = "b" * 96
    monkeypatch.setenv("TAU_MINER_PUBKEYS", f"{validator_one}, {validator_two}")

    try:
        new_settings = config.reload_settings(env="test")
        assert new_settings.authority.miner_pubkeys == [validator_one, validator_two]
        assert config.MINER_PUBKEYS == [validator_one, validator_two]
    finally:
        monkeypatch.delenv("TAU_MINER_PUBKEYS", raising=False)
        config.reload_settings(env="test")


def test_miner_pubkeys_env_rejects_invalid_pubkey(monkeypatch):
    monkeypatch.setenv("TAU_MINER_PUBKEYS", "A" * 96)

    try:
        with pytest.raises(ConfigurationError, match="miner_pubkeys\\[0\\]"):
            config.reload_settings(env="test")
    finally:
        monkeypatch.delenv("TAU_MINER_PUBKEYS", raising=False)
        config.reload_settings(env="test")


SPACED_KEY = "a" * 48 + "  " + "a" * 46


def test_miner_pubkey_setting_rejects_whitespace():
    with pytest.raises(ConfigurationError, match="miner_pubkey must be valid hexadecimal"):
        config.load_settings("production", {"authority": {"miner_pubkey": SPACED_KEY}})


def test_miner_pubkeys_entry_rejects_whitespace():
    with pytest.raises(ConfigurationError, match="miner_pubkeys\\[1\\] must be valid hexadecimal"):
        config.load_settings("production", {"authority": {"miner_pubkeys": ["b" * 96, SPACED_KEY]}})


def test_miner_pubkey_file_rejects_whitespace(tmp_path):
    key_file = tmp_path / "miner.pub"
    key_file.write_text(SPACED_KEY + "\n")
    authority = {"miner_pubkey": "a" * 96, "miner_pubkey_path": str(key_file)}
    with pytest.raises(ConfigurationError, match="miner_pubkey must be valid hexadecimal"):
        config.load_settings("production", {"authority": authority})


def test_miner_pubkey_setting_rejects_upper_case():
    with pytest.raises(ConfigurationError, match="miner_pubkey must be a 96-character lowercase hex string"):
        config.load_settings("production", {"authority": {"miner_pubkey": "A" * 96}})


def test_miner_pubkey_file_rejects_upper_case(tmp_path):
    key_file = tmp_path / "miner.pub"
    key_file.write_text("A" * 96 + "\n")
    authority = {"miner_pubkey": "a" * 96, "miner_pubkey_path": str(key_file)}
    with pytest.raises(ConfigurationError, match="miner_pubkey must be a 96-character lowercase hex string"):
        config.load_settings("production", {"authority": authority})
    key_file.write_text("b" * 96 + "\n")
    assert config.load_settings("production", {"authority": authority}).authority.miner_pubkey == "b" * 96


def test_server_settings_defaults():
    assert config.settings.server.host == "127.0.0.1"
    assert config.settings.server.port == 65432
    assert config.HOST == "127.0.0.1"

