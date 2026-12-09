"""TAU_DATA_DIR gives each node of one checkout its own state folder."""
import json
import os

import pytest

import config
import server
import tau_manager


@pytest.fixture
def data_dir_env():
    saved = os.environ.get("TAU_DATA_DIR")
    env_name = config.settings.env

    def use(path):
        os.environ["TAU_DATA_DIR"] = str(path)
        config.reload_settings(env="development")

    yield use
    if saved is None:
        os.environ.pop("TAU_DATA_DIR", None)
    else:
        os.environ["TAU_DATA_DIR"] = saved
    config.reload_settings(env=env_name)


@pytest.fixture
def popen_calls(monkeypatch):
    calls = []

    def fake_popen(argv, stdout=None, **_kwargs):
        calls.append({"argv": list(argv), "log": stdout.name})
        stdout.close()

    monkeypatch.setattr(server.subprocess, "Popen", fake_popen)
    return calls


def test_default_paths_follow_the_data_dir(tmp_path, data_dir_env):
    data_dir_env(tmp_path / "a")

    assert config.DATA_DIR == str(tmp_path / "a")
    assert config.settings.network.peerstore_path == str(tmp_path / "a" / "peerstore")
    assert config.settings.network.identity_key_path == str(tmp_path / "a" / "identity.key")


def test_explicit_paths_win_over_the_data_dir(tmp_path, data_dir_env, monkeypatch):
    monkeypatch.setenv("TAU_PEERSTORE_PATH", str(tmp_path / "ps"))
    monkeypatch.setenv("TAU_IDENTITY_KEY_PATH", str(tmp_path / "id.key"))
    data_dir_env(tmp_path / "a")

    assert config.settings.network.peerstore_path == str(tmp_path / "ps")
    assert config.settings.network.identity_key_path == str(tmp_path / "id.key")


def test_two_data_dirs_keep_two_status_files(tmp_path, data_dir_env, popen_calls):
    dir_a, dir_b = tmp_path / "a", tmp_path / "b"

    data_dir_env(dir_a)
    server._start_watchdog()
    status_a = dir_a / "tau_status.json"
    status_a.write_text(json.dumps({"pid": 1}))

    data_dir_env(dir_b)
    server._start_watchdog()
    tau_manager._write_status(start=True)

    assert status_a.exists()
    assert (dir_b / "tau_status.json").exists()
    assert [call["argv"][2] for call in popen_calls] == [str(status_a), str(dir_b / "tau_status.json")]
    assert [call["log"] for call in popen_calls] == [
        str(dir_a / "watchdog.log"),
        str(dir_b / "watchdog.log"),
    ]
