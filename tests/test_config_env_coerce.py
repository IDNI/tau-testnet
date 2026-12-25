"""Each TAU_* value that config.py reads at import goes through one coercion path."""
import ctypes
import json
import os
import signal
import subprocess
import sys
import tomllib

import pytest

import config
from errors import ConfigurationError

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (variable, config attribute, valid text, its value, default)
IMPORT_TIME_VALUES = [
    ("TAU_MAX_BLOCK_FUTURE_DRIFT", "MAX_BLOCK_FUTURE_DRIFT_SECONDS", " 7 ", 7, 120),
    ("TAU_BLOCK_PRODUCTION_LOCK_TIMEOUT", "BLOCK_PRODUCTION_LOCK_TIMEOUT", "1.5", 1.5, 0.0),
    ("TAU_CHAIN_INGEST_LOCK_TIMEOUT", "CHAIN_INGEST_LOCK_TIMEOUT", "2", 2.0, 30.0),
]
IDS = [case[0] for case in IMPORT_TIME_VALUES]


def _die_with_parent():
    # PR_SET_PDEATHSIG: the child ends also when the test process gets SIGKILL.
    ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL)


def _run_child(args, env_updates, unset=()):
    env = dict(os.environ)
    for name in unset:
        env.pop(name, None)
    env.update(env_updates)
    return subprocess.run(
        [sys.executable, *args],
        cwd=REPO_ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
        preexec_fn=_die_with_parent if sys.platform.startswith("linux") else None,
    )


def _import_values(env_updates):
    attrs = [case[1] for case in IMPORT_TIME_VALUES]
    code = (
        "import json, config; "
        f"print(json.dumps([[type(v).__name__, v] for v in (getattr(config, a) for a in {attrs!r})]))"
    )
    return _run_child(["-c", code], env_updates, unset=IDS)


def test_env_value_returns_default_when_unset(monkeypatch):
    monkeypatch.delenv("TAU_TEST_ENV_VALUE", raising=False)
    default = object()
    assert config.env_value("TAU_TEST_ENV_VALUE", int, default) is default


def test_env_value_casts_a_set_value(monkeypatch):
    monkeypatch.setenv("TAU_TEST_ENV_VALUE", "42")
    assert config.env_value("TAU_TEST_ENV_VALUE", int, 0) == 42


def test_env_value_names_the_variable_on_a_bad_value(monkeypatch):
    monkeypatch.setenv("TAU_TEST_ENV_VALUE", "abc")
    with pytest.raises(ConfigurationError, match="TAU_TEST_ENV_VALUE") as info:
        config.env_value("TAU_TEST_ENV_VALUE", int, 0)
    assert isinstance(info.value.__cause__, ValueError)


def test_env_value_and_settings_use_one_message(monkeypatch):
    monkeypatch.setenv("TAU_PORT", "abc")
    with pytest.raises(ConfigurationError) as from_settings:
        config._overrides_from_env()
    with pytest.raises(ConfigurationError) as from_helper:
        config.env_value("TAU_PORT", int, 0)
    assert str(from_settings.value) == str(from_helper.value)


@pytest.mark.parametrize("bad", ["abc", "", "1e"])
@pytest.mark.parametrize("case", IMPORT_TIME_VALUES, ids=IDS)
def test_bad_import_time_value_raises_configuration_error(case, bad):
    env_key = case[0]
    result = _run_child(["-c", "import config"], {env_key: bad})
    assert result.returncode == 1
    last = result.stderr.strip().splitlines()[-1]
    assert last.startswith("errors.ConfigurationError: ")
    assert f"environment variable {env_key}:" in last


LOCK_TIMEOUT_KEYS = ["TAU_BLOCK_PRODUCTION_LOCK_TIMEOUT", "TAU_CHAIN_INGEST_LOCK_TIMEOUT"]


@pytest.mark.parametrize("bad", ["nan", "NaN", "inf", "-inf", "1e999", "-1", "-0.5"])
@pytest.mark.parametrize("env_key", LOCK_TIMEOUT_KEYS)
def test_a_bad_lock_timeout_stops_the_import(env_key, bad):
    result = _run_child(["-c", "import config"], {env_key: bad})
    assert result.returncode == 1
    last = result.stderr.strip().splitlines()[-1]
    assert last.startswith("errors.ConfigurationError: ")
    assert f"environment variable {env_key}:" in last


@pytest.mark.parametrize("env_key", LOCK_TIMEOUT_KEYS)
def test_a_lock_timeout_of_zero_is_kept(env_key):
    attr = env_key.removeprefix("TAU_")
    code = f"import config; print(repr(config.{attr}))"
    result = _run_child(["-c", code], {env_key: " 0 "})
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "0.0"


def test_import_time_defaults_stay():
    result = _import_values({})
    assert result.returncode == 0, result.stderr
    got = json.loads(result.stdout)
    assert got == [[type(case[4]).__name__, case[4]] for case in IMPORT_TIME_VALUES]


def test_import_time_valid_values_stay():
    result = _import_values({case[0]: case[2] for case in IMPORT_TIME_VALUES})
    assert result.returncode == 0, result.stderr
    got = json.loads(result.stdout)
    assert got == [[type(case[3]).__name__, case[3]] for case in IMPORT_TIME_VALUES]


@pytest.mark.parametrize(
    "env_key, raw",
    [
        ("TAU_MAX_BLOCK_FUTURE_DRIFT", "abc"),
        ("TAU_CHAIN_INGEST_LOCK_TIMEOUT", "abc"),
        ("TAU_PORT", "abc"),
        ("TAU_HEAD_REANNOUNCE_INTERVAL", "abc"),
        ("TAU_BURST_PER_PEER", "abc"),
        ("TAU_BURST_PER_PEER", "0.5"),
        ("TAU_MINING_ENABLED", "ture"),
        ("TAU_BOOTSTRAP_PEERS", "5"),
        ("TAU_BLOCK_PRODUCTION_LOCK_TIMEOUT", "nan"),
    ],
)
def test_node_start_gives_one_line_on_a_bad_value(env_key, raw, tmp_path):
    # The bad value stops the start at the import of config, before a node runs.
    result = _run_child(
        ["server.py"],
        {
            env_key: raw,
            # The default of a node start. "test" logs one more line.
            "TAU_ENV": "development",
            "TAU_FORCE_TEST": "1",
            "TAU_NETWORK_ISOLATED": "1",
            "TAU_DB_PATH": str(tmp_path / "node.db"),
            "TAU_DATA_DIR": str(tmp_path / "data"),
        },
    )
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    lines = result.stderr.strip().splitlines()
    assert len(lines) == 1, result.stderr
    assert lines[0].startswith("Configuration error during startup: ")
    assert f"environment variable {env_key}:" in lines[0]


def _console_script_args():
    # Run the target of the `tau-testnet` command, as its wrapper does.
    with open(os.path.join(REPO_ROOT, "pyproject.toml"), "rb") as handle:
        target = tomllib.load(handle)["project"]["scripts"]["tau-testnet"]
    module, func = target.split(":")
    return ["-c", f"import sys; from {module} import {func}; sys.exit({func}())"]


CLI_FORMS = {
    "tau-testnet": _console_script_args,
    "python -m tau_testnet_cli": lambda: ["-m", "tau_testnet_cli"],
}

# (case id, environment, CLI arguments, variable or text in the line)
CLI_BAD_VALUES = [
    ("import-drift", {"TAU_MAX_BLOCK_FUTURE_DRIFT": "abc"}, ["node", "run", "--isolated"],
     "environment variable TAU_MAX_BLOCK_FUTURE_DRIFT:"),
    ("import-port", {"TAU_PORT": "abc"}, ["node", "run", "--isolated"],
     "environment variable TAU_PORT:"),
    ("import-help", {"TAU_CHAIN_INGEST_LOCK_TIMEOUT": "abc"}, ["--help"],
     "environment variable TAU_CHAIN_INGEST_LOCK_TIMEOUT:"),
    # Import accepts the key with mining off. --miner turns mining on
    # for reload_settings.
    ("reload-miner", {"TAU_MINING_ENABLED": "false", "TAU_MINER_PUBKEY": "abc"},
     ["node", "run", "--miner", "--isolated"], "miner_pubkey must be a 96-character hex string"),
]


def _run_cli(form, env_updates, cli_args, tmp_path):
    return _run_child(
        [*CLI_FORMS[form](), *cli_args],
        {
            **env_updates,
            "TAU_ENV": "development",
            "TAU_FORCE_TEST": "1",
            "TAU_NETWORK_ISOLATED": "1",
            "TAU_DB_PATH": str(tmp_path / "node.db"),
            "TAU_DATA_DIR": str(tmp_path / "data"),
        },
    )


@pytest.mark.parametrize("case", CLI_BAD_VALUES, ids=[case[0] for case in CLI_BAD_VALUES])
@pytest.mark.parametrize("form", list(CLI_FORMS))
def test_cli_gives_one_line_on_a_bad_value(form, case, tmp_path):
    _, env_updates, cli_args, expected = case
    result = _run_cli(form, env_updates, cli_args, tmp_path)
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    lines = result.stderr.strip().splitlines()
    assert len(lines) == 1, result.stderr
    assert lines[0].startswith("Configuration error during startup: ")
    assert expected in lines[0]


def test_cli_verbose_keeps_the_traceback_of_reload(tmp_path):
    _, env_updates, cli_args, _ = CLI_BAD_VALUES[-1]
    result = _run_cli("tau-testnet", env_updates, ["--verbose", *cli_args], tmp_path)
    assert result.returncode == 1
    assert result.stderr.strip().splitlines()[-1].startswith("errors.ConfigurationError: ")


def test_import_of_cli_keeps_the_exception():
    result = _run_child(["-c", "import tau_testnet_cli.cli"], {"TAU_MAX_BLOCK_FUTURE_DRIFT": "abc"})
    assert result.returncode == 1
    assert result.stderr.strip().splitlines()[-1].startswith("errors.ConfigurationError: ")


def test_import_of_server_keeps_the_exception():
    result = _run_child(["-c", "import server"], {"TAU_MAX_BLOCK_FUTURE_DRIFT": "abc"})
    assert result.returncode == 1
    assert result.stderr.strip().splitlines()[-1].startswith("errors.ConfigurationError: ")
