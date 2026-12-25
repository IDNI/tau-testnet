"""The TAU_* values that server.py, tau_native.py and tau_policy_worker.py read
follow the rules of config.py: a bad text stops with the name of the
variable."""
import ctypes
import os
import signal
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import tau_native
import tau_policy_worker
from errors import ConfigurationError

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SERVER_FLAGS = ("TAU_FORCE_FRESH_START", "TAU_RESTORE_RULES_ON_STARTUP", "TAU_ADMISSION_STANDBY")
ALL_FLAGS = SERVER_FLAGS + ("TAU_DEBUG_STEP_IO",)
POLICY_VALUES = ("TAU_POLICY_CACHE_SIZE", "TAU_POLICY_PIN_SECONDS")

# (text, value); an unset variable keeps the default of its reader.
VALID_FLAG_TEXTS = [
    ("1", True), ("true", True), ("yes", True), (" TRUE ", True),
    ("0", False), ("false", False), ("no", False), ("No\t", False), ("", False),
]
BAD_FLAG_TEXTS = ["maybe", "on", "off", "2", "y"]


def _boot(monkeypatch, env, *, authority=True, node_env="test"):
    """Runs server._run_server up to the start of the Tau manager thread."""
    import server
    import tau_authority

    for name in ALL_FLAGS:
        monkeypatch.delenv(name, raising=False)
    for name, text in env.items():
        monkeypatch.setenv(name, text)
    monkeypatch.setenv("TAU_FORCE_TEST", "0")
    cs = MagicMock()
    cs.advisory_restore_plan.return_value = []
    cs.get_tau_restore_plan.return_value = []
    tm = MagicMock()
    tm.is_force_test_enabled.return_value = not authority
    container = SimpleNamespace(settings=SimpleNamespace(env=node_env), tau_manager=tm,
                                db=MagicMock(), chain_state=cs)
    captured = {}
    tm.set_state_restore_callback.side_effect = lambda cb: captured.setdefault("cb", cb)
    tm.start_manager_thread.side_effect = RuntimeError("stop here")
    with patch.object(tau_authority.AuthoritativeTauOwner, "initialize"), \
         patch("tau_admission.enable_standby") as standby, \
         patch("tau_admission.enable_warm_recheck"):
        with pytest.raises(RuntimeError, match="stop here"):
            server._run_server(container)
    captured["cb"]()
    return cs, standby


def _persisted(cs, *, authority=True):
    plan = cs.advisory_restore_plan if authority else cs.get_tau_restore_plan
    plan.assert_called_once()
    return plan.call_args.kwargs["use_persisted_state"]


def test_defaults_when_the_flags_are_unset(monkeypatch):
    cs, standby = _boot(monkeypatch, {})
    assert _persisted(cs) is True
    standby.assert_called_once_with(True)
    assert tau_native.step_io_debug_enabled() is False


@pytest.mark.parametrize("text, value", VALID_FLAG_TEXTS)
def test_force_fresh_start_texts(monkeypatch, text, value):
    cs, _ = _boot(monkeypatch, {"TAU_FORCE_FRESH_START": text})
    assert _persisted(cs) is (not value)


@pytest.mark.parametrize("text, value", VALID_FLAG_TEXTS)
def test_restore_rules_on_startup_texts(monkeypatch, text, value):
    cs, _ = _boot(monkeypatch, {"TAU_RESTORE_RULES_ON_STARTUP": text})
    assert _persisted(cs) is value


@pytest.mark.parametrize("text, warned", [("yes", True), ("no", False), ("", False)])
def test_force_fresh_start_warns_in_production(monkeypatch, caplog, text, warned):
    with caplog.at_level("WARNING", logger="tau.server"):
        _boot(monkeypatch, {"TAU_FORCE_FRESH_START": text}, node_env="production")
    lines = [r.getMessage() for r in caplog.records if "TAU_ENV=production" in r.getMessage()]
    assert bool(lines) is warned


def test_force_fresh_start_wins_over_restore(monkeypatch):
    cs, _ = _boot(monkeypatch, {"TAU_FORCE_FRESH_START": "1",
                                "TAU_RESTORE_RULES_ON_STARTUP": "1"})
    assert _persisted(cs) is False


@pytest.mark.parametrize("text, value", VALID_FLAG_TEXTS)
def test_admission_standby_texts(monkeypatch, text, value):
    _, standby = _boot(monkeypatch, {"TAU_ADMISSION_STANDBY": text})
    if value:
        standby.assert_called_once_with(True)
    else:
        standby.assert_not_called()


@pytest.mark.parametrize("text, value", VALID_FLAG_TEXTS)
def test_debug_step_io_texts(monkeypatch, text, value):
    monkeypatch.setenv("TAU_DEBUG_STEP_IO", text)
    assert tau_native.step_io_debug_enabled() is value


def test_debug_step_io_refuses_a_bad_text(monkeypatch):
    monkeypatch.setenv("TAU_DEBUG_STEP_IO", "on")
    with pytest.raises(ConfigurationError, match="environment variable TAU_DEBUG_STEP_IO:"):
        tau_native.step_io_debug_enabled()


@pytest.mark.parametrize("text", BAD_FLAG_TEXTS)
def test_genesis_rule_check_stops_on_a_bad_debug_text(monkeypatch, text):
    from scripts import gen_genesis

    monkeypatch.setenv("TAU_DEBUG_STEP_IO", text)
    with open(os.path.join(REPO_ROOT, "genesis_consensus.tau"), encoding="utf-8") as f:
        rules = f.read()
    with pytest.raises(ConfigurationError, match="environment variable TAU_DEBUG_STEP_IO:"):
        gen_genesis.validate_consensus_rules(rules)


@pytest.mark.parametrize("authority", [True, False], ids=["authority", "mock"])
@pytest.mark.parametrize("text", BAD_FLAG_TEXTS)
@pytest.mark.parametrize("env_key", ALL_FLAGS)
def test_a_bad_flag_text_stops_the_start(monkeypatch, env_key, text, authority):
    import server
    import tau_authority

    for name in ALL_FLAGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(env_key, text)
    tm = MagicMock()
    tm.is_force_test_enabled.return_value = not authority
    tm.start_manager_thread.side_effect = RuntimeError("stop here")
    container = SimpleNamespace(settings=SimpleNamespace(env="test"), tau_manager=tm,
                                db=MagicMock(), chain_state=MagicMock())
    with patch.object(tau_authority.AuthoritativeTauOwner, "initialize"), \
         pytest.raises(ConfigurationError,
                       match=f"environment variable {env_key}: not one of true, 1, yes"):
        server._run_server(container)
    tm.start_manager_thread.assert_not_called()
    container.db.init_db.assert_not_called()


def test_policy_values_default_when_unset(monkeypatch):
    for name in POLICY_VALUES:
        monkeypatch.delenv(name, raising=False)
    assert tau_policy_worker._settings_from_env() == (
        tau_policy_worker.DEFAULT_CAPACITY, tau_policy_worker.DEFAULT_PIN_SECONDS)


@pytest.mark.parametrize("size, seconds, expected", [
    ("1", "0.5", (1, 0.5)),
    (" 300 ", "1e-3", (300, 0.001)),
    ("256", "2", (256, 2.0)),
])
def test_policy_values_keep_a_valid_text(monkeypatch, size, seconds, expected):
    monkeypatch.setenv("TAU_POLICY_CACHE_SIZE", size)
    monkeypatch.setenv("TAU_POLICY_PIN_SECONDS", seconds)
    assert tau_policy_worker._settings_from_env() == expected


@pytest.mark.parametrize("env_key, text", [
    ("TAU_POLICY_CACHE_SIZE", ""),
    ("TAU_POLICY_CACHE_SIZE", "x"),
    ("TAU_POLICY_CACHE_SIZE", "0"),
    ("TAU_POLICY_CACHE_SIZE", "-1"),
    ("TAU_POLICY_CACHE_SIZE", "1.5"),
    ("TAU_POLICY_CACHE_SIZE", "nan"),
    ("TAU_POLICY_PIN_SECONDS", ""),
    ("TAU_POLICY_PIN_SECONDS", "x"),
    ("TAU_POLICY_PIN_SECONDS", "0"),
    ("TAU_POLICY_PIN_SECONDS", "-1"),
    ("TAU_POLICY_PIN_SECONDS", "nan"),
    ("TAU_POLICY_PIN_SECONDS", "inf"),
])
def test_policy_values_refuse_a_bad_text(monkeypatch, env_key, text):
    for name in POLICY_VALUES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(env_key, text)
    with pytest.raises(ConfigurationError, match=f"environment variable {env_key}:"):
        tau_policy_worker._settings_from_env()


def _die_with_parent():
    # PR_SET_PDEATHSIG: the child ends also when the test process gets SIGKILL.
    ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL)


@pytest.mark.parametrize("env_key, text", [
    ("TAU_POLICY_CACHE_SIZE", "x"),
    ("TAU_POLICY_PIN_SECONDS", "nan"),
])
def test_a_direct_worker_start_gives_one_line_on_a_bad_value(env_key, text):
    env = dict(os.environ)
    for name in POLICY_VALUES:
        env.pop(name, None)
    env[env_key] = text
    result = subprocess.run(
        [sys.executable, "tau_policy_worker.py"],
        cwd=REPO_ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        preexec_fn=_die_with_parent if sys.platform.startswith("linux") else None,
    )
    assert result.returncode == 2
    assert "Traceback" not in result.stderr
    lines = result.stderr.strip().splitlines()
    assert len(lines) == 1, result.stderr
    assert lines[0].startswith("tau_policy_worker: ")
    assert f"environment variable {env_key}:" in lines[0]
